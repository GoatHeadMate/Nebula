//! High-performance compiled routing engine, binary rule-sets, GeoIP/GeoSite, and `/proc` matching.

#![forbid(unsafe_code)]

pub mod domain;
pub mod engine;
pub mod geo;
pub mod ip;
pub mod process;
pub mod ruleset;

pub use domain::{DomainMatcher, DomainMatcherBuilder};
pub use engine::{CompiledRouter, ExplainQuery, ExplainStep, RouteDecision};
pub use geo::{GeoIpDb, GeoSiteDb};
pub use ip::IpCidrTrie;
pub use process::lookup_process;
pub use ruleset::{
    CompiledRuleSet, RuleSetKind, RuleSetSource, compile_nrs, decode_nrs, parse_text_ruleset,
};

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use async_trait::async_trait;
    use ipnet::IpNet;
    use nebula_config::{ConfigFormat, RuleAction, load_from_str};
    use nebula_core::{DnsResolver, Network, ResolveStrategy, Result, TargetAddr};

    use super::*;

    struct CountingMockResolver {
        calls: AtomicUsize,
        ip: IpAddr,
    }

    #[async_trait]
    impl DnsResolver for CountingMockResolver {
        async fn resolve_ips(
            &self,
            _host: &str,
            _strategy: ResolveStrategy,
        ) -> Result<Vec<IpAddr>> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Ok(vec![self.ip])
        }

        async fn resolve_v4(&self, _host: &str) -> Result<Vec<Ipv4Addr>> {
            Ok(vec![])
        }

        async fn resolve_v6(&self, _host: &str) -> Result<Vec<Ipv6Addr>> {
            Ok(vec![])
        }

        fn lookup_fake_ip(&self, _ip: IpAddr) -> Option<String> {
            None
        }

        fn is_fake_ip(&self, _ip: IpAddr) -> bool {
            false
        }

        async fn exchange_raw(&self, _query: &[u8]) -> Result<Vec<u8>> {
            Ok(vec![])
        }
    }

    #[test]
    fn domain_matcher_stress_10k_domains() {
        let mut builder = DomainMatcher::builder();
        for i in 0..10_500 {
            builder.add_suffix(&format!("svc{i}.cluster.internal"));
        }
        builder.add_exact("exact.nebula.dev");
        builder.add_keyword("telemetry");
        builder.add_regex(r"^api-\d+\.edge\.example\.org$");
        let matcher = builder.build().unwrap();

        assert!(matcher.matches("pod.svc9999.cluster.internal"));
        assert!(matcher.matches("SVC0.CLUSTER.INTERNAL."));
        assert!(!matcher.matches("svc99999.cluster.internal"));
        assert!(matcher.matches("exact.nebula.dev"));
        assert!(!matcher.matches("sub.exact.nebula.dev"));
        assert!(matcher.matches("app.my-telemetry-host.net"));
        assert!(matcher.matches("api-42.edge.example.org"));
    }

    #[test]
    fn ip_cidr_trie_edge_cases() {
        let mut trie = IpCidrTrie::new();
        trie.insert("10.0.0.0/8".parse::<IpNet>().unwrap());
        trie.insert("192.0.2.1/32".parse::<IpNet>().unwrap());
        trie.insert("2001:db8::/32".parse::<IpNet>().unwrap());
        trie.insert("2001:db8:abcd::1/128".parse::<IpNet>().unwrap());

        assert!(trie.contains("10.25.100.200".parse().unwrap()));
        assert!(!trie.contains("11.0.0.1".parse().unwrap()));
        assert!(trie.contains("192.0.2.1".parse().unwrap()));
        assert!(!trie.contains("192.0.2.2".parse().unwrap()));
        assert!(trie.contains("2001:db8::ffff".parse().unwrap()));
        assert!(trie.contains("2001:db8:abcd::1".parse().unwrap()));
        assert!(!trie.contains("2001:db9::1".parse().unwrap()));
        // 2001:db8:abcd::1/128 is subsumed by 2001:db8::/32.
        assert_eq!(trie.len(), 3);
        trie.insert("2001:db9::1/128".parse::<IpNet>().unwrap());
        assert!(trie.contains("2001:db9::1".parse().unwrap()));
        assert!(!trie.contains("2001:db9::2".parse().unwrap()));
        assert_eq!(trie.len(), 4);

        let mut all = IpCidrTrie::new();
        all.insert("0.0.0.0/0".parse().unwrap());
        assert!(all.contains("8.8.8.8".parse().unwrap()));
        all.insert("::/0".parse().unwrap());
        assert!(all.contains("2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn nrs_ruleset_roundtrip_and_crc_tamper_detection() {
        let text = r#"
# comment line
DOMAIN,exact.example.com
DOMAIN-SUFFIX,google.com
DOMAIN-KEYWORD,openai
+.github.com
10.0.0.0/8
2001:db8::/32
"#;
        let src = parse_text_ruleset(text, RuleSetKind::Mixed).unwrap();

        for compress in [false, true] {
            let encoded = compile_nrs(&src, compress).unwrap();
            let decoded = decode_nrs(&encoded).unwrap();
            assert!(decoded.matches_domain("exact.example.com"));
            assert!(decoded.matches_domain("mail.google.com"));
            assert!(decoded.matches_domain("api.openai.com"));
            assert!(decoded.matches_domain("gist.github.com"));
            assert!(decoded.matches_ip("10.1.2.3".parse().unwrap()));
            assert!(decoded.matches_ip("2001:db8::42".parse().unwrap()));
            assert!(!decoded.matches_ip("1.1.1.1".parse().unwrap()));

            // Flip last byte to verify CRC32 rejection
            let mut tampered = encoded.clone();
            let last = tampered.len() - 1;
            tampered[last] ^= 0xFF;
            assert!(decode_nrs(&tampered).is_err());
        }
    }

    #[tokio::test]
    async fn router_composite_subrule_no_resolve_lazy_dns_and_explain() {
        let cfg_toml = r#"
rules = [
    "ip_cidr:10.0.0.0/8 -> direct [no_resolve]",
    "and(network:tcp, port:443, not(domain_suffix:local)) -> sub_rule:tls_check",
    "match_all -> proxy",
]

[kernel]
mode = "rule"
default_outbound = "proxy"

[[outbounds]]
tag = "proxy"
type = "direct"

[sub_rules]
tls_check = [
    "ip_cidr:198.51.100.0/24 -> reject",
    "match_all -> proxy",
]
"#;
        let (cfg, _) = load_from_str(cfg_toml, ConfigFormat::Toml, |_| None).unwrap();
        let router = CompiledRouter::compile(&cfg, HashMap::new(), None, None).unwrap();

        let resolver = CountingMockResolver {
            calls: AtomicUsize::new(0),
            ip: "198.51.100.10".parse().unwrap(),
        };

        let q = ExplainQuery {
            host: TargetAddr::from_domain("blocked.example.com", 443),
            network: Network::Tcp,
            src_ip: Some("127.0.0.1".parse().unwrap()),
            src_port: Some(50000),
            inbound: None,
            process_name: None,
            process_path: None,
            uid: None,
            sniffed_protocol: None,
        };

        let decision = router.explain(&q, Some(&resolver)).await.unwrap();
        // Rule 0 has no_resolve so DNS must be called exactly once inside sub_rule `tls_check`!
        assert_eq!(resolver.calls.load(Ordering::Relaxed), 1);
        assert_eq!(decision.action, RuleAction::Reject);
        assert_eq!(decision.sub_rule_chain, vec!["tls_check".to_string()]);
        assert_eq!(
            decision.resolved_ips,
            vec!["198.51.100.10".parse::<IpAddr>().unwrap()]
        );
        assert!(decision.trace.len() >= 3);
        assert!(
            decision.trace[0]
                .note
                .as_deref()
                .unwrap_or("")
                .contains("no_resolve")
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn linux_proc_process_lookup_finds_self() {
        use nebula_config::FindProcessMode;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let client = tokio::net::TcpStream::connect(server_addr).await.unwrap();
        let local_addr = client.local_addr().unwrap();
        let _accepted = listener.accept().await.unwrap();

        let info = lookup_process(Network::Tcp, local_addr, FindProcessMode::Always)
            .expect("should resolve current test process via /proc");
        assert_eq!(info.pid, Some(std::process::id()));
        assert!(info.name.is_some());
        assert!(info.path.is_some());
    }

    fn pb_encode_varint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let mut b = (v & 0x7F) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }

    fn pb_encode_ld(field: u64, data: &[u8], out: &mut Vec<u8>) {
        pb_encode_varint((field << 3) | 2, out);
        pb_encode_varint(data.len() as u64, out);
        out.extend_from_slice(data);
    }

    fn pb_encode_domain(dtype: u64, value: &str, attr: Option<&str>) -> Vec<u8> {
        let mut msg = Vec::new();
        pb_encode_varint(1 << 3, &mut msg);
        pb_encode_varint(dtype, &mut msg);
        pb_encode_ld(2, value.as_bytes(), &mut msg);
        if let Some(a) = attr {
            let mut ab = Vec::new();
            pb_encode_ld(1, a.as_bytes(), &mut ab);
            pb_encode_ld(3, &ab, &mut msg);
        }
        msg
    }

    #[test]
    fn geosite_dat_protobuf_decode_with_attributes() {
        let mut entry = Vec::new();
        pb_encode_ld(1, b"GOOGLE", &mut entry);
        pb_encode_ld(2, &pb_encode_domain(0, "googlevideo", None), &mut entry);
        pb_encode_ld(
            2,
            &pb_encode_domain(1, r"^api-\d+\.g\.co$", None),
            &mut entry,
        );
        pb_encode_ld(2, &pb_encode_domain(2, "google.com", None), &mut entry);
        pb_encode_ld(
            2,
            &pb_encode_domain(3, "exact.google.cn", Some("cn")),
            &mut entry,
        );

        let mut list = Vec::new();
        pb_encode_ld(1, &entry, &mut list);

        let db = GeoSiteDb::from_dat_bytes(&list).unwrap();
        assert!(db.matches("google", "sub.googlevideo.com"));
        assert!(db.matches("google", "api-7.g.co"));
        assert!(db.matches("google", "mail.google.com"));
        assert!(db.matches("google", "exact.google.cn"));
        assert!(db.matches("google@cn", "exact.google.cn"));
        assert!(!db.matches("google@cn", "mail.google.com"));
    }

    #[test]
    fn clash_yaml_payload_ruleset_parsing() {
        let yaml = r#"
payload:
  - '+.openai.com'
  - "DOMAIN-SUFFIX,anthropic.com"
  - 'domain-keyword,gemini'
  - 'IP-CIDR,198.51.100.0/24,no-resolve'
  - 'IP-CIDR6,2001:db8::/32,no-resolve'
"#;
        let compiled = parse_text_ruleset(yaml, RuleSetKind::Mixed)
            .unwrap()
            .compile()
            .unwrap();
        assert!(compiled.matches_domain("api.openai.com"));
        assert!(compiled.matches_domain("claude.anthropic.com"));
        assert!(compiled.matches_domain("my-gemini.dev"));
        assert!(compiled.matches_ip("198.51.100.42".parse().unwrap()));
        assert!(compiled.matches_ip("2001:db8::1".parse().unwrap()));
    }

    #[tokio::test]
    async fn router_live_mode_switching() {
        use nebula_config::KernelMode;

        let cfg_toml = r#"
rules = ["match_all -> reject"]

[kernel]
mode = "rule"
default_outbound = "proxy"

[[outbounds]]
tag = "proxy"
type = "direct"
"#;
        let (cfg, _) = load_from_str(cfg_toml, ConfigFormat::Toml, |_| None).unwrap();
        let router = CompiledRouter::compile(&cfg, HashMap::new(), None, None).unwrap();
        let q = ExplainQuery {
            host: TargetAddr::from_domain("example.com", 443),
            network: Network::Tcp,
            src_ip: None,
            src_port: None,
            inbound: None,
            process_name: None,
            process_path: None,
            uid: None,
            sniffed_protocol: None,
        };
        assert_eq!(
            router.explain(&q, None).await.unwrap().action,
            RuleAction::Reject
        );
        router.set_mode(KernelMode::Direct);
        assert_eq!(router.mode(), KernelMode::Direct);
        assert_eq!(
            router.explain(&q, None).await.unwrap().action,
            RuleAction::Direct
        );
        router.set_mode(KernelMode::Global);
        assert_eq!(router.mode(), KernelMode::Global);
        assert_eq!(
            router.explain(&q, None).await.unwrap().action,
            RuleAction::Outbound("proxy".into())
        );
        router.set_mode(KernelMode::Rule);
        assert_eq!(
            router.explain(&q, None).await.unwrap().action,
            RuleAction::Reject
        );
    }

    #[tokio::test]
    async fn indexed_domain_runs_agree_with_linear_trace() {
        use nebula_config::{FindProcessMode, KernelMode, NebulaConfig, parse_shorthand_rule};
        use nebula_core::SessionMetadata;
        let rule = |text: &str| parse_shorthand_rule(text).unwrap();
        let mut config = NebulaConfig::default();
        config.rules.push(rule("port:80 -> reject"));
        config
            .rules
            .extend((0..32).map(|i| rule(&format!("domain_suffix:svc{i}.test -> direct"))));
        config.rules.extend([
            rule("domain_suffix:example.org -> reject"),
            rule("domain:api.example.org -> direct"),
            rule("domain_suffix:api.example.org -> direct"),
            rule("domain_suffix:example.org -> direct"),
            rule("domain:exact.test -> reject"),
            rule("domain:exact.test -> direct"),
            rule("network:udp -> direct"),
            rule("match_all -> sub_rule:tail"),
        ]);
        let mut tail: Vec<_> = (0..32)
            .map(|i| rule(&format!("domain:host{i}.test -> reject")))
            .collect();
        tail.push(rule("match_all -> direct"));
        config.sub_rules.insert("tail".into(), tail);
        let build =
            |cfg: &NebulaConfig| CompiledRouter::compile(cfg, HashMap::new(), None, None).unwrap();
        let router = build(&config);
        assert!(!router.needs_process(FindProcessMode::Strict));
        assert!(router.needs_process(FindProcessMode::Always));
        for target in [
            "Api.Example.ORG.:443",
            "example.org:443",
            "notexample.org:443",
            "svc25.test:443",
            "exact.test:443",
            "host31.test:443",
            "127.0.0.1:443",
            "a.svc2.test:80",
        ] {
            let meta = SessionMetadata::new(
                "in",
                "mixed",
                Network::Tcp,
                "127.0.0.1:12000".parse().unwrap(),
                target.parse().unwrap(),
            );
            let fast = router.match_session(&meta, None).await.unwrap();
            let trace = router
                .explain(&ExplainQuery::from_metadata(&meta), None)
                .await
                .unwrap();
            assert_eq!(fast.action, trace.action, "{target}");
            assert_eq!(
                fast.matched_rule_index, trace.matched_rule_index,
                "{target}"
            );
            assert_eq!(fast.sub_rule_chain, trace.sub_rule_chain);
            if target == "example.org:443" {
                assert_eq!(fast.action, RuleAction::Reject);
                assert_eq!(trace.trace.len(), 34);
            }
            if target == "notexample.org:443" {
                assert_eq!(fast.action, RuleAction::Direct);
            }
        }
        config
            .sub_rules
            .get_mut("tail")
            .unwrap()
            .insert(0, rule("not(uid:1000) -> reject"));
        let router = build(&config);
        assert!(router.needs_process(FindProcessMode::Strict));
        assert!(!router.needs_process(FindProcessMode::Off));
        router.set_mode(KernelMode::Direct);
        assert!(!router.needs_process(FindProcessMode::Strict));
    }

    #[tokio::test]
    async fn pass_wildcard_geoip_lan_and_lazy_and_short_circuit() {
        let yaml = r#"
mode: rule
proxies: []
rules:
  - DOMAIN-SUFFIX,pass.test,PASS
  - DOMAIN-SUFFIX,pass.test,REJECT
  - DOMAIN-WILDCARD,*.wild.test,DIRECT
  - GEOIP,LAN,DIRECT,no-resolve
  - AND,((NETWORK,UDP),(IP-CIDR,198.51.100.0/24)),REJECT
  - MATCH,DIRECT
"#;
        let (cfg, _) = load_from_str(yaml, ConfigFormat::Yaml, |_| None).unwrap();
        let router = CompiledRouter::compile(&cfg, HashMap::new(), None, None).unwrap();

        let mk = |host: &str, net: Network| ExplainQuery {
            host: TargetAddr::from_domain(host, 443),
            network: net,
            src_ip: None,
            src_port: None,
            inbound: None,
            process_name: None,
            process_path: None,
            uid: None,
            sniffed_protocol: None,
        };

        // 1. PASS skips the first rule and falls through to REJECT.
        let d_pass = router.explain(&mk("a.pass.test", Network::Tcp), None).await.unwrap();
        assert_eq!(d_pass.action, RuleAction::Reject);

        // 2. DOMAIN-WILDCARD `*.wild.test` matches single-label subdomain only.
        let d_wild_hit = router
            .explain(&mk("a.wild.test", Network::Tcp), None)
            .await
            .unwrap();
        assert_eq!(d_wild_hit.matched_rule_index, Some(2));
        assert_eq!(d_wild_hit.action, RuleAction::Direct);
        let d_wild_miss = router
            .explain(&mk("a.b.wild.test", Network::Tcp), None)
            .await
            .unwrap();
        assert_eq!(d_wild_miss.matched_rule_index, Some(5));

        // 3. Built-in GEOIP,LAN matches private IP without an external GeoIP DB.
        let d_lan = router
            .explain(
                &ExplainQuery {
                    host: TargetAddr::from_socket_addr("192.168.1.5:80".parse().unwrap()),
                    ..mk("unused", Network::Tcp)
                },
                None,
            )
            .await
            .unwrap();
        assert_eq!(d_lan.matched_rule_index, Some(3));
        assert_eq!(d_lan.action, RuleAction::Direct);
        let d_pub = router
            .explain(
                &ExplainQuery {
                    host: TargetAddr::from_socket_addr("8.8.8.8:80".parse().unwrap()),
                    ..mk("unused", Network::Tcp)
                },
                None,
            )
            .await
            .unwrap();
        assert_eq!(d_pub.matched_rule_index, Some(5));

        // 4. AND short-circuits on TCP before invoking DNS for IP-CIDR, resolves once for UDP.
        let resolver = CountingMockResolver {
            calls: AtomicUsize::new(0),
            ip: "198.51.100.42".parse().unwrap(),
        };
        let d_tcp = router
            .explain(&mk("lazy.example", Network::Tcp), Some(&resolver))
            .await
            .unwrap();
        assert_eq!(d_tcp.action, RuleAction::Direct);
        assert_eq!(resolver.calls.load(Ordering::Relaxed), 0);

        let d_udp = router
            .explain(&mk("lazy.example", Network::Udp), Some(&resolver))
            .await
            .unwrap();
        assert_eq!(d_udp.action, RuleAction::Reject);
        assert_eq!(resolver.calls.load(Ordering::Relaxed), 1);
    }
}
