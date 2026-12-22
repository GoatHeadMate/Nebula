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
    use nebula_config::{ConfigFormat, FindProcessMode, RuleAction, load_from_str};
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
}
