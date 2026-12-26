//! Native strongly-typed configuration schema, validation, and atomic manager for Nebula.

#![forbid(unsafe_code)]

pub mod env;
pub mod manager;
pub mod mihomo;
pub mod rule;
pub mod schema;
pub mod validate;

pub use env::interpolate_env;
pub use manager::{
    ConfigFormat, ConfigManager, load_from_file, load_from_file_with_home, load_from_str,
    load_from_str_with_home,
};
pub use mihomo::{is_mihomo_yaml, parse_clash_proxy_value, parse_mihomo_yaml};
pub use rule::{PortSpec, RuleAction, RuleConfig, RuleMatcher, parse_clash_rule, parse_shorthand_rule};
pub use schema::*;
pub use validate::ValidationReport;

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn empty_env(_: &str) -> Option<String> {
        None
    }

    #[test]
    fn example_toml_parses_and_validates() {
        let raw = include_str!("../../../configs/nebula.example.toml");
        let (cfg, report) = load_from_str(raw, ConfigFormat::Toml, empty_env)
            .expect("example config must parse and validate");
        assert!(
            report.warnings.is_empty(),
            "unexpected warnings: {:?}",
            report.warnings
        );
        assert_eq!(cfg.api.secret.as_deref(), Some("dev-secret"));
        assert_eq!(cfg.rules.len(), 5);
        assert!(cfg.sub_rules.contains_key("fallback"));
    }

    #[test]
    fn env_interpolation_works_and_escapes() {
        let vars: HashMap<&str, &str> = [("TOKEN", "s3cr3t")].into_iter().collect();
        let out = interpolate_env(
            "secret=${TOKEN} fallback=${MISSING:-abc} literal=$$FOO",
            |k| vars.get(k).map(|v| (*v).to_string()),
        )
        .unwrap();
        assert_eq!(out, "secret=s3cr3t fallback=abc literal=$FOO");

        let err = interpolate_env("${MISSING}", |_| None).unwrap_err();
        assert!(err.to_string().contains("MISSING"));
    }

    #[test]
    fn shorthand_rule_parsing() {
        let r1 = parse_shorthand_rule("domain_suffix:google.com -> select").unwrap();
        assert_eq!(r1.matcher, RuleMatcher::DomainSuffix("google.com".into()));
        assert_eq!(r1.action, RuleAction::Outbound("select".into()));
        assert!(!r1.no_resolve);

        let r2 = parse_shorthand_rule("ip_cidr:10.0.0.0/8 -> direct [no_resolve]").unwrap();
        assert!(r2.no_resolve);
        assert_eq!(r2.action, RuleAction::Direct);

        let r3 =
            parse_shorthand_rule("and(network:tcp, not(port:8000-9000)) -> sub_rule:alt").unwrap();
        assert!(matches!(r3.matcher, RuleMatcher::And(_)));
        assert_eq!(r3.action, RuleAction::SubRule("alt".into()));

        let r4 = parse_shorthand_rule("and(network:udp, port:443) -> REJECT-DROP").unwrap();
        assert_eq!(r4.action, RuleAction::RejectDrop);
        assert_eq!(r4.action.to_string(), "reject_drop");
    }

    #[test]
    fn anytls_and_combined_group_dialer_proxy_cycle() {
        let anytls_toml = r#"
[kernel]
store_selected = "/tmp/nebula-selected.json"

[api]
clash_compat = true

[[outbounds]]
tag = "at1"
type = "anytls"
server = "example.com"
port = 443
password = "secret"
"#;
        let (cfg, _) = load_from_str(anytls_toml, ConfigFormat::Toml, empty_env).unwrap();
        assert!(matches!(cfg.outbounds[0].kind, OutboundKind::AnyTls { .. }));
        assert!(cfg.api.clash_compat);
        assert!(cfg.kernel.store_selected.is_some());

        let cross_cycle = r#"
[[outbounds]]
tag = "node"
type = "direct"
dialer_proxy = "g_outer"

[[groups]]
tag = "g_outer"
type = "selector"
members = ["node"]
"#;
        let err = load_from_str(cross_cycle, ConfigFormat::Toml, empty_env).unwrap_err();
        assert!(err.to_string().contains("cycle"), "got: {err}");
    }

    #[test]
    fn validator_rejects_duplicates_dangling_and_cycles() {
        // Duplicate outbound tag
        let dup_toml = r#"
[[outbounds]]
tag = "a"
type = "direct"

[[outbounds]]
tag = "a"
type = "reject"
"#;
        assert!(load_from_str(dup_toml, ConfigFormat::Toml, empty_env).is_err());

        // Dangling rule target
        let dangling_toml = r#"
rules = ["match_all -> missing"]

[[outbounds]]
tag = "direct"
type = "direct"
"#;
        assert!(load_from_str(dangling_toml, ConfigFormat::Toml, empty_env).is_err());

        // Group cycle
        let group_cycle = r#"
[[groups]]
tag = "g1"
type = "selector"
members = ["g2"]

[[groups]]
tag = "g2"
type = "selector"
members = ["g1"]
"#;
        let err = load_from_str(group_cycle, ConfigFormat::Toml, empty_env).unwrap_err();
        assert!(err.to_string().contains("cycle"), "got: {err}");

        // dialer_proxy cycle
        let dp_cycle = r#"
[[outbounds]]
tag = "o1"
type = "direct"
dialer_proxy = "o2"

[[outbounds]]
tag = "o2"
type = "direct"
dialer_proxy = "o1"
"#;
        let err = load_from_str(dp_cycle, ConfigFormat::Toml, empty_env).unwrap_err();
        assert!(err.to_string().contains("cycle"), "got: {err}");

        // sub_rule cycle
        let sub_cycle = r#"
[sub_rules]
s1 = ["match_all -> sub_rule:s2"]
s2 = ["match_all -> sub_rule:s1"]
"#;
        let err = load_from_str(sub_cycle, ConfigFormat::Toml, empty_env).unwrap_err();
        assert!(err.to_string().contains("cycle"), "got: {err}");

        // Invalid Fake-IP CIDR
        let bad_fakeip = r#"
[dns.fake_ip]
enabled = true
ipv4_cidr = "198.18.0.0/30"
"#;
        assert!(load_from_str(bad_fakeip, ConfigFormat::Toml, empty_env).is_err());

        // Invalid regex
        let bad_regex = r#"
rules = ["domain_regex:[unclosed -> direct"]
"#;
        assert!(load_from_str(bad_regex, ConfigFormat::Toml, empty_env).is_err());
    }

    #[test]
    fn snell_mieru_mux_and_geodata_config_parse() {
        let toml = r#"
[kernel.geodata]
auto_update = true
update_interval_hours = 12
geoip_url = "https://example.com/country.mmdb"
geosite_url = "https://example.com/geosite.dat"

[[outbounds]]
tag = "snell-node"
type = "snell"
server = "snell.example.com"
port = 8443
psk = "snell-secret"
version = 4
obfs_mode = "http"
obfs_host = "bing.com"

[outbounds.mux]
enabled = true
protocol = "smux"
max_connections = 2
max_streams = 8

[[outbounds]]
tag = "mieru-node"
type = "mieru"
server = "mieru.example.com"
port = 9000
port_range = "9000-9010"
username = "alice"
password = "secret"
transport = "TCP"
multiplexing = "MULTIPLEXING_HIGH"
"#;
        let (cfg, _) = load_from_str(toml, ConfigFormat::Toml, empty_env).unwrap();
        assert!(cfg.kernel.geodata.auto_update);
        assert_eq!(cfg.kernel.geodata.update_interval_hours, 12);
        assert!(matches!(cfg.outbounds[0].kind, OutboundKind::Snell { .. }));
        assert!(
            cfg.outbounds[0]
                .common
                .mux
                .as_ref()
                .is_some_and(|m| m.enabled && m.max_streams == 8)
        );
        assert!(matches!(cfg.outbounds[1].kind, OutboundKind::Mieru { .. }));
    }

    #[test]
    fn mihomo_yaml_and_clash_csv_rules_parse() {
        let yaml = r#"
mixed-port: 7890
allow-lan: false
mode: rule
external-controller: 127.0.0.1:9090
external-controller-unix: /tmp/mihomo.sock
secret: "s3cr3t"
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  nameserver:
    - https://1.1.1.1/dns-query
proxies:
  - name: "Node$Literal"
    type: ss
    server: 1.2.3.4
    port: 8388
    cipher: aes-256-gcm
    password: "pw${NOT_INTERPOLATED}"
  - name: "Node-WG"
    type: wireguard
    server: wg.example.com
    port: 51820
    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    public-key: BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
    ip: 10.0.0.2
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - "Node$Literal"
      - DIRECT
rules:
  - DOMAIN-SUFFIX,pass.test,PASS
  - DOMAIN-WILDCARD,*.wild.test,Proxy
  - DST-PORT,80/443/8000-9000,DIRECT
  - GEOIP,LAN,DIRECT,no-resolve
  - IP-ASN,13335,DIRECT
  - MATCH,Proxy
"#;
        let (cfg, report) = load_from_str(yaml, ConfigFormat::Yaml, empty_env).unwrap();
        assert_eq!(cfg.inbounds.len(), 1);
        assert!(cfg.api.enabled);
        assert!(cfg.api.unix_socket.is_some());
        assert_eq!(cfg.kernel.default_outbound.as_deref(), Some("GLOBAL"));
        assert!(cfg.groups.iter().any(|g| g.tag == "GLOBAL"));
        assert_eq!(cfg.rules[0].action, RuleAction::Pass);
        assert!(matches!(cfg.rules[1].matcher, RuleMatcher::DomainWildcard(_)));
        assert!(matches!(cfg.rules[2].matcher, RuleMatcher::Port(PortSpec::List(_))));
        assert!(matches!(cfg.rules[4].matcher, RuleMatcher::Unsupported(_)));
        assert!(
            report.warnings.iter().any(|w| w.contains("IP-ASN")),
            "expected warning for unsupported IP-ASN, got {:?}",
            report.warnings
        );
    }

    #[test]
    fn deeply_nested_not_rule_rejected() {
        let mut matcher = RuleMatcher::MatchAll;
        for _ in 0..40 {
            matcher = RuleMatcher::Not(Box::new(matcher));
        }
        let mut cfg = NebulaConfig::default();
        cfg.rules.push(RuleConfig {
            matcher,
            action: RuleAction::Direct,
            no_resolve: true,
            comment: None,
        });
        assert!(
            cfg.validate().is_err(),
            "nesting depth > MAX_MATCHER_DEPTH must be rejected"
        );
    }
}
