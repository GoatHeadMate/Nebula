//! Multi-format proxy subscription parser supporting:
//! - Nebula native TOML / JSON
//! - Clash / mihomo YAML (`proxies:`)
//! - Plain or Base64 URI lists (`ss://`, `vmess://`, `vless://`, `trojan://`, `hysteria2://`/`hy2://`, `tuic://`)

use std::collections::HashMap;

use base64::Engine;
use nebula_config::{
    OutboundCommon, OutboundConfig, OutboundKind, RealityConfig, TlsConfig, TransportConfig,
};
use nebula_core::{NebulaError, Result};
use serde::Deserialize;

/// Parses a proxy subscription string in Nebula TOML/JSON, Clash YAML, or Base64/plain URI format.
pub fn parse_proxy_subscription(raw: &str) -> Result<Vec<OutboundConfig>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    // 1. JSON with `outbounds`
    if trimmed.starts_with('{') {
        #[derive(Deserialize)]
        struct JsonDoc {
            #[serde(default)]
            outbounds: Vec<OutboundConfig>,
        }
        if let Ok(doc) = serde_json::from_str::<JsonDoc>(trimmed)
            && !doc.outbounds.is_empty()
        {
            return Ok(doc.outbounds);
        }
    }

    // 2. Nebula TOML with `[[outbounds]]`
    if trimmed.contains("[[outbounds]]") {
        #[derive(Deserialize)]
        struct TomlDoc {
            #[serde(default)]
            outbounds: Vec<OutboundConfig>,
        }
        let doc: TomlDoc = toml::from_str(trimmed)
            .map_err(|e| NebulaError::Config(format!("TOML provider: {e}")))?;
        return Ok(doc.outbounds);
    }

    // 3. Clash / mihomo YAML (`proxies:`)
    if trimmed.contains("proxies:") {
        return parse_clash_yaml(trimmed);
    }

    // 4. Plain URI list or Base64-encoded URI list
    let uri_text = if contains_uri_scheme(trimmed) {
        trimmed.to_string()
    } else {
        decode_base64_flexible(trimmed)
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_else(|| trimmed.to_string())
    };

    let mut out = Vec::new();
    for (idx, line) in uri_text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Ok(cfg) = parse_proxy_uri(line, idx + 1) {
            out.push(cfg);
        }
    }
    Ok(out)
}

fn contains_uri_scheme(s: &str) -> bool {
    [
        "ss://",
        "vmess://",
        "vless://",
        "trojan://",
        "hysteria2://",
        "hy2://",
        "tuic://",
        "anytls://",
    ]
    .iter()
    .any(|p| s.contains(p))
}

fn decode_base64_flexible(raw: &str) -> Option<Vec<u8>> {
    let cleaned: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    base64::engine::general_purpose::STANDARD
        .decode(&cleaned)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(&cleaned))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(&cleaned))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&cleaned))
        .ok()
}

fn parse_query_map(query: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(k.to_ascii_lowercase(), percent_decode(v));
        }
    }
    map
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn split_fragment(uri: &str) -> (&str, Option<String>) {
    match uri.split_once('#') {
        Some((main, frag)) => (main, Some(percent_decode(frag))),
        None => (uri, None),
    }
}

fn parse_host_port(hostport: &str) -> Result<(String, u16)> {
    let hp = hostport.trim();
    if let Some(rest) = hp.strip_prefix('[') {
        let (ip, after) = rest
            .split_once(']')
            .ok_or_else(|| NebulaError::Config(format!("invalid IPv6 hostport '{hp}'")))?;
        let port: u16 = after
            .strip_prefix(':')
            .ok_or_else(|| NebulaError::Config(format!("missing port in '{hp}'")))?
            .parse()
            .map_err(|_| NebulaError::Config(format!("invalid port in '{hp}'")))?;
        Ok((ip.to_string(), port))
    } else {
        let (host, port_str) = hp
            .rsplit_once(':')
            .ok_or_else(|| NebulaError::Config(format!("missing port in '{hp}'")))?;
        let port: u16 = port_str
            .parse()
            .map_err(|_| NebulaError::Config(format!("invalid port in '{hp}'")))?;
        Ok((host.to_string(), port))
    }
}

fn parse_proxy_uri(uri: &str, fallback_idx: usize) -> Result<OutboundConfig> {
    if let Some(rest) = uri.strip_prefix("ss://") {
        return parse_ss_uri(rest, fallback_idx);
    }
    if let Some(rest) = uri.strip_prefix("vmess://") {
        return parse_vmess_uri(rest, fallback_idx);
    }
    if let Some(rest) = uri.strip_prefix("vless://") {
        return parse_vless_uri(rest, fallback_idx);
    }
    if let Some(rest) = uri.strip_prefix("trojan://") {
        return parse_trojan_uri(rest, fallback_idx);
    }
    if let Some(rest) = uri
        .strip_prefix("hysteria2://")
        .or_else(|| uri.strip_prefix("hy2://"))
    {
        return parse_hy2_uri(rest, fallback_idx);
    }
    if let Some(rest) = uri.strip_prefix("tuic://") {
        return parse_tuic_uri(rest, fallback_idx);
    }
    if let Some(rest) = uri.strip_prefix("anytls://") {
        return parse_anytls_uri(rest, fallback_idx);
    }
    Err(NebulaError::Config(format!(
        "unsupported proxy URI scheme: {uri}"
    )))
}

fn parse_ss_uri(rest: &str, idx: usize) -> Result<OutboundConfig> {
    let (main, tag) = split_fragment(rest);
    let main = main.split('?').next().unwrap_or(main);

    let (method, password, server, port) = if let Some((userinfo, hostport)) = main.rsplit_once('@')
    {
        let decoded = decode_base64_flexible(userinfo)
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_else(|| percent_decode(userinfo));
        let (m, p) = decoded
            .split_once(':')
            .ok_or_else(|| NebulaError::Config("invalid ss:// userinfo".into()))?;
        let (h, port) = parse_host_port(hostport)?;
        (m.to_string(), p.to_string(), h, port)
    } else {
        let decoded = decode_base64_flexible(main)
            .and_then(|b| String::from_utf8(b).ok())
            .ok_or_else(|| NebulaError::Config("invalid legacy ss:// base64".into()))?;
        let (userinfo, hostport) = decoded
            .rsplit_once('@')
            .ok_or_else(|| NebulaError::Config("invalid legacy ss:// format".into()))?;
        let (m, p) = userinfo
            .split_once(':')
            .ok_or_else(|| NebulaError::Config("invalid legacy ss:// cipher".into()))?;
        let (h, port) = parse_host_port(hostport)?;
        (m.to_string(), p.to_string(), h, port)
    };

    Ok(OutboundConfig {
        tag: tag.unwrap_or_else(|| format!("ss-{idx}")),
        common: OutboundCommon::default(),
        kind: OutboundKind::Shadowsocks {
            server,
            port,
            method,
            password,
        },
    })
}

fn parse_vmess_uri(rest: &str, idx: usize) -> Result<OutboundConfig> {
    let raw_json = decode_base64_flexible(rest)
        .and_then(|b| String::from_utf8(b).ok())
        .ok_or_else(|| NebulaError::Config("invalid vmess:// base64".into()))?;
    let v: serde_json::Value = serde_json::from_str(&raw_json)
        .map_err(|e| NebulaError::Config(format!("invalid vmess:// JSON: {e}")))?;

    let server = v["add"].as_str().unwrap_or("").to_string();
    let port = v["port"]
        .as_u64()
        .or_else(|| v["port"].as_str().and_then(|s| s.parse().ok()))
        .unwrap_or(443) as u16;
    let uuid = v["id"].as_str().unwrap_or("").to_string();
    let tag = v["ps"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| format!("vmess-{idx}"));
    let cipher = v["scy"].as_str().unwrap_or("auto").to_string();
    let net = v["net"].as_str().unwrap_or("tcp");
    let path = v["path"].as_str().unwrap_or("/").to_string();
    let tls_on = v["tls"].as_str() == Some("tls");
    let sni = v["sni"]
        .as_str()
        .or_else(|| v["host"].as_str())
        .filter(|s| !s.is_empty())
        .map(String::from);

    let transport = match net {
        "ws" => TransportConfig::Ws {
            path,
            headers: HashMap::new(),
        },
        "grpc" => TransportConfig::Grpc { service_name: path },
        "httpupgrade" => TransportConfig::HttpUpgrade {
            path,
            host: sni.clone(),
        },
        _ => TransportConfig::Tcp,
    };

    Ok(OutboundConfig {
        tag,
        common: OutboundCommon::default(),
        kind: OutboundKind::Vmess {
            server,
            port,
            uuid,
            cipher,
            tls: TlsConfig {
                enabled: tls_on,
                server_name: sni,
                ..TlsConfig::default()
            },
            transport,
        },
    })
}

fn parse_vless_uri(rest: &str, idx: usize) -> Result<OutboundConfig> {
    let (main, tag) = split_fragment(rest);
    let (addr_part, query_str) = main.split_once('?').unwrap_or((main, ""));
    let (uuid, hostport) = addr_part
        .split_once('@')
        .ok_or_else(|| NebulaError::Config("invalid vless:// URI".into()))?;
    let (server, port) = parse_host_port(hostport)?;
    let q = parse_query_map(query_str);

    let sec = q.get("security").map(String::as_str).unwrap_or("none");
    let sni = q.get("sni").cloned();
    let reality = if sec == "reality" {
        q.get("pbk").map(|pbk| RealityConfig {
            public_key: pbk.clone(),
            short_id: q.get("sid").cloned().unwrap_or_default(),
        })
    } else {
        None
    };
    let tls_enabled = sec == "tls" || sec == "reality";
    let flow = q.get("flow").filter(|s| !s.is_empty()).cloned();
    let transport = match q.get("type").map(String::as_str).unwrap_or("tcp") {
        "ws" => TransportConfig::Ws {
            path: q.get("path").cloned().unwrap_or_else(|| "/".into()),
            headers: HashMap::new(),
        },
        "grpc" => TransportConfig::Grpc {
            service_name: q.get("servicename").cloned().unwrap_or_default(),
        },
        "httpupgrade" => TransportConfig::HttpUpgrade {
            path: q.get("path").cloned().unwrap_or_else(|| "/".into()),
            host: q.get("host").cloned(),
        },
        _ => TransportConfig::Tcp,
    };

    Ok(OutboundConfig {
        tag: tag.unwrap_or_else(|| format!("vless-{idx}")),
        common: OutboundCommon::default(),
        kind: OutboundKind::Vless {
            server,
            port,
            uuid: uuid.to_string(),
            flow,
            tls: TlsConfig {
                enabled: tls_enabled,
                server_name: sni,
                reality,
                ..TlsConfig::default()
            },
            transport,
        },
    })
}

fn parse_trojan_uri(rest: &str, idx: usize) -> Result<OutboundConfig> {
    let (main, tag) = split_fragment(rest);
    let (addr_part, query_str) = main.split_once('?').unwrap_or((main, ""));
    let (password, hostport) = addr_part
        .split_once('@')
        .ok_or_else(|| NebulaError::Config("invalid trojan:// URI".into()))?;
    let (server, port) = parse_host_port(hostport)?;
    let q = parse_query_map(query_str);
    let insecure = matches!(
        q.get("allowinsecure")
            .or_else(|| q.get("insecure"))
            .map(String::as_str),
        Some("1") | Some("true")
    );
    let transport = match q.get("type").map(String::as_str).unwrap_or("tcp") {
        "ws" => TransportConfig::Ws {
            path: q.get("path").cloned().unwrap_or_else(|| "/".into()),
            headers: HashMap::new(),
        },
        "grpc" => TransportConfig::Grpc {
            service_name: q.get("servicename").cloned().unwrap_or_default(),
        },
        _ => TransportConfig::Tcp,
    };

    Ok(OutboundConfig {
        tag: tag.unwrap_or_else(|| format!("trojan-{idx}")),
        common: OutboundCommon::default(),
        kind: OutboundKind::Trojan {
            server,
            port,
            password: percent_decode(password),
            tls: TlsConfig {
                enabled: true,
                server_name: q.get("sni").cloned(),
                insecure,
                ..TlsConfig::default()
            },
            transport,
        },
    })
}

fn parse_hy2_uri(rest: &str, idx: usize) -> Result<OutboundConfig> {
    let (main, tag) = split_fragment(rest);
    let (addr_part, query_str) = main.split_once('?').unwrap_or((main, ""));
    let (password, hostport) = addr_part
        .split_once('@')
        .ok_or_else(|| NebulaError::Config("invalid hysteria2:// URI".into()))?;
    let (server, port) = parse_host_port(hostport)?;
    let q = parse_query_map(query_str);
    let insecure = matches!(
        q.get("insecure").map(String::as_str),
        Some("1") | Some("true")
    );
    let obfs_password = if q.get("obfs").map(String::as_str) == Some("salamander") {
        q.get("obfs-password").cloned()
    } else {
        None
    };

    Ok(OutboundConfig {
        tag: tag.unwrap_or_else(|| format!("hy2-{idx}")),
        common: OutboundCommon::default(),
        kind: OutboundKind::Hysteria2 {
            server,
            port,
            password: percent_decode(password),
            up_mbps: None,
            down_mbps: None,
            obfs_password,
            tls: TlsConfig {
                enabled: true,
                server_name: q.get("sni").cloned(),
                insecure,
                ..TlsConfig::default()
            },
        },
    })
}

fn parse_tuic_uri(rest: &str, idx: usize) -> Result<OutboundConfig> {
    let (main, tag) = split_fragment(rest);
    let (addr_part, query_str) = main.split_once('?').unwrap_or((main, ""));
    let (userinfo, hostport) = addr_part
        .split_once('@')
        .ok_or_else(|| NebulaError::Config("invalid tuic:// URI".into()))?;
    let (uuid, password) = userinfo
        .split_once(':')
        .ok_or_else(|| NebulaError::Config("invalid tuic:// userinfo".into()))?;
    let (server, port) = parse_host_port(hostport)?;
    let q = parse_query_map(query_str);
    let alpn = q
        .get("alpn")
        .map(|s| s.split(',').map(|p| p.trim().to_string()).collect())
        .unwrap_or_default();

    Ok(OutboundConfig {
        tag: tag.unwrap_or_else(|| format!("tuic-{idx}")),
        common: OutboundCommon::default(),
        kind: OutboundKind::Tuic {
            server,
            port,
            uuid: uuid.to_string(),
            password: percent_decode(password),
            udp_relay_mode: q
                .get("udp_relay_mode")
                .cloned()
                .unwrap_or_else(|| "native".into()),
            congestion_control: q
                .get("congestion_control")
                .cloned()
                .unwrap_or_else(|| "bbr".into()),
            reduce_rtt: false,
            tls: TlsConfig {
                enabled: true,
                server_name: q.get("sni").cloned(),
                alpn,
                insecure: matches!(
                    q.get("allow_insecure")
                        .or_else(|| q.get("insecure"))
                        .map(String::as_str),
                    Some("1") | Some("true")
                ),
                ..TlsConfig::default()
            },
        },
    })
}

fn parse_anytls_uri(rest: &str, idx: usize) -> Result<OutboundConfig> {
    let (main, tag) = split_fragment(rest);
    let (addr_part, query_str) = main.split_once('?').unwrap_or((main, ""));
    let (password, hostport) = addr_part
        .split_once('@')
        .ok_or_else(|| NebulaError::Config("invalid anytls:// URI".into()))?;
    let (server, port) = parse_host_port(hostport)?;
    let q = parse_query_map(query_str);
    let insecure = matches!(
        q.get("insecure")
            .or_else(|| q.get("allowinsecure"))
            .map(String::as_str),
        Some("1") | Some("true")
    );
    Ok(OutboundConfig {
        tag: tag.unwrap_or_else(|| format!("anytls-{idx}")),
        common: OutboundCommon::default(),
        kind: OutboundKind::AnyTls {
            server,
            port,
            password: percent_decode(password),
            idle_session_check_interval_secs: 30,
            idle_session_timeout_secs: 30,
            min_idle_session: 0,
            tls: TlsConfig {
                enabled: true,
                server_name: q.get("sni").cloned(),
                insecure,
                ..TlsConfig::default()
            },
        },
    })
}

fn parse_clash_yaml(raw: &str) -> Result<Vec<OutboundConfig>> {
    let doc: serde_yaml_ng::Value = serde_yaml_ng::from_str(raw)
        .map_err(|e| NebulaError::Config(format!("invalid Clash YAML provider: {e}")))?;
    let Some(proxies) = doc.get("proxies").and_then(|v| v.as_sequence()) else {
        return Ok(Vec::new());
    };

    let mut out = Vec::new();
    for p in proxies {
        let Some(tag) = p.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(ptype) = p.get("type").and_then(|v| v.as_str()) else {
            continue;
        };
        let server = p
            .get("server")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let port = p.get("port").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
        let sni = p
            .get("servername")
            .or_else(|| p.get("sni"))
            .and_then(|v| v.as_str())
            .map(String::from);
        let insecure = p
            .get("skip-cert-verify")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let kind = match ptype.to_ascii_lowercase().as_str() {
            "ss" => OutboundKind::Shadowsocks {
                server,
                port,
                method: p
                    .get("cipher")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .into(),
                password: p
                    .get("password")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .into(),
            },
            "trojan" => OutboundKind::Trojan {
                server,
                port,
                password: p
                    .get("password")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .into(),
                tls: TlsConfig {
                    enabled: true,
                    server_name: sni,
                    insecure,
                    ..TlsConfig::default()
                },
                transport: TransportConfig::Tcp,
            },
            "vmess" => OutboundKind::Vmess {
                server,
                port,
                uuid: p.get("uuid").and_then(|v| v.as_str()).unwrap_or("").into(),
                cipher: p
                    .get("cipher")
                    .and_then(|v| v.as_str())
                    .unwrap_or("auto")
                    .into(),
                tls: TlsConfig {
                    enabled: p.get("tls").and_then(|v| v.as_bool()).unwrap_or(false),
                    server_name: sni,
                    insecure,
                    ..TlsConfig::default()
                },
                transport: TransportConfig::Tcp,
            },
            "vless" => OutboundKind::Vless {
                server,
                port,
                uuid: p.get("uuid").and_then(|v| v.as_str()).unwrap_or("").into(),
                flow: p.get("flow").and_then(|v| v.as_str()).map(String::from),
                tls: TlsConfig {
                    enabled: p.get("tls").and_then(|v| v.as_bool()).unwrap_or(false),
                    server_name: sni,
                    insecure,
                    ..TlsConfig::default()
                },
                transport: TransportConfig::Tcp,
            },
            "hysteria2" => OutboundKind::Hysteria2 {
                server,
                port,
                password: p
                    .get("password")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .into(),
                up_mbps: None,
                down_mbps: None,
                obfs_password: p
                    .get("obfs-password")
                    .and_then(|v| v.as_str())
                    .map(String::from),
                tls: TlsConfig {
                    enabled: true,
                    server_name: sni,
                    insecure,
                    ..TlsConfig::default()
                },
            },
            "tuic" => OutboundKind::Tuic {
                server,
                port,
                uuid: p.get("uuid").and_then(|v| v.as_str()).unwrap_or("").into(),
                password: p
                    .get("password")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .into(),
                udp_relay_mode: p
                    .get("udp-relay-mode")
                    .and_then(|v| v.as_str())
                    .unwrap_or("native")
                    .into(),
                congestion_control: p
                    .get("congestion-controller")
                    .and_then(|v| v.as_str())
                    .unwrap_or("bbr")
                    .into(),
                reduce_rtt: p
                    .get("reduce-rtt")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
                tls: TlsConfig {
                    enabled: true,
                    server_name: sni,
                    insecure,
                    ..TlsConfig::default()
                },
            },
            "socks5" => OutboundKind::Socks5 {
                server,
                port,
                username: p.get("username").and_then(|v| v.as_str()).map(String::from),
                password: p.get("password").and_then(|v| v.as_str()).map(String::from),
                tls: TlsConfig::default(),
            },
            "http" => OutboundKind::Http {
                server,
                port,
                username: p.get("username").and_then(|v| v.as_str()).map(String::from),
                password: p.get("password").and_then(|v| v.as_str()).map(String::from),
                tls: TlsConfig::default(),
            },
            "anytls" => OutboundKind::AnyTls {
                server,
                port,
                password: p
                    .get("password")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .into(),
                idle_session_check_interval_secs: p
                    .get("idle-session-check-interval")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(30),
                idle_session_timeout_secs: p
                    .get("idle-session-timeout")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(30),
                min_idle_session: p
                    .get("min-idle-session")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize,
                tls: TlsConfig {
                    enabled: true,
                    server_name: sni,
                    insecure,
                    ..TlsConfig::default()
                },
            },
            "snell" => {
                let obfs = p.get("obfs-opts");
                OutboundKind::Snell {
                    server,
                    port,
                    psk: p.get("psk").and_then(|v| v.as_str()).unwrap_or("").into(),
                    version: p.get("version").and_then(|v| v.as_u64()).unwrap_or(4) as u8,
                    obfs_mode: obfs
                        .and_then(|o| o.get("mode"))
                        .and_then(|v| v.as_str())
                        .map(String::from),
                    obfs_host: obfs
                        .and_then(|o| o.get("host"))
                        .and_then(|v| v.as_str())
                        .map(String::from),
                }
            }
            "mieru" => OutboundKind::Mieru {
                server,
                port,
                port_range: p
                    .get("port-range")
                    .and_then(|v| v.as_str())
                    .map(String::from),
                username: p
                    .get("username")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .into(),
                password: p
                    .get("password")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .into(),
                transport: p
                    .get("transport")
                    .and_then(|v| v.as_str())
                    .unwrap_or("TCP")
                    .into(),
                multiplexing: p
                    .get("multiplexing")
                    .and_then(|v| v.as_str())
                    .unwrap_or("MULTIPLEXING_LOW")
                    .into(),
            },
            _ => continue,
        };

        out.push(OutboundConfig {
            tag: tag.to_string(),
            common: OutboundCommon::default(),
            kind,
        });
    }
    Ok(out)
}
