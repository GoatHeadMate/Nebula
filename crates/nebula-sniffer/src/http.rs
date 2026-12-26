//! HTTP/1.x Host header sniffer.

use nebula_core::normalize_domain;

use crate::tls::ParseStatus;

const HTTP_METHODS: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
];

/// Parses the `Host` header from the beginning of an HTTP/1.x request.
pub fn parse_http_host(data: &[u8]) -> ParseStatus<String> {
    if data.is_empty() {
        return ParseStatus::NeedMore(4);
    }

    let mut possible = false;
    let mut matched = false;
    for method in HTTP_METHODS {
        if data.len() < method.len() {
            if method.starts_with(data) {
                possible = true;
            }
        } else if data.starts_with(method) {
            matched = true;
            break;
        }
    }

    if !matched {
        if possible {
            return ParseStatus::NeedMore(16);
        }
        return ParseStatus::NotMatch;
    }

    let text = match std::str::from_utf8(data) {
        Ok(s) => s,
        Err(e) => {
            let valid = e.valid_up_to();
            if valid == 0 {
                return ParseStatus::NotMatch;
            }
            match std::str::from_utf8(&data[..valid]) {
                Ok(s) => s,
                Err(_) => return ParseStatus::NotMatch,
            }
        }
    };

    let mut saw_header_end = false;
    let complete_text = text.rfind("\r\n").map_or("", |end| &text[..end]);
    for (idx, line) in complete_text.split("\r\n").enumerate() {
        if idx == 0 {
            continue;
        }
        if line.is_empty() {
            saw_header_end = true;
            break;
        }
        if let Some((name, val)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("host")
        {
            let host = strip_port(val.trim());
            let normalized = normalize_domain(host);
            if !normalized.is_empty() {
                return ParseStatus::Complete(normalized);
            }
            return ParseStatus::NotMatch;
        }
    }

    if saw_header_end || data.len() >= 8192 {
        ParseStatus::NotMatch
    } else {
        ParseStatus::NeedMore(data.len() + 256)
    }
}

fn strip_port(host_header: &str) -> &str {
    if let Some(rest) = host_header.strip_prefix('[') {
        if let Some((ipv6, _)) = rest.split_once(']') {
            return ipv6;
        }
        return host_header;
    }
    if let Some((host, port)) = host_header.rsplit_once(':')
        && port.chars().all(|c| c.is_ascii_digit())
    {
        return host;
    }
    host_header
}
