//! Environment variable interpolation (`${VAR}`, `${VAR:-default}`, `$$`).

use nebula_core::{NebulaError, Result};

/// Interpolates `${VAR}` and `${VAR:-default}` expressions using the provided lookup closure.
///
/// Use `$$` to emit a literal `$`. Missing variables without a default return [`NebulaError::Config`].
pub fn interpolate_env(input: &str, lookup: impl Fn(&str) -> Option<String>) -> Result<String> {
    if !input.contains('$') {
        return Ok(input.to_owned());
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut copy_from = 0;

    while i < bytes.len() {
        if bytes[i] == b'$' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'$' {
                out.push_str(&input[copy_from..i]);
                out.push('$');
                i += 2;
                copy_from = i;
                continue;
            }
            if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                out.push_str(&input[copy_from..i]);
                let start = i + 2;
                let mut end = start;
                let mut depth = 1usize;
                while end < bytes.len() && depth > 0 {
                    if bytes[end] == b'{' {
                        depth += 1;
                    } else if bytes[end] == b'}' {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    end += 1;
                }
                if depth != 0 {
                    return Err(NebulaError::Config(
                        "unterminated ${...} env expression".into(),
                    ));
                }
                let expr = &input[start..end];
                let (name, default) = match expr.split_once(":-") {
                    Some((k, v)) => (k.trim(), Some(v)),
                    None => (expr.trim(), None),
                };
                if name.is_empty() {
                    return Err(NebulaError::Config("empty variable name in ${...}".into()));
                }
                match lookup(name) {
                    Some(val) if !val.is_empty() => out.push_str(&val),
                    Some(_) if default.is_none() => {}
                    _ => match default {
                        Some(def) => out.push_str(def),
                        None => {
                            return Err(NebulaError::Config(format!(
                                "missing environment variable '{name}'"
                            )));
                        }
                    },
                }
                i = end + 1;
                copy_from = i;
                continue;
            }
        }
        i += 1;
    }
    out.push_str(&input[copy_from..]);

    Ok(out)
}
