//! Environment variable interpolation (`${VAR}`, `${VAR:-default}`, `$$`).

use nebula_core::{NebulaError, Result};

/// Interpolates `${VAR}` and `${VAR:-default}` expressions using the provided lookup closure.
///
/// Use `$$` to emit a literal `$`. Missing variables without a default return [`NebulaError::Config`].
pub fn interpolate_env(input: &str, lookup: impl Fn(&str) -> Option<String>) -> Result<String> {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        if chars[i] == '$' {
            if i + 1 < chars.len() && chars[i + 1] == '$' {
                out.push('$');
                i += 2;
                continue;
            }
            if i + 1 < chars.len() && chars[i + 1] == '{' {
                let start = i + 2;
                let mut end = start;
                let mut depth = 1usize;
                while end < chars.len() && depth > 0 {
                    if chars[end] == '{' {
                        depth += 1;
                    } else if chars[end] == '}' {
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
                let expr: String = chars[start..end].iter().collect();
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
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }

    Ok(out)
}
