//! The `EXECD_ENVS` file: variables a sandbox's commands and sessions get on top of its own
//! environment, which OpenSandbox's SDK writes with `set_env` (`KEY='value'` appended to the file)
//! and execd reads before every command. The default path is execd's, `/opt/opensandbox/.env`; a
//! sandbox's own `EXECD_ENVS` names another.
//!
//! The grammar is execd's `parseEnvFile` (`components/execd/pkg/runtime/env.go`), ported line for
//! line: blank lines and `#` comments skipped; `KEY=value` trimmed and `$NAME`/`${NAME}` expanded;
//! `KEY="v"` with `\n \r \t \\ \"` escapes and expansion; `KEY='v'` literal and allowed to span
//! lines; a malformed or unterminated entry skipped.

/// The path execd reads when `EXECD_ENVS` is not set by the sandbox.
pub(crate) const DEFAULT_PATH: &str = "/opt/opensandbox/.env";

/// `$NAME` and `${NAME}` replaced from `env` (an unknown name is empty), as Go's `os.Expand` does.
pub(crate) fn expand(s: &str, env: &[(String, String)]) -> String {
    let look = |k: &str| {
        env.iter()
            .rev()
            .find(|(ek, _)| ek == k)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'$' || i + 1 >= b.len() {
            let ch = s[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8().max(1);
            continue;
        }
        if b[i + 1] == b'{' {
            if let Some(end) = s[i + 2..].find('}') {
                out.push_str(&look(&s[i + 2..i + 2 + end]));
                i += 3 + end;
                continue;
            }
            // Go's os.Expand: a `${` with no `}` eats the `$` and keeps the rest.
            i += 1;
            continue;
        }
        let start = i + 1;
        let mut j = start;
        if b[j].is_ascii_digit() || matches!(b[j], b'*' | b'#' | b'$' | b'@' | b'!' | b'?' | b'-') {
            j += 1;
        } else {
            while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                j += 1;
            }
        }
        if j == start {
            out.push('$');
            i += 1;
            continue;
        }
        out.push_str(&look(&s[start..j]));
        i = j;
    }
    out
}

fn decode_double_quoted(s: &str) -> String {
    if !s.contains('\\') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.peek() {
                Some('n') => {
                    out.push('\n');
                    it.next();
                }
                Some('r') => {
                    out.push('\r');
                    it.next();
                }
                Some('t') => {
                    out.push('\t');
                    it.next();
                }
                Some('\\') => {
                    out.push('\\');
                    it.next();
                }
                Some('"') => {
                    out.push('"');
                    it.next();
                }
                _ => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// The entries of an `EXECD_ENVS` file body, in order (a later key wins when applied).
pub(crate) fn parse(data: &str, base: &[(String, String)]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut pos = 0usize;
    let skip_line = |pos: &mut usize| match data[*pos..].find('\n') {
        Some(nl) => *pos += nl + 1,
        None => *pos = data.len(),
    };
    while pos < data.len() {
        let line_end = data[pos..].find('\n').map_or(data.len(), |e| pos + e);
        let line = &data[pos..line_end];
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            skip_line(&mut pos);
            continue;
        }
        let Some(eq) = line.find('=') else {
            skip_line(&mut pos);
            continue;
        };
        let key = line[..eq].trim().to_string();
        if key.is_empty() {
            skip_line(&mut pos);
            continue;
        }
        let value_part = &line[eq + 1..];
        let qs = value_part
            .find(|c: char| !matches!(c, ' ' | '\t' | '\r' | '\x0b' | '\x0c'))
            .unwrap_or(value_part.len());
        let quote = value_part.as_bytes().get(qs).copied();
        if matches!(quote, Some(b'"' | b'\'')) {
            let content_start = pos + eq + 1 + qs + 1;
            let (value, after) = if quote == Some(b'\'') {
                match data[content_start..].find('\'') {
                    Some(rel) => (
                        data[content_start..content_start + rel].to_string(),
                        content_start + rel + 1,
                    ),
                    None => {
                        skip_line(&mut pos);
                        continue;
                    }
                }
            } else {
                let bytes = data.as_bytes();
                let mut i = content_start;
                let mut closed = false;
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'"' {
                        closed = true;
                        break;
                    }
                    i += 1;
                }
                if !closed {
                    skip_line(&mut pos);
                    continue;
                }
                let mut env = base.to_vec();
                env.extend(out.iter().cloned());
                (
                    expand(&decode_double_quoted(&data[content_start..i]), &env),
                    i + 1,
                )
            };
            // Only blanks may follow the closing quote on its line.
            let nl = data[after..].find('\n');
            let end = nl.map_or(data.len(), |n| after + n);
            if !data[after..end].trim().is_empty() {
                skip_line(&mut pos);
                continue;
            }
            pos = if nl.is_some() { end + 1 } else { end };
            out.push((key, value));
            continue;
        }
        let mut env = base.to_vec();
        env.extend(out.iter().cloned());
        out.push((key, expand(value_part.trim(), &env)));
        skip_line(&mut pos);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_three_forms_read_as_execd_reads_them() {
        let base = vec![("HOME".to_string(), "/root".to_string())];
        let got = parse(
            "# c\nA=plain $HOME\nB=\"x\\ty $HOME\"\nC='lit $HOME\nnext'\nD='unterminated\nE=ok\n",
            &base,
        );
        assert_eq!(
            got,
            vec![
                ("A".into(), "plain /root".into()),
                ("B".into(), "x\ty /root".into()),
                ("C".into(), "lit $HOME\nnext".into()),
                ("E".into(), "ok".into()),
            ]
        );
    }

    #[test]
    fn expansion_is_go_os_expand() {
        let env = vec![("X".to_string(), "1".to_string())];
        assert_eq!(expand("a$X-${X}-$Y-$", &env), "a1-1--$");
        assert_eq!(expand("cost $5", &env), "cost ");
    }
}
