//! The TOML OpenSandbox's files are written in: the server's `~/.sandbox.toml` (read by
//! `kern compat opensandbox serve --config`) and execd's isolation file (`EXECD_ISOLATION_CONFIG`).
//!
//! The subset those files use, read strictly: `[section]` headers, `key = value` with a basic string,
//! a boolean, an integer, an array (which may span lines) or an inline table of those. A line this
//! reader cannot place is an error naming the line, never a value it guesses.

/// One value.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum TVal {
    Str(String),
    Bool(bool),
    Int(i64),
    Arr(Vec<TVal>),
    Table(Vec<(String, TVal)>),
}

impl TVal {
    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            TVal::Str(s) => Some(s),
            _ => None,
        }
    }
    pub(crate) fn as_bool(&self) -> Option<bool> {
        match self {
            TVal::Bool(b) => Some(*b),
            _ => None,
        }
    }
    pub(crate) fn as_int(&self) -> Option<i64> {
        match self {
            TVal::Int(n) => Some(*n),
            _ => None,
        }
    }
    /// The strings of an array; `None` when it is not an array of strings.
    pub(crate) fn strings(&self) -> Option<Vec<String>> {
        match self {
            TVal::Arr(a) => a.iter().map(|v| v.as_str().map(str::to_string)).collect(),
            _ => None,
        }
    }
    /// The `key = "string"` pairs of an inline table; `None` for anything else.
    pub(crate) fn string_pairs(&self) -> Option<Vec<(String, String)>> {
        match self {
            TVal::Table(t) => t
                .iter()
                .map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect(),
            _ => None,
        }
    }
}

/// A parsed file: its sections in order, the keys before any header under `""`.
#[derive(Debug, Default)]
pub(crate) struct Doc {
    sections: Vec<(String, Vec<(String, TVal)>)>,
}

impl Doc {
    /// The value of `key` in `[section]`.
    pub(crate) fn get(&self, section: &str, key: &str) -> Option<&TVal> {
        self.sections
            .iter()
            .filter(|(s, _)| s == section)
            .flat_map(|(_, kv)| kv.iter())
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }
}

struct Cur<'a> {
    b: &'a [u8],
    i: usize,
}

impl Cur<'_> {
    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }
    /// Skip blanks, newlines and `#` comments (inside arrays and between values).
    fn skip_ws(&mut self, newlines: bool) {
        while let Some(c) = self.peek() {
            match c {
                b' ' | b'\t' | b'\r' => self.i += 1,
                b'\n' if newlines => self.i += 1,
                b'#' => {
                    while self.peek().is_some_and(|c| c != b'\n') {
                        self.i += 1;
                    }
                }
                _ => break,
            }
        }
    }
    fn line(&self) -> usize {
        self.b[..self.i.min(self.b.len())]
            .iter()
            .filter(|c| **c == b'\n')
            .count()
            + 1
    }
    fn err(&self, what: &str) -> String {
        format!("line {}: {what}", self.line())
    }
    fn key(&mut self) -> Result<String, String> {
        self.skip_ws(false);
        if self.peek() == Some(b'"') {
            return self.string();
        }
        let start = self.i;
        while self
            .peek()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-' || c == b'.')
        {
            self.i += 1;
        }
        if start == self.i {
            return Err(self.err("expected a key"));
        }
        Ok(String::from_utf8_lossy(&self.b[start..self.i]).into_owned())
    }
    fn string(&mut self) -> Result<String, String> {
        if self.b[self.i..].starts_with(b"\"\"\"") || self.b[self.i..].starts_with(b"'''") {
            return Err(self.err("multi-line strings are not supported"));
        }
        let quote = self.peek().ok_or_else(|| self.err("expected a string"))?;
        self.i += 1;
        let mut out = Vec::new();
        loop {
            let c = self
                .peek()
                .ok_or_else(|| self.err("a string is not closed"))?;
            self.i += 1;
            match c {
                b'\n' => return Err(self.err("a string is not closed on its line")),
                c if c == quote => break,
                b'\\' if quote == b'"' => {
                    let e = self
                        .peek()
                        .ok_or_else(|| self.err("a string is not closed"))?;
                    self.i += 1;
                    out.push(match e {
                        b'n' => b'\n',
                        b't' => b'\t',
                        b'r' => b'\r',
                        b'"' => b'"',
                        b'\\' => b'\\',
                        _ => return Err(self.err("an escape this reader does not know")),
                    });
                }
                c => out.push(c),
            }
        }
        String::from_utf8(out).map_err(|_| self.err("a string is not UTF-8"))
    }
    fn value(&mut self, depth: usize) -> Result<TVal, String> {
        if depth > 8 {
            return Err(self.err("values nested too deep"));
        }
        self.skip_ws(false);
        match self.peek() {
            Some(b'"') | Some(b'\'') => self.string().map(TVal::Str),
            Some(b'[') => {
                self.i += 1;
                let mut a = Vec::new();
                loop {
                    self.skip_ws(true);
                    if self.peek() == Some(b']') {
                        self.i += 1;
                        return Ok(TVal::Arr(a));
                    }
                    a.push(self.value(depth + 1)?);
                    self.skip_ws(true);
                    match self.peek() {
                        Some(b',') => self.i += 1,
                        Some(b']') => {}
                        _ => return Err(self.err("expected , or ] in an array")),
                    }
                }
            }
            Some(b'{') => {
                self.i += 1;
                let mut t = Vec::new();
                loop {
                    self.skip_ws(false);
                    if self.peek() == Some(b'}') {
                        self.i += 1;
                        return Ok(TVal::Table(t));
                    }
                    let k = self.key()?;
                    self.skip_ws(false);
                    if self.peek() != Some(b'=') {
                        return Err(self.err("expected = in an inline table"));
                    }
                    self.i += 1;
                    let v = self.value(depth + 1)?;
                    t.push((k, v));
                    self.skip_ws(false);
                    match self.peek() {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {}
                        _ => return Err(self.err("expected , or } in an inline table")),
                    }
                }
            }
            _ => {
                let start = self.i;
                while self.peek().is_some_and(|c| {
                    !matches!(c, b',' | b']' | b'}' | b'\n' | b'#' | b' ' | b'\t' | b'\r')
                }) {
                    self.i += 1;
                }
                let word = std::str::from_utf8(&self.b[start..self.i])
                    .map_err(|_| self.err("a value is not UTF-8"))?;
                match word {
                    "true" => Ok(TVal::Bool(true)),
                    "false" => Ok(TVal::Bool(false)),
                    w => w
                        .replace('_', "")
                        .parse::<i64>()
                        .map(TVal::Int)
                        .map_err(|_| {
                            self.err(&format!("a value this reader does not know: {w:?}"))
                        }),
                }
            }
        }
    }
}

/// Parse one file.
pub(crate) fn parse(text: &str) -> Result<Doc, String> {
    let mut doc = Doc::default();
    doc.sections.push((String::new(), Vec::new()));
    let mut c = Cur {
        b: text.as_bytes(),
        i: 0,
    };
    loop {
        c.skip_ws(true);
        let Some(ch) = c.peek() else { break };
        if ch == b'[' {
            if c.b[c.i..].starts_with(b"[[") {
                return Err(c.err("arrays of tables are not supported"));
            }
            c.i += 1;
            let name = c.key()?;
            c.skip_ws(false);
            if c.peek() != Some(b']') {
                return Err(c.err("expected ] after a section name"));
            }
            c.i += 1;
            doc.sections.push((name, Vec::new()));
        } else {
            let k = c.key()?;
            c.skip_ws(false);
            if c.peek() != Some(b'=') {
                return Err(c.err("expected ="));
            }
            c.i += 1;
            let v = c.value(0)?;
            if let Some((_, kv)) = doc.sections.last_mut() {
                kv.push((k, v));
            }
        }
        c.skip_ws(false);
        match c.peek() {
            None | Some(b'\n') => {}
            Some(_) => return Err(c.err("unexpected text after a value")),
        }
    }
    Ok(doc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_their_server_config() {
        let d = parse(
            "[server]\nhost = \"127.0.0.1\"\nport = 8080\napi_key = \"\"\n[runtime]\n\
             execd_run_as_init = true\n[docker]\nno_new_privileges = false\n\
             sandbox_env = { EXECD_ISOLATION_CONFIG = \"/etc/opensandbox/isolation.toml\" }\n\
             sandbox_binds = [\n  \"/a:/workspace\",\n  \"/b.toml:/etc/x.toml\", # c\n]\n\
             drop_capabilities = [\"AUDIT_WRITE\", \"NET_RAW\"]\n",
        )
        .unwrap();
        assert_eq!(d.get("server", "port").and_then(TVal::as_int), Some(8080));
        assert_eq!(
            d.get("runtime", "execd_run_as_init")
                .and_then(TVal::as_bool),
            Some(true)
        );
        assert_eq!(
            d.get("docker", "sandbox_binds").and_then(TVal::strings),
            Some(vec!["/a:/workspace".into(), "/b.toml:/etc/x.toml".into()])
        );
        assert_eq!(
            d.get("docker", "sandbox_env").and_then(TVal::string_pairs),
            Some(vec![(
                "EXECD_ISOLATION_CONFIG".into(),
                "/etc/opensandbox/isolation.toml".into()
            )])
        );
    }

    #[test]
    fn refuses_what_it_cannot_read() {
        assert!(parse("a = \"\"\"x\"\"\"").is_err());
        assert!(parse("[[t]]").is_err());
        assert!(parse("a = nope").is_err());
        assert!(parse("a = \"open").is_err());
        assert!(parse("a = 1 b").is_err());
        assert!(parse("a = [1, 2").is_err());
    }
}
