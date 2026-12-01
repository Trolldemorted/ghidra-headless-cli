//! Minimal, dependency-free JSON value, serializer and parser.
//!
//! Only what the RPC wire protocol needs: compact serialization of requests and
//! lenient parsing of single-line responses. Object key order is preserved.

/// A JSON value. Integers that fit an `i64` are kept exactly as `Int` (a
/// 64-bit enum value or address does not survive a round trip through `f64`,
/// which is exact only up to 2^53); everything else numeric is `Num`.
#[derive(Debug, Clone)]
pub enum Json {
    Null,
    Bool(bool),
    Int(i64),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl std::fmt::Display for Json {
    /// Serialize to a compact JSON string (no insignificant whitespace).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut out = String::new();
        self.write(&mut out);
        f.write_str(&out)
    }
}

impl Json {
    fn write(&self, out: &mut String) {
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Json::Int(n) => out.push_str(&n.to_string()),
            Json::Num(n) => {
                if !n.is_finite() {
                    // NaN / inf have no JSON spelling; `NaN` would make the
                    // whole line unparseable.
                    out.push_str("null");
                } else if n.fract() == 0.0 && n.abs() < 9.0e15 {
                    out.push_str(&(*n as i64).to_string());
                } else {
                    out.push_str(&n.to_string());
                }
            }
            Json::Str(s) => write_string(s, out),
            Json::Arr(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write(out);
                }
                out.push(']');
            }
            Json::Obj(fields) => {
                out.push('{');
                for (i, (k, v)) in fields.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_string(k, out);
                    out.push(':');
                    v.write(out);
                }
                out.push('}');
            }
        }
    }

    /// Look up a key in an object value.
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Json::Int(n) => Some(*n as f64),
            Json::Num(n) => Some(*n),
            _ => None,
        }
    }

    /// The value as an exact integer: an `Int`, or a `Num` with no
    /// fractional part that an `i64` can hold.
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Json::Int(n) => Some(*n),
            Json::Num(n) if n.fract() == 0.0 && n.abs() < 9.0e15 => Some(*n as i64),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Json]> {
        match self {
            Json::Arr(items) => Some(items),
            _ => None,
        }
    }

    /// Borrow an object's fields as `(key, value)` pairs, in document order.
    pub fn as_object(&self) -> Option<&[(String, Json)]> {
        match self {
            Json::Obj(fields) => Some(fields),
            _ => None,
        }
    }

    /// Set or replace `key` on an object value. Returns true if `self` is an
    /// object (so the field was applied); false for non-object values, where
    /// the call is a no-op. Used by `Client::invoke` to inject the
    /// `GHIDRA_RPC_WRITE_PASSWORD` shared secret into every outgoing request without
    /// having to plumb it through every command's `Req` builder.
    pub fn set(&mut self, key: impl Into<String>, value: Json) -> bool {
        if let Json::Obj(fields) = self {
            let k = key.into();
            if let Some(slot) = fields.iter_mut().find(|(k2, _)| k2 == &k) {
                slot.1 = value;
            } else {
                fields.push((k, value));
            }
            true
        } else {
            false
        }
    }

    /// Parse a JSON document from text.
    pub fn parse(text: &str) -> Result<Json, String> {
        let mut parser = Parser {
            bytes: text.as_bytes(),
            pos: 0,
            depth: 0,
        };
        parser.skip_ws();
        let value = parser.parse_value()?;
        parser.skip_ws();
        if parser.pos != parser.bytes.len() {
            return Err(format!("trailing data at byte {}", parser.pos));
        }
        Ok(value)
    }
}

fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Deepest array/object nesting the parser accepts.
const MAX_DEPTH: usize = 128;

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if b == b' ' || b == b'\t' || b == b'\n' || b == b'\r' {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self) -> Result<Json, String> {
        self.skip_ws();
        match self.bytes.get(self.pos) {
            Some(b'{') => self.nested(Self::parse_object),
            Some(b'[') => self.nested(Self::parse_array),
            Some(b'"') => Ok(Json::Str(self.parse_string()?)),
            Some(b't') | Some(b'f') => self.parse_bool(),
            Some(b'n') => self.parse_null(),
            Some(&b) if b == b'-' || b.is_ascii_digit() => self.parse_number(),
            Some(&b) => Err(format!("unexpected byte '{}' at {}", b as char, self.pos)),
            None => Err("unexpected end of input".to_string()),
        }
    }

    /// Run a container parser one nesting level down, refusing input nested
    /// deeper than `MAX_DEPTH`. The parser is recursive, so without the bound
    /// a response of 100k `[` overflows the stack and aborts the process.
    fn nested(&mut self, parse: fn(&mut Self) -> Result<Json, String>) -> Result<Json, String> {
        if self.depth >= MAX_DEPTH {
            return Err(format!("nesting deeper than {} at {}", MAX_DEPTH, self.pos));
        }
        self.depth += 1;
        let result = parse(self);
        self.depth -= 1;
        result
    }

    fn parse_object(&mut self) -> Result<Json, String> {
        self.pos += 1; // consume '{'
        let mut fields = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(Json::Obj(fields));
        }
        loop {
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b'"') {
                return Err(format!("expected object key at {}", self.pos));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err(format!("expected ':' at {}", self.pos));
            }
            self.pos += 1;
            let value = self.parse_value()?;
            fields.push((key, value));
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Json::Obj(fields));
                }
                _ => return Err(format!("expected ',' or '}}' at {}", self.pos)),
            }
        }
    }

    fn parse_array(&mut self) -> Result<Json, String> {
        self.pos += 1; // consume '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(Json::Arr(items));
        }
        loop {
            let value = self.parse_value()?;
            items.push(value);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Json::Arr(items));
                }
                _ => return Err(format!("expected ',' or ']' at {}", self.pos)),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1; // consume opening '"'
        let mut s = String::new();
        loop {
            let b = *self
                .bytes
                .get(self.pos)
                .ok_or("unterminated string".to_string())?;
            self.pos += 1;
            match b {
                b'"' => return Ok(s),
                b'\\' => {
                    let esc = *self
                        .bytes
                        .get(self.pos)
                        .ok_or("unterminated escape".to_string())?;
                    self.pos += 1;
                    match esc {
                        b'"' => s.push('"'),
                        b'\\' => s.push('\\'),
                        b'/' => s.push('/'),
                        b'n' => s.push('\n'),
                        b'r' => s.push('\r'),
                        b't' => s.push('\t'),
                        b'b' => s.push('\u{08}'),
                        b'f' => s.push('\u{0c}'),
                        b'u' => s.push(self.parse_unicode_escape()?),
                        other => return Err(format!("invalid escape '\\{}'", other as char)),
                    }
                }
                // Raw UTF-8 continuation: collect the whole sequence verbatim.
                _ => {
                    let start = self.pos - 1;
                    while let Some(&nb) = self.bytes.get(self.pos) {
                        if nb >= 0x80 {
                            self.pos += 1;
                        } else {
                            break;
                        }
                    }
                    let slice = &self.bytes[start..self.pos];
                    match std::str::from_utf8(slice) {
                        Ok(chunk) => s.push_str(chunk),
                        Err(_) => return Err("invalid UTF-8 in string".to_string()),
                    }
                }
            }
        }
    }

    /// Parse the four hex digits after `\u`, joining a surrogate pair if present.
    fn parse_unicode_escape(&mut self) -> Result<char, String> {
        let high = self.parse_hex4()?;
        if (0xD800..=0xDBFF).contains(&high) {
            // Expect a following "\uXXXX" low surrogate.
            if self.bytes.get(self.pos) == Some(&b'\\')
                && self.bytes.get(self.pos + 1) == Some(&b'u')
            {
                self.pos += 2;
                let low = self.parse_hex4()?;
                if (0xDC00..=0xDFFF).contains(&low) {
                    let c = 0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00);
                    return char::from_u32(c).ok_or("invalid surrogate pair".to_string());
                }
                return Err("invalid low surrogate".to_string());
            }
            return Err("unpaired high surrogate".to_string());
        }
        char::from_u32(high).ok_or("invalid unicode escape".to_string())
    }

    fn parse_hex4(&mut self) -> Result<u32, String> {
        let mut value = 0u32;
        for _ in 0..4 {
            let b = *self
                .bytes
                .get(self.pos)
                .ok_or("truncated unicode escape".to_string())?;
            let digit = (b as char)
                .to_digit(16)
                .ok_or("invalid hex digit in unicode escape".to_string())?;
            value = value * 16 + digit;
            self.pos += 1;
        }
        Ok(value)
    }

    fn parse_number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            if b == b'-' || b == b'+' || b == b'.' || b == b'e' || b == b'E' || b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos]).unwrap();
        // Plain integers stay exact; fractions, exponents and anything too
        // big for an i64 fall back to f64.
        if let Ok(n) = text.parse::<i64>() {
            return Ok(Json::Int(n));
        }
        text.parse::<f64>()
            .map(Json::Num)
            .map_err(|_| format!("invalid number '{}'", text))
    }

    fn parse_bool(&mut self) -> Result<Json, String> {
        if self.bytes[self.pos..].starts_with(b"true") {
            self.pos += 4;
            Ok(Json::Bool(true))
        } else if self.bytes[self.pos..].starts_with(b"false") {
            self.pos += 5;
            Ok(Json::Bool(false))
        } else {
            Err(format!("invalid literal at {}", self.pos))
        }
    }

    fn parse_null(&mut self) -> Result<Json, String> {
        if self.bytes[self.pos..].starts_with(b"null") {
            self.pos += 4;
            Ok(Json::Null)
        } else {
            Err(format!("invalid literal at {}", self.pos))
        }
    }
}

/// Builder for an RPC request object; preserves field insertion order and only
/// emits optional fields when a value is supplied (so server defaults apply).
pub struct Req(Vec<(String, Json)>);

impl Req {
    /// Start a request for the named procedure.
    pub fn new(procedure: &str) -> Req {
        Req(vec![(
            "procedure".to_string(),
            Json::Str(procedure.to_string()),
        )])
    }

    /// Required string field.
    pub fn str(mut self, key: &str, value: impl Into<String>) -> Req {
        self.0.push((key.to_string(), Json::Str(value.into())));
        self
    }

    /// Optional string field.
    pub fn opt_str(mut self, key: &str, value: Option<String>) -> Req {
        if let Some(v) = value {
            self.0.push((key.to_string(), Json::Str(v)));
        }
        self
    }

    /// Optional integer field.
    pub fn opt_int(mut self, key: &str, value: Option<i64>) -> Req {
        if let Some(v) = value {
            self.0.push((key.to_string(), Json::Int(v)));
        }
        self
    }

    /// Required integer field.
    pub fn int(mut self, key: &str, value: i64) -> Req {
        self.0.push((key.to_string(), Json::Int(value)));
        self
    }

    /// Required boolean field. Always emits the value — callers must
    /// supply the field's documented default when the user did not pass
    /// an explicit flag, so the wire carries the resolved value.
    pub fn bool(mut self, key: &str, value: bool) -> Req {
        self.0.push((key.to_string(), Json::Bool(value)));
        self
    }

    /// Optional boolean field. Emits the key only when the caller passes
    /// {@code Some(_)}; {@code None} omits the key entirely. Use for
    /// presence-sensitive edits where the server treats omitted fields as
    /// "leave unchanged" — sending {@code false} would silently overwrite
    /// existing {@code true} state.
    pub fn opt_bool(mut self, key: &str, value: Option<bool>) -> Req {
        if let Some(v) = value {
            self.0.push((key.to_string(), Json::Bool(v)));
        }
        self
    }

    /// Optional raw JSON field.
    pub fn opt_json(mut self, key: &str, value: Option<Json>) -> Req {
        if let Some(v) = value {
            self.0.push((key.to_string(), v));
        }
        self
    }

    /// Finish building.
    pub fn build(self) -> Json {
        Json::Obj(self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nesting_is_bounded() {
        let ok = format!("{}1{}", "[".repeat(MAX_DEPTH), "]".repeat(MAX_DEPTH));
        assert!(Json::parse(&ok).is_ok());
        let deep = "[".repeat(200_000);
        assert!(Json::parse(&deep).unwrap_err().contains("nesting"));
    }

    #[test]
    fn encoded_strings_never_contain_a_raw_newline() {
        let mut o = Json::Obj(Vec::new());
        o.set("k", Json::Str("a\nb\r\u{0}\"\\".to_string()));
        let line = o.to_string();
        assert!(!line.contains('\n') && !line.contains('\r'));
        let back = Json::parse(&line).unwrap();
        assert_eq!(
            back.get("k").and_then(Json::as_str),
            Some("a\nb\r\u{0}\"\\")
        );
    }

    #[test]
    fn trailing_garbage_is_rejected() {
        assert!(Json::parse("{} x").is_err());
    }

    #[test]
    fn integers_round_trip_exactly() {
        for text in [
            "9223372036854775807",
            "-9223372036854775808",
            "9007199254740993",
            "0",
            "-1",
        ] {
            let v = Json::parse(text).unwrap();
            assert_eq!(v.as_i64().map(|n| n.to_string()).as_deref(), Some(text));
            assert_eq!(v.to_string(), text);
        }
        assert_eq!(Json::parse("1.5").unwrap().as_i64(), None);
        assert_eq!(Json::parse("2.0").unwrap().as_i64(), Some(2));
        assert_eq!(Json::parse("1e3").unwrap().as_i64(), Some(1000));
    }

    #[test]
    fn non_finite_numbers_encode_as_null() {
        assert_eq!(Json::Num(f64::NAN).to_string(), "null");
        assert_eq!(Json::Num(f64::INFINITY).to_string(), "null");
        assert_eq!(Json::Num(1.5).to_string(), "1.5");
    }
}
