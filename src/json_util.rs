use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Maximum nesting depth permitted by the strict RFC-8259 JSON parser.
pub(crate) const MAX_JSON_DEPTH: usize = 16;

/// Minimal strict RFC-8259 JSON value tree with zero external dependencies.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum JsonValue {
    Null,
    Bool(bool),
    Int(i128),
    #[allow(dead_code)]
    Float(f64),
    Str(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub fn as_object(&self) -> Result<&BTreeMap<String, JsonValue>, String> {
        match self {
            Self::Object(m) => Ok(m),
            _ => Err(String::from("expected JSON object")),
        }
    }

    pub fn as_array(&self) -> Result<&[JsonValue], String> {
        match self {
            Self::Array(a) => Ok(a),
            _ => Err(String::from("expected JSON array")),
        }
    }

    pub fn as_str(&self) -> Result<&str, String> {
        match self {
            Self::Str(s) => Ok(s.as_str()),
            _ => Err(String::from("expected JSON string")),
        }
    }

    pub fn as_bool(&self) -> Result<bool, String> {
        match self {
            Self::Bool(b) => Ok(*b),
            _ => Err(String::from("expected JSON boolean")),
        }
    }

    pub fn as_u64(&self) -> Result<u64, String> {
        match self {
            Self::Int(v) if *v >= 0 && *v <= i128::from(u64::MAX) => Ok(*v as u64),
            _ => Err(String::from("expected u64 JSON integer")),
        }
    }

    pub fn as_u32(&self) -> Result<u32, String> {
        let v = self.as_u64()?;
        u32::try_from(v).map_err(|_| String::from("JSON integer overflows u32"))
    }

    pub fn as_u16(&self) -> Result<u16, String> {
        let v = self.as_u64()?;
        u16::try_from(v).map_err(|_| String::from("JSON integer overflows u16"))
    }

    pub fn as_u8(&self) -> Result<u8, String> {
        let v = self.as_u64()?;
        u8::try_from(v).map_err(|_| String::from("JSON integer overflows u8"))
    }

    pub fn as_usize(&self) -> Result<usize, String> {
        let v = self.as_u64()?;
        usize::try_from(v).map_err(|_| String::from("JSON integer overflows usize"))
    }

    /// Parses a lossless canonical decimal-string `u64` (e.g. `"8230"` or `"18446744073709551615"`).
    pub fn as_u64_decimal_str(&self) -> Result<u64, String> {
        let s = self.as_str()?;
        parse_canonical_u64_str(s)
    }
}

pub(crate) fn parse_canonical_u64_str(s: &str) -> Result<u64, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(String::from("invalid decimal u64 string"));
    }
    if s.len() > 1 && s.starts_with('0') {
        return Err(String::from("non-canonical leading zero in u64 string"));
    }
    s.parse::<u64>()
        .map_err(|_| String::from("u64 string overflow"))
}

pub(crate) fn req_field<'a>(
    obj: &'a BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<&'a JsonValue, String> {
    obj.get(key)
        .ok_or_else(|| format!("missing required JSON key `{key}`"))
}

pub(crate) fn check_exact_keys(
    obj: &BTreeMap<String, JsonValue>,
    expected: &[&str],
) -> Result<(), String> {
    if obj.len() != expected.len() {
        return Err(String::from("unexpected JSON object key count"));
    }
    for &k in expected {
        if !obj.contains_key(k) {
            return Err(format!("missing expected JSON key `{k}`"));
        }
    }
    Ok(())
}

/// Appends a strictly RFC-8259-escaped JSON string literal (including surrounding quotes).
pub(crate) fn write_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Appends lowercase hex representation of `bytes`.
pub(crate) fn write_hex(out: &mut String, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.reserve(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
}

/// Strictly decodes canonical lowercase hex into raw bytes.
pub(crate) fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    let bytes = s.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err(String::from("odd hex length"));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

#[inline]
fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(String::from("non-lowercase-hex byte")),
    }
}

pub(crate) fn write_crc32c_hex(out: &mut String, crc: u32) {
    let _ = write!(out, "\"0x{crc:08x}\"");
}

pub(crate) fn parse_crc32c_hex(s: &str) -> Result<u32, String> {
    if s.len() != 10 || !s.starts_with("0x") {
        return Err(String::from("invalid crc32c hex format"));
    }
    if !s.as_bytes()[2..]
        .iter()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(String::from("non-canonical crc32c hex digits"));
    }
    u32::from_str_radix(&s[2..], 16).map_err(|_| String::from("invalid crc32c hex"))
}

/// Parses a single RFC-8259 JSON value, enforcing depth cap, no duplicate keys, and no trailing tokens.
pub(crate) fn parse_json(input: &str) -> Result<JsonValue, String> {
    let mut parser = Parser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    parser.skip_ws();
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(String::from("trailing tokens after JSON value"));
    }
    Ok(val)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, String> {
        if depth > MAX_JSON_DEPTH {
            return Err(String::from("JSON nesting depth exceeded"));
        }
        self.skip_ws();
        let b = self
            .peek()
            .ok_or_else(|| String::from("unexpected EOF in JSON"))?;
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonValue::Str),
            b't' => self.expect_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.expect_literal(b"false", JsonValue::Bool(false)),
            b'n' => self.expect_literal(b"null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(String::from("unexpected JSON token")),
        }
    }

    fn expect_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, String> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(String::from("invalid JSON literal"))
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, String> {
        if depth > MAX_JSON_DEPTH {
            return Err(String::from("JSON nesting depth exceeded"));
        }
        self.pos += 1; // '{'
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(String::from("expected string key in JSON object"));
            }
            let key = self.parse_string()?;
            if map.contains_key(&key) {
                return Err(format!("duplicate JSON key `{key}`"));
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(String::from("expected ':' in JSON object"));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err(String::from("expected ',' or '}' in JSON object")),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, String> {
        if depth > MAX_JSON_DEPTH {
            return Err(String::from("JSON nesting depth exceeded"));
        }
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let val = self.parse_value(depth)?;
            items.push(val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(String::from("expected ',' or ']' in JSON array")),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(String::from("expected opening quote"));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self
                        .peek()
                        .ok_or_else(|| String::from("unterminated JSON escape"))?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code1 = self.parse_u16_hex()?;
                            if (0xD800..=0xDBFF).contains(&code1) {
                                // High surrogate: must be followed by \uXXXX low surrogate.
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err(String::from("unpaired UTF-16 high surrogate"));
                                }
                                self.pos += 2;
                                let code2 = self.parse_u16_hex()?;
                                if !(0xDC00..=0xDFFF).contains(&code2) {
                                    return Err(String::from("invalid UTF-16 low surrogate"));
                                }
                                let scalar = 0x10000
                                    + (((u32::from(code1) - 0xD800) << 10)
                                        | (u32::from(code2) - 0xDC00));
                                let ch = char::from_u32(scalar)
                                    .ok_or_else(|| String::from("invalid Unicode scalar"))?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code1) {
                                return Err(String::from("unexpected UTF-16 low surrogate"));
                            } else {
                                let ch = char::from_u32(u32::from(code1))
                                    .ok_or_else(|| String::from("invalid Unicode scalar"))?;
                                out.push(ch);
                            }
                        }
                        _ => return Err(String::from("invalid JSON escape sequence")),
                    }
                }
                c if c < 0x20 => {
                    return Err(String::from("unescaped control character in JSON string"));
                }
                c if c < 0x80 => {
                    out.push(c as char);
                    self.pos += 1;
                }
                b => {
                    // Decode one multi-byte UTF-8 character in O(1) time (<= 4 bytes) without re-validating the tail.
                    let width = if b >= 0xF0 {
                        4
                    } else if b >= 0xE0 {
                        3
                    } else if b >= 0xC2 {
                        2
                    } else {
                        return Err(String::from("invalid UTF-8 lead byte in JSON string"));
                    };
                    let end = self.pos.saturating_add(width);
                    let slice = self
                        .bytes
                        .get(self.pos..end)
                        .ok_or_else(|| String::from("truncated UTF-8 sequence in JSON string"))?;
                    let s = std::str::from_utf8(slice)
                        .map_err(|_| String::from("invalid UTF-8 in JSON string"))?;
                    let ch = s
                        .chars()
                        .next()
                        .ok_or_else(|| String::from("unterminated JSON string"))?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(String::from("unterminated JSON string"))
    }

    fn parse_u16_hex(&mut self) -> Result<u16, String> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| String::from("truncated \\uXXXX escape"))?;
        let s = std::str::from_utf8(slice).map_err(|_| String::from("invalid \\uXXXX escape"))?;
        if !slice.iter().all(|b| b.is_ascii_hexdigit()) {
            return Err(String::from("non-hex digit in \\uXXXX escape"));
        }
        self.pos += 4;
        u16::from_str_radix(s, 16).map_err(|_| String::from("invalid \\uXXXX hex"))
    }

    fn parse_number(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(String::from("leading zero in JSON number"));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(String::from("invalid JSON number")),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(String::from("missing digits after decimal point"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(String::from("missing digits in JSON exponent"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| String::from("invalid UTF-8 in JSON number"))?;
        if is_float {
            let f = slice
                .parse::<f64>()
                .map_err(|_| String::from("invalid JSON float"))?;
            if !f.is_finite() {
                return Err(String::from("non-finite JSON float"));
            }
            Ok(JsonValue::Float(f))
        } else {
            let i = slice
                .parse::<i128>()
                .map_err(|_| String::from("JSON integer out of i128 range"))?;
            Ok(JsonValue::Int(i))
        }
    }
}
