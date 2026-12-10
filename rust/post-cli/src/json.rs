// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! A strict JSON reader for JWKs and JWK Sets (spec section 8.5, ADR 0049):
//! RFC 8259 grammar with the I-JSON rules of RFC 7493 (UTF-8 only, no
//! duplicate member names, no lone surrogates), no byte order mark, nothing
//! after the value, at most [`MAX_INPUT_LENGTH`] bytes and at most
//! [`MAX_DEPTH`] nested arrays and objects. `serde_json` is not used here: it
//! keeps the last of two duplicate members and its strings cannot be erased.

use std::collections::HashSet;

use zeroize::Zeroizing;

/// The largest JWK or JWK Set accepted, in bytes.
pub const MAX_INPUT_LENGTH: usize = 1 << 20;
/// The most arrays and objects that may be open at once.
pub const MAX_DEPTH: usize = 32;

/// A parsed JSON value. Strings are their UTF-8 bytes in zeroizing buffers.
pub enum Json {
    Object(Vec<(String, Json)>),
    Array(Vec<Json>),
    String(Zeroizing<Vec<u8>>),
    /// A number or a literal; JWK members never need their value.
    Atom,
}

impl Json {
    /// The member called `name` of an object.
    pub fn member(&self, name: &str) -> Option<&Json> {
        match self {
            Json::Object(members) => members.iter().find(|(n, _)| n == name).map(|(_, v)| v),
            _ => None,
        }
    }
}

type Result<T> = std::result::Result<T, &'static str>;

/// Parses the whole input as one JSON value. The error says what was wrong,
/// for the operator's own key files.
pub fn parse(input: &[u8]) -> Result<Json> {
    if input.len() > MAX_INPUT_LENGTH {
        return Err("over the 1 MiB limit");
    }
    std::str::from_utf8(input).map_err(|_| "not UTF-8")?;
    let mut p = Parser {
        input,
        pos: 0,
        depth: 0,
    };
    p.skip_whitespace();
    let v = p.value()?;
    p.skip_whitespace();
    if p.pos != input.len() {
        return Err("data after the JSON value");
    }
    Ok(v)
}

struct Parser<'a> {
    input: &'a [u8],
    pos: usize,
    depth: usize,
}

const SYNTAX: &str = "not JSON";

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    fn eat(&mut self, c: u8) -> bool {
        if self.peek() == Some(c) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, c: u8) -> Result<()> {
        if self.eat(c) { Ok(()) } else { Err(SYNTAX) }
    }

    fn skip_whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn value(&mut self) -> Result<Json> {
        match self.peek() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => Ok(Json::String(self.string()?)),
            Some(b't') => self.literal(b"true"),
            Some(b'f') => self.literal(b"false"),
            Some(b'n') => self.literal(b"null"),
            _ => self.number(),
        }
    }

    fn open(&mut self) -> Result<()> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err("nested more than 32 levels deep");
        }
        self.pos += 1;
        self.skip_whitespace();
        Ok(())
    }

    fn object(&mut self) -> Result<Json> {
        self.open()?;
        let mut members: Vec<(String, Json)> = Vec::new();
        // Member names are never key material, so the set may keep plain
        // copies of them; it makes the duplicate check linear.
        let mut names: HashSet<String> = HashSet::new();
        if !self.eat(b'}') {
            loop {
                if self.peek() != Some(b'"') {
                    return Err(SYNTAX);
                }
                let name = self.string()?;
                let name = String::from_utf8(name.to_vec()).map_err(|_| SYNTAX)?;
                if !names.insert(name.clone()) {
                    return Err("a member name appears twice");
                }
                self.skip_whitespace();
                self.expect(b':')?;
                self.skip_whitespace();
                let v = self.value()?;
                members.push((name, v));
                self.skip_whitespace();
                if self.eat(b',') {
                    self.skip_whitespace();
                    continue;
                }
                self.expect(b'}')?;
                break;
            }
        }
        self.depth -= 1;
        Ok(Json::Object(members))
    }

    fn array(&mut self) -> Result<Json> {
        self.open()?;
        let mut items = Vec::new();
        if !self.eat(b']') {
            loop {
                items.push(self.value()?);
                self.skip_whitespace();
                if self.eat(b',') {
                    self.skip_whitespace();
                    continue;
                }
                self.expect(b']')?;
                break;
            }
        }
        self.depth -= 1;
        Ok(Json::Array(items))
    }

    fn literal(&mut self, word: &[u8]) -> Result<Json> {
        if self.input[self.pos..].starts_with(word) {
            self.pos += word.len();
            Ok(Json::Atom)
        } else {
            Err(SYNTAX)
        }
    }

    fn digits(&mut self) -> usize {
        let start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        self.pos - start
    }

    fn number(&mut self) -> Result<Json> {
        self.eat(b'-');
        if !self.eat(b'0') {
            if !matches!(self.peek(), Some(b'1'..=b'9')) {
                return Err(SYNTAX);
            }
            self.digits();
        }
        if self.eat(b'.') && self.digits() == 0 {
            return Err(SYNTAX);
        }
        if self.eat(b'e') || self.eat(b'E') {
            if !self.eat(b'+') {
                self.eat(b'-');
            }
            if self.digits() == 0 {
                return Err(SYNTAX);
            }
        }
        Ok(Json::Atom)
    }

    /// Reads a string starting at its opening quote. The input is already
    /// known to be UTF-8, so raw bytes are copied as they are.
    fn string(&mut self) -> Result<Zeroizing<Vec<u8>>> {
        self.pos += 1;
        let mut end = self.pos;
        loop {
            match self.input.get(end) {
                None => return Err(SYNTAX),
                Some(b'"') => break,
                Some(b'\\') => end += 2,
                Some(_) => end += 1,
            }
        }
        // The decoded form is never longer than the raw form.
        let mut out = Zeroizing::new(Vec::with_capacity(end - self.pos));
        while self.pos < end {
            match self.input[self.pos] {
                b'\\' => self.escape(&mut out)?,
                c if c < 0x20 => return Err("a control character inside a string"),
                c => {
                    out.push(c);
                    self.pos += 1;
                }
            }
        }
        self.pos += 1; // the closing quote
        Ok(out)
    }

    fn escape(&mut self, out: &mut Vec<u8>) -> Result<()> {
        let c = match self.input.get(self.pos + 1) {
            Some(b'"') => b'"',
            Some(b'\\') => b'\\',
            Some(b'/') => b'/',
            Some(b'b') => 0x08,
            Some(b'f') => 0x0c,
            Some(b'n') => b'\n',
            Some(b'r') => b'\r',
            Some(b't') => b'\t',
            Some(b'u') => {
                let mut cp = self.hex4(self.pos + 2)?;
                self.pos += 6;
                if (0xdc00..=0xdfff).contains(&cp) {
                    return Err("a lone surrogate");
                }
                if (0xd800..=0xdbff).contains(&cp) {
                    if self.input.get(self.pos) != Some(&b'\\')
                        || self.input.get(self.pos + 1) != Some(&b'u')
                    {
                        return Err("a lone surrogate");
                    }
                    let low = self.hex4(self.pos + 2)?;
                    if !(0xdc00..=0xdfff).contains(&low) {
                        return Err("a lone surrogate");
                    }
                    self.pos += 6;
                    cp = 0x10000 + ((cp - 0xd800) << 10) + (low - 0xdc00);
                }
                let ch = char::from_u32(cp).ok_or(SYNTAX)?;
                let mut buf = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                return Ok(());
            }
            _ => return Err(SYNTAX),
        };
        out.push(c);
        self.pos += 2;
        Ok(())
    }

    fn hex4(&self, at: usize) -> Result<u32> {
        let digits = self.input.get(at..at + 4).ok_or(SYNTAX)?;
        digits.iter().try_fold(0u32, |v, &c| {
            let d = char::from(c).to_digit(16).ok_or(SYNTAX)?;
            Ok((v << 4) | d)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits() {
        let ok = format!("{}{}", "[".repeat(MAX_DEPTH), "]".repeat(MAX_DEPTH));
        assert!(parse(ok.as_bytes()).is_ok());
        let deep = format!("[{ok}]");
        assert!(parse(deep.as_bytes()).is_err());
        let mut big = b"{}".to_vec();
        big.resize(MAX_INPUT_LENGTH, b' ');
        assert!(parse(&big).is_ok());
        big.push(b' ');
        assert!(parse(&big).is_err());
    }

    /// Many distinct member names must not make the duplicate check
    /// quadratic: about 105,000 names in 1 MiB took seconds per parse.
    #[test]
    fn many_member_names() {
        let mut input = String::from("{\"keys\":[]");
        let mut i = 0u32;
        loop {
            let member = format!(",\"{i}\":1");
            if input.len() + member.len() + 1 > MAX_INPUT_LENGTH {
                break;
            }
            input.push_str(&member);
            i += 1;
        }
        input.push('}');
        assert!(i > 100_000);
        let start = std::time::Instant::now();
        assert!(parse(input.as_bytes()).is_ok());
        let elapsed = start.elapsed();
        assert!(elapsed.as_secs() < 5, "took {elapsed:?}");
    }

    #[test]
    fn strict() {
        for bad in [
            "",
            "{\"a\":1,\"a\":1}",
            "{\"a\":1,\"\\u0061\":1}",
            "{\"a\":\"\\ud800\"}",
            "[1,]",
            "{} x",
            "01",
            "1.",
            "\u{feff}{}",
        ] {
            assert!(parse(bad.as_bytes()).is_err(), "{bad:?}");
        }
        assert!(parse(&[b'"', 0xc0, 0x80, b'"']).is_err());
        let v = parse("{\"k\\u0074y\":\"\\u0041KP\",\"x\":\"\\ud83d\\ude00\"}".as_bytes())
            .expect("parses");
        match v.member("kty") {
            Some(Json::String(s)) => assert_eq!(s.as_slice(), b"AKP"),
            _ => panic!("no kty"),
        }
        match v.member("x") {
            Some(Json::String(s)) => assert_eq!(s.as_slice(), "\u{1f600}".as_bytes()),
            _ => panic!("no x"),
        }
    }
}
