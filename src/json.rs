//! A small strict JSON reader, for POST policies. Besides JSON it takes the
//! escapes `\$` and `\v`, which the S3 documentation lists for them.

/// Deeper than any policy goes.
const MAX_DEPTH: u32 = 8;

#[derive(Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    /// As written.
    Number(String),
    Text(String),
    List(Vec<Json>),
    /// Names are unique.
    Map(Vec<(String, Json)>),
}

pub fn parse(input: &str) -> Option<Json> {
    let mut reader = Reader { input, at: 0 };
    let value = reader.value(0)?;
    reader.space();
    (reader.at == input.len()).then_some(value)
}

struct Reader<'a> {
    input: &'a str,
    /// In bytes; always at the start of a character.
    at: usize,
}

impl Reader<'_> {
    fn peek(&self) -> Option<u8> {
        self.input.as_bytes().get(self.at).copied()
    }

    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.at += 1;
        }
    }

    fn eat(&mut self, byte: u8) -> bool {
        self.space();
        let found = self.peek() == Some(byte);
        if found {
            self.at += 1;
        }
        found
    }

    fn word(&mut self, word: &str, value: Json) -> Option<Json> {
        self.input[self.at..].starts_with(word).then(|| {
            self.at += word.len();
            value
        })
    }

    fn value(&mut self, depth: u32) -> Option<Json> {
        if depth > MAX_DEPTH {
            return None;
        }
        self.space();
        match self.peek()? {
            b'"' => self.text().map(Json::Text),
            b'[' => {
                self.at += 1;
                let mut items = Vec::new();
                if self.eat(b']') {
                    return Some(Json::List(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    if self.eat(b']') {
                        return Some(Json::List(items));
                    }
                    if !self.eat(b',') {
                        return None;
                    }
                }
            }
            b'{' => {
                self.at += 1;
                let mut fields: Vec<(String, Json)> = Vec::new();
                if self.eat(b'}') {
                    return Some(Json::Map(fields));
                }
                loop {
                    self.space();
                    if self.peek() != Some(b'"') {
                        return None;
                    }
                    let name = self.text()?;
                    if fields.iter().any(|(n, _)| *n == name) || !self.eat(b':') {
                        return None;
                    }
                    let value = self.value(depth + 1)?;
                    fields.push((name, value));
                    if self.eat(b'}') {
                        return Some(Json::Map(fields));
                    }
                    if !self.eat(b',') {
                        return None;
                    }
                }
            }
            b't' => self.word("true", Json::Bool(true)),
            b'f' => self.word("false", Json::Bool(false)),
            b'n' => self.word("null", Json::Null),
            _ => self.number(),
        }
    }

    fn digits(&mut self) -> usize {
        let from = self.at;
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.at += 1;
        }
        self.at - from
    }

    fn number(&mut self) -> Option<Json> {
        let from = self.at;
        if self.peek() == Some(b'-') {
            self.at += 1;
        }
        let leading_zero = self.peek() == Some(b'0');
        let whole = self.digits();
        if whole == 0 || (leading_zero && whole > 1) {
            return None;
        }
        if self.peek() == Some(b'.') {
            self.at += 1;
            if self.digits() == 0 {
                return None;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.at += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.at += 1;
            }
            if self.digits() == 0 {
                return None;
            }
        }
        Some(Json::Number(self.input[from..self.at].to_string()))
    }

    fn character(&mut self) -> Option<char> {
        let c = self.input[self.at..].chars().next()?;
        self.at += c.len_utf8();
        Some(c)
    }

    fn four_hex(&mut self) -> Option<u32> {
        let digits = self.input.get(self.at..self.at + 4)?;
        if !digits.bytes().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        self.at += 4;
        u32::from_str_radix(digits, 16).ok()
    }

    /// A string, starting at its opening quote.
    fn text(&mut self) -> Option<String> {
        self.at += 1;
        let mut out = String::new();
        loop {
            match self.character()? {
                '"' => return Some(out),
                '\\' => out.push(match self.character()? {
                    c @ ('"' | '\\' | '/' | '$') => c,
                    'b' => '\u{8}',
                    'f' => '\u{c}',
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    'v' => '\u{b}',
                    'u' => {
                        let mut code = self.four_hex()?;
                        if (0xd800..0xdc00).contains(&code) {
                            if !self.input[self.at..].starts_with("\\u") {
                                return None;
                            }
                            self.at += 2;
                            let low = self.four_hex()?;
                            if !(0xdc00..0xe000).contains(&low) {
                                return None;
                            }
                            code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
                        }
                        char::from_u32(code)?
                    }
                    _ => return None,
                }),
                c if c < ' ' => return None,
                c => out.push(c),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn documents() {
        let text = |s: &str| Json::Text(s.to_string());
        assert_eq!(
            parse(" {\"a\" : [1, -2.5e+3, \"\\$x\\u00e9\\ud83d\\ude00\", true, null]} "),
            Some(Json::Map(vec![(
                "a".into(),
                Json::List(vec![
                    Json::Number("1".into()),
                    Json::Number("-2.5e+3".into()),
                    text("$xé😀"),
                    Json::Bool(true),
                    Json::Null,
                ])
            )]))
        );
        for bad in [
            "",
            "{",
            "[1,]",
            "{\"a\":1,}",
            "{\"a\":1,\"a\":2}",
            "{a:1}",
            "01",
            "1.",
            "\"\\x\"",
            "\"\\ud800\"",
            "\"\n\"",
            "\"é",
            "\\",
            "[] []",
            "[[[[[[[[[[1]]]]]]]]]]",
        ] {
            assert_eq!(parse(bad), None, "{bad}");
        }
    }

    /// Cut or damaged documents must not panic.
    #[test]
    fn damaged_documents() {
        let good = "{\"é\": [\"\\u00e9\\$\", 12.5e3, {\"b\": true}]}";
        for at in 0..good.len() {
            let mut bytes = good.as_bytes().to_vec();
            for replacement in *b"\\\"{[,u0 " {
                bytes[at] = replacement;
                if let Ok(s) = std::str::from_utf8(&bytes) {
                    let _ = parse(s);
                }
            }
            if let Some(s) = good.get(..at) {
                assert_eq!(parse(s), None);
            }
        }
    }
}
