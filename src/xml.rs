//! Writing the XML of S3 responses.

pub struct Xml(String);

pub const NAMESPACE: &str = "http://s3.amazonaws.com/doc/2006-03-01/";

fn escape(out: &mut String, text: &str) {
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c if c < ' ' || c == '\u{fffe}' || c == '\u{ffff}' => {
                out.push_str(&format!("&#x{:X};", c as u32))
            }
            c => out.push(c),
        }
    }
}

impl Xml {
    pub fn new() -> Xml {
        Xml("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n".to_string())
    }

    /// A document without the S3 namespace; SDKs expect errors this way.
    pub fn bare(mut self, name: &str, inside: impl FnOnce(&mut Xml)) -> String {
        self.open(name, "");
        inside(&mut self);
        self.close(name);
        self.0
    }

    pub fn element(&mut self, name: &str, inside: impl FnOnce(&mut Xml)) {
        self.open(name, "");
        inside(self);
        self.close(name);
    }

    pub fn root(mut self, name: &str, inside: impl FnOnce(&mut Xml)) -> String {
        self.open(name, &format!(" xmlns=\"{NAMESPACE}\""));
        inside(&mut self);
        self.close(name);
        self.0
    }

    pub fn text(&mut self, name: &str, value: &str) {
        self.open(name, "");
        escape(&mut self.0, value);
        self.close(name);
    }

    fn open(&mut self, name: &str, attributes: &str) {
        self.0.push('<');
        self.0.push_str(name);
        self.0.push_str(attributes);
        self.0.push('>');
    }

    fn close(&mut self, name: &str) {
        self.0.push_str("</");
        self.0.push_str(name);
        self.0.push('>');
    }
}
