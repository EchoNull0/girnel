//! Cross-origin resource sharing: the configuration of a bucket, the answer to
//! a browser's preflight, and the headers on answers to other requests.
//!
//! The rules grant nothing by themselves: every request but the preflight is
//! authenticated as always.

use super::*;
use crate::store::CorsRule;

const MAX_BODY: usize = 64 * 1024;
const MAX_RULES: usize = 100;
const MAX_ID: usize = 255;
const METHODS: [&str; 5] = ["GET", "PUT", "POST", "DELETE", "HEAD"];

fn rule(node: roxmltree::Node) -> Result<CorsRule> {
    let mut rule = CorsRule::default();
    for field in node.children().filter(|n| n.is_element()) {
        if field.children().any(|n| n.is_element()) {
            return Err(S3Error::malformed_xml());
        }
        let text: String = field.children().filter_map(|n| n.text()).collect();
        match field.tag_name().name() {
            "ID" if rule.id.is_none() => {
                if text.chars().count() > MAX_ID {
                    return Err(S3Error::invalid_argument("A rule ID is too long"));
                }
                rule.id = Some(text);
            }
            "MaxAgeSeconds" if rule.max_age.is_none() => {
                rule.max_age = Some(text.trim().parse().map_err(|_| S3Error::malformed_xml())?);
            }
            "AllowedMethod" => {
                if !METHODS.contains(&text.as_str()) {
                    return Err(S3Error::invalid_request(format!(
                        "Found unsupported HTTP method in CORS config. Unsupported method is {text}"
                    )));
                }
                rule.methods.push(text);
            }
            name @ ("AllowedOrigin" | "AllowedHeader") => {
                if text.matches('*').count() > 1 {
                    return Err(S3Error::invalid_request(format!(
                        "{name} \"{text}\" can not have more than one wildcard."
                    )));
                }
                // These are sent back in headers.
                if name == "AllowedOrigin" {
                    rule.origins.push(header_text(text)?);
                } else {
                    rule.headers.push(header_text(text)?);
                }
            }
            "ExposeHeader" => {
                if text.contains('*') {
                    return Err(S3Error::invalid_request(format!(
                        "ExposeHeader \"{text}\" contains wildcard."
                    )));
                }
                rule.expose.push(header_text(text)?);
            }
            _ => return Err(S3Error::malformed_xml()),
        }
    }
    if rule.origins.is_empty() || rule.methods.is_empty() {
        return Err(S3Error::malformed_xml());
    }
    Ok(rule)
}

fn header_text(text: String) -> Result<String> {
    if text.is_empty() || !text.bytes().all(|c| (b' '..=b'~').contains(&c)) {
        return Err(S3Error::invalid_argument(
            "Origins and headers must be printable ASCII",
        ));
    }
    Ok(text)
}

fn parse(body: &[u8]) -> Result<Vec<CorsRule>> {
    if body.len() > MAX_BODY {
        return Err(S3Error::invalid_request(
            "The CORS configuration is larger than 64 KiB",
        ));
    }
    let body = std::str::from_utf8(body).map_err(|_| S3Error::malformed_xml())?;
    let document = roxmltree::Document::parse(body).map_err(|_| S3Error::malformed_xml())?;
    let root = document.root_element();
    if root.tag_name().name() != "CORSConfiguration" {
        return Err(S3Error::malformed_xml());
    }
    let rules = root
        .children()
        .filter(|n| n.is_element())
        .map(|n| match n.tag_name().name() {
            "CORSRule" => rule(n),
            _ => Err(S3Error::malformed_xml()),
        })
        .collect::<Result<Vec<_>>>()?;
    if rules.is_empty() || rules.len() > MAX_RULES {
        return Err(S3Error::malformed_xml());
    }
    Ok(rules)
}

/// The headers that grant `origin` what `rule` allows through `pattern`.
fn grant(mut r: Response, rule: &CorsRule, pattern: &str, origin: &str) -> Response {
    r = if pattern == "*" {
        r.header("access-control-allow-origin", "*")
    } else {
        r.header("access-control-allow-origin", origin)
            .header("access-control-allow-credentials", "true")
    };
    r = r.header("access-control-allow-methods", rule.methods.join(", "));
    if !rule.expose.is_empty() {
        r = r.header("access-control-expose-headers", rule.expose.join(", "));
    }
    r.header(
        "vary",
        "Origin, Access-Control-Request-Headers, Access-Control-Request-Method",
    )
}

fn forbidden() -> S3Error {
    S3Error::new(
        403,
        "AccessForbidden",
        "CORSResponse: This CORS request is not allowed.",
    )
}

impl Service {
    pub(super) fn get_cors(&self, bucket: &str) -> Result<Response> {
        let rules = self.store.cors(bucket)?;
        if rules.is_empty() {
            return Err(S3Error::new(
                404,
                "NoSuchCORSConfiguration",
                "The CORS configuration does not exist",
            ));
        }
        let xml = Xml::new().root("CORSConfiguration", |x| {
            for rule in &rules {
                x.element("CORSRule", |x| {
                    if let Some(id) = &rule.id {
                        x.text("ID", id);
                    }
                    for (name, values) in [
                        ("AllowedHeader", &rule.headers),
                        ("AllowedMethod", &rule.methods),
                        ("AllowedOrigin", &rule.origins),
                        ("ExposeHeader", &rule.expose),
                    ] {
                        for value in values {
                            x.text(name, value);
                        }
                    }
                    if let Some(n) = rule.max_age {
                        x.text("MaxAgeSeconds", &n.to_string());
                    }
                });
            }
        });
        Ok(Response::xml(200, xml))
    }

    pub(super) fn put_cors(&self, bucket: &str, body: &[u8]) -> Result<Response> {
        self.store.set_cors(bucket, parse(body)?)?;
        Ok(Response::new(200))
    }

    /// `OPTIONS`, which browsers send without a signature. A bucket that is
    /// not there is answered like one that allows nothing.
    pub(super) fn preflight(&self, request: &Request, bucket: &str) -> Result<Response> {
        let (Some(origin), Some(method)) = (
            request.header("origin"),
            request.header("access-control-request-method"),
        ) else {
            return Err(S3Error::new(
                400,
                "BadRequest",
                "Insufficient information. Origin request header needed.",
            ));
        };
        let asked: Vec<String> = request
            .headers
            .iter()
            .filter(|(n, _)| n == "access-control-request-headers")
            .flat_map(|(_, v)| v.split(','))
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();
        let rules = self.store.cors(bucket).map_err(|_| forbidden())?;
        let (rule, pattern) = rules
            .iter()
            .find_map(|r| Some((r, r.allows(origin, method, &asked)?)))
            .ok_or_else(forbidden)?;
        let mut r = grant(Response::new(200), rule, pattern, origin);
        if !asked.is_empty() {
            r = r.header("access-control-allow-headers", asked.join(", "));
        }
        if let Some(n) = rule.max_age {
            r = r.header("access-control-max-age", n.to_string());
        }
        Ok(r)
    }

    /// Adds to the answer of any other request, refusals included, what lets
    /// the page that sent it read it.
    pub(super) fn cross_origin(&self, request: &Request, response: Response) -> Response {
        let Some(origin) = request.header("origin") else {
            return response;
        };
        if request.method == "OPTIONS" {
            return response;
        }
        let Some(path) = percent_decode(&request.path).and_then(|p| String::from_utf8(p).ok())
        else {
            return response;
        };
        let path = path.strip_prefix('/').unwrap_or(&path);
        let bucket = path.split_once('/').map_or(path, |(b, _)| b);
        let Ok(rules) = self.store.cors(bucket) else {
            return response;
        };
        let found = rules
            .iter()
            .find_map(|r| Some((r, r.allows(origin, &request.method, &[])?)));
        match found {
            Some((rule, pattern)) => grant(response, rule, pattern, origin),
            None => response,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn documents() {
        let one = |inside: &str| {
            format!("<CORSConfiguration><CORSRule>{inside}</CORSRule></CORSConfiguration>")
        };
        let basic = "<AllowedOrigin>*</AllowedOrigin><AllowedMethod>GET</AllowedMethod>";
        assert_eq!(parse(one(basic).as_bytes()).unwrap()[0].methods, ["GET"]);
        for (extra, code) in [
            ("<AllowedMethod>PATCH</AllowedMethod>", "InvalidRequest"),
            ("<AllowedOrigin>*a*</AllowedOrigin>", "InvalidRequest"),
            ("<AllowedHeader>**</AllowedHeader>", "InvalidRequest"),
            ("<ExposeHeader>x-*</ExposeHeader>", "InvalidRequest"),
            (
                "<AllowedOrigin>a&#13;&#10;b: c</AllowedOrigin>",
                "InvalidArgument",
            ),
            ("<Other/>", "MalformedXML"),
            ("<ID>a</ID><ID>b</ID>", "MalformedXML"),
            ("<MaxAgeSeconds>-1</MaxAgeSeconds>", "MalformedXML"),
        ] {
            let body = one(&format!("{basic}{extra}"));
            assert_eq!(parse(body.as_bytes()).unwrap_err().code, code, "{extra}");
        }
        for bad in [
            "<CORSConfiguration/>".to_string(),
            one("<AllowedOrigin>*</AllowedOrigin>"),
            one("<AllowedMethod>GET</AllowedMethod>"),
            format!(
                "<CORSConfiguration>{}</CORSConfiguration>",
                format!("<CORSRule>{basic}</CORSRule>").repeat(101)
            ),
        ] {
            assert_eq!(parse(bad.as_bytes()).unwrap_err().code, "MalformedXML");
        }
    }
}
