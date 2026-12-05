//! Uploads by an HTML form: `POST` to a bucket, allowed by a policy that the
//! holder of the secret key has signed. Nothing is stored unless the signature
//! holds, every field of the form is permitted by the policy and every
//! condition of the policy is met.

use super::*;
use crate::form::Form;
use crate::json::{self, Json};
use crate::store::Tags;
use crate::util::parse_iso8601;
use std::time::{Duration, Instant};

/// For everything of a form before its file, as Amazon S3 limits it.
/// How long the fields before the file may take to arrive.
const MAX_FIELD_TIME: Duration = Duration::from_secs(30);
const MAX_FIELDS: usize = 20 * 1024;

/// The fields of a form, their names in lower case.
struct Fields(Vec<(String, String)>);

impl Fields {
    fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    fn require(&self, name: &str) -> Result<&str> {
        self.get(name).ok_or_else(|| {
            S3Error::invalid_argument(format!("The POST form must have a field named {name}"))
        })
    }
}

#[derive(Debug, PartialEq)]
enum Match {
    Equals,
    StartsWith,
}

struct Condition {
    kind: Match,
    /// In lower case.
    field: String,
    value: String,
}

struct Policy {
    expires: u64,
    conditions: Vec<Condition>,
    min: u64,
    max: u64,
}

fn bad_policy(what: &str) -> S3Error {
    S3Error::new(400, "InvalidPolicyDocument", what)
}

fn refused(what: impl std::fmt::Display) -> S3Error {
    S3Error::access_denied(format!("Invalid according to Policy: {what}"))
}

/// Fields that may be matched by a prefix; the others only exactly.
fn may_start_with(field: &str) -> bool {
    // `tagging` is not in the list of the documentation; the Ceph tests use it.
    field == "tagging"
        || matches!(
            field,
            "acl" | "key" | "success_action_redirect" | "redirect"
        )
        || STORED_HEADERS.contains(&field)
        || field.starts_with("x-amz-meta-")
}

impl Policy {
    fn parse(document: &str) -> Result<Policy> {
        let Some(Json::Map(top)) = json::parse(document) else {
            return Err(bad_policy("The policy is not a JSON object"));
        };
        let (mut expires, mut listed) = (None, None);
        for (name, value) in top {
            match (name.as_str(), value) {
                ("expiration", Json::Text(t)) => {
                    expires =
                        Some(parse_iso8601(&t).ok_or_else(|| bad_policy("Malformed expiration"))?);
                }
                ("conditions", Json::List(l)) => listed = Some(l),
                _ => return Err(bad_policy("Unexpected element in the policy")),
            }
        }
        let (Some(expires), Some(listed)) = (expires, listed) else {
            return Err(bad_policy("A policy needs an expiration and conditions"));
        };
        let mut policy = Policy {
            expires,
            conditions: Vec::new(),
            min: 0,
            max: MAX_OBJECT,
        };
        for condition in listed {
            policy.add(condition)?;
        }
        Ok(policy)
    }

    fn add(&mut self, condition: Json) -> Result<()> {
        let malformed = || bad_policy("Malformed condition");
        let (kind, field, value) = match condition {
            Json::Map(mut map) if map.len() == 1 => match map.pop() {
                Some((field, Json::Text(value))) => (Match::Equals, field, value),
                _ => return Err(malformed()),
            },
            Json::List(list) => {
                let Ok([Json::Text(operator), a, b]) = <[Json; 3]>::try_from(list) else {
                    return Err(malformed());
                };
                let kind = match operator.to_ascii_lowercase().as_str() {
                    "eq" => Match::Equals,
                    "starts-with" => Match::StartsWith,
                    "content-length-range" => {
                        let bound = |v| match v {
                            Json::Number(n) | Json::Text(n)
                                if n.bytes().all(|c| c.is_ascii_digit()) =>
                            {
                                n.parse::<u64>().map_err(|_| malformed())
                            }
                            _ => Err(malformed()),
                        };
                        let (min, max) = (bound(a)?, bound(b)?);
                        if min > max {
                            return Err(malformed());
                        }
                        // Of several ranges, all must hold.
                        self.min = self.min.max(min);
                        self.max = self.max.min(max);
                        return Ok(());
                    }
                    _ => return Err(bad_policy("Unknown condition")),
                };
                let (Json::Text(field), Json::Text(value)) = (a, b) else {
                    return Err(malformed());
                };
                let field = field.strip_prefix('$').ok_or_else(malformed)?.to_string();
                (kind, field, value)
            }
            _ => return Err(malformed()),
        };
        let field = field.to_ascii_lowercase();
        if kind == Match::StartsWith && !may_start_with(&field) {
            return Err(bad_policy("This field can only be matched exactly"));
        }
        self.conditions.push(Condition { kind, field, value });
        Ok(())
    }

    /// Whether this form may be sent to `bucket`.
    fn permits(&self, bucket: &str, fields: &Fields, now: u64) -> Result<()> {
        if now >= self.expires {
            return Err(refused("Policy expired"));
        }
        // Without this a form would serve for every bucket.
        if !self.conditions.iter().any(|c| c.field == "bucket") {
            return Err(refused("The policy must name the bucket"));
        }
        for c in &self.conditions {
            let value = match c.field.as_str() {
                "bucket" => Some(bucket),
                name => fields.get(name),
            };
            let met = value.is_some_and(|value| match c.kind {
                Match::Equals => value == c.value,
                // A list of content types: each of them.
                Match::StartsWith if c.field == "content-type" => {
                    value.split(',').all(|v| v.trim().starts_with(&c.value))
                }
                Match::StartsWith => value.starts_with(&c.value),
            });
            if !met {
                return Err(refused(format!("Policy Condition failed: ${}", c.field)));
            }
        }
        if fields.get("bucket").is_some_and(|b| b != bucket) {
            return Err(refused("The bucket of the form is not the one addressed"));
        }
        for (name, _) in &fields.0 {
            let exempt = matches!(name.as_str(), "policy" | "x-amz-signature")
                || name.starts_with("x-ignore-");
            if !exempt && !self.conditions.iter().any(|c| c.field == *name) {
                return Err(refused(format!("Extra input field: {name}")));
            }
        }
        Ok(())
    }
}

/// Refuses fields that ask for something an upload by form does not do.
fn refuse_unsupported(fields: &Fields) -> Result<()> {
    for (name, value) in &fields.0 {
        let supported = match name.as_str() {
            "key"
            | "bucket"
            | "policy"
            | "tagging"
            | "success_action_status"
            | "success_action_redirect"
            | "redirect"
            | "x-amz-signature"
            | "x-amz-algorithm"
            | "x-amz-credential"
            | "x-amz-date"
            | "x-amz-checksum-algorithm" => true,
            "acl" => value == "private",
            "x-amz-storage-class" => value == "STANDARD",
            n => {
                STORED_HEADERS.contains(&n)
                    || n.starts_with("x-amz-meta-")
                    || n.starts_with("x-ignore-")
                    || Algorithm::from_header(n).is_some()
            }
        };
        if !supported {
            return Err(S3Error::not_implemented(format!(
                "Form field {name} is not implemented"
            )));
        }
    }
    Ok(())
}

/// The headers to store with the object. They are sent back as headers, so
/// they must be able to be.
fn headers(fields: &Fields) -> Result<Vec<(String, String)>> {
    let mut sent = Vec::new();
    for (name, value) in &fields.0 {
        if !(STORED_HEADERS.contains(&name.as_str()) || name.starts_with("x-amz-meta-")) {
            continue;
        }
        let token = |c: u8| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c);
        if !name.bytes().all(token) || !value.bytes().all(|c| matches!(c, b' '..=b'~' | b'\t')) {
            return Err(S3Error::invalid_argument(format!(
                "Field {name} cannot be sent as a header: only printable ASCII is stored"
            )));
        }
        // An empty field of a standard header says nothing.
        if !value.is_empty() || name.starts_with("x-amz-meta-") {
            sent.push((name.clone(), value.trim().to_string()));
        }
    }
    stored_headers(&Request {
        method: String::new(),
        path: String::new(),
        query: String::new(),
        headers: sent,
    })
}

/// Where to send the browser, if what the form asks for can be sent there.
fn redirection(fields: &Fields) -> Option<&str> {
    fields
        .get("success_action_redirect")
        .or_else(|| fields.get("redirect"))
        .filter(|url| {
            (url.starts_with("http://") || url.starts_with("https://"))
                && url.bytes().all(|c| c.is_ascii_graphic())
        })
}

fn redirect_to(url: &str, bucket: &str, key: &str, etag: &str) -> String {
    let (url, fragment) = match url.find('#') {
        Some(at) => url.split_at(at),
        None => (url, ""),
    };
    let join = if url.contains('?') { '&' } else { '?' };
    let encode = |v: &str| uri_encode(v.as_bytes(), false);
    format!(
        "{url}{join}bucket={}&key={}&etag={}{fragment}",
        encode(bucket),
        encode(key),
        encode(etag)
    )
}

impl Service {
    pub(super) fn post_form<R: BufRead>(
        &self,
        request: &Request,
        bucket: &str,
        boundary: &str,
        body: R,
        verified: &mut bool,
    ) -> Result<Response> {
        let mut budget = MAX_FIELDS;
        // Until the signature is checked, anyone may be sending this.
        let deadline = Some(Instant::now() + MAX_FIELD_TIME);
        let mut form = Form::new(body, boundary, &mut budget, deadline)?;
        let mut fields = Fields(Vec::new());
        let filename = loop {
            let Some(head) = form.next(&mut budget)? else {
                // Without the signature of a policy there is no one to allow it.
                return Err(match fields.get("policy") {
                    None => S3Error::access_denied("Anonymous access is not allowed"),
                    Some(_) => S3Error::invalid_argument("The POST form has no file"),
                });
            };
            let name = head.name.to_ascii_lowercase();
            if name == "file" {
                break head.filename.unwrap_or_default();
            }
            let value = String::from_utf8(form.value(&mut budget)?)
                .map_err(|_| S3Error::invalid_argument("A form field is not UTF-8"))?;
            if fields.get(&name).is_some() {
                return Err(S3Error::invalid_argument(format!(
                    "Field {name} is repeated"
                )));
            }
            fields.0.push((name, value));
        };

        let Some(encoded) = fields.get("policy") else {
            return Err(S3Error::access_denied("Anonymous access is not allowed"));
        };
        if fields.get("x-amz-signature").is_none() && fields.get("signature").is_some() {
            return Err(S3Error::access_denied("Only AWS4-HMAC-SHA256 is supported"));
        }
        auth::verify_policy(
            &self.credentials,
            encoded,
            fields.require("x-amz-algorithm")?,
            fields.require("x-amz-credential")?,
            fields.require("x-amz-date")?,
            fields.require("x-amz-signature")?,
        )?;
        *verified = true;
        form.take_time();
        let document = base64_decode(encoded)
            .and_then(|d| String::from_utf8(d).ok())
            .ok_or_else(|| bad_policy("The policy is not base64 of UTF-8"))?;
        let policy = Policy::parse(&document)?;

        // The name of the file, without any directories a client put before it.
        let filename = filename.rsplit(['/', '\\']).next().unwrap_or_default();
        let key = fields.require("key")?.replace("${filename}", filename);
        // The policy speaks of the key as it will be.
        for (name, value) in &mut fields.0 {
            if name == "key" {
                value.clone_from(&key);
            }
        }
        policy.permits(bucket, &fields, now_ms())?;
        refuse_unsupported(&fields)?;
        if key.is_empty() {
            return Err(S3Error::invalid_argument("The key is empty"));
        }
        if key.len() > MAX_KEY {
            return Err(S3Error::new(400, "KeyTooLongError", "Your key is too long"));
        }
        self.require(bucket)?;
        let headers = headers(&fields)?;
        let tags = match fields.get("tagging") {
            Some(document) => Tags::new(tags::parse(document.as_bytes())?)?,
            None => Tags::default(),
        };

        let mut sent = fields.0.iter().filter_map(|(n, v)| {
            Algorithm::from_header(n).map(|algorithm| Checksum {
                algorithm,
                value: v.clone(),
            })
        });
        let checksum = sent.next();
        if sent.next().is_some() {
            return Err(S3Error::invalid_request("Only one checksum may be sent"));
        }
        let asked = fields
            .get("x-amz-checksum-algorithm")
            .map(|v| {
                Algorithm::from_name(v)
                    .ok_or_else(|| S3Error::invalid_argument("Unknown checksum algorithm"))
            })
            .transpose()?;
        let expect = Expect {
            checksum,
            ..Expect::default()
        };
        let mut payload = Payload::new(
            form.file(policy.min, policy.max),
            body::Mode::Plain(None),
            expect,
        );
        if let Some(a) = asked {
            payload.compute(a)?;
        }
        let (meta, digests, made) = self.store.put(
            bucket,
            &key,
            headers,
            tags,
            Default::default(),
            &Default::default(),
            &mut payload,
        )?;

        let etag = meta.etag();
        let location = format!(
            "http://{}/{bucket}/{}",
            request.header("host").unwrap_or_default(),
            uri_encode(key.as_bytes(), true)
        );
        let response = match redirection(&fields) {
            Some(url) => {
                Response::new(303).header("location", redirect_to(url, bucket, &key, &etag))
            }
            None => match fields.get("success_action_status") {
                Some("201") => {
                    let xml = Xml::new().bare("PostResponse", |x| {
                        x.text("Location", &location);
                        x.text("Bucket", bucket);
                        x.text("Key", &key);
                        x.text("ETag", &etag);
                    });
                    Response::xml(201, xml)
                }
                Some("200") => Response::new(200),
                _ => Response::new(204),
            }
            .header("location", location),
        };
        let response = response
            .header("etag", etag)
            .version((!made.null).then(|| made.id()));
        let response = self.expiration(response, bucket, &key);
        Ok(match digests.checksum {
            Some(c) => response.checksum(&c),
            None => response,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(list: &[(&str, &str)]) -> Fields {
        Fields(
            list.iter()
                .map(|(a, b)| (a.to_string(), b.to_string()))
                .collect(),
        )
    }

    const EXAMPLE: &str = r#"{"expiration": "2015-12-30T12:00:00.000Z", "conditions": [
        {"bucket": "b"}, ["StArTs-With", "$KeY", "user/"], ["eq", "$acl", "private"],
        ["starts-with", "$Content-Type", "image/"], ["content-length-range", 2, 10],
        ["starts-with", "$x-amz-meta-tag", ""]]}"#;

    fn good() -> Vec<(&'static str, &'static str)> {
        vec![
            ("key", "user/a"),
            ("acl", "private"),
            ("content-type", "image/png,image/gif"),
            ("x-amz-meta-tag", ""),
            ("policy", "..."),
            ("x-amz-signature", "..."),
            ("x-ignore-this", "anything"),
        ]
    }

    #[test]
    fn conditions() {
        let policy = Policy::parse(EXAMPLE).unwrap();
        assert_eq!((policy.min, policy.max), (2, 10));
        let before = policy.expires - 1;
        let run = |bucket, list: &[(&str, &str)], now| {
            policy
                .permits(bucket, &fields(list), now)
                .map_err(|e| e.code)
        };
        assert_eq!(run("b", &good(), before), Ok(()));
        assert_eq!(run("c", &good(), before), Err("AccessDenied"));
        assert_eq!(run("b", &good(), before + 1), Err("AccessDenied"));
        for (name, value) in [
            ("key", "other/a"),
            ("acl", "Private"),
            ("content-type", "image/png,text/html"),
            ("bucket", "c"),
        ] {
            let mut list = good();
            list.retain(|(n, _)| *n != name);
            list.push((name, value));
            assert_eq!(run("b", &list, before), Err("AccessDenied"), "{name}");
        }
        // A field the policy asks for is missing.
        let mut list = good();
        list.retain(|(n, _)| *n != "x-amz-meta-tag");
        assert_eq!(run("b", &list, before), Err("AccessDenied"));
        // A field the policy does not speak of.
        let mut list = good();
        list.push(("x-amz-meta-other", "1"));
        assert_eq!(run("b", &list, before), Err("AccessDenied"));
        // A policy that names no bucket.
        let open =
            Policy::parse(r#"{"expiration": "2015-12-30T12:00:00Z", "conditions": []}"#).unwrap();
        assert!(open.permits("b", &fields(&[]), 0).is_err());
    }

    #[test]
    fn malformed_policies() {
        let with = |conditions: &str| {
            format!(r#"{{"expiration": "2015-12-30T12:00:00Z", "conditions": [{conditions}]}}"#)
        };
        assert!(Policy::parse(&with("")).is_ok());
        for bad in [
            r#"{"a": "1", "b": "2"}"#,
            r#"{"key": 1}"#,
            r#"["eq", "key", "a"]"#,
            r#"["ends-with", "$key", "a"]"#,
            r#"["starts-with", "$bucket", ""]"#,
            r#"["starts-with", "$success_action_status", "2"]"#,
            r#"["content-length-range", -1, 2]"#,
            r#"["content-length-range", 3, 2]"#,
            r#"["content-length-range", 0]"#,
            r#""bucket""#,
        ] {
            assert!(Policy::parse(&with(bad)).is_err(), "{bad}");
        }
        for bad in [
            r#"{"conditions": []}"#,
            r#"{"expiration": "2015-12-30T12:00:00Z"}"#,
            r#"{"Expiration": "2015-12-30T12:00:00Z", "conditions": []}"#,
            r#"{"expiration": "tomorrow", "conditions": []}"#,
        ] {
            assert!(Policy::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn redirections() {
        assert_eq!(
            redirect_to("http://h/p?x=1#f", "b", "a b/c", "\"e\""),
            "http://h/p?x=1&bucket=b&key=a%20b%2Fc&etag=%22e%22#f"
        );
        let to = |url| redirection(&fields(&[("redirect", url)])).is_some();
        assert!(to("https://example.com/"));
        assert!(!to("javascript:alert(1)"));
        assert!(!to("http://a\r\nSet-Cookie: x"));
    }
}
