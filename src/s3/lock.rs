//! Object lock: the bucket configuration, retention and legal hold.

use super::*;
use crate::store::{LockConfig, ObjectLock, Period, Retention, RetentionMode};
use crate::util::parse_iso8601;

const MODE: &str = "x-amz-object-lock-mode";
const UNTIL: &str = "x-amz-object-lock-retain-until-date";
const HOLD: &str = "x-amz-object-lock-legal-hold";
pub(super) const HEADERS: [&str; 3] = [MODE, UNTIL, HOLD];

/// The elements under the root `name` of a document, as names and nodes.
fn fields<T>(
    body: &[u8],
    name: &str,
    read: impl FnOnce(Vec<(&str, roxmltree::Node)>) -> Option<T>,
) -> Result<T> {
    let text = std::str::from_utf8(body).map_err(|_| S3Error::malformed_xml())?;
    let document = roxmltree::Document::parse(text).map_err(|_| S3Error::malformed_xml())?;
    let root = document.root_element();
    if root.tag_name().name() != name {
        return Err(S3Error::malformed_xml());
    }
    read(children(root)).ok_or_else(S3Error::malformed_xml)
}

/// The child elements; a name that appears twice makes the list useless.
fn children<'a, 'input>(
    node: roxmltree::Node<'a, 'input>,
) -> Vec<(&'input str, roxmltree::Node<'a, 'input>)> {
    node.children()
        .filter(|n| n.is_element())
        .map(|n| (n.tag_name().name(), n))
        .collect()
}

fn distinct(fields: &[(&str, roxmltree::Node)]) -> bool {
    fields
        .iter()
        .enumerate()
        .all(|(i, f)| fields[..i].iter().all(|g| g.0 != f.0))
}

fn value<'a>(node: roxmltree::Node<'a, '_>) -> &'a str {
    node.text().unwrap_or("").trim()
}

fn bad_period() -> S3Error {
    S3Error::new(
        400,
        "InvalidRetentionPeriod",
        "The retention period must be a positive number within bounds",
    )
}

/// `<ObjectLockConfiguration>`.
fn parse_config(body: &[u8]) -> Result<LockConfig> {
    // The period is judged apart from the form of the document.
    let mut period_fits = true;
    let config = fields(body, "ObjectLockConfiguration", |top| {
        let mut enabled = false;
        let mut default = None;
        if !distinct(&top) {
            return None;
        }
        for (name, node) in top {
            match name {
                "ObjectLockEnabled" if value(node) == "Enabled" => enabled = true,
                "Rule" => {
                    let rule = children(node);
                    let [("DefaultRetention", retention)] = rule[..] else {
                        return None;
                    };
                    let retention = children(retention);
                    if !distinct(&retention) {
                        return None;
                    }
                    let (mut mode, mut period) = (None, None);
                    for (name, node) in retention {
                        match name {
                            "Mode" => mode = Some(RetentionMode::from_name(value(node))?),
                            "Days" | "Years" => {
                                let n: i64 = value(node).parse().ok()?;
                                let n = u32::try_from(n).unwrap_or(0);
                                period_fits = n > 0;
                                let one = if name == "Days" {
                                    Period::Days(n)
                                } else {
                                    Period::Years(n)
                                };
                                // Days and years exclude each other.
                                if period.replace(one).is_some() {
                                    return None;
                                }
                            }
                            _ => return None,
                        }
                    }
                    default = Some((mode?, period?));
                }
                _ => return None,
            }
        }
        enabled.then_some(LockConfig { default })
    })?;
    if period_fits {
        Ok(config)
    } else {
        Err(bad_period())
    }
}

fn future(date: &str) -> Result<u64> {
    let until = parse_iso8601(date)
        .ok_or_else(|| S3Error::invalid_argument("Invalid retain-until date"))?;
    if until <= now_ms() {
        return Err(S3Error::invalid_argument(
            "The retain-until date must be in the future",
        ));
    }
    Ok(until)
}

/// `<Retention>`; empty to lift the retention.
fn parse_retention(body: &[u8]) -> Result<Option<Retention>> {
    let (mode, date) = fields(body, "Retention", |top| {
        let (mut mode, mut date) = (None, None);
        if !distinct(&top) {
            return None;
        }
        for (name, node) in top {
            match name {
                "Mode" => mode = Some(RetentionMode::from_name(value(node))?),
                "RetainUntilDate" => date = Some(value(node).to_string()),
                _ => return None,
            }
        }
        match (mode, date) {
            (None, None) => Some((None, None)),
            (Some(m), Some(d)) => Some((Some(m), Some(d))),
            _ => None,
        }
    })?;
    match (mode, date) {
        (Some(mode), Some(date)) => Ok(Some(Retention {
            mode,
            until: future(&date)?,
        })),
        _ => Ok(None),
    }
}

/// `<LegalHold>`.
fn parse_hold(body: &[u8]) -> Result<bool> {
    fields(body, "LegalHold", |top| match top[..] {
        [("Status", node)] => match value(node) {
            "ON" => Some(true),
            "OFF" => Some(false),
            _ => None,
        },
        _ => None,
    })
}

/// The lock a new object is asked to have by the headers of its request.
pub(super) fn asked(request: &Request) -> Result<ObjectLock> {
    let retention = match (request.header(MODE), request.header(UNTIL)) {
        (None, None) => None,
        (Some(mode), Some(date)) => Some(Retention {
            mode: RetentionMode::from_name(mode)
                .ok_or_else(|| S3Error::invalid_argument("Unknown object lock mode"))?,
            until: future(date)?,
        }),
        _ => {
            return Err(S3Error::invalid_argument(
                "An object lock mode and retain-until date come together",
            ));
        }
    };
    let hold = match request.header(HOLD) {
        None => None,
        Some("ON") => Some(true),
        Some("OFF") => Some(false),
        Some(_) => return Err(S3Error::invalid_argument("A legal hold is ON or OFF")),
    };
    Ok(ObjectLock { retention, hold })
}

pub(super) fn bypasses(request: &Request) -> bool {
    request
        .header("x-amz-bypass-governance-retention")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

/// What a read of an object tells about its lock.
pub(super) fn describe_lock(mut r: Response, lock: ObjectLock) -> Response {
    if let Some(retention) = lock.retention {
        r = r
            .header(MODE, retention.mode.name())
            .header(UNTIL, iso8601(retention.until));
    }
    match lock.hold {
        Some(on) => r.header(HOLD, if on { "ON" } else { "OFF" }),
        None => r,
    }
}

fn no_lock_set() -> S3Error {
    S3Error::new(
        404,
        "NoSuchObjectLockConfiguration",
        "The object has no such lock",
    )
}

impl Service {
    pub(super) fn get_lock_config(&self, bucket: &str) -> Result<Response> {
        let config = self.store.lock_config(bucket)?.ok_or_else(|| {
            S3Error::new(
                404,
                "ObjectLockConfigurationNotFoundError",
                "Object Lock configuration does not exist for this bucket",
            )
        })?;
        let xml = Xml::new().root("ObjectLockConfiguration", |x| {
            x.text("ObjectLockEnabled", "Enabled");
            if let Some((mode, period)) = config.default {
                x.element("Rule", |x| {
                    x.element("DefaultRetention", |x| {
                        x.text("Mode", mode.name());
                        match period {
                            Period::Days(n) => x.text("Days", &n.to_string()),
                            Period::Years(n) => x.text("Years", &n.to_string()),
                        }
                    });
                });
            }
        });
        Ok(Response::xml(200, xml))
    }

    pub(super) fn put_lock_config(&self, bucket: &str, body: &[u8]) -> Result<Response> {
        self.store.set_lock_config(bucket, parse_config(body)?)?;
        Ok(Response::new(200))
    }

    /// GET and PUT of `?retention` and `?legal-hold`.
    pub(super) fn object_lock<R: BufRead>(
        &self,
        request: &Request,
        bucket: &str,
        key: &str,
        query: &Query,
        payload: impl FnOnce() -> Result<Payload<R>>,
    ) -> Result<Response> {
        let retention = query.has("retention");
        query.only(&[
            if retention { "retention" } else { "legal-hold" },
            "versionId",
        ])?;
        let id = query.get("versionId")?;
        match request.method.as_str() {
            "GET" => {
                let (lock, id) = self.store.object_lock(bucket, key, id)?;
                let xml = if retention {
                    let set = lock.retention.ok_or_else(no_lock_set)?;
                    Xml::new().root("Retention", |x| {
                        x.text("Mode", set.mode.name());
                        x.text("RetainUntilDate", &iso8601(set.until));
                    })
                } else {
                    let on = lock.hold.ok_or_else(no_lock_set)?;
                    Xml::new().root("LegalHold", |x| {
                        x.text("Status", if on { "ON" } else { "OFF" });
                    })
                };
                Ok(Response::xml(200, xml).version(Some(id)))
            }
            "PUT" => {
                let body = read_small(payload()?)?;
                // Asked first, so that a bucket without lock says so whatever
                // the document.
                self.store.object_lock(bucket, key, id)?;
                let id = if retention {
                    let new = parse_retention(&body)?;
                    self.store
                        .set_retention(bucket, key, id, new, bypasses(request))?
                } else {
                    self.store
                        .set_legal_hold(bucket, key, id, parse_hold(&body)?)?
                };
                Ok(Response::new(200).version(Some(id)))
            }
            _ => Err(method_not_allowed()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_documents() {
        let config = |inner: &str| {
            parse_config(
                format!("<ObjectLockConfiguration>{inner}</ObjectLockConfiguration>").as_bytes(),
            )
            .map_err(|e| e.code)
        };
        let enabled = "<ObjectLockEnabled>Enabled</ObjectLockEnabled>";
        let rule = |inner: &str| {
            config(&format!(
                "{enabled}<Rule><DefaultRetention><Mode>GOVERNANCE</Mode>{inner}</DefaultRetention></Rule>"
            ))
        };
        assert_eq!(config(enabled), Ok(LockConfig::default()));
        assert_eq!(
            rule("<Years>2</Years>").unwrap().default,
            Some((RetentionMode::Governance, Period::Years(2)))
        );
        assert_eq!(rule("<Days>0</Days>"), Err("InvalidRetentionPeriod"));
        assert_eq!(rule("<Years>-1</Years>"), Err("InvalidRetentionPeriod"));
        for bad in ["", "<Days>1</Days><Years>1</Years>", "<Days>x</Days>"] {
            assert_eq!(rule(bad), Err("MalformedXML"), "{bad}");
        }
        assert_eq!(config(""), Err("MalformedXML"));

        assert_eq!(parse_retention(b"<Retention/>").unwrap(), None);
        let half = b"<Retention><Mode>COMPLIANCE</Mode></Retention>";
        assert_eq!(parse_retention(half).unwrap_err().code, "MalformedXML");
        let past = b"<Retention><Mode>COMPLIANCE</Mode>\
            <RetainUntilDate>2001-01-01T00:00:00Z</RetainUntilDate></Retention>";
        assert_eq!(parse_retention(past).unwrap_err().code, "InvalidArgument");
        assert!(parse_hold(b"<LegalHold><Status>ON</Status></LegalHold>").unwrap());
        assert!(parse_hold(b"<LegalHold/>").is_err());
    }
}
