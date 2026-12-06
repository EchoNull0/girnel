//! The CORS rules of a bucket: which web pages a browser may let reach it.
//!
//! The rules are one record, `cors`, in the bucket directory.

use super::lock::{read_record, record};
use super::*;

const RULES: &str = "cors";

#[derive(Clone, Debug, Default, PartialEq)]
pub struct CorsRule {
    pub id: Option<String>,
    pub origins: Vec<String>,
    pub methods: Vec<String>,
    pub headers: Vec<String>,
    pub expose: Vec<String>,
    pub max_age: Option<u32>,
}

/// Whether `text` fits `pattern`, in which one `*` stands for anything.
fn fits(pattern: &str, text: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == text,
        Some((head, tail)) => {
            text.len() >= head.len() + tail.len()
                && text.as_bytes().starts_with(head.as_bytes())
                && text.as_bytes().ends_with(tail.as_bytes())
        }
    }
}

impl CorsRule {
    /// The pattern by which this rule lets `origin` use `method` and send
    /// every one of `headers`, given in lower case.
    pub fn allows(&self, origin: &str, method: &str, headers: &[String]) -> Option<&str> {
        if !self.methods.iter().any(|m| m == method) {
            return None;
        }
        let header = |h: &String| {
            self.headers
                .iter()
                .any(|p| fits(&p.to_ascii_lowercase(), h))
        };
        if !headers.iter().all(header) {
            return None;
        }
        self.origins
            .iter()
            .find(|p| fits(p, origin))
            .map(String::as_str)
    }
}

fn encode(rules: &[CorsRule]) -> String {
    let list = |l: &[String]| {
        // The mark keeps an empty string apart from an empty list.
        l.iter()
            .map(|s| format!("={}", hex(s.as_bytes())))
            .collect::<Vec<_>>()
            .join(",")
    };
    rules
        .iter()
        .map(|r| {
            [
                list(r.id.as_slice()),
                list(&r.origins),
                list(&r.methods),
                list(&r.headers),
                list(&r.expose),
                r.max_age.map_or(String::new(), |n| n.to_string()),
            ]
            .join(" ")
        })
        .collect::<Vec<_>>()
        .join(";")
}

fn decode(text: &str) -> Option<Vec<CorsRule>> {
    let list = |s: &str| -> Option<Vec<String>> {
        s.split(',')
            .filter(|s| !s.is_empty())
            .map(|s| unescape(s.strip_prefix('=')?))
            .collect()
    };
    text.split(';')
        .map(|rule| {
            let fields: Vec<&str> = rule.split(' ').collect();
            let [id, origins, methods, headers, expose, max_age] = fields[..] else {
                return None;
            };
            Some(CorsRule {
                id: list(id)?.pop(),
                origins: list(origins)?,
                methods: list(methods)?,
                headers: list(headers)?,
                expose: list(expose)?,
                max_age: match max_age {
                    "" => None,
                    n => Some(n.parse().ok()?),
                },
            })
        })
        .collect()
}

/// The rules kept in the bucket directory `dir`; none if it has none.
pub(super) fn read(dir: &Path) -> io::Result<Vec<CorsRule>> {
    Ok(read_record(&dir.join(RULES), decode)?.unwrap_or_default())
}

impl Store {
    /// The CORS rules of a bucket; empty if it has none.
    pub fn cors(&self, bucket: &str) -> Result<Vec<CorsRule>> {
        let buckets = self.lock();
        let b = buckets.get(bucket).ok_or_else(S3Error::no_such_bucket)?;
        Ok(b.cors.clone())
    }

    /// Replaces the CORS rules of a bucket; with none, removes them.
    pub fn set_cors(&self, bucket: &str, rules: Vec<CorsRule>) -> Result<()> {
        let staged = self.temp();
        if !rules.is_empty() {
            write_synced(&staged.0, record(&encode(&rules)).as_bytes())?;
        }
        let dir = self.bucket_dir(bucket);
        let mut buckets = self.lock();
        let b = buckets
            .get_mut(bucket)
            .ok_or_else(S3Error::no_such_bucket)?;
        if rules.is_empty() {
            match fs::remove_file(dir.join(RULES)) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
                _ => {}
            }
        } else {
            fs::rename(&staged.0, dir.join(RULES))?;
        }
        // In force from here on, whether or not the flush succeeds.
        b.cors = rules;
        sync_dir(&dir)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::tests::scratch;

    #[test]
    fn patterns() {
        assert!(fits("*", ""));
        assert!(fits("a*a", "aa"));
        assert!(!fits("a*a", "a"));
        assert!(fits("http://*.test", "http://x.test"));
        assert!(!fits("http://*.test", "http://x.test.evil"));
        assert!(!fits("http://a", "HTTP://a"));
    }

    #[test]
    fn rules_are_kept() {
        let dir = scratch("cors");
        let s = Store::open(&dir).unwrap();
        s.create_bucket("bkt").unwrap();
        let rules = vec![
            CorsRule {
                id: Some(String::new()),
                origins: vec!["*".into()],
                methods: vec!["GET".into(), "PUT".into()],
                headers: vec!["x-amz-*".into(), "a ;,=\n".into()],
                expose: vec!["ETag".into()],
                max_age: Some(0),
            },
            CorsRule {
                origins: vec!["http://한글".into()],
                methods: vec!["HEAD".into()],
                ..CorsRule::default()
            },
        ];
        s.set_cors("bkt", rules.clone()).unwrap();
        drop(s);
        let s = Store::open(&dir).unwrap();
        assert_eq!(s.cors("bkt").unwrap(), rules);
        drop(s);
        let path = dir.join("buckets/bkt").join(RULES);
        let mut raw = fs::read(&path).unwrap();
        raw[0] ^= 1;
        fs::write(&path, raw).unwrap();
        assert_eq!(
            crate::store::scrub(&dir, false, 4).unwrap().damaged.len(),
            1
        );
        assert!(Store::open(&dir).is_err());
        fs::remove_file(&path).unwrap();
        let s = Store::open(&dir).unwrap();
        s.set_cors("bkt", rules).unwrap();
        s.set_cors("bkt", Vec::new()).unwrap();
        s.set_cors("bkt", Vec::new()).unwrap();
        assert!(!path.exists());
        s.delete_bucket("bkt").unwrap();
        fs::remove_dir_all(dir).unwrap();
    }
}
