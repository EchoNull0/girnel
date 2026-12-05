//! Reading objects, whole or in ranges, and copying them.

use super::*;
use crate::store::{Meta, Tags, etag_listed};
use crate::util::parse_http_date;

/// The largest answer read into memory before it is sent.
const CHECKED_FIRST: u64 = 1024 * 1024;

#[derive(Debug, PartialEq)]
enum Condition {
    Holds,
    /// The client already has this version.
    NotModified,
    Failed,
}

/// The four conditional headers, in the order of precedence of RFC 9110.
/// Dates that cannot be read are ignored, as it requires.
fn evaluate<'a>(header: impl Fn(&str) -> Option<&'a str>, etag: &str, modified: u64) -> Condition {
    let names = |list: &str| etag_listed(list, etag);
    let modified = (modified / 1000) as i64;
    let date = |name| header(name).and_then(parse_http_date);
    let changed = match header("if-match") {
        Some(list) => !names(list),
        None => date("if-unmodified-since").is_some_and(|d| modified > d),
    };
    if changed {
        return Condition::Failed;
    }
    let known = match header("if-none-match") {
        Some(list) => names(list),
        None => date("if-modified-since").is_some_and(|d| modified <= d),
    };
    if known {
        Condition::NotModified
    } else {
        Condition::Holds
    }
}

fn precondition_failed() -> S3Error {
    S3Error::new(
        412,
        "PreconditionFailed",
        "At least one of the preconditions did not hold",
    )
}

/// What a `Range` header selects from `size` bytes, as start and length.
/// `Ok(None)`: the header is not one we understand, and the whole is sent, as
/// HTTP allows and S3 does.
fn parse_range(header: &str, size: u64) -> Result<Option<(u64, u64)>> {
    let Some((first, last)) = header
        .strip_prefix("bytes=")
        .and_then(|r| r.split_once('-'))
    else {
        return Ok(None);
    };
    let number = |s: &str| {
        (!s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()))
            .then(|| s.parse().unwrap_or(u64::MAX))
    };
    let unsatisfiable = || {
        Err(S3Error::new(
            416,
            "InvalidRange",
            "The requested range is not satisfiable",
        ))
    };
    match (number(first), number(last)) {
        (Some(a), Some(b)) if a <= b => {
            if a >= size {
                return unsatisfiable();
            }
            Ok(Some((a, b.min(size - 1) - a + 1)))
        }
        (Some(a), None) if last.is_empty() => {
            if a >= size {
                return unsatisfiable();
            }
            Ok(Some((a, size - a)))
        }
        // The last `n` bytes.
        (None, Some(n)) if first.is_empty() => {
            if n == 0 || size == 0 {
                return unsatisfiable();
            }
            let n = n.min(size);
            Ok(Some((size - n, n)))
        }
        _ => Ok(None),
    }
}

/// Query parameters that replace headers of an answer, mostly for presigned
/// URLs.
const OVERRIDES: [&str; 6] = [
    "response-cache-control",
    "response-content-disposition",
    "response-content-encoding",
    "response-content-language",
    "response-content-type",
    "response-expires",
];

fn override_headers(headers: &mut Vec<(String, String)>, query: &Query) -> Result<()> {
    for parameter in OVERRIDES {
        let Some(value) = query.get(parameter)? else {
            continue;
        };
        if value.bytes().any(|c| c.is_ascii_control() && c != b'\t') {
            return Err(S3Error::invalid_argument(format!(
                "{parameter} cannot be a header value"
            )));
        }
        let name = &parameter["response-".len()..];
        headers.retain(|(n, _)| n != name);
        headers.push((name.to_string(), value.to_string()));
    }
    Ok(())
}

/// `x-amz-copy-source`: bucket, key and perhaps a version.
fn copy_source(value: &str) -> Result<(String, String, Option<String>)> {
    let bad = || S3Error::invalid_argument("Invalid x-amz-copy-source");
    let (path, version) = match value.split_once('?') {
        None => (value, None),
        Some((path, query)) => {
            let id = query.strip_prefix("versionId=").filter(|v| !v.is_empty());
            (path, Some(id.ok_or_else(bad)?.to_string()))
        }
    };
    let path = percent_decode(path)
        .and_then(|p| String::from_utf8(p).ok())
        .ok_or_else(bad)?;
    let path = path.strip_prefix('/').unwrap_or(&path);
    match path.split_once('/') {
        Some((b, k)) if !b.is_empty() && !k.is_empty() => {
            Ok((b.to_string(), k.to_string(), version))
        }
        _ => Err(bad()),
    }
}

impl Service {
    /// GET and HEAD of an object.
    pub(super) fn read(
        &self,
        request: &Request,
        bucket: &str,
        key: &str,
        query: &Query,
    ) -> Result<Response> {
        let mut allowed = vec!["versionId", "partNumber"];
        allowed.extend(OVERRIDES);
        query.only(&allowed)?;
        let named = query.get("versionId")?;
        let (meta, file, version) = self.store.get(bucket, key, named)?;
        let lock = match self.store.lock_config(bucket)? {
            None => None,
            Some(_) => Some(self.store.object_lock(bucket, key, version.as_deref())?.0),
        };
        match evaluate(|n| request.header(n), &meta.etag(), meta.modified) {
            Condition::Holds => {}
            Condition::NotModified => {
                return Ok(Response::new(304)
                    .header("etag", meta.etag())
                    .header("last-modified", http_date(meta.modified)));
            }
            Condition::Failed => return Err(precondition_failed()),
        }
        let mut parts_count = None;
        let range = if query.has("partNumber") {
            if request.header("range").is_some() {
                return Err(S3Error::invalid_request(
                    "Range and partNumber cannot be combined",
                ));
            }
            let number = multipart::part_number(query)? as usize;
            // A plain object is its own single part.
            let sizes: &[u64] = if meta.parts.is_empty() {
                std::slice::from_ref(&meta.size)
            } else {
                parts_count = Some(meta.parts.len());
                &meta.parts
            };
            if number > sizes.len() {
                return Err(S3Error::new(
                    400,
                    "InvalidPart",
                    "The object has no part with this number",
                ));
            }
            let start = sizes[..number - 1].iter().sum();
            // An empty range cannot be written in Content-Range.
            (sizes[number - 1] > 0).then_some((start, sizes[number - 1]))
        } else {
            match request.header("range") {
                Some(h) => parse_range(h, meta.size)?,
                None => None,
            }
        };
        let (start, length) = range.unwrap_or((0, meta.size));
        let mut r = Response::new(if range.is_some() { 206 } else { 200 })
            .header("etag", meta.etag())
            .header("last-modified", http_date(meta.modified))
            .header("accept-ranges", "bytes")
            .header("content-length", length.to_string())
            .version(version);
        if let Some(lock) = lock {
            r = super::lock::describe_lock(r, lock);
        }
        // Said of the current object; a named version may be another one.
        if named.is_none() {
            r = self.expiration(r, bucket, key);
        }
        if range.is_some() {
            r = r.header(
                "content-range",
                format!("bytes {start}-{}/{}", start + length - 1, meta.size),
            );
        }
        match Tags::of(&meta).map(|t| t.len()) {
            Some(0) => {}
            Some(n) => r = r.header("x-amz-tagging-count", n.to_string()),
            None => return Err(S3Error::internal("unreadable tags")),
        }
        if let Some(n) = parts_count {
            r = r.header("x-amz-mp-parts-count", n.to_string());
        }
        r.headers.extend(
            meta.headers
                .iter()
                .filter(|(n, _)| !n.starts_with(PRIVATE))
                .cloned(),
        );
        override_headers(&mut r.headers, query)?;
        // Only with the whole object: a client checks it against what it gets.
        if request
            .header("x-amz-checksum-mode")
            .is_some_and(|m| m.eq_ignore_ascii_case("ENABLED"))
            && range.is_none()
            && !query.has("partNumber")
            && let Some(c) = meta.checksum()
        {
            r = r.checksum(&c);
        }
        if request.method == "GET" {
            let mut data = Data::new(file, &meta, start, length)?;
            // A small answer is read and checked before any of it is promised,
            // so that damage becomes an error response.
            r.content = if length <= CHECKED_FIRST {
                Content::Bytes(data.chunk(CHECKED_FIRST as usize)?)
            } else {
                Content::Stored(data)
            };
        }
        Ok(r)
    }

    /// CopyObject, or UploadPartCopy when `part` names an upload and number.
    pub(super) fn copy(
        &self,
        request: &Request,
        bucket: &str,
        key: &str,
        part: Option<(&str, u32)>,
    ) -> Result<Response> {
        let (from_bucket, from_key, from_version) =
            copy_source(request.header("x-amz-copy-source").unwrap_or_default())?;
        let from = (
            from_bucket.as_str(),
            from_key.as_str(),
            from_version.as_deref(),
        );
        // A marker named as the source is the client's mistake, not a method.
        let refused = |e: S3Error| match e.status {
            405 => S3Error::invalid_request("The copy source is a delete marker"),
            _ => e,
        };
        let range = request.header("x-amz-copy-source-range");
        let directive = request.header("x-amz-metadata-directive");
        // For a copy, every condition that does not hold is a failure.
        let check = |source: &Meta| {
            let header = |n: &str| request.header(&format!("x-amz-copy-source-{n}"));
            match evaluate(header, &source.etag(), source.modified) {
                Condition::Holds => Ok(()),
                _ => Err(precondition_failed()),
            }
        };
        if part.is_some() && request.header("x-amz-tagging-directive").is_some() {
            return Err(S3Error::invalid_argument("A part cannot be tagged"));
        }
        let (root, etag, modified, checksum, version, source_version) = match part {
            Some((id, number)) => {
                // A part has no lock of its own.
                if !super::lock::asked(request)?.is_empty() {
                    return Err(S3Error::invalid_argument("A part cannot be locked"));
                }
                let range = range
                    .map(|h| {
                        // Unlike Range, this must be exactly `bytes=a-b`.
                        let (a, b) = h.strip_prefix("bytes=")?.split_once('-')?;
                        let (a, b) = (a.parse::<u64>().ok()?, b.parse::<u64>().ok()?);
                        Some((a, b.checked_sub(a)?.checked_add(1)?))
                    })
                    .map(|r| r.ok_or_else(|| S3Error::invalid_argument("Invalid copy range")))
                    .transpose()?;
                let (info, source_version) = self
                    .store
                    .copy_part(from, range, (bucket, key), id, number, check)
                    .map_err(refused)?;
                (
                    "CopyPartResult",
                    crate::store::etag(&info.md5, 0),
                    info.modified,
                    info.checksum,
                    None,
                    source_version,
                )
            }
            None => {
                if range.is_some() {
                    return Err(S3Error::invalid_argument("A copy range is only for parts"));
                }
                let tags = super::tags::of_copy(request)?;
                let headers = match directive {
                    None | Some("COPY") => {
                        // Naming a version makes it a restore.
                        if from == (bucket, key, None) && tags.is_none() {
                            return Err(S3Error::invalid_request(
                                "Copying an object onto itself needs the REPLACE directive",
                            ));
                        }
                        None
                    }
                    Some("REPLACE") => Some(stored_headers(request)?),
                    Some(_) => {
                        return Err(S3Error::invalid_argument("Unknown metadata directive"));
                    }
                };
                let (meta, made, source_version) = self
                    .store
                    .copy(
                        from,
                        (bucket, key),
                        headers,
                        tags,
                        request.checksum_algorithm()?,
                        super::lock::asked(request)?,
                        &request.precondition(),
                        check,
                    )
                    .map_err(refused)?;
                (
                    "CopyObjectResult",
                    meta.etag(),
                    meta.modified,
                    meta.checksum(),
                    (!made.null).then(|| made.id()),
                    source_version,
                )
            }
        };
        let xml = Xml::new().root(root, |x| {
            x.text("LastModified", &iso8601(modified));
            x.text("ETag", &etag);
            if let Some(c) = &checksum {
                x.text(c.algorithm.element(), &c.value);
                if root == "CopyObjectResult" {
                    x.text("ChecksumType", c.kind());
                }
            }
        });
        let r = Response::xml(200, xml).version(version);
        Ok(match source_version {
            Some(v) => r.header("x-amz-copy-source-version-id", v),
            None => r,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        let ok = |h, size| parse_range(h, size).unwrap();
        assert_eq!(ok("bytes=0-0", 10), Some((0, 1)));
        assert_eq!(ok("bytes=2-", 10), Some((2, 8)));
        assert_eq!(ok("bytes=2-100", 10), Some((2, 8)));
        assert_eq!(ok("bytes=-3", 10), Some((7, 3)));
        assert_eq!(ok("bytes=-30", 10), Some((0, 10)));
        assert_eq!(ok("bytes=0-99999999999999999999999", 10), Some((0, 10)));
        for ignored in [
            "bytes=5-2",
            "bytes=0-1,3-4",
            "bytes=a-",
            "items=0-1",
            "bytes=-",
        ] {
            assert_eq!(ok(ignored, 10), None, "{ignored}");
        }
        for (h, size) in [
            ("bytes=10-", 10),
            ("bytes=0-", 0),
            ("bytes=-0", 10),
            ("bytes=-1", 0),
        ] {
            assert_eq!(parse_range(h, size).unwrap_err().status, 416, "{h}");
        }
    }

    #[test]
    fn conditions() {
        let at = 1_369_353_600_500;
        let (before, same) = (
            "Thu, 23 May 2013 00:00:00 GMT",
            "Fri, 24 May 2013 00:00:00 GMT",
        );
        let run = |headers: &[(&str, &'static str)]| {
            let get = |name: &str| headers.iter().find(|h| h.0 == name).map(|h| h.1);
            evaluate(get, "\"abc\"", at)
        };
        use Condition::*;
        assert_eq!(run(&[]), Holds);
        assert_eq!(run(&[("if-match", "\"x\", \"abc\"")]), Holds);
        assert_eq!(run(&[("if-match", "\"x\"")]), Failed);
        assert_eq!(run(&[("if-none-match", "abc")]), NotModified);
        assert_eq!(run(&[("if-none-match", "*")]), NotModified);
        assert_eq!(run(&[("if-modified-since", same)]), NotModified);
        assert_eq!(run(&[("if-modified-since", before)]), Holds);
        assert_eq!(run(&[("if-unmodified-since", before)]), Failed);
        assert_eq!(run(&[("if-unmodified-since", same)]), Holds);
        // An ETag condition takes the place of the date condition.
        assert_eq!(
            run(&[("if-match", "abc"), ("if-unmodified-since", before)]),
            Holds
        );
        assert_eq!(
            run(&[("if-none-match", "x"), ("if-modified-since", same)]),
            Holds
        );
    }

    #[test]
    fn copy_sources() {
        let pair = |a: &str, b: &str| (a.to_string(), b.to_string(), None);
        assert_eq!(copy_source("/b/k%3Fx/y").unwrap(), pair("b", "k?x/y"));
        assert_eq!(
            copy_source("b/k?versionId=null").unwrap().2.as_deref(),
            Some("null")
        );
        for bad in ["b", "/b/", "//k", "b/%zz", "b/k?versionId=", "b/k?x"] {
            assert!(copy_source(bad).is_err(), "{bad}");
        }
    }
}
