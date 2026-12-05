//! The S3 operations, independent of the HTTP library.
//!
//! Anything a request asks for that is not implemented is answered with
//! `NotImplemented`; silently ignoring it could lose data or weaken a guarantee.

mod multipart;
mod transfer;

use crate::auth::{self, Credentials, Signed};
use crate::body::{self, Expect, Payload};
use crate::checksum::{Algorithm, Checksum};
use crate::error::{Result, S3Error};
use crate::store::{Data, Entry, MAX_OBJECT, PRIVATE, Precondition, Store, rolled_up};
use crate::util::{base64_decode, hex, http_date, iso8601, now_ms, percent_decode, uri_encode};
use crate::xml::Xml;
use std::io::{BufRead, Read};

/// Room for a completion listing the most parts, with their checksums.
const MAX_XML_BODY: u64 = 4 * 1024 * 1024;
const MAX_KEY: usize = 1024;
const MAX_USER_METADATA: usize = 2048;
const MAX_KEYS: usize = 1000;
const STORED_HEADERS: [&str; 6] = [
    "cache-control",
    "content-disposition",
    "content-encoding",
    "content-language",
    "content-type",
    "expires",
];

pub struct Service {
    pub store: Store,
    pub credentials: Credentials,
}

pub struct Request {
    pub method: String,
    /// As received: still percent-encoded.
    pub path: String,
    pub query: String,
    /// Names in lower case.
    pub headers: Vec<(String, String)>,
}

pub enum Content {
    Empty,
    Bytes(Vec<u8>),
    /// Stored data, read and checked as it is sent.
    Stored(Data),
}

pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub content: Content,
}

impl Response {
    fn new(status: u16) -> Response {
        Response {
            status,
            headers: Vec::new(),
            content: Content::Empty,
        }
    }
    fn header(mut self, name: &str, value: impl Into<String>) -> Response {
        self.headers.push((name.to_string(), value.into()));
        self
    }
    fn checksum(self, c: &Checksum) -> Response {
        self.header(c.algorithm.header(), c.value.clone())
            .header("x-amz-checksum-type", c.kind())
    }
    fn xml(status: u16, body: String) -> Response {
        let mut r = Response::new(status).header("content-type", "application/xml");
        r.content = Content::Bytes(body.into_bytes());
        r
    }
}

struct Query(Vec<(Vec<u8>, Vec<u8>)>);

impl Query {
    fn parse(raw: &str) -> Result<Query> {
        let decode = |s| percent_decode(s).ok_or_else(|| S3Error::invalid_argument("Bad query"));
        raw.split('&')
            .filter(|p| !p.is_empty())
            .map(|p| {
                let (k, v) = p.split_once('=').unwrap_or((p, ""));
                Ok((decode(k)?, decode(v)?))
            })
            .collect::<Result<_>>()
            .map(Query)
    }

    fn has(&self, name: &str) -> bool {
        self.0.iter().any(|(k, _)| k == name.as_bytes())
    }

    fn get(&self, name: &str) -> Result<Option<&str>> {
        self.0
            .iter()
            .find(|(k, _)| k == name.as_bytes())
            .map(|(_, v)| {
                std::str::from_utf8(v)
                    .map_err(|_| S3Error::invalid_argument("Query value is not UTF-8"))
            })
            .transpose()
    }

    /// Refuses parameters the operation does not understand.
    fn only(&self, allowed: &[&str]) -> Result<()> {
        // `x-id` is added by AWS SDKs and carries no meaning.
        match self
            .0
            .iter()
            .find(|(k, _)| k != b"x-id" && !allowed.iter().any(|a| k == a.as_bytes()))
        {
            None => Ok(()),
            Some((k, _)) => Err(S3Error::not_implemented(format!(
                "Query parameter {} is not implemented here",
                String::from_utf8_lossy(k)
            ))),
        }
    }
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// Refuses headers that ask for something this operation would not do.
    fn refuse_unsupported(&self, object: bool, query: &Query) -> Result<()> {
        let method = self.method.as_str();
        let upload = query.has("uploadId");
        let read = object && matches!(method, "GET" | "HEAD") && !upload;
        let write = object && method == "PUT";
        // Conditions on changes: of a whole object only.
        let creates = object && ((method == "PUT" && !upload) || (method == "POST" && upload));
        let deletes = object && method == "DELETE" && !upload;
        for (name, value) in &self.headers {
            let unsupported = match name.as_str() {
                "range" => !read,
                "x-amz-copy-source" | "x-amz-copy-source-range" => !write,
                "x-amz-metadata-directive" => !write && value != "COPY",
                "x-amz-tagging-directive" => value != "COPY",
                "if-match" => !(read || creates || deletes),
                "if-none-match" => !(read || creates),
                "if-modified-since" | "if-unmodified-since" => !read,
                "x-amz-copy-source-if-match"
                | "x-amz-copy-source-if-none-match"
                | "x-amz-copy-source-if-modified-since"
                | "x-amz-copy-source-if-unmodified-since" => !write,
                "x-amz-tagging"
                | "x-amz-website-redirect-location"
                | "x-amz-expected-bucket-owner"
                | "x-amz-write-offset-bytes" => true,
                "x-amz-acl" => value != "private",
                "x-amz-storage-class" => value != "STANDARD",
                "x-amz-bucket-object-lock-enabled" => !value.eq_ignore_ascii_case("false"),
                "x-amz-trailer" => Algorithm::from_header(value).is_none(),
                "x-amz-checksum-mode" | "x-amz-checksum-algorithm" | "x-amz-checksum-type" => false,
                n if Algorithm::from_header(n).is_some() => false,
                n => [
                    "x-amz-checksum-",
                    "x-amz-copy-source-",
                    "x-amz-server-side-encryption",
                    "x-amz-object-lock-",
                    "x-amz-grant-",
                    "x-amz-if-",
                ]
                .iter()
                .any(|p| n.starts_with(p)),
            };
            if unsupported {
                return Err(S3Error::not_implemented(format!(
                    "Header {name} is not implemented"
                )));
            }
        }
        Ok(())
    }

    /// The checksum sent in a header, of which there may be one.
    fn checksum(&self) -> Result<Option<Checksum>> {
        let mut found = self.headers.iter().filter_map(|(n, v)| {
            Algorithm::from_header(n).map(|algorithm| Checksum {
                algorithm,
                value: v.clone(),
            })
        });
        let first = found.next();
        if found.next().is_some() {
            return Err(S3Error::invalid_request("Only one checksum may be sent"));
        }
        Ok(first)
    }

    /// The algorithm named by `x-amz-checksum-algorithm`.
    fn checksum_algorithm(&self) -> Result<Option<Algorithm>> {
        self.header("x-amz-checksum-algorithm")
            .map(|v| {
                Algorithm::from_name(v)
                    .ok_or_else(|| S3Error::invalid_argument("Unknown checksum algorithm"))
            })
            .transpose()
    }

    fn precondition(&self) -> Precondition {
        let get = |n| self.header(n).map(str::to_string);
        Precondition {
            if_match: get("if-match"),
            if_none_match: get("if-none-match"),
        }
    }
}

impl Service {
    pub fn handle<R: BufRead>(&self, request: &Request, body: R) -> Response {
        let mut id = [0u8; 8];
        let _ = getrandom::fill(&mut id);
        let id = hex(&id);
        let mut response = self.route(request, body).unwrap_or_else(|e| {
            if request.method == "HEAD" {
                return Response::new(e.status);
            }
            let xml = Xml::new().bare("Error", |x| {
                x.text("Code", e.code);
                x.text("Message", &e.message);
                x.text("Resource", &request.path);
                x.text("RequestId", &id);
            });
            Response::xml(e.status, xml)
        });
        response = response.header("x-amz-request-id", id);
        response.header("server", "girnel")
    }

    fn route<R: BufRead>(&self, request: &Request, body: R) -> Result<Response> {
        let path = percent_decode(&request.path)
            .ok_or_else(|| S3Error::new(400, "InvalidURI", "Bad percent-encoding"))?;
        let mut query = Query::parse(&request.query)?;
        let signed = Signed {
            method: &request.method,
            path: &path,
            query: &query.0,
            headers: &request.headers,
        };
        let context = auth::verify(&signed, &self.credentials, (now_ms() / 1000) as i64)?;
        if query.has("X-Amz-Algorithm") {
            query
                .0
                .retain(|(k, _)| !auth::PRESIGNED.iter().any(|p| k == p.as_bytes()));
        }
        // On the completion of an upload a checksum describes the object, not
        // the request body.
        let completes = request.method == "POST" && query.has("uploadId");

        let payload = || -> Result<Payload<R>> {
            let mode = body::mode(&context.payload, &context)?;
            let chunked = matches!(mode, body::Mode::Chunked { .. });
            let length_header = if chunked {
                "x-amz-decoded-content-length"
            } else {
                "content-length"
            };
            let length = request
                .header(length_header)
                .map(|v| {
                    v.parse::<u64>()
                        .map_err(|_| S3Error::invalid_argument("Bad content length"))
                })
                .transpose()?;
            if chunked && length.is_none() {
                return Err(S3Error::new(
                    411,
                    "MissingContentLength",
                    "x-amz-decoded-content-length is required",
                ));
            }
            let md5 = request
                .header("content-md5")
                .map(|v| {
                    base64_decode(v)
                        .and_then(|d| <[u8; 16]>::try_from(d).ok())
                        .ok_or_else(|| {
                            S3Error::new(400, "InvalidDigest", "Content-MD5 is not valid")
                        })
                })
                .transpose()?;
            let expect = Expect {
                length,
                md5,
                checksum: if completes { None } else { request.checksum()? },
                trailer: request
                    .header("x-amz-trailer")
                    .and_then(Algorithm::from_header),
            };
            Ok(Payload::new(body, mode, expect))
        };

        let path = String::from_utf8(path)
            .map_err(|_| S3Error::new(400, "InvalidURI", "The path is not UTF-8"))?;
        let rest = path
            .strip_prefix('/')
            .ok_or_else(|| S3Error::new(400, "InvalidURI", "The path must start with /"))?;
        let (bucket, key) = rest.split_once('/').unwrap_or((rest, ""));
        let method = request.method.as_str();
        let object = !key.is_empty();
        request.refuse_unsupported(object, &query)?;
        if bucket.is_empty() {
            if !key.is_empty() || method != "GET" {
                return Err(method_not_allowed());
            }
            query.only(&[])?;
            return Ok(self.list_buckets());
        }
        if key.is_empty() {
            return self.bucket(method, bucket, &query, payload);
        }
        if key.len() > MAX_KEY {
            return Err(S3Error::new(400, "KeyTooLongError", "Your key is too long"));
        }
        self.object(request, bucket, key, &query, payload)
    }

    fn bucket<R: BufRead>(
        &self,
        method: &str,
        bucket: &str,
        query: &Query,
        payload: impl FnOnce() -> Result<Payload<R>>,
    ) -> Result<Response> {
        match method {
            "PUT" => {
                query.only(&[])?;
                // The only content is a region constraint, which has no effect.
                read_small(payload()?)?;
                match self.store.create_bucket(bucket) {
                    // As in the us-east-1 region: creating your own bucket
                    // again succeeds and changes nothing.
                    Err(e) if e.code == "BucketAlreadyOwnedByYou" => {}
                    other => other?,
                }
                Ok(Response::new(200).header("location", format!("/{bucket}")))
            }
            "DELETE" => {
                query.only(&[])?;
                self.store.delete_bucket(bucket)?;
                Ok(Response::new(204))
            }
            "HEAD" => {
                query.only(&[])?;
                self.require(bucket)?;
                Ok(Response::new(200))
            }
            "GET" if query.has("location") => {
                query.only(&["location"])?;
                self.require(bucket)?;
                Ok(Response::xml(
                    200,
                    Xml::new().root("LocationConstraint", |_| {}),
                ))
            }
            "GET" if query.has("versioning") => {
                query.only(&["versioning"])?;
                self.require(bucket)?;
                // Empty: versioning has never been enabled.
                Ok(Response::xml(
                    200,
                    Xml::new().root("VersioningConfiguration", |_| {}),
                ))
            }
            "GET" if query.has("versions") => self.list_versions(bucket, query),
            "GET" if query.has("uploads") => self.list_uploads(bucket, query),
            "GET" => self.list_objects(bucket, query),
            "POST" if query.has("delete") => {
                query.only(&["delete"])?;
                self.require(bucket)?;
                self.delete_objects(bucket, &read_small(payload()?)?)
            }
            "POST" => Err(S3Error::not_implemented("This POST is not implemented")),
            _ => Err(method_not_allowed()),
        }
    }

    fn object<R: BufRead>(
        &self,
        request: &Request,
        bucket: &str,
        key: &str,
        query: &Query,
        payload: impl FnOnce() -> Result<Payload<R>>,
    ) -> Result<Response> {
        let upload = query.get("uploadId")?;
        match request.method.as_str() {
            "PUT" => {
                let part = match upload {
                    Some(id) => {
                        query.only(&["uploadId", "partNumber"])?;
                        Some((id, multipart::part_number(query)?))
                    }
                    None => {
                        query.only(&[])?;
                        None
                    }
                };
                if request.header("x-amz-copy-source").is_some() {
                    // A copy has no body of its own.
                    read_small(payload()?)?;
                    return self.copy(request, bucket, key, part);
                }
                if request.header("x-amz-copy-source-range").is_some() {
                    return Err(S3Error::invalid_argument(
                        "A copy range needs a copy source",
                    ));
                }
                let headers = stored_headers(request)?;
                let mut payload = payload()?;
                match request
                    .header("content-length")
                    .and_then(|v| v.parse::<u64>().ok())
                {
                    None => {
                        return Err(S3Error::new(
                            411,
                            "MissingContentLength",
                            "Content-Length is required",
                        ));
                    }
                    Some(n) if n > MAX_OBJECT + MAX_OBJECT / 16 => {
                        return Err(S3Error::new(400, "EntityTooLarge", "Object too large"));
                    }
                    Some(_) => {}
                }
                if let Some(a) = request.checksum_algorithm()? {
                    payload.compute(a)?;
                }
                // The client hears of a checksum only if it or its upload
                // asked for one.
                let mut asked = payload.algorithm().is_some();
                let (etag, digests) = match part {
                    Some((id, number)) => {
                        asked |= self.store.upload_checksum(bucket, key, id)?.is_some();
                        let (info, digests) =
                            self.store.put_part(bucket, key, id, number, &mut payload)?;
                        (crate::store::etag(&info.md5, 0), digests)
                    }
                    None => {
                        let (meta, digests) = self.store.put(
                            bucket,
                            key,
                            headers,
                            &request.precondition(),
                            &mut payload,
                        )?;
                        (meta.etag(), digests)
                    }
                };
                let r = Response::new(200).header("etag", etag);
                Ok(match digests.checksum.filter(|_| asked) {
                    Some(c) => r.checksum(&c),
                    None => r,
                })
            }
            "GET" if upload.is_some() => self.list_parts(bucket, key, query),
            "GET" | "HEAD" => self.read(request, bucket, key, query),
            "DELETE" => match upload {
                Some(id) => {
                    query.only(&["uploadId"])?;
                    self.store.abort_upload(bucket, key, id)?;
                    Ok(Response::new(204))
                }
                None => {
                    version_is_null(query)?;
                    self.store.delete(bucket, key, &request.precondition())?;
                    Ok(Response::new(204))
                }
            },
            "POST" if query.has("uploads") => {
                query.only(&["uploads"])?;
                read_small(payload()?)?;
                self.create_upload(request, bucket, key)
            }
            "POST" => match upload {
                Some(id) => {
                    query.only(&["uploadId"])?;
                    let body = read_small(payload()?)?;
                    self.complete_upload(request, bucket, key, id, &body)
                }
                None => Err(S3Error::not_implemented("This POST is not implemented")),
            },
            _ => Err(method_not_allowed()),
        }
    }

    fn require(&self, bucket: &str) -> Result<()> {
        if self.store.has_bucket(bucket) {
            Ok(())
        } else {
            Err(S3Error::no_such_bucket())
        }
    }

    fn owner(&self, x: &mut Xml) {
        x.element("Owner", |x| {
            x.text("ID", &self.credentials.access_key);
            x.text("DisplayName", &self.credentials.access_key);
        });
    }

    fn list_buckets(&self) -> Response {
        let buckets = self.store.list_buckets();
        let xml = Xml::new().root("ListAllMyBucketsResult", |x| {
            self.owner(x);
            x.element("Buckets", |x| {
                for (name, created) in &buckets {
                    x.element("Bucket", |x| {
                        x.text("Name", name);
                        x.text("CreationDate", &iso8601(*created));
                    });
                }
            });
        });
        Response::xml(200, xml)
    }

    fn list_objects(&self, bucket: &str, query: &Query) -> Result<Response> {
        let v2 = match query.get("list-type")? {
            None => false,
            Some("2") => true,
            Some(_) => return Err(S3Error::invalid_argument("Unknown list-type")),
        };
        if v2 {
            query.only(&[
                "list-type",
                "prefix",
                "delimiter",
                "max-keys",
                "continuation-token",
                "start-after",
                "encoding-type",
                "fetch-owner",
            ])?;
        } else {
            query.only(&["prefix", "delimiter", "max-keys", "marker", "encoding-type"])?;
        }
        let page = Page::parse(query)?;
        let token = query.get("continuation-token")?;
        let after = match token {
            Some(t) => {
                unhex(t).ok_or_else(|| S3Error::invalid_argument("Invalid continuation token"))?
            }
            None => query
                .get(if v2 { "start-after" } else { "marker" })?
                .unwrap_or("")
                .to_string(),
        };
        let list = self
            .store
            .list(bucket, page.prefix, page.delimiter, &after, page.max)?;
        let fetch_owner = !v2 || query.get("fetch-owner")? == Some("true");
        let start_after = query.get("start-after")?;
        let xml = Xml::new().root("ListBucketResult", |x| {
            x.text("Name", bucket);
            x.text("Prefix", &page.encode(page.prefix));
            x.text("MaxKeys", &page.max.to_string());
            x.text("IsTruncated", &list.truncated.to_string());
            if page.url {
                x.text("EncodingType", "url");
            }
            if v2 {
                let count = list.objects.len() + list.prefixes.len();
                x.text("KeyCount", &count.to_string());
                if let Some(t) = token {
                    x.text("ContinuationToken", t);
                }
                if let Some(s) = start_after {
                    x.text("StartAfter", &page.encode(s));
                }
            } else {
                x.text("Marker", &page.encode(&after));
            }
            page.delimiter(x);
            if list.truncated
                && let Some(last) = &list.last
            {
                if v2 {
                    x.text("NextContinuationToken", &hex(last.as_bytes()));
                } else {
                    x.text("NextMarker", &page.encode(last));
                }
            }
            for (key, entry) in &list.objects {
                x.element("Contents", |x| {
                    x.text("Key", &page.encode(key));
                    describe(x, entry);
                    if fetch_owner {
                        self.owner(x);
                    }
                });
            }
            page.common_prefixes(x, &list.prefixes);
        });
        Ok(Response::xml(200, xml))
    }

    /// Without versioning every object is its own single version, `null`.
    fn list_versions(&self, bucket: &str, query: &Query) -> Result<Response> {
        query.only(&[
            "versions",
            "prefix",
            "delimiter",
            "max-keys",
            "key-marker",
            "version-id-marker",
            "encoding-type",
        ])?;
        if !matches!(query.get("version-id-marker")?, None | Some("" | "null")) {
            return Err(S3Error::invalid_argument("Unknown version id"));
        }
        let page = Page::parse(query)?;
        let after = query.get("key-marker")?.unwrap_or("");
        let list = self
            .store
            .list(bucket, page.prefix, page.delimiter, after, page.max)?;
        let xml = Xml::new().root("ListVersionsResult", |x| {
            x.text("Name", bucket);
            x.text("Prefix", &page.encode(page.prefix));
            x.text("KeyMarker", &page.encode(after));
            x.text("MaxKeys", &page.max.to_string());
            x.text("IsTruncated", &list.truncated.to_string());
            if page.url {
                x.text("EncodingType", "url");
            }
            page.delimiter(x);
            if list.truncated
                && let Some(last) = &list.last
            {
                x.text("NextKeyMarker", &page.encode(last));
                // A rolled-up prefix is not a version.
                if rolled_up(last, page.prefix, page.delimiter) != Some(last.as_str()) {
                    x.text("NextVersionIdMarker", "null");
                }
            }
            for (key, entry) in &list.objects {
                x.element("Version", |x| {
                    x.text("Key", &page.encode(key));
                    x.text("VersionId", "null");
                    x.text("IsLatest", "true");
                    describe(x, entry);
                    self.owner(x);
                });
            }
            page.common_prefixes(x, &list.prefixes);
        });
        Ok(Response::xml(200, xml))
    }

    fn delete_objects(&self, bucket: &str, body: &[u8]) -> Result<Response> {
        let (keys, quiet) = parse_delete(body)?;
        let results: Vec<(String, Option<String>, Result<()>)> = keys
            .into_iter()
            .map(|d| {
                let precondition = Precondition {
                    if_match: d.etag,
                    ..Precondition::default()
                };
                let result = match d.version.as_deref() {
                    None | Some("null") => self.store.delete(bucket, &d.key, &precondition),
                    Some(_) => Err(S3Error::new(404, "NoSuchVersion", "Unknown version id")),
                };
                (d.key, d.version, result)
            })
            .collect();
        let xml = Xml::new().root("DeleteResult", |x| {
            for (key, version, result) in &results {
                let entry = |x: &mut Xml| {
                    x.text("Key", key);
                    if let Some(v) = version {
                        x.text("VersionId", v);
                    }
                };
                match result {
                    Ok(()) if quiet => {}
                    Ok(()) => x.element("Deleted", entry),
                    Err(e) => x.element("Error", |x| {
                        entry(x);
                        x.text("Code", e.code);
                        x.text("Message", &e.message);
                    }),
                }
            }
        });
        Ok(Response::xml(200, xml))
    }
}

struct Deletion {
    key: String,
    version: Option<String>,
    /// Delete only the object that has this ETag.
    etag: Option<String>,
}

fn parse_delete(body: &[u8]) -> Result<(Vec<Deletion>, bool)> {
    let text = std::str::from_utf8(body).map_err(|_| S3Error::malformed_xml())?;
    let document = roxmltree::Document::parse(text).map_err(|_| S3Error::malformed_xml())?;
    let root = document.root_element();
    if root.tag_name().name() != "Delete" {
        return Err(S3Error::malformed_xml());
    }
    let (mut keys, mut quiet) = (Vec::new(), false);
    for node in root.children().filter(|n| n.is_element()) {
        match node.tag_name().name() {
            "Quiet" => quiet = node.text() == Some("true"),
            "Object" => {
                let (mut key, mut version, mut etag) = (None, None, None);
                for field in node.children().filter(|n| n.is_element()) {
                    let value = field.text().unwrap_or("").to_string();
                    match field.tag_name().name() {
                        "Key" => key = Some(value),
                        "VersionId" => version = Some(value),
                        "ETag" => etag = Some(value),
                        // Other conditions must not be ignored.
                        other => {
                            return Err(S3Error::not_implemented(format!(
                                "Deletion field {other} is not implemented"
                            )));
                        }
                    }
                }
                keys.push(Deletion {
                    key: key
                        .filter(|k| !k.is_empty())
                        .ok_or_else(S3Error::malformed_xml)?,
                    version,
                    etag,
                });
            }
            _ => return Err(S3Error::malformed_xml()),
        }
    }
    if keys.is_empty() || keys.len() > MAX_KEYS {
        return Err(S3Error::malformed_xml());
    }
    Ok((keys, quiet))
}

struct Page<'a> {
    prefix: &'a str,
    /// Empty: keys are not rolled up.
    delimiter: &'a str,
    max: usize,
    url: bool,
}

impl<'a> Page<'a> {
    fn parse(query: &'a Query) -> Result<Page<'a>> {
        let max = count(query, "max-keys")?;
        let url = match query.get("encoding-type")? {
            None => false,
            Some("url") => true,
            Some(_) => return Err(S3Error::invalid_argument("Unknown encoding-type")),
        };
        Ok(Page {
            prefix: query.get("prefix")?.unwrap_or(""),
            delimiter: query.get("delimiter")?.unwrap_or(""),
            max,
            url,
        })
    }

    fn delimiter(&self, x: &mut Xml) {
        if !self.delimiter.is_empty() {
            x.text("Delimiter", &self.encode(self.delimiter));
        }
    }

    fn common_prefixes(&self, x: &mut Xml, prefixes: &[String]) {
        for p in prefixes {
            x.element("CommonPrefixes", |x| x.text("Prefix", &self.encode(p)));
        }
    }

    fn encode(&self, s: &str) -> String {
        if self.url {
            uri_encode(s.as_bytes(), true)
        } else {
            s.to_string()
        }
    }
}

/// A page size parameter: at most, and by default, `MAX_KEYS`.
fn count(query: &Query, name: &str) -> Result<usize> {
    match query.get(name)? {
        None => Ok(MAX_KEYS),
        Some(v) => v
            .parse::<u32>()
            .map(|n| (n as usize).min(MAX_KEYS))
            .map_err(|_| S3Error::invalid_argument(format!("{name} must be a number"))),
    }
}

fn describe(x: &mut Xml, entry: &Entry) {
    x.text("LastModified", &iso8601(entry.modified));
    x.text("ETag", &entry.etag());
    x.text("Size", &entry.size.to_string());
    x.text("StorageClass", "STANDARD");
}

fn method_not_allowed() -> S3Error {
    S3Error::new(405, "MethodNotAllowed", "The method is not allowed here")
}

fn version_is_null(query: &Query) -> Result<()> {
    query.only(&["versionId"])?;
    match query.get("versionId")? {
        None | Some("null") => Ok(()),
        Some(_) => Err(S3Error::new(404, "NoSuchVersion", "Unknown version id")),
    }
}

fn read_small<R: BufRead>(mut payload: Payload<R>) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    (&mut payload)
        .take(MAX_XML_BODY + 1)
        .read_to_end(&mut out)?;
    if out.len() as u64 > MAX_XML_BODY {
        return Err(S3Error::new(
            400,
            "MaxMessageLengthExceeded",
            "The request body is too large",
        ));
    }
    Ok(out)
}

fn stored_headers(request: &Request) -> Result<Vec<(String, String)>> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut user = 0;
    for (name, value) in &request.headers {
        let mut value = value.clone();
        if name == "content-encoding" && value.contains("aws-chunked") {
            // `aws-chunked` describes the transfer, not the object.
            value = value
                .split(',')
                .map(str::trim)
                .filter(|v| !v.is_empty() && *v != "aws-chunked")
                .collect::<Vec<_>>()
                .join(",");
            if value.is_empty() {
                continue;
            }
        } else if name.starts_with("x-amz-meta-") {
            user += name.len() - "x-amz-meta-".len() + value.len();
        } else if !STORED_HEADERS.contains(&name.as_str()) {
            continue;
        }
        match out.iter_mut().find(|(n, _)| n == name) {
            Some((_, v)) => {
                v.push(',');
                v.push_str(&value);
            }
            None => out.push((name.clone(), value)),
        }
    }
    if user > MAX_USER_METADATA {
        return Err(S3Error::new(
            400,
            "MetadataTooLarge",
            "User metadata is too large",
        ));
    }
    if !out.iter().any(|(n, _)| n == "content-type") {
        out.push(("content-type".into(), "binary/octet-stream".into()));
    }
    Ok(out)
}

fn unhex(s: &str) -> Option<String> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let bytes = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect::<Option<Vec<u8>>>()?;
    String::from_utf8(bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delete_documents() {
        let (keys, quiet) = parse_delete(
            b"<Delete><Object><Key>a&amp;b</Key></Object><Quiet>true</Quiet></Delete>",
        )
        .unwrap();
        assert_eq!((keys[0].key.as_str(), quiet), ("a&b", true));
        let deep = format!(
            "<Delete>{}{}</Delete>",
            "<a>".repeat(200_000),
            "</a>".repeat(200_000)
        );
        // On a thread with the stack size of a worker: must not overflow.
        std::thread::spawn(move || assert!(parse_delete(deep.as_bytes()).is_err()))
            .join()
            .unwrap();
        assert!(parse_delete(b"<!DOCTYPE x []><Delete/>").is_err());
    }
}
