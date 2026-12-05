//! The S3 operations, independent of the HTTP library.
//!
//! Anything a request asks for that is not implemented is answered with
//! `NotImplemented`; silently ignoring it could lose data or weaken a guarantee.

mod cors;
mod lifecycle;
mod lock;
mod multipart;
mod post;
mod tags;
mod transfer;
mod versions;

use crate::auth::{self, Credentials, Signed};
use crate::body::{self, Expect, Payload};
use crate::checksum::{Algorithm, Checksum};
use crate::error::{Result, S3Error};
use crate::store::{Data, Entry, MAX_OBJECT, PRIVATE, Precondition, Store, Tags, Versioning};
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
    /// The request carried a signature that holds, whatever the answer says.
    pub signed: bool,
}

impl Response {
    fn new(status: u16) -> Response {
        Response {
            status,
            headers: Vec::new(),
            content: Content::Empty,
            signed: false,
        }
    }
    fn header(mut self, name: &str, value: impl Into<String>) -> Response {
        self.headers.push((name.to_string(), value.into()));
        self
    }
    fn version(self, id: Option<String>) -> Response {
        match id {
            Some(id) => self.header("x-amz-version-id", id),
            None => self,
        }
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
        // Changing a retention, hold or tags writes no object and takes no
        // condition.
        let of_version = query.has("retention") || query.has("legal-hold") || query.has("tagging");
        let bucket_creation = !object && self.method == "PUT" && query.0.is_empty();
        let object = object && !of_version;
        let method = self.method.as_str();
        let upload = query.has("uploadId");
        let read = object && matches!(method, "GET" | "HEAD") && !upload;
        let write = object && method == "PUT";
        // Conditions on changes: of a whole object only.
        let creates = object && ((method == "PUT" && !upload) || (method == "POST" && upload));
        let deletes = object && method == "DELETE" && !upload;
        // A new object, whose lock and tags the request may name.
        let new =
            object && ((method == "PUT" && !upload) || (method == "POST" && query.has("uploads")));
        for (name, value) in &self.headers {
            let unsupported = match name.as_str() {
                "range" => !read,
                "x-amz-copy-source" | "x-amz-copy-source-range" => !write,
                "x-amz-metadata-directive" => !write && value != "COPY",
                "x-amz-tagging-directive" => !write && value != "COPY",
                "x-amz-tagging" => !new,
                "if-match" => !(read || creates || deletes),
                "if-none-match" => !(read || creates),
                "if-modified-since" | "if-unmodified-since" => !read,
                "x-amz-copy-source-if-match"
                | "x-amz-copy-source-if-none-match"
                | "x-amz-copy-source-if-modified-since"
                | "x-amz-copy-source-if-unmodified-since" => !write,
                "x-amz-website-redirect-location"
                | "x-amz-expected-bucket-owner"
                | "x-amz-write-offset-bytes" => true,
                "x-amz-acl" => value != "private",
                "x-amz-storage-class" => value != "STANDARD",
                "x-amz-bucket-object-lock-enabled" => {
                    !(value.eq_ignore_ascii_case("false") || bucket_creation)
                }
                n if lock::HEADERS.contains(&n) => !new,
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
        let mut signed = false;
        let result = self.route(request, body, &mut signed);
        let mut response = self.answer(request, result);
        response.signed = signed;
        response
    }

    /// The answer to a request that is refused before it is looked at.
    pub fn refuse(&self, request: &Request, error: S3Error) -> Response {
        self.answer(request, Err(error))
    }

    fn answer(&self, request: &Request, result: Result<Response>) -> Response {
        let mut id = [0u8; 8];
        let _ = getrandom::fill(&mut id);
        let id = hex(&id);
        let mut response = result.unwrap_or_else(|e| {
            let with_headers = |mut r: Response| {
                for (name, value) in &e.headers {
                    r = r.header(name, value.clone());
                }
                r
            };
            if request.method == "HEAD" {
                return with_headers(Response::new(e.status));
            }
            let xml = Xml::new().bare("Error", |x| {
                x.text("Code", e.code);
                x.text("Message", &e.message);
                x.text("Resource", &request.path);
                x.text("RequestId", &id);
            });
            with_headers(Response::xml(e.status, xml))
        });
        response = self.cross_origin(request, response);
        response = response.header("x-amz-request-id", id);
        response.header("server", "girnel")
    }

    fn route<R: BufRead>(
        &self,
        request: &Request,
        body: R,
        verified: &mut bool,
    ) -> Result<Response> {
        let path = percent_decode(&request.path)
            .ok_or_else(|| S3Error::new(400, "InvalidURI", "Bad percent-encoding"))?;
        if request.method == "OPTIONS" {
            let rest = path.strip_prefix(b"/").unwrap_or(&path);
            let bucket = rest.split(|c| *c == b'/').next().unwrap_or_default();
            return self.preflight(request, &String::from_utf8_lossy(bucket));
        }
        // Removing needs no flush before it takes effect, so changes are
        // refused here rather than where they would flush.
        if matches!(request.method.as_str(), "PUT" | "POST" | "DELETE") {
            self.store.writable()?;
        }
        let mut query = Query::parse(&request.query)?;
        // A form carries its own authority, in a signed policy.
        if request.method == "POST"
            && query.0.is_empty()
            && request.header("authorization").is_none()
            && let Some(kind) = request.header("content-type")
            && kind
                .split(';')
                .next()
                .is_some_and(|k| k.trim().eq_ignore_ascii_case("multipart/form-data"))
        {
            let rest = path.strip_prefix(b"/").unwrap_or(&path);
            let bucket = rest.strip_suffix(b"/").unwrap_or(rest);
            if !bucket.is_empty() && !bucket.contains(&b'/') {
                request.refuse_unsupported(false, &query)?;
                let boundary = crate::form::boundary(kind).ok_or_else(crate::form::malformed)?;
                let bucket = String::from_utf8_lossy(bucket);
                return self.post_form(request, &bucket, boundary, body, verified);
            }
        }
        let signed = Signed {
            method: &request.method,
            path: &path,
            query: &query.0,
            headers: &request.headers,
        };
        let context = auth::verify(&signed, &self.credentials, (now_ms() / 1000) as i64)?;
        *verified = true;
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
            return self.bucket(request, bucket, &query, payload);
        }
        if key.len() > MAX_KEY {
            return Err(S3Error::new(400, "KeyTooLongError", "Your key is too long"));
        }
        self.object(request, bucket, key, &query, payload)
    }

    fn bucket<R: BufRead>(
        &self,
        request: &Request,
        bucket: &str,
        query: &Query,
        payload: impl FnOnce() -> Result<Payload<R>>,
    ) -> Result<Response> {
        let locked = request
            .header("x-amz-bucket-object-lock-enabled")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        match request.method.as_str() {
            "PUT" if query.has("versioning") => {
                query.only(&["versioning"])?;
                self.require(bucket)?;
                self.put_versioning(bucket, &read_small(payload()?)?)
            }
            "PUT" if query.has("object-lock") => {
                query.only(&["object-lock"])?;
                self.require(bucket)?;
                self.put_lock_config(bucket, &read_small(payload()?)?)
            }
            "PUT" if query.has("lifecycle") => {
                query.only(&["lifecycle"])?;
                self.require(bucket)?;
                self.put_lifecycle(bucket, &read_small(payload()?)?)
            }
            "PUT" if query.has("tagging") => {
                query.only(&["tagging"])?;
                self.require(bucket)?;
                self.put_bucket_tags(bucket, &read_small(payload()?)?)
            }
            "PUT" if query.has("cors") => {
                query.only(&["cors"])?;
                self.require(bucket)?;
                self.put_cors(bucket, &read_small(payload()?)?)
            }
            "PUT" => {
                query.only(&[])?;
                // The only content is a region constraint, which has no effect.
                read_small(payload()?)?;
                let made = if locked {
                    self.store.create_locked_bucket(bucket)
                } else {
                    self.store.create_bucket(bucket)
                };
                match made {
                    // As in the us-east-1 region: creating your own bucket
                    // again succeeds and changes nothing. But not if it asks
                    // for a lock the bucket does not have.
                    Err(e)
                        if e.code == "BucketAlreadyOwnedByYou"
                            && (!locked || self.store.lock_config(bucket)?.is_some()) => {}
                    other => other?,
                }
                Ok(Response::new(200).header("location", format!("/{bucket}")))
            }
            "DELETE" if query.has("lifecycle") => {
                query.only(&["lifecycle"])?;
                self.store.set_lifecycle(bucket, Vec::new())?;
                Ok(Response::new(204))
            }
            "DELETE" if query.has("tagging") => {
                query.only(&["tagging"])?;
                self.store.set_bucket_tags(bucket, Tags::default())?;
                Ok(Response::new(204))
            }
            "DELETE" if query.has("cors") => {
                query.only(&["cors"])?;
                self.store.set_cors(bucket, Vec::new())?;
                Ok(Response::new(204))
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
                self.get_versioning(bucket)
            }
            "GET" if query.has("object-lock") => {
                query.only(&["object-lock"])?;
                self.get_lock_config(bucket)
            }
            "GET" if query.has("lifecycle") => {
                query.only(&["lifecycle"])?;
                self.get_lifecycle(bucket)
            }
            "GET" if query.has("tagging") => {
                query.only(&["tagging"])?;
                self.get_bucket_tags(bucket)
            }
            "GET" if query.has("cors") => {
                query.only(&["cors"])?;
                self.get_cors(bucket)
            }
            "GET" if query.has("versions") => self.list_versions(bucket, query),
            "GET" if query.has("uploads") => self.list_uploads(bucket, query),
            "GET" => self.list_objects(bucket, query),
            "POST" if query.has("delete") => {
                query.only(&["delete"])?;
                self.require(bucket)?;
                let bypass = lock::bypasses(request);
                self.delete_objects(bucket, &read_small(payload()?)?, bypass)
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
        if query.has("retention") || query.has("legal-hold") {
            return self.object_lock(request, bucket, key, query, payload);
        }
        if query.has("tagging") {
            return self.object_tagging(request, bucket, key, query, payload);
        }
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
                if part.is_some() && request.header("x-amz-tagging").is_some() {
                    return Err(S3Error::invalid_argument("A part cannot be tagged"));
                }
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
                let mut version = None;
                let (etag, digests) = match part {
                    Some((id, number)) => {
                        asked |= self.store.upload_checksum(bucket, key, id)?.is_some();
                        let (info, digests) =
                            self.store.put_part(bucket, key, id, number, &mut payload)?;
                        (crate::store::etag(&info.md5, 0), digests)
                    }
                    None => {
                        let (meta, digests, made) = self.store.put(
                            bucket,
                            key,
                            headers,
                            tags::asked(request)?,
                            lock::asked(request)?,
                            &request.precondition(),
                            &mut payload,
                        )?;
                        // The `null` version of a suspended bucket is not told.
                        version = (!made.null).then(|| made.id());
                        (meta.etag(), digests)
                    }
                };
                let mut r = Response::new(200).header("etag", etag).version(version);
                if part.is_none() {
                    r = self.expiration(r, bucket, key);
                }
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
                None => self.delete_object(request, bucket, key, query),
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
                let count = list.items.len() + list.prefixes.len();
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
                && let Some((last, _)) = &list.last
            {
                if v2 {
                    x.text("NextContinuationToken", &hex(last.as_bytes()));
                } else {
                    x.text("NextMarker", &page.encode(last));
                }
            }
            for (key, entry) in &list.items {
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
