//! S3 error codes.

use std::io;

#[derive(Debug)]
pub struct S3Error {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
    /// Headers the answer carries besides the usual ones.
    pub headers: Vec<(&'static str, String)>,
}

pub type Result<T> = std::result::Result<T, S3Error>;

impl S3Error {
    pub fn new(status: u16, code: &'static str, message: impl Into<String>) -> Self {
        S3Error {
            status,
            code,
            message: message.into(),
            headers: Vec::new(),
        }
    }
    pub fn header(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.headers.push((name, value.into()));
        self
    }
    pub fn invalid_argument(m: impl Into<String>) -> Self {
        Self::new(400, "InvalidArgument", m)
    }
    pub fn invalid_request(m: impl Into<String>) -> Self {
        Self::new(400, "InvalidRequest", m)
    }
    pub fn access_denied(m: impl Into<String>) -> Self {
        Self::new(403, "AccessDenied", m)
    }
    pub fn not_implemented(m: impl Into<String>) -> Self {
        Self::new(501, "NotImplemented", m)
    }
    pub fn internal(m: impl Into<String>) -> Self {
        Self::new(500, "InternalError", m)
    }
    pub fn no_such_bucket() -> Self {
        Self::new(404, "NoSuchBucket", "The specified bucket does not exist")
    }
    pub fn no_such_key() -> Self {
        Self::new(404, "NoSuchKey", "The specified key does not exist.")
    }
    pub fn incomplete_body() -> Self {
        Self::new(400, "IncompleteBody", "The request body ended early")
    }
    pub fn malformed_xml() -> Self {
        Self::new(400, "MalformedXML", "The XML provided was not well-formed")
    }
}

/// An `S3Error` raised inside a `Read` travels through `io::Error` and comes
/// out unchanged here; any other I/O error is a server fault.
impl From<io::Error> for S3Error {
    fn from(e: io::Error) -> Self {
        match e.downcast::<S3Error>() {
            Ok(s3) => s3,
            Err(e) => {
                eprintln!("girnel: I/O error: {e}");
                if e.kind() == io::ErrorKind::StorageFull {
                    S3Error::new(507, "InsufficientStorage", "No space left")
                } else {
                    S3Error::internal("I/O error")
                }
            }
        }
    }
}

impl From<S3Error> for io::Error {
    fn from(e: S3Error) -> Self {
        io::Error::other(e)
    }
}

impl std::fmt::Display for S3Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for S3Error {}
