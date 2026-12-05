//! AWS Signature Version 4, in the `Authorization` header or in the query of a
//! presigned URL.

use crate::error::{Result, S3Error};
use crate::util::{constant_time_eq, hex, hmac_sha256, parse_amz_date, sha256, uri_encode};

const MAX_SKEW_SECONDS: i64 = 15 * 60;
const MAX_EXPIRES: i64 = 7 * 24 * 60 * 60;

/// The query parameters that carry the signature of a presigned URL.
pub const PRESIGNED: [&str; 7] = [
    "X-Amz-Algorithm",
    "X-Amz-Credential",
    "X-Amz-Date",
    "X-Amz-Expires",
    "X-Amz-SignedHeaders",
    "X-Amz-Signature",
    "X-Amz-Content-Sha256",
];

#[derive(Clone)]
pub struct Credentials {
    pub access_key: String,
    pub secret_key: String,
}

/// The parts of a request that are signed. `path` and the query pairs are
/// percent-decoded; header names are lower case.
pub struct Signed<'a> {
    pub method: &'a str,
    pub path: &'a [u8],
    pub query: &'a [(Vec<u8>, Vec<u8>)],
    pub headers: &'a [(String, String)],
}

/// What is needed afterwards to check the signatures inside a chunked body.
#[derive(Clone)]
pub struct Context {
    pub key: [u8; 32],
    pub date: String,
    pub scope: String,
    pub signature: String,
    /// What the request declares about its payload, as in
    /// `x-amz-content-sha256`.
    pub payload: String,
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

fn bad_header(what: &str) -> S3Error {
    S3Error::new(400, "AuthorizationHeaderMalformed", what)
}

/// What a request says about its own signature.
struct Claim<'a> {
    credential: &'a str,
    signed_headers: &'a str,
    signature: &'a str,
    date: &'a str,
    payload: &'a str,
}

pub fn verify(req: &Signed, cred: &Credentials, now_seconds: i64) -> Result<Context> {
    if req.query.iter().any(|(k, _)| k == b"X-Amz-Algorithm") {
        return verify_presigned(req, cred, now_seconds);
    }
    let auth = header(req.headers, "authorization")
        .ok_or_else(|| S3Error::access_denied("Anonymous access is not allowed"))?;
    let rest = auth
        .strip_prefix("AWS4-HMAC-SHA256")
        .ok_or_else(|| S3Error::invalid_argument("Only AWS4-HMAC-SHA256 is supported"))?;

    let (mut credential, mut signed_headers, mut signature) = (None, None, None);
    for part in rest.split(',') {
        match part.trim().split_once('=') {
            Some(("Credential", v)) => credential = Some(v),
            Some(("SignedHeaders", v)) => signed_headers = Some(v),
            Some(("Signature", v)) => signature = Some(v),
            _ => return Err(bad_header("Unknown part in the Authorization header")),
        }
    }
    let (Some(credential), Some(signed_headers), Some(signature)) =
        (credential, signed_headers, signature)
    else {
        return Err(bad_header("Authorization header is missing a part"));
    };
    let date = header(req.headers, "x-amz-date")
        .ok_or_else(|| S3Error::access_denied("x-amz-date is required"))?;
    let seconds =
        parse_amz_date(date).ok_or_else(|| S3Error::access_denied("Malformed x-amz-date"))?;
    if (seconds - now_seconds).abs() > MAX_SKEW_SECONDS {
        return Err(S3Error::new(
            403,
            "RequestTimeTooSkewed",
            "The request time differs too much from the server time",
        ));
    }
    let payload = header(req.headers, "x-amz-content-sha256")
        .ok_or_else(|| S3Error::invalid_request("x-amz-content-sha256 is required"))?;
    let claim = Claim {
        credential,
        signed_headers,
        signature,
        date,
        payload,
    };
    check(req, cred, &claim, None)
}

fn bad_query(what: &str) -> S3Error {
    S3Error::new(403, "AuthorizationQueryParametersError", what)
}

/// A presigned URL: the signature is in the query and holds from its date
/// until it expires.
fn verify_presigned(req: &Signed, cred: &Credentials, now_seconds: i64) -> Result<Context> {
    if header(req.headers, "authorization").is_some() {
        return Err(S3Error::invalid_argument(
            "Only one way of authentication is allowed",
        ));
    }
    let optional = |name: &str| -> Result<Option<&str>> {
        let mut found = req.query.iter().filter(|(k, _)| k == name.as_bytes());
        let value = found.next();
        if found.next().is_some() {
            return Err(bad_query("A signature parameter is repeated"));
        }
        value
            .map(|(_, v)| std::str::from_utf8(v).map_err(|_| bad_query("Not UTF-8")))
            .transpose()
    };
    let get = |name| optional(name)?.ok_or_else(|| bad_query("A signature parameter is missing"));
    if get("X-Amz-Algorithm")? != "AWS4-HMAC-SHA256" {
        return Err(bad_query("Only AWS4-HMAC-SHA256 is supported"));
    }
    let date = get("X-Amz-Date")?;
    let seconds = parse_amz_date(date).ok_or_else(|| bad_query("Malformed X-Amz-Date"))?;
    let expires = get("X-Amz-Expires")?
        .parse::<i64>()
        .ok()
        .filter(|e| (1..=MAX_EXPIRES).contains(e))
        .ok_or_else(|| bad_query("X-Amz-Expires must be from 1 to 604800"))?;
    if now_seconds > seconds + expires {
        return Err(S3Error::access_denied("Request has expired"));
    }
    if seconds > now_seconds + MAX_SKEW_SECONDS {
        return Err(S3Error::access_denied("Request is not yet valid"));
    }
    let payload = match header(req.headers, "x-amz-content-sha256") {
        Some(v) => v,
        None => optional("X-Amz-Content-Sha256")?.unwrap_or("UNSIGNED-PAYLOAD"),
    };
    if payload.starts_with("STREAMING-") {
        return Err(S3Error::invalid_request(
            "A presigned request cannot sign its chunks",
        ));
    }
    let claim = Claim {
        credential: get("X-Amz-Credential")?,
        signed_headers: get("X-Amz-SignedHeaders")?,
        signature: get("X-Amz-Signature")?,
        date,
        payload,
    };
    check(req, cred, &claim, Some("X-Amz-Signature"))
}

/// Recomputes the signature; `unsigned` is a query parameter it does not cover.
fn check(
    req: &Signed,
    cred: &Credentials,
    claim: &Claim,
    unsigned: Option<&str>,
) -> Result<Context> {
    // access-key/date/region/service/aws4_request
    let mut fields = claim.credential.rsplitn(5, '/');
    let (Some("aws4_request"), Some(service), Some(region), Some(day), Some(access_key)) = (
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
    ) else {
        return Err(bad_header("Malformed credential scope"));
    };
    if service != "s3" {
        return Err(bad_header("The credential scope must name the s3 service"));
    }
    if access_key != cred.access_key {
        return Err(S3Error::new(
            403,
            "InvalidAccessKeyId",
            "Unknown access key",
        ));
    }
    let date = claim.date;
    if !date.starts_with(day) || day.len() != 8 {
        return Err(bad_header("The scope date does not match the request date"));
    }

    let signed_headers = claim.signed_headers;
    let names: Vec<&str> = signed_headers.split(';').collect();
    if !names.contains(&"host") {
        return Err(S3Error::access_denied("The host header must be signed"));
    }
    if let Some((n, _)) = req
        .headers
        .iter()
        .find(|(n, _)| n.starts_with("x-amz-") && !names.contains(&n.as_str()))
    {
        return Err(S3Error::access_denied(format!("Header {n} is not signed")));
    }

    let mut query: Vec<(String, String)> = req
        .query
        .iter()
        .filter(|(k, _)| unsigned.is_none_or(|u| k != u.as_bytes()))
        .map(|(k, v)| (uri_encode(k, false), uri_encode(v, false)))
        .collect();
    query.sort();
    let query: Vec<String> = query.iter().map(|(k, v)| format!("{k}={v}")).collect();

    let mut canonical = format!(
        "{}\n{}\n{}\n",
        req.method,
        uri_encode(req.path, true),
        query.join("&")
    );
    for name in &names {
        let values: Vec<String> = req
            .headers
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, v)| v.split_whitespace().collect::<Vec<_>>().join(" "))
            .collect();
        if values.is_empty() {
            return Err(S3Error::access_denied(format!(
                "Signed header {name} is absent"
            )));
        }
        canonical.push_str(&format!("{name}:{}\n", values.join(",")));
    }
    canonical.push_str(&format!("\n{signed_headers}\n{}", claim.payload));

    let scope = format!("{day}/{region}/s3/aws4_request");
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{date}\n{scope}\n{}",
        hex(&sha256(canonical.as_bytes()))
    );
    let mut key = hmac_sha256(
        format!("AWS4{}", cred.secret_key).as_bytes(),
        day.as_bytes(),
    );
    for part in [region, "s3", "aws4_request"] {
        key = hmac_sha256(&key, part.as_bytes());
    }
    let expected = hex(&hmac_sha256(&key, to_sign.as_bytes()));
    if !constant_time_eq(expected.as_bytes(), claim.signature.as_bytes()) {
        return Err(S3Error::new(
            403,
            "SignatureDoesNotMatch",
            "The request signature does not match",
        ));
    }
    Ok(Context {
        key,
        date: date.to_string(),
        scope,
        signature: expected,
        payload: claim.payload.to_string(),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn example_credentials() -> Credentials {
        Credentials {
            access_key: "AKIAIOSFODNN7EXAMPLE".into(),
            secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
        }
    }

    fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect()
    }

    /// "Example: GET Object" from the Amazon S3 Signature Version 4 documentation.
    #[test]
    fn aws_documentation_get_object() {
        let empty = hex(&sha256(b""));
        let auth = "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,\
            SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,\
            Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41";
        let headers = pairs(&[
            ("host", "examplebucket.s3.amazonaws.com"),
            ("range", "bytes=0-9"),
            ("x-amz-content-sha256", &empty),
            ("x-amz-date", "20130524T000000Z"),
            ("authorization", auth),
        ]);
        let req = Signed {
            method: "GET",
            path: b"/test.txt",
            query: &[],
            headers: &headers,
        };
        let now = 1_369_353_600;
        assert!(verify(&req, &example_credentials(), now).is_ok());
        let late = verify(&req, &example_credentials(), now + 3600);
        assert_eq!(late.err().map(|e| e.code), Some("RequestTimeTooSkewed"));
        let changed = Signed {
            path: b"/other.txt",
            ..req
        };
        let e = verify(&changed, &example_credentials(), now);
        assert_eq!(e.err().map(|e| e.code), Some("SignatureDoesNotMatch"));
    }

    /// "Example: GET Bucket (List Objects)" from the same page.
    #[test]
    fn aws_documentation_list_objects() {
        let empty = hex(&sha256(b""));
        let auth = "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,\
            SignedHeaders=host;x-amz-content-sha256;x-amz-date,\
            Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7";
        let headers = pairs(&[
            ("host", "examplebucket.s3.amazonaws.com"),
            ("x-amz-content-sha256", &empty),
            ("x-amz-date", "20130524T000000Z"),
            ("authorization", auth),
        ]);
        let query = [
            (b"max-keys".to_vec(), b"2".to_vec()),
            (b"prefix".to_vec(), b"J".to_vec()),
        ];
        let req = Signed {
            method: "GET",
            path: b"/",
            query: &query,
            headers: &headers,
        };
        assert!(verify(&req, &example_credentials(), 1_369_353_600).is_ok());
    }

    /// "Authenticating Requests: Using Query Parameters" from the same
    /// documentation: a presigned GET of test.txt valid for a day.
    #[test]
    fn aws_documentation_presigned_url() {
        let query: Vec<(Vec<u8>, Vec<u8>)> = [
            ("X-Amz-Algorithm", "AWS4-HMAC-SHA256"),
            (
                "X-Amz-Credential",
                "AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request",
            ),
            ("X-Amz-Date", "20130524T000000Z"),
            ("X-Amz-Expires", "86400"),
            ("X-Amz-SignedHeaders", "host"),
            (
                "X-Amz-Signature",
                "aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404",
            ),
        ]
        .iter()
        .map(|(k, v)| (k.as_bytes().to_vec(), v.as_bytes().to_vec()))
        .collect();
        let headers = pairs(&[("host", "examplebucket.s3.amazonaws.com")]);
        let req = Signed {
            method: "GET",
            path: b"/test.txt",
            query: &query,
            headers: &headers,
        };
        let at = 1_369_353_600;
        let run = |now| verify(&req, &example_credentials(), now).map(|c| c.payload);
        assert_eq!(run(at).unwrap(), "UNSIGNED-PAYLOAD");
        assert!(run(at + 86400).is_ok());
        assert_eq!(run(at + 86401).unwrap_err().code, "AccessDenied");
        assert_eq!(run(at - 3600).unwrap_err().code, "AccessDenied");
        let put = Signed {
            method: "PUT",
            ..req
        };
        let e = verify(&put, &example_credentials(), at);
        assert_eq!(e.err().map(|e| e.code), Some("SignatureDoesNotMatch"));
    }
}
