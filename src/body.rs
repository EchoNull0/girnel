//! Request payloads: plain or `aws-chunked`, checked against whatever the
//! client declared about them. A check that fails surfaces as a read error, so
//! nothing built from a bad payload is ever committed.

use crate::auth::Context;
use crate::checksum::{Algorithm, Checksum, Hasher};
use crate::error::{Result, S3Error};
use crate::util::{constant_time_eq, hex, hmac_sha256, sha256};
use md5::Md5;
use sha2::{Digest, Sha256};
use std::io::{self, BufRead, Read};

const MAX_LINE: u64 = 4096;

pub enum Mode {
    /// The body is the payload; `Some` holds its declared SHA-256 in hex.
    Plain(Option<String>),
    /// `aws-chunked`; `signer` is present when chunks carry signatures.
    Chunked {
        signer: Option<Context>,
        trailer: bool,
    },
}

/// The declared payload, from `x-amz-content-sha256`.
pub fn mode(declared: &str, auth: &Context) -> Result<Mode> {
    let chunked = |signed: bool, trailer| Mode::Chunked {
        signer: signed.then(|| auth.clone()),
        trailer,
    };
    Ok(match declared {
        "UNSIGNED-PAYLOAD" => Mode::Plain(None),
        "STREAMING-AWS4-HMAC-SHA256-PAYLOAD" => chunked(true, false),
        "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER" => chunked(true, true),
        "STREAMING-UNSIGNED-PAYLOAD-TRAILER" => chunked(false, true),
        h if h.len() == 64 && h.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) => {
            Mode::Plain(Some(h.to_string()))
        }
        _ => {
            return Err(S3Error::invalid_argument(
                "Unsupported x-amz-content-sha256",
            ));
        }
    })
}

#[derive(Default)]
pub struct Expect {
    /// Payload length after any `aws-chunked` decoding.
    pub length: Option<u64>,
    pub md5: Option<[u8; 16]>,
    /// An `x-amz-checksum-*` sent as a header.
    pub checksum: Option<Checksum>,
    /// The client announced this checksum in the trailer.
    pub trailer: Option<Algorithm>,
}

enum State {
    Plain,
    ChunkStart,
    InChunk {
        left: u64,
        signature: String,
        hash: Box<Sha256>,
    },
    Done,
}

pub struct Payload<R> {
    source: R,
    state: State,
    declared_sha256: Option<String>,
    signer: Option<Context>,
    trailer: bool,
    expect: Expect,
    length: u64,
    sha256: Sha256,
    md5: Md5,
    checksum: Option<Hasher>,
    verified: bool,
}

/// Digests of a payload that was read to its end and passed every check.
pub struct Digests {
    pub length: u64,
    pub sha256: [u8; 32],
    pub md5: [u8; 16],
    /// Of the algorithm the client or the server asked for, if any.
    pub checksum: Option<Checksum>,
}

fn fail<T>(e: S3Error) -> io::Result<T> {
    Err(e.into())
}

fn bad_chunk() -> S3Error {
    S3Error::invalid_request("Malformed aws-chunked body")
}

fn bad_signature() -> S3Error {
    S3Error::new(
        403,
        "SignatureDoesNotMatch",
        "A chunk signature does not match",
    )
}

impl<R: BufRead> Payload<R> {
    pub fn new(source: R, mode: Mode, expect: Expect) -> Self {
        let (state, declared_sha256, signer, trailer) = match mode {
            Mode::Plain(h) => (State::Plain, h, None, false),
            Mode::Chunked { signer, trailer } => (State::ChunkStart, None, signer, trailer),
        };
        let algorithm = expect
            .checksum
            .as_ref()
            .map(|c| c.algorithm)
            .or(expect.trailer);
        Payload {
            source,
            state,
            declared_sha256,
            signer,
            trailer,
            expect,
            length: 0,
            sha256: Sha256::new(),
            md5: Md5::new(),
            checksum: algorithm.map(Hasher::new),
            verified: false,
        }
    }

    /// Asks for a checksum of this algorithm among the digests. Only one can
    /// be had; call before reading.
    pub fn compute(&mut self, algorithm: Algorithm) -> Result<()> {
        match &self.checksum {
            None => {
                debug_assert_eq!(self.length, 0);
                self.checksum = Some(Hasher::new(algorithm));
                Ok(())
            }
            Some(h) if h.algorithm() == algorithm => Ok(()),
            Some(h) => Err(S3Error::invalid_request(format!(
                "The checksum must be {}, not {}",
                algorithm.name(),
                h.algorithm().name()
            ))),
        }
    }

    pub fn algorithm(&self) -> Option<Algorithm> {
        self.checksum.as_ref().map(Hasher::algorithm)
    }

    /// Call after reading to the end.
    pub fn digests(&self) -> Result<Digests> {
        if !self.verified {
            return Err(S3Error::internal("payload was not read to its end"));
        }
        Ok(Digests {
            length: self.length,
            sha256: self.sha256.clone().finalize().into(),
            md5: self.md5.clone().finalize().into(),
            checksum: self.checksum.as_ref().map(Hasher::checksum),
        })
    }

    fn account(&mut self, data: &[u8]) -> io::Result<()> {
        self.length += data.len() as u64;
        if self.expect.length.is_some_and(|n| self.length > n) {
            return fail(S3Error::invalid_request("The body is longer than declared"));
        }
        self.sha256.update(data);
        self.md5.update(data);
        if let Some(h) = &mut self.checksum {
            h.update(data);
        }
        Ok(())
    }

    /// One CRLF-terminated line, without the CRLF.
    fn line(&mut self) -> io::Result<String> {
        let mut raw = Vec::new();
        (&mut self.source)
            .take(MAX_LINE)
            .read_until(b'\n', &mut raw)?;
        if !raw.ends_with(b"\r\n") {
            return fail(bad_chunk());
        }
        raw.truncate(raw.len() - 2);
        String::from_utf8(raw).or_else(|_| fail(bad_chunk()))
    }

    fn check_chunk(&mut self, signature: &str, hash: [u8; 32]) -> io::Result<()> {
        if let Some(c) = &mut self.signer {
            let to_sign = format!(
                "AWS4-HMAC-SHA256-PAYLOAD\n{}\n{}\n{}\n{}\n{}",
                c.date,
                c.scope,
                c.signature,
                hex(&sha256(b"")),
                hex(&hash)
            );
            let expected = hex(&hmac_sha256(&c.key, to_sign.as_bytes()));
            if !constant_time_eq(expected.as_bytes(), signature.as_bytes()) {
                return fail(bad_signature());
            }
            c.signature = expected;
        }
        Ok(())
    }

    /// Reads a chunk header; for the last chunk also the trailer.
    fn start_chunk(&mut self) -> io::Result<()> {
        let line = self.line()?;
        let (size, ext) = line.split_once(';').unwrap_or((&line, ""));
        if size.is_empty() || !size.bytes().all(|c| c.is_ascii_hexdigit()) {
            return fail(bad_chunk());
        }
        let Ok(size) = u64::from_str_radix(size, 16) else {
            return fail(bad_chunk());
        };
        let signature = match (&self.signer, ext.strip_prefix("chunk-signature=")) {
            (Some(_), Some(s)) => s.to_string(),
            (None, None) if ext.is_empty() => String::new(),
            _ => return fail(bad_chunk()),
        };
        if size > 0 {
            self.state = State::InChunk {
                left: size,
                signature,
                hash: Box::default(),
            };
            return Ok(());
        }
        self.check_chunk(&signature, sha256(b""))?;
        self.finish_trailer()?;
        self.state = State::Done;
        let mut rest = [0u8; 1];
        if self.source.read(&mut rest)? != 0 {
            return fail(bad_chunk());
        }
        self.verify()
    }

    fn finish_trailer(&mut self) -> io::Result<()> {
        let mut canonical = String::new();
        let mut sent = None;
        let mut signature = None;
        loop {
            let line = self.line()?;
            if line.is_empty() {
                break;
            }
            let Some((name, value)) = line.split_once(':') else {
                return fail(bad_chunk());
            };
            let (name, value) = (name.to_ascii_lowercase(), value.trim());
            if !self.trailer || signature.is_some() {
                return fail(bad_chunk());
            }
            if name == "x-amz-trailer-signature" {
                signature = Some(value.to_string());
            } else if self.expect.trailer.is_some_and(|a| a.header() == name) && sent.is_none() {
                canonical.push_str(&format!("{name}:{value}\n"));
                sent = Some(value.to_string());
            } else {
                return fail(bad_chunk());
            }
        }
        if let Some(c) = &self.signer
            && self.trailer
        {
            let to_sign = format!(
                "AWS4-HMAC-SHA256-TRAILER\n{}\n{}\n{}\n{}",
                c.date,
                c.scope,
                c.signature,
                hex(&sha256(canonical.as_bytes()))
            );
            let expected = hex(&hmac_sha256(&c.key, to_sign.as_bytes()));
            if !signature.is_some_and(|s| constant_time_eq(expected.as_bytes(), s.as_bytes())) {
                return fail(bad_signature());
            }
        } else if signature.is_some() {
            return fail(bad_chunk());
        }
        match sent {
            Some(v) if !self.checksum_is(&v) => fail(checksum_mismatch()),
            None if self.expect.trailer.is_some() => fail(bad_chunk()),
            _ => Ok(()),
        }
    }

    fn checksum_is(&self, declared: &str) -> bool {
        self.checksum
            .as_ref()
            .is_some_and(|h| h.checksum().value == declared)
    }

    fn verify(&mut self) -> io::Result<()> {
        if self.expect.length.is_some_and(|n| self.length != n) {
            return fail(S3Error::incomplete_body());
        }
        if let Some(h) = &self.declared_sha256
            && *h != hex(&self.sha256.clone().finalize())
        {
            return fail(S3Error::new(
                400,
                "XAmzContentSHA256Mismatch",
                "The body does not match x-amz-content-sha256",
            ));
        }
        if let Some(m) = self.expect.md5
            && m[..] != self.md5.clone().finalize()[..]
        {
            return fail(S3Error::new(
                400,
                "BadDigest",
                "The body does not match Content-MD5",
            ));
        }
        if let Some(c) = &self.expect.checksum
            && !self.checksum_is(&c.value)
        {
            return fail(checksum_mismatch());
        }
        self.verified = true;
        Ok(())
    }
}

fn checksum_mismatch() -> S3Error {
    S3Error::new(400, "BadDigest", "The checksum does not match the body")
}

impl<R: BufRead> Read for Payload<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            match &mut self.state {
                State::Done => return Ok(0),
                State::Plain => {
                    let n = self.source.read(out)?;
                    if n == 0 {
                        self.verify()?;
                        self.state = State::Done;
                    } else {
                        self.account(&out[..n])?;
                    }
                    return Ok(n);
                }
                State::ChunkStart => self.start_chunk()?,
                State::InChunk { left, hash, .. } => {
                    let want = out.len().min(usize::try_from(*left).unwrap_or(usize::MAX));
                    let n = self.source.read(&mut out[..want])?;
                    if n == 0 {
                        return fail(S3Error::incomplete_body());
                    }
                    hash.update(&out[..n]);
                    *left -= n as u64;
                    let finished = *left == 0;
                    self.account(&out[..n])?;
                    if finished
                        && let State::InChunk {
                            signature, hash, ..
                        } = std::mem::replace(&mut self.state, State::ChunkStart)
                    {
                        self.check_chunk(&signature, hash.finalize().into())?;
                        if !self.line()?.is_empty() {
                            return fail(bad_chunk());
                        }
                    }
                    return Ok(n);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The seed and chunk signatures of the chunked upload example in the
    /// Amazon S3 Signature Version 4 documentation.
    fn documented_upload() -> (Context, Vec<u8>) {
        let mut key = hmac_sha256(b"AWS4wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", b"20130524");
        for part in ["us-east-1", "s3", "aws4_request"] {
            key = hmac_sha256(&key, part.as_bytes());
        }
        let context = Context {
            key,
            date: "20130524T000000Z".into(),
            scope: "20130524/us-east-1/s3/aws4_request".into(),
            signature: "4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9".into(),
            payload: "STREAMING-AWS4-HMAC-SHA256-PAYLOAD".into(),
        };
        let mut body = Vec::new();
        for (size, signature) in [
            (
                65536,
                "ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648",
            ),
            (
                1024,
                "0055627c9e194cb4542bae2aa5492e3c1575bbb81b612b7d234b86a503ef5497",
            ),
            (
                0,
                "b6c6ea8a5354eaf15b3cb7646744f4275b71ea724fed81ceb9323e279d449df9",
            ),
        ] {
            body.extend(format!("{size:x};chunk-signature={signature}\r\n").bytes());
            body.extend(std::iter::repeat_n(b'a', size));
            body.extend(b"\r\n");
        }
        (context, body)
    }

    fn read_all(body: &[u8], mode: Mode, expect: Expect) -> Result<(Vec<u8>, Digests)> {
        let mut p = Payload::new(body, mode, expect);
        let mut out = Vec::new();
        p.read_to_end(&mut out)?;
        let d = p.digests()?;
        Ok((out, d))
    }

    fn signed(c: &Context) -> Mode {
        Mode::Chunked {
            signer: Some(c.clone()),
            trailer: false,
        }
    }

    #[test]
    fn signed_chunks() {
        let (context, body) = documented_upload();
        let (out, _) = read_all(&body, signed(&context), Expect::default()).unwrap();
        assert_eq!(out, vec![b'a'; 66560]);

        let mut changed = body.clone();
        changed[200] = b'b';
        let e = read_all(&changed, signed(&context), Expect::default());
        assert_eq!(e.err().map(|e| e.code), Some("SignatureDoesNotMatch"));

        for cut in [10, 1000, body.len() - 2, body.len() - 90] {
            assert!(read_all(&body[..cut], signed(&context), Expect::default()).is_err());
        }
    }

    fn crc32_trailer() -> Expect {
        Expect {
            trailer: Some(Algorithm::Crc32),
            ..Expect::default()
        }
    }

    #[test]
    fn unsigned_trailer_checksum() {
        let unsigned = || Mode::Chunked {
            signer: None,
            trailer: true,
        };
        // CRC32("hello") = 0x3610a686
        let good = b"5\r\nhello\r\n0\r\nx-amz-checksum-crc32:NhCmhg==\r\n\r\n";
        assert_eq!(
            read_all(good, unsigned(), crc32_trailer()).unwrap().0,
            b"hello"
        );
        let bad = b"5\r\nhellO\r\n0\r\nx-amz-checksum-crc32:NhCmhg==\r\n\r\n";
        let e = read_all(bad, unsigned(), crc32_trailer());
        assert_eq!(e.err().map(|e| e.code), Some("BadDigest"));
        // A trailer that was not announced.
        assert!(read_all(good, unsigned(), Expect::default()).is_err());
    }

    /// Damaged bodies must be refused or decode to exactly the signed data;
    /// none may panic.
    #[test]
    fn mutated_chunked_bodies() {
        let good = b"5\r\nhello\r\n6\r\n world\r\n0\r\nx-amz-checksum-crc32:DUoRhQ==\r\n\r\n";
        let mut seed = 1u64;
        let mut random = move |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % n as u64) as usize
        };
        let unsigned = || Mode::Chunked {
            signer: None,
            trailer: true,
        };
        let expect = || Expect {
            length: Some(11),
            trailer: Some(Algorithm::Crc32),
            ..Expect::default()
        };
        assert!(read_all(good, unsigned(), expect()).is_ok());
        for _ in 0..200_000 {
            let mut body = good.to_vec();
            for _ in 0..1 + random(4) {
                if body.is_empty() {
                    break;
                }
                let at = random(body.len());
                match random(4) {
                    0 => body[at] = random(256) as u8,
                    1 => body.insert(at, b"0f;\r\n:="[random(7)]),
                    2 => {
                        body.remove(at);
                    }
                    _ => body.truncate(at.max(1)),
                }
            }
            if let Ok((out, _)) = read_all(&body, unsigned(), expect()) {
                assert_eq!(out, b"hello world");
            }
        }
    }

    #[test]
    fn declared_properties_are_enforced() {
        let wrong = Mode::Plain(Some(hex(&sha256(b"other"))));
        assert!(read_all(b"hello", wrong, Expect::default()).is_err());
        let short = Expect {
            length: Some(6),
            ..Expect::default()
        };
        assert!(read_all(b"hello", Mode::Plain(None), short).is_err());
    }
}
