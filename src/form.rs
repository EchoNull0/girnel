//! `multipart/form-data`, read as it arrives: the fields into memory within a
//! limit, the file as a stream.

use crate::error::{Result, S3Error};
use std::io::{self, BufRead, Read};
use std::time::Instant;

/// How much is taken from the source at a time.
const CHUNK: usize = 128 * 1024;
/// What may follow the file: fields that are ignored.
const MAX_AFTER: u64 = 64 * 1024;

pub fn malformed() -> S3Error {
    S3Error::new(
        400,
        "MalformedPOSTRequest",
        "The body of your POST request is not well-formed multipart/form-data",
    )
}

/// The boundary named by a `multipart/form-data` content type.
pub fn boundary(content_type: &str) -> Option<&str> {
    content_type.split(';').skip(1).find_map(|p| {
        let (name, value) = p.split_once('=')?;
        let value = value.trim();
        let value = value
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .unwrap_or(value);
        // RFC 2046 allows 1 to 70 characters.
        (name.trim().eq_ignore_ascii_case("boundary")
            && (1..=70).contains(&value.len())
            && value.bytes().all(|c| c.is_ascii_graphic() || c == b' '))
        .then_some(value)
    })
}

/// What the headers of a part say about it.
pub struct Head {
    pub name: String,
    pub filename: Option<String>,
}

pub struct Form<R> {
    source: R,
    /// CRLF, two hyphens and the boundary: what ends the content of a part.
    delimiter: Vec<u8>,
    buffer: Vec<u8>,
    /// Where the unread part of the buffer begins.
    start: usize,
    /// How many unread bytes are known to be content.
    ready: usize,
    /// A delimiter follows the ready bytes.
    found: bool,
    /// Until when more is taken from the source, while the sender is unknown.
    deadline: Option<Instant>,
}

impl<R: BufRead> Form<R> {
    /// Reads up to the first part. `budget` is what is left for everything
    /// held in memory, and `deadline` when the reading has to be over, unless
    /// it is lifted by `take_time`.
    pub fn new(
        source: R,
        boundary: &str,
        budget: &mut usize,
        deadline: Option<Instant>,
    ) -> Result<Form<R>> {
        let mut form = Form {
            source,
            delimiter: format!("\r\n--{boundary}").into_bytes(),
            // So that the first boundary reads like the others.
            buffer: b"\r\n".to_vec(),
            start: 0,
            ready: 0,
            found: false,
            deadline,
        };
        if !form.value(budget)?.is_empty() {
            return Err(malformed());
        }
        Ok(form)
    }

    /// Lets the rest arrive in its own time.
    pub fn take_time(&mut self) {
        self.deadline = None;
    }

    fn unread(&self) -> &[u8] {
        &self.buffer[self.start..]
    }

    /// Takes more from the source; a body that has ended is incomplete.
    fn more(&mut self) -> io::Result<()> {
        self.buffer.drain(..self.start);
        self.start = 0;
        // A single wait is bounded by the source; this bounds their sum.
        if self.deadline.is_some_and(|d| Instant::now() >= d) {
            return Err(
                S3Error::new(400, "RequestTimeout", "The form took too long to arrive").into(),
            );
        }
        let data = self.source.fill_buf()?;
        if data.is_empty() {
            return Err(S3Error::incomplete_body().into());
        }
        let n = data.len().min(CHUNK);
        self.buffer.extend_from_slice(&data[..n]);
        self.source.consume(n);
        Ok(())
    }

    /// Makes content ready, unless the delimiter comes first.
    fn scan(&mut self) -> io::Result<()> {
        while self.ready == 0 && !self.found {
            let unread = self.unread();
            let size = self.delimiter.len();
            let at = unread
                .windows(size)
                .position(|w| w[0] == b'\r' && w == self.delimiter);
            match at {
                Some(at) => (self.ready, self.found) = (at, true),
                // The last bytes may be the start of a delimiter.
                None if unread.len() >= size => self.ready = unread.len() - (size - 1),
                None => self.more()?,
            }
        }
        Ok(())
    }

    fn take(&mut self, n: usize) {
        self.start += n;
        self.ready -= n;
    }

    fn exactly<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        while self.unread().len() < N {
            self.more()?;
        }
        let mut out = [0; N];
        out.copy_from_slice(&self.unread()[..N]);
        self.start += N;
        Ok(out)
    }

    /// Passes the delimiter that was found; `false` if it closed the form.
    fn pass(&mut self) -> Result<bool> {
        self.start += self.delimiter.len();
        self.found = false;
        match &self.exactly::<2>()? {
            b"\r\n" => Ok(true),
            b"--" => Ok(false),
            _ => Err(malformed()),
        }
    }

    /// The content of a part, to be followed by `next`.
    pub fn value(&mut self, budget: &mut usize) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        loop {
            self.scan()?;
            if self.ready == 0 {
                return Ok(out);
            }
            spend(budget, self.ready)?;
            out.extend_from_slice(&self.buffer[self.start..self.start + self.ready]);
            self.take(self.ready);
        }
    }

    /// The headers of the next part; `None` after the last.
    pub fn next(&mut self, budget: &mut usize) -> Result<Option<Head>> {
        if !self.pass()? {
            return Ok(None);
        }
        let mut head = None;
        loop {
            let end = loop {
                match self.unread().windows(2).position(|w| w == b"\r\n") {
                    Some(end) => break end,
                    None if self.unread().len() > *budget => return Err(too_large()),
                    None => self.more()?,
                }
            };
            spend(budget, end + 2)?;
            let line = std::str::from_utf8(&self.unread()[..end]).map_err(|_| malformed())?;
            if line.is_empty() {
                self.start += 2;
                return head.map(Some).ok_or_else(malformed);
            }
            let (name, value) = line.split_once(':').ok_or_else(malformed)?;
            if name.eq_ignore_ascii_case("content-disposition")
                && head.replace(disposition(value)?).is_some()
            {
                return Err(malformed());
            }
            self.start += end + 2;
        }
    }

    /// The content of the current part as the file of the form, which must
    /// have from `min` to `max` bytes. What follows it is read and ignored.
    pub fn file(self, min: u64, max: u64) -> File<R> {
        File {
            form: self,
            size: 0,
            min,
            max,
            ended: false,
        }
    }
}

fn too_large() -> S3Error {
    S3Error::new(
        400,
        "MaxPostPreDataLengthExceeded",
        "Your POST request fields preceding the upload file were too large",
    )
}

fn spend(budget: &mut usize, n: usize) -> Result<()> {
    *budget = budget.checked_sub(n).ok_or_else(too_large)?;
    Ok(())
}

/// `form-data; name="..."; filename="..."`. As browsers write it, a quoted
/// value runs to the next quote: they send a quote in a name as `%22`.
fn disposition(value: &str) -> Result<Head> {
    let (kind, mut rest) = value.split_once(';').ok_or_else(malformed)?;
    if !kind.trim().eq_ignore_ascii_case("form-data") {
        return Err(malformed());
    }
    let (mut name, mut filename) = (None, None);
    while !rest.trim().is_empty() {
        let (parameter, after) = rest.split_once('=').ok_or_else(malformed)?;
        let (value, after) = match after.strip_prefix('"') {
            Some(quoted) => {
                let (value, after) = quoted.split_once('"').ok_or_else(malformed)?;
                let after = after.trim_start();
                match after.strip_prefix(';') {
                    Some(after) => (value, after),
                    None if after.is_empty() => (value, after),
                    None => return Err(malformed()),
                }
            }
            None => {
                let (value, after) = after.split_once(';').unwrap_or((after, ""));
                (value.trim(), after)
            }
        };
        let slot = match parameter.trim().to_ascii_lowercase().as_str() {
            "name" => Some(&mut name),
            "filename" => Some(&mut filename),
            _ => None,
        };
        if slot.is_some_and(|s| s.replace(value.to_string()).is_some()) {
            return Err(malformed());
        }
        rest = after;
    }
    Ok(Head {
        name: name.ok_or_else(malformed)?,
        filename,
    })
}

pub struct File<R> {
    form: Form<R>,
    size: u64,
    min: u64,
    max: u64,
    ended: bool,
}

impl<R: BufRead> File<R> {
    /// Checks what comes after the content.
    fn finish(&mut self) -> Result<()> {
        if self.size < self.min {
            return Err(S3Error::new(
                400,
                "EntityTooSmall",
                "Your proposed upload is smaller than the minimum allowed size",
            ));
        }
        let more = self.form.pass()?;
        let mut after = self.form.unread().len() as u64;
        let mut tail = self.form.unread().to_vec();
        // To the end of the body: a request cut off stores nothing.
        loop {
            let data = self.form.source.fill_buf()?;
            if data.is_empty() {
                break;
            }
            let n = data.len();
            after += n as u64;
            if after > MAX_AFTER {
                return Err(malformed());
            }
            tail.extend_from_slice(data);
            self.form.source.consume(n);
        }
        if more {
            let mut close = self.form.delimiter.clone();
            close.extend_from_slice(b"--");
            if !tail.windows(close.len()).any(|w| w == close) {
                return Err(malformed());
            }
        }
        Ok(())
    }
}

impl<R: BufRead> BufRead for File<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if !self.ended {
            self.form.scan()?;
            if self.size + self.form.ready as u64 > self.max {
                return Err(S3Error::new(
                    400,
                    "EntityTooLarge",
                    "Your proposed upload exceeds the maximum allowed size",
                )
                .into());
            }
            if self.form.ready == 0 {
                self.finish()?;
                self.ended = true;
            }
        }
        let n = if self.ended { 0 } else { self.form.ready };
        Ok(&self.form.buffer[self.form.start..self.form.start + n])
    }

    fn consume(&mut self, n: usize) {
        self.size += n as u64;
        self.form.take(n);
    }
}

impl<R: BufRead> Read for File<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let data = self.fill_buf()?;
        let n = data.len().min(out.len());
        out[..n].copy_from_slice(&data[..n]);
        self.consume(n);
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufReader;

    fn body(content: &[u8]) -> Vec<u8> {
        let mut b =
            b"--XyZ\r\nContent-Disposition: form-data; name=\"key\"\r\n\r\na/b\r\n--XyZ\r\n\
            content-disposition: form-data; name=\"file\"; filename=\"c; d.txt\"\r\n\
            Content-Type: text/plain\r\n\r\n"
                .to_vec();
        b.extend_from_slice(content);
        b.extend_from_slice(
            b"\r\n--XyZ\r\nContent-Disposition: form-data; name=\"submit\"\r\n\r\nGo\r\n--XyZ--\r\n",
        );
        b
    }

    fn read(body: &[u8], step: usize, min: u64, max: u64) -> Result<Vec<u8>> {
        let mut budget = 4096;
        let source = BufReader::with_capacity(step, body);
        let mut form = Form::new(source, "XyZ", &mut budget, None)?;
        let head = form.next(&mut budget)?.unwrap();
        assert_eq!((head.name.as_str(), head.filename), ("key", None));
        assert_eq!(form.value(&mut budget)?, b"a/b");
        let head = form.next(&mut budget)?.unwrap();
        assert_eq!(head.name, "file");
        assert_eq!(head.filename.as_deref(), Some("c; d.txt"));
        let mut out = Vec::new();
        form.file(min, max).read_to_end(&mut out)?;
        Ok(out)
    }

    #[test]
    fn content_survives_any_chunking() {
        // Looks like the delimiter without being it.
        let content = b"\r\n--Xy\r\r\n-\r\n--XyY\r\n".repeat(7);
        let whole = body(&content);
        for step in (1..40).chain([8192]) {
            assert_eq!(read(&whole, step, 0, 1 << 20).unwrap(), content, "{step}");
        }
        assert_eq!(read(&body(b""), 3, 0, 0).unwrap(), b"");
    }

    #[test]
    fn sizes_are_enforced() {
        let whole = body(b"hello");
        let code = |min, max| read(&whole, 4, min, max).map_err(|e| e.code);
        assert!(code(5, 5).is_ok());
        assert_eq!(code(6, 10).unwrap_err(), "EntityTooSmall");
        assert_eq!(code(0, 4).unwrap_err(), "EntityTooLarge");
    }

    #[test]
    fn a_cut_body_is_refused() {
        let whole = body(b"hello");
        // The final CRLF is an epilogue and may be absent.
        for cut in 0..whole.len() - 2 {
            let mut budget = 4096;
            let attempt = (|| -> Result<()> {
                let mut form = Form::new(&whole[..cut], "XyZ", &mut budget, None)?;
                form.next(&mut budget)?;
                form.value(&mut budget)?;
                form.next(&mut budget)?;
                form.file(0, 100).read_to_end(&mut Vec::new())?;
                Ok(())
            })();
            assert!(attempt.is_err(), "{cut}");
        }
    }

    #[test]
    fn memory_is_bounded() {
        let mut long = b"--XyZ\r\nContent-Disposition: form-data; name=\"k\"\r\n\r\n".to_vec();
        long.extend(vec![b'a'; 10_000]);
        let mut budget = 1000;
        let mut form = Form::new(&long[..], "XyZ", &mut budget, None).unwrap();
        form.next(&mut budget).unwrap();
        let e = form.value(&mut budget).unwrap_err();
        assert_eq!(e.code, "MaxPostPreDataLengthExceeded");
        let mut header = b"--XyZ\r\n".to_vec();
        header.extend(vec![b'a'; 10_000]);
        let mut budget = 1000;
        let mut form = Form::new(&header[..], "XyZ", &mut budget, None).unwrap();
        assert!(form.next(&mut budget).is_err());
    }

    #[test]
    fn boundaries() {
        let of = |v| boundary(v);
        assert_eq!(of("multipart/form-data; boundary=abc"), Some("abc"));
        assert_eq!(of("multipart/form-data; Boundary=\"a b\""), Some("a b"));
        assert_eq!(of("multipart/form-data"), None);
        assert_eq!(of("multipart/form-data; boundary="), None);
    }

    #[test]
    fn a_form_that_is_late_is_refused() {
        let all = body(b"content");
        let late = Some(Instant::now());
        let mut budget = 4096;
        let source = BufReader::with_capacity(1, &all[..]);
        let error = Form::new(source, "XyZ", &mut budget, late).err().unwrap();
        assert_eq!(error.code, "RequestTimeout");

        // Once the time is lifted, the rest is read.
        let soon = Some(Instant::now() + std::time::Duration::from_secs(60));
        let source = BufReader::with_capacity(1, &all[..]);
        let mut form = Form::new(source, "XyZ", &mut budget, soon).unwrap();
        form.deadline = late;
        assert!(form.next(&mut budget).is_err());
        let source = BufReader::with_capacity(1, &all[..]);
        let mut form = Form::new(source, "XyZ", &mut budget, soon).unwrap();
        form.deadline = late;
        form.take_time();
        assert!(form.next(&mut budget).unwrap().is_some());
    }
}
