//! Multipart uploads.
//!
//! ```text
//! DIR/buckets/NAME/uploads/ID/info        key, start time and headers
//! DIR/buckets/NAME/uploads/ID/part-00001  one file per part, like an object
//! ```
//!
//! Completing an upload writes the parts, checked against their digests, into
//! one new object file, so reading an object never depends on its upload.

use super::*;
use crate::checksum::Hasher;
use crate::util::now_ms;
use md5::{Digest, Md5};
use sha2::Sha256;

pub const MAX_PARTS: u32 = 10_000;
const MIN_PART: u64 = 5 * 1024 * 1024;
const MAX_MULTIPART: u64 = 5 * 1024 * 1024 * 1024 * 1024;
/// Notes in an upload's information: the checksum its object will have.
const ALGORITHM: &str = "girnel-checksum-algorithm";
const WHOLE: &str = "girnel-checksum-whole";

/// The checksum an upload was created to produce.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct UploadChecksum {
    pub algorithm: Algorithm,
    /// Over the whole data, or composed from the checksums of the parts.
    pub whole: bool,
}

impl UploadChecksum {
    pub fn kind(&self) -> &'static str {
        if self.whole {
            "FULL_OBJECT"
        } else {
            "COMPOSITE"
        }
    }

    fn of(info: &Meta) -> Option<UploadChecksum> {
        Some(UploadChecksum {
            algorithm: Algorithm::from_name(info.note(ALGORITHM)?)?,
            whole: info.note(WHOLE).is_some(),
        })
    }
}

#[derive(Debug, Clone)]
pub struct Upload {
    pub id: String,
    pub key: String,
    pub initiated: u64,
}

#[derive(Debug, Clone)]
pub struct PartInfo {
    pub number: u32,
    pub size: u64,
    pub modified: u64,
    pub md5: [u8; 16],
    pub checksum: Option<Checksum>,
}

/// A part as named by the request that completes an upload.
pub struct Chosen {
    pub number: u32,
    pub etag: String,
    pub checksum: Option<Checksum>,
}

/// What the request that completes an upload says beyond its parts.
#[derive(Default)]
pub struct Completion {
    pub size: Option<u64>,
    /// The checksum the object must turn out to have.
    pub checksum: Option<Checksum>,
    /// `COMPOSITE` or `FULL_OBJECT`.
    pub kind: Option<String>,
    pub precondition: Precondition,
}

fn bad_checksum() -> S3Error {
    S3Error::new(400, "BadDigest", "The checksum does not match the object")
}

fn check_declared(completion: &Completion, actual: Option<&Checksum>) -> Result<()> {
    if completion
        .checksum
        .as_ref()
        .is_some_and(|c| actual != Some(c))
    {
        return Err(bad_checksum());
    }
    if let Some(kind) = &completion.kind
        && actual.map(Checksum::kind) != Some(kind.as_str())
    {
        return Err(S3Error::invalid_request(
            "The upload has a different checksum type",
        ));
    }
    Ok(())
}

fn no_such_upload() -> S3Error {
    S3Error::new(404, "NoSuchUpload", "The specified upload does not exist")
}

fn invalid_part() -> S3Error {
    S3Error::new(
        400,
        "InvalidPart",
        "A listed part was not found or does not match",
    )
}

/// An upload id is a file name made here; nothing else may reach the disk.
fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

fn unhex(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    u128::from_str_radix(s, 16).ok().map(u128::to_be_bytes)
}

fn part_name(number: u32) -> String {
    format!("part-{number:05}")
}

pub(super) fn read_info(dir: &Path) -> io::Result<Meta> {
    read_meta(&mut File::open(dir.join("info"))?)
}

fn missing(e: io::Error, otherwise: S3Error) -> S3Error {
    if e.kind() == io::ErrorKind::NotFound {
        otherwise
    } else {
        e.into()
    }
}

impl Store {
    fn uploads_dir(&self, bucket: &str) -> PathBuf {
        self.bucket_dir(bucket).join("uploads")
    }

    /// The directory and information of an upload of `key`.
    fn upload(&self, bucket: &str, key: &str, id: &str) -> Result<(PathBuf, Meta)> {
        if !self.has_bucket(bucket) {
            return Err(S3Error::no_such_bucket());
        }
        if !valid_id(id) {
            return Err(no_such_upload());
        }
        let dir = self.uploads_dir(bucket).join(id);
        let info = read_info(&dir).map_err(|e| missing(e, no_such_upload()))?;
        if info.key != key {
            return Err(no_such_upload());
        }
        Ok((dir, info))
    }

    pub fn create_upload(
        &self,
        bucket: &str,
        key: &str,
        mut headers: Vec<(String, String)>,
        tags: Tags,
        checksum: Option<UploadChecksum>,
        lock: ObjectLock,
    ) -> Result<String> {
        // Refused now if the bucket cannot lock; the default is applied when
        // the upload completes.
        self.new_lock(bucket, lock)?;
        tags.note(&mut headers)?;
        lock.note(&mut headers);
        if let Some(c) = checksum {
            headers.push((ALGORITHM.into(), c.algorithm.name().into()));
            if c.whole {
                headers.push((WHOLE.into(), String::new()));
            }
        }
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).map_err(|_| S3Error::internal("no random numbers"))?;
        let id = hex(&random);
        let staging = self.temp();
        fs::create_dir(&staging.0)?;
        let info = Meta {
            key: key.to_string(),
            size: 0,
            modified: now_ms(),
            md5: [0; 16],
            sha256: [0; 32],
            headers,
            parts: Vec::new(),
        };
        seal(&mut File::create_new(staging.0.join("info"))?, &info)?;
        sync_dir(&staging.0)?;
        let uploads = self.uploads_dir(bucket);
        {
            let buckets = self.lock();
            if !buckets.contains_key(bucket) {
                return Err(S3Error::no_such_bucket());
            }
            match fs::create_dir(&uploads) {
                Ok(()) => sync_dir(&self.bucket_dir(bucket))?,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
            fs::rename(&staging.0, uploads.join(&id))?;
        }
        sync_if_present(&uploads)?;
        Ok(id)
    }

    pub fn upload_checksum(
        &self,
        bucket: &str,
        key: &str,
        id: &str,
    ) -> Result<Option<UploadChecksum>> {
        Ok(UploadChecksum::of(&self.upload(bucket, key, id)?.1))
    }

    pub fn put_part<R: BufRead>(
        &self,
        bucket: &str,
        key: &str,
        id: &str,
        number: u32,
        payload: &mut Payload<R>,
    ) -> Result<(PartInfo, Digests)> {
        self.store_part(bucket, key, id, number, payload, None)
    }

    /// `put_part`, refusing data whose SHA-256 is not `expected`.
    fn store_part<R: BufRead>(
        &self,
        bucket: &str,
        key: &str,
        id: &str,
        number: u32,
        payload: &mut Payload<R>,
        expected: Option<[u8; 32]>,
    ) -> Result<(PartInfo, Digests)> {
        let (dir, info) = self.upload(bucket, key, id)?;
        // Every part gets a checksum, to compare with the one a completion
        // may list: the upload's, else the request's, else CRC32.
        match UploadChecksum::of(&info) {
            Some(c) => payload.compute(c.algorithm)?,
            None if payload.algorithm().is_none() => payload.compute(Algorithm::Crc32)?,
            None => {}
        }
        let mut staged = self.stage()?;
        let digests = staged.fill(payload, MAX_OBJECT)?;
        if expected.is_some_and(|e| e != digests.sha256) {
            return Err(S3Error::internal("the copy source is damaged"));
        }
        let mut meta = Meta {
            key: key.to_string(),
            size: digests.length,
            modified: now_ms(),
            md5: digests.md5,
            sha256: digests.sha256,
            headers: Vec::new(),
            parts: Vec::new(),
        };
        meta.set_checksum(digests.checksum.clone());
        staged.seal(&meta)?;
        {
            let _guard = self.lock();
            fs::rename(&staged.temp.0, dir.join(part_name(number)))
                .map_err(|e| missing(e, no_such_upload()))?;
        }
        sync_if_present(&dir)?;
        let info = PartInfo {
            number,
            size: meta.size,
            modified: meta.modified,
            md5: meta.md5,
            checksum: digests.checksum.clone(),
        };
        Ok((info, digests))
    }

    /// Stores `range` (start and length; the whole object if `None`) of an
    /// object as a part.
    pub fn copy_part(
        &self,
        from: (&str, &str, Option<&str>),
        range: Option<(u64, u64)>,
        to: (&str, &str),
        id: &str,
        number: u32,
        check: impl FnOnce(&Meta) -> Result<()>,
    ) -> Result<(PartInfo, Option<String>)> {
        let (source, mut file, source_version) = self.get(from.0, from.1, from.2)?;
        check(&source)?;
        let (start, length) = range.unwrap_or((0, source.size));
        if start
            .checked_add(length)
            .is_none_or(|end| end > source.size)
        {
            return Err(S3Error::new(
                416,
                "InvalidRange",
                "The copy range is outside the source",
            ));
        }
        if length > MAX_OBJECT {
            return Err(S3Error::invalid_request("A part is limited to 5 GiB"));
        }
        file.seek(SeekFrom::Start(start))?;
        let mut payload = reread(file, length);
        // Only a copy of the whole source can be checked against its digest.
        let expected = (start == 0 && length == source.size).then_some(source.sha256);
        let stored = self.store_part(to.0, to.1, id, number, &mut payload, expected)?;
        Ok((stored.0, source_version))
    }

    /// Joins the chosen parts into the object and ends the upload.
    pub fn complete_upload(
        &self,
        bucket: &str,
        key: &str,
        id: &str,
        chosen: &[Chosen],
        completion: &Completion,
    ) -> Result<(Meta, Option<String>)> {
        if chosen.is_empty() {
            return Err(S3Error::malformed_xml());
        }
        if chosen.windows(2).any(|w| w[0].number > w[1].number) {
            return Err(S3Error::new(
                400,
                "InvalidPartOrder",
                "Parts must be listed in ascending order",
            ));
        }
        // As in S3, a part listed again replaces its earlier mention.
        let chosen: Vec<&Chosen> = chosen
            .chunk_by(|a, b| a.number == b.number)
            .filter_map(|same| same.last())
            .collect();
        let (dir, info) = match self.upload(bucket, key, id) {
            Err(e) if e.code == "NoSuchUpload" => {
                let done = self.already_completed(bucket, key, &chosen).ok_or(e)?;
                check_declared(completion, done.0.checksum().as_ref())?;
                return Ok(done);
            }
            other => other?,
        };
        self.check(bucket, key, &completion.precondition)?;
        let wanted = UploadChecksum::of(&info);
        // Check every part before copying any.
        let open = |c: &Chosen| -> Result<(Meta, File)> {
            if !(1..=MAX_PARTS).contains(&c.number) {
                return Err(invalid_part());
            }
            let mut file = File::open(dir.join(part_name(c.number)))
                .map_err(|e| missing(e, invalid_part()))?;
            let meta = read_meta(&mut file)?;
            if c.etag.trim_matches('"') != hex(&meta.md5) {
                return Err(invalid_part());
            }
            if c.checksum.is_some() && c.checksum != meta.checksum() {
                return Err(invalid_part());
            }
            Ok((meta, file))
        };
        let mut sizes = Vec::with_capacity(chosen.len());
        let mut digests = Md5::new();
        let mut composite = wanted
            .filter(|w| !w.whole)
            .map(|w| Hasher::new(w.algorithm));
        for &c in &chosen {
            let (meta, _) = open(c)?;
            sizes.push(meta.size);
            digests.update(meta.md5);
            if let Some(composite) = &mut composite {
                let part = meta
                    .checksum()
                    .filter(|p| p.algorithm == composite.algorithm())
                    .and_then(|p| p.raw())
                    .ok_or_else(invalid_part)?;
                composite.update(&part);
            }
        }
        if sizes[..sizes.len() - 1].iter().any(|&s| s < MIN_PART) {
            return Err(S3Error::new(
                400,
                "EntityTooSmall",
                "Every part but the last must be at least 5 MiB",
            ));
        }
        let size: u64 = sizes.iter().sum();
        if size > MAX_MULTIPART {
            return Err(S3Error::new(400, "EntityTooLarge", "Object too large"));
        }
        if completion.size.is_some_and(|n| n != size) {
            return Err(S3Error::invalid_request(
                "The parts do not add up to x-amz-mp-object-size",
            ));
        }

        let mut staged = self.stage()?;
        let mut whole = Sha256::new();
        let mut covering = wanted.filter(|w| w.whole).map(|w| Hasher::new(w.algorithm));
        let mut chunk = vec![0u8; 256 * 1024];
        for (c, expected) in chosen.iter().zip(&sizes) {
            // A part replaced since the check above fails here.
            let (meta, file) = open(c)?;
            if meta.size != *expected {
                return Err(invalid_part());
            }
            let mut payload = reread(file, meta.size);
            loop {
                let n = payload.read(&mut chunk)?;
                if n == 0 {
                    break;
                }
                whole.update(&chunk[..n]);
                if let Some(h) = &mut covering {
                    h.update(&chunk[..n]);
                }
                staged.file.write_all(&chunk[..n])?;
            }
            if payload.digests()?.sha256 != meta.sha256 {
                return Err(S3Error::internal("a stored part is damaged"));
            }
        }
        let checksum = match (covering, composite) {
            (Some(h), _) => Some(h.checksum()),
            (None, Some(h)) => {
                let mut c = h.checksum();
                c.value = format!("{}-{}", c.value, sizes.len());
                Some(c)
            }
            (None, None) => None,
        };
        check_declared(completion, checksum.as_ref())?;
        let asked =
            ObjectLock::of(&info).ok_or_else(|| S3Error::internal("unreadable object lock"))?;
        let tags = Tags::of(&info).ok_or_else(|| S3Error::internal("unreadable tags"))?;
        let mut meta = Meta {
            key: key.to_string(),
            size,
            modified: now_ms(),
            md5: digests.finalize().into(),
            sha256: whole.finalize().into(),
            headers: info.headers,
            parts: sizes,
        };
        meta.set_checksum(checksum);
        tags.note(&mut meta.headers)?;
        self.new_lock(bucket, asked)?.note(&mut meta.headers);
        staged.seal(&meta)?;

        let objects = self.bucket_dir(bucket).join("objects");
        let doomed = self.temp();
        let version = {
            let mut buckets = self.lock();
            let b = buckets
                .get_mut(bucket)
                .ok_or_else(S3Error::no_such_bucket)?;
            // Aborted or completed by someone else in the meantime?
            if !dir.join("info").exists() {
                return Err(no_such_upload());
            }
            completion
                .precondition
                .check(b.objects.get(key).and_then(Versions::current))?;
            let version = self.install(bucket, b, &staged.temp.0, &meta, false)?;
            fs::rename(&dir, &doomed.0)?;
            (b.versioning == Versioning::Enabled).then(|| version.id())
        };
        sync_if_present(&objects)?;
        sync_if_present(&self.uploads_dir(bucket))?;
        fs::remove_dir_all(&doomed.0)?;
        Ok((meta, version))
    }

    /// A client that lost the answer to a completion asks again: succeed if
    /// the object under `key` is what these parts make.
    fn already_completed(
        &self,
        bucket: &str,
        key: &str,
        chosen: &[&Chosen],
    ) -> Option<(Meta, Option<String>)> {
        let (meta, _, version) = self.get(bucket, key, None).ok()?;
        let mut digests = Md5::new();
        for c in chosen {
            digests.update(unhex(c.etag.trim_matches('"'))?);
        }
        let md5: [u8; 16] = digests.finalize().into();
        let version = version.filter(|v| v != "null");
        (meta.parts.len() == chosen.len() && meta.md5 == md5).then_some((meta, version))
    }

    pub fn abort_upload(&self, bucket: &str, key: &str, id: &str) -> Result<()> {
        self.abort_upload_if(bucket, key, id, |_| true).map(|_| ())
    }

    /// `abort_upload`, doing nothing unless `still` holds of the bucket in one
    /// step with the change. Whether the upload was aborted.
    pub(super) fn abort_upload_if(
        &self,
        bucket: &str,
        key: &str,
        id: &str,
        still: impl FnOnce(&Bucket) -> bool,
    ) -> Result<bool> {
        let (dir, _) = self.upload(bucket, key, id)?;
        let doomed = self.temp();
        {
            let buckets = self.lock();
            if !still(buckets.get(bucket).ok_or_else(S3Error::no_such_bucket)?) {
                return Ok(false);
            }
            fs::rename(&dir, &doomed.0).map_err(|e| missing(e, no_such_upload()))?;
        }
        sync_if_present(&self.uploads_dir(bucket))?;
        fs::remove_dir_all(&doomed.0)?;
        Ok(true)
    }

    /// The parts uploaded so far, by number.
    pub fn list_parts(&self, bucket: &str, key: &str, id: &str) -> Result<Vec<PartInfo>> {
        let (dir, _) = self.upload(bucket, key, id)?;
        let mut parts = Vec::new();
        for entry in fs::read_dir(&dir).map_err(|e| missing(e, no_such_upload()))? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(number) = name
                .to_str()
                .and_then(|n| n.strip_prefix("part-"))
                .and_then(|n| n.parse().ok())
            else {
                continue;
            };
            let meta = read_meta(&mut File::open(entry.path())?)?;
            parts.push(PartInfo {
                number,
                size: meta.size,
                modified: meta.modified,
                md5: meta.md5,
                checksum: meta.checksum(),
            });
        }
        parts.sort_by_key(|p| p.number);
        Ok(parts)
    }

    /// Every upload in progress, by key and then start time.
    pub fn list_uploads(&self, bucket: &str) -> Result<Vec<Upload>> {
        if !self.has_bucket(bucket) {
            return Err(S3Error::no_such_bucket());
        }
        let entries = match fs::read_dir(self.uploads_dir(bucket)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            other => other?,
        };
        let mut uploads = Vec::new();
        for entry in entries {
            let entry = entry?;
            let Ok(id) = entry.file_name().into_string() else {
                continue;
            };
            match read_info(&entry.path()) {
                Ok(info) => uploads.push(Upload {
                    id,
                    key: info.key,
                    initiated: info.modified,
                }),
                // Ended while we were looking.
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => eprintln!("girnel: skipping upload {id}: {e}"),
            }
        }
        uploads.sort_by(|a, b| (&a.key, a.initiated, &a.id).cmp(&(&b.key, b.initiated, &b.id)));
        Ok(uploads)
    }
}
