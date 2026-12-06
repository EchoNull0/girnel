//! Storage.
//!
//! ```text
//! DIR/lock
//! DIR/tmp/                      uploads in progress; emptied at start
//! DIR/buckets/NAME/created      creation time, milliseconds
//! DIR/buckets/NAME/versioning   present once versioning has been configured
//! DIR/buckets/NAME/objects/H    one file per object, H = hex SHA-256 of the key
//! DIR/buckets/NAME/objects/H.*  one file per later version (see `version`)
//! DIR/buckets/NAME/uploads/ID/  multipart uploads in progress
//! DIR/buckets/NAME/object-lock  present if the bucket has object lock
//! DIR/buckets/NAME/locks/       changed retentions and holds (see `lock`)
//! DIR/buckets/NAME/lifecycle    lifecycle rules, if any (see `lifecycle`)
//! DIR/buckets/NAME/tags/        changed tags (see `tags`)
//! DIR/buckets/NAME/bucket-tags  tags of the bucket, if any
//! DIR/buckets/NAME/cors         CORS rules, if any (see `cors`)
//! ```
//!
//! An object file is the data followed by its metadata and a fixed footer, so
//! data and metadata appear together in one rename. There is no separate
//! database: the key index is rebuilt from the object files at start.
//! Everything is flushed before a request is answered (see `flush`).

mod condition;
mod cors;
mod flush;
mod lifecycle;
mod lock;
mod multipart;
mod tags;
mod verify;
mod version;

pub use condition::{Precondition, etag_listed};
pub use cors::CorsRule;
pub use lifecycle::{Clock, DAY, Expiration, Form, Noncurrent, Rule, Scope, Swept};
pub use lock::{LockConfig, ObjectLock, Period, Retention, RetentionMode};

pub use multipart::{Chosen, Completion, MAX_PARTS, PartInfo, Upload, UploadChecksum};
pub use tags::{Tags, invalid_tag};
pub use verify::{Data, Report, scrub};
use version::Versions;
pub use version::{Deleted, Listed, Page, Version, Versioning};

use crate::body::{Digests, Expect, Mode, Payload};
use crate::checksum::{Algorithm, Checksum};
use crate::error::{Result, S3Error};
use crate::util::{hex, http_date, now_ms, sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Take, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

const MAGIC: &[u8; 8] = b"GIRNEL02";
const FOOTER: u64 = 4 + 32 + 8;
/// Room for the part sizes of an object with the most parts.
const MAX_META: u64 = 160 * 1024;
pub const MAX_OBJECT: u64 = 5 * 1024 * 1024 * 1024;
/// Entries of `Meta::headers` with this prefix are the store's own notes, not
/// response headers.
pub const PRIVATE: &str = "girnel-";
const CHECKSUM: &str = "girnel-checksum";

#[derive(Debug, Clone, PartialEq)]
pub struct Meta {
    pub key: String,
    pub size: u64,
    pub modified: u64,
    pub md5: [u8; 16],
    pub sha256: [u8; 32],
    /// Stored response headers (lower-case names), e.g. `content-type`.
    pub headers: Vec<(String, String)>,
    /// Sizes of the parts of a multipart upload; empty for a plain object.
    pub parts: Vec<u64>,
}

impl Meta {
    pub fn etag(&self) -> String {
        etag(&self.md5, self.parts.len())
    }

    fn note(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// The checksum kept for the client, if one was asked for.
    pub fn checksum(&self) -> Option<Checksum> {
        self.note(CHECKSUM).and_then(Checksum::decode)
    }

    fn set_checksum(&mut self, checksum: Option<Checksum>) {
        self.headers.retain(|(n, _)| !n.starts_with(PRIVATE));
        if let Some(c) = checksum {
            self.headers.push((CHECKSUM.into(), c.encode()));
        }
    }

    fn encode(&self) -> Vec<u8> {
        fn text(out: &mut Vec<u8>, s: &str) {
            out.extend((s.len() as u32).to_le_bytes());
            out.extend(s.as_bytes());
        }
        let mut out = Vec::new();
        text(&mut out, &self.key);
        out.extend(self.size.to_le_bytes());
        out.extend(self.modified.to_le_bytes());
        out.extend(self.md5);
        out.extend(self.sha256);
        out.extend((self.headers.len() as u32).to_le_bytes());
        for (n, v) in &self.headers {
            text(&mut out, n);
            text(&mut out, v);
        }
        out.extend((self.parts.len() as u32).to_le_bytes());
        for size in &self.parts {
            out.extend(size.to_le_bytes());
        }
        out
    }

    fn decode(mut b: &[u8]) -> Option<Meta> {
        fn take<'a>(b: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
            let (head, tail) = b.split_at_checked(n)?;
            *b = tail;
            Some(head)
        }
        fn array<const N: usize>(b: &mut &[u8]) -> Option<[u8; N]> {
            take(b, N)?.try_into().ok()
        }
        fn text(b: &mut &[u8]) -> Option<String> {
            let n = u32::from_le_bytes(array(b)?) as usize;
            String::from_utf8(take(b, n)?.to_vec()).ok()
        }
        let b = &mut b;
        let key = text(b)?;
        let size = u64::from_le_bytes(array(b)?);
        let modified = u64::from_le_bytes(array(b)?);
        let md5 = array(b)?;
        let sha256 = array(b)?;
        let count = u32::from_le_bytes(array(b)?);
        let mut headers = Vec::new();
        for _ in 0..count {
            headers.push((text(b)?, text(b)?));
        }
        let count = u32::from_le_bytes(array(b)?);
        let mut parts = Vec::new();
        for _ in 0..count {
            parts.push(u64::from_le_bytes(array(b)?));
        }
        b.is_empty().then_some(Meta {
            key,
            size,
            modified,
            md5,
            sha256,
            headers,
            parts,
        })
    }
}

/// The ETag of data with digest `md5`; for a multipart object, `md5` is the
/// digest of the digests of its `parts` parts.
pub fn etag(md5: &[u8; 16], parts: usize) -> String {
    match parts {
        0 => format!("\"{}\"", hex(md5)),
        n => format!("\"{}-{n}\"", hex(md5)),
    }
}

/// The text written as `hex` in a record.
fn unescape(s: &str) -> Option<String> {
    String::from_utf8(unescape_bytes(s)?).ok()
}

fn unescape_bytes(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// Reads and checks the metadata at the end of an object file.
fn read_meta(file: &mut File) -> io::Result<Meta> {
    let corrupt = || io::Error::new(io::ErrorKind::InvalidData, "corrupt object file");
    let length = file.metadata()?.len();
    if length < FOOTER {
        return Err(corrupt());
    }
    let mut footer = [0u8; FOOTER as usize];
    file.seek(SeekFrom::Start(length - FOOTER))?;
    file.read_exact(&mut footer)?;
    if &footer[36..] != MAGIC {
        return Err(corrupt());
    }
    let n = u64::from(u32::from_le_bytes(
        footer[..4].try_into().map_err(|_| corrupt())?,
    ));
    if n > MAX_META || n > length - FOOTER {
        return Err(corrupt());
    }
    let mut raw = vec![0; n as usize];
    file.seek(SeekFrom::Start(length - FOOTER - n))?;
    file.read_exact(&mut raw)?;
    if sha256(&raw) != footer[4..36] {
        return Err(corrupt());
    }
    let meta = Meta::decode(&raw).ok_or_else(corrupt)?;
    if meta.size != length - FOOTER - n {
        return Err(corrupt());
    }
    file.seek(SeekFrom::Start(0))?;
    Ok(meta)
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub size: u64,
    pub modified: u64,
    pub md5: [u8; 16],
    pub parts: usize,
}

impl Entry {
    pub fn etag(&self) -> String {
        etag(&self.md5, self.parts)
    }
}

impl From<&Meta> for Entry {
    fn from(m: &Meta) -> Entry {
        Entry {
            size: m.size,
            modified: m.modified,
            md5: m.md5,
            parts: m.parts.len(),
        }
    }
}

struct Bucket {
    created: u64,
    versioning: Versioning,
    lock: Option<LockConfig>,
    /// Empty if the bucket has no lifecycle.
    lifecycle: Vec<Rule>,
    tags: Tags,
    cors: Vec<CorsRule>,
    objects: BTreeMap<String, Versions>,
}

/// The prefix under which a delimited listing rolls `key` up, if it does.
pub fn rolled_up<'a>(key: &'a str, prefix: &str, delimiter: &str) -> Option<&'a str> {
    if delimiter.is_empty() {
        return None;
    }
    let at = key.get(prefix.len()..)?.find(delimiter)?;
    Some(&key[..prefix.len() + at + delimiter.len()])
}

pub struct Store {
    root: PathBuf,
    buckets: Mutex<BTreeMap<String, Bucket>>,
    next_tmp: AtomicU64,
    /// The sequence number of the newest version.
    sequence: AtomicU64,
    /// What a day of a lifecycle rule is.
    clock: Clock,
    /// Held for the life of the store: one process per directory.
    _lock: File,
}

fn sync_dir(path: &Path) -> io::Result<()> {
    flush::durable(&File::open(path)?)
}

fn write_synced(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut f = File::create(path)?;
    f.write_all(data)?;
    flush::durable(&f)
}

/// A file under `tmp/` that is removed unless it was renamed away.
struct Temp(PathBuf);

impl Drop for Temp {
    fn drop(&mut self) {
        if fs::remove_file(&self.0).is_err() {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

pub fn valid_bucket_name(name: &str) -> bool {
    let b = name.as_bytes();
    let edge = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    (3..=63).contains(&b.len())
        && b.iter().all(|c| edge(c) || *c == b'.' || *c == b'-')
        && b.first().is_some_and(edge)
        && b.last().is_some_and(edge)
        && !["..", ".-", "-."].iter().any(|p| name.contains(p))
        && name.parse::<std::net::Ipv4Addr>().is_err()
}

impl Store {
    pub fn open(root: &Path) -> io::Result<Store> {
        fs::create_dir_all(root.join("buckets"))?;
        let lock = File::create(root.join("lock"))?;
        lock.try_lock()
            .map_err(|_| io::Error::other("the data directory is in use by another process"))?;
        let tmp = root.join("tmp");
        if tmp.exists() {
            fs::remove_dir_all(&tmp)?;
        }
        fs::create_dir(&tmp)?;
        sync_dir(root)?;

        let mut buckets = BTreeMap::new();
        let mut sequence = 0;
        let started = std::time::Instant::now();
        let mut slow = false;
        for dir in fs::read_dir(root.join("buckets"))? {
            let dir = dir?;
            let Ok(name) = dir.file_name().into_string() else {
                continue;
            };
            if !valid_bucket_name(&name) {
                continue;
            }
            let bucket = load_bucket(&dir.path())?;
            for versions in bucket.objects.values() {
                sequence = sequence.max(versions.latest().map_or(0, |v| v.order.0));
            }
            // A large store takes a while to read; say so, since nothing is
            // accepted until it is done.
            if started.elapsed().as_secs() >= 5 {
                slow = true;
                eprintln!(
                    "girnel: loading: bucket {name} read ({} objects), {}s so far",
                    bucket.objects.len(),
                    started.elapsed().as_secs()
                );
            }
            buckets.insert(name, bucket);
        }
        if slow {
            eprintln!(
                "girnel: loaded {} buckets in {}s",
                buckets.len(),
                started.elapsed().as_secs()
            );
        }
        Ok(Store {
            root: root.to_path_buf(),
            buckets: Mutex::new(buckets),
            next_tmp: AtomicU64::new(0),
            sequence: AtomicU64::new(sequence),
            clock: Clock::default(),
            _lock: lock,
        })
    }

    /// Fails if a flush to disk has failed since the process started. Nothing
    /// may be changed then: what is on disk is no longer known.
    pub fn writable(&self) -> Result<()> {
        flush::healthy().map_err(|_| {
            S3Error::internal(
                "A flush to disk failed; changes are refused until the server is restarted",
            )
        })
    }

    /// For tests: the flush after the next `successes` fails.
    pub fn fail_flush_after(&self, successes: u64) {
        flush::fail_after(successes);
    }

    /// Changes the length of a lifecycle day, for tests.
    pub fn set_clock(&mut self, clock: Clock) {
        self.clock = clock;
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<String, Bucket>> {
        // Every change to the map is a single insert or remove made after the
        // file system operation succeeded, so a poisoned map is still sound.
        self.buckets.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn temp(&self) -> Temp {
        let n = self.next_tmp.fetch_add(1, Ordering::Relaxed);
        Temp(self.root.join("tmp").join(n.to_string()))
    }

    fn bucket_dir(&self, name: &str) -> PathBuf {
        self.root.join("buckets").join(name)
    }

    pub fn list_buckets(&self) -> Vec<(String, u64)> {
        self.lock()
            .iter()
            .map(|(n, b)| (n.clone(), b.created))
            .collect()
    }

    pub fn has_bucket(&self, name: &str) -> bool {
        self.lock().contains_key(name)
    }

    pub fn create_bucket(&self, name: &str) -> Result<()> {
        self.new_bucket(name, false)
    }

    /// A bucket with object lock, and so with versioning, from the start.
    pub fn create_locked_bucket(&self, name: &str) -> Result<()> {
        self.new_bucket(name, true)
    }

    fn new_bucket(&self, name: &str, locked: bool) -> Result<()> {
        if !valid_bucket_name(name) {
            return Err(S3Error::new(
                400,
                "InvalidBucketName",
                "The specified bucket is not valid.",
            ));
        }
        let mut buckets = self.lock();
        if buckets.contains_key(name) {
            return Err(S3Error::new(
                409,
                "BucketAlreadyOwnedByYou",
                "You already own this bucket",
            ));
        }
        let staging = self.temp().0.clone();
        fs::create_dir(&staging)?;
        fs::create_dir(staging.join("objects"))?;
        let created = now_ms();
        write_synced(&staging.join("created"), created.to_string().as_bytes())?;
        let mut versioning = Versioning::Never;
        if locked {
            versioning = Versioning::Enabled;
            Versioning::write(&staging, versioning)?;
            lock::prepare(&staging)?;
        }
        sync_dir(&staging)?;
        fs::rename(&staging, self.bucket_dir(name))?;
        sync_dir(&self.root.join("buckets"))?;
        buckets.insert(
            name.to_string(),
            Bucket {
                created,
                versioning,
                lock: locked.then(LockConfig::default),
                lifecycle: Vec::new(),
                tags: Tags::default(),
                cors: Vec::new(),
                objects: BTreeMap::new(),
            },
        );
        Ok(())
    }

    pub fn delete_bucket(&self, name: &str) -> Result<()> {
        let mut buckets = self.lock();
        let bucket = buckets.get(name).ok_or_else(S3Error::no_such_bucket)?;
        // Files the index skipped as corrupt also keep a bucket from going.
        if !bucket.objects.is_empty()
            || fs::read_dir(self.bucket_dir(name).join("objects"))?
                .next()
                .is_some()
        {
            return Err(S3Error::new(
                409,
                "BucketNotEmpty",
                "The bucket you tried to delete is not empty",
            ));
        }
        // Move it out of the way in one step, then remove at leisure.
        let doomed = self.temp().0.clone();
        fs::rename(self.bucket_dir(name), &doomed)?;
        buckets.remove(name);
        sync_dir(&self.root.join("buckets"))?;
        fs::remove_dir_all(&doomed)?;
        Ok(())
    }

    /// Stores the payload under `key`. Nothing becomes visible unless the whole
    /// payload arrives and passes its checks.
    #[allow(clippy::too_many_arguments)]
    pub fn put<R: BufRead>(
        &self,
        bucket: &str,
        key: &str,
        headers: Vec<(String, String)>,
        tags: Tags,
        lock: ObjectLock,
        precondition: &Precondition,
        payload: &mut Payload<R>,
    ) -> Result<(Meta, Digests, Version)> {
        // Spares the upload when the answer is already known; the check that
        // counts is the one made while committing.
        self.check(bucket, key, precondition)?;
        self.new_lock(bucket, lock)?;
        let mut staged = self.stage()?;
        let digests = staged.fill(payload, MAX_OBJECT)?;
        let mut meta = Meta {
            key: key.to_string(),
            size: digests.length,
            modified: now_ms(),
            md5: digests.md5,
            sha256: digests.sha256,
            headers,
            parts: Vec::new(),
        };
        meta.set_checksum(digests.checksum.clone());
        tags.note(&mut meta.headers)?;
        self.new_lock(bucket, lock)?.note(&mut meta.headers);
        staged.seal(&meta)?;
        let version = self.commit(bucket, &staged, &meta, precondition)?;
        Ok((meta, digests, version))
    }

    /// Copies an object, replacing its headers or tags when they are given. The
    /// copy keeps the kind of checksum of the source unless another is asked for.
    #[allow(clippy::too_many_arguments)]
    pub fn copy(
        &self,
        from: (&str, &str, Option<&str>),
        to: (&str, &str),
        headers: Option<Vec<(String, String)>>,
        tags: Option<Tags>,
        algorithm: Option<Algorithm>,
        lock: ObjectLock,
        precondition: &Precondition,
        check: impl FnOnce(&Meta) -> Result<()>,
    ) -> Result<(Meta, Version, Option<String>)> {
        let (source, file, source_version) = self.get(from.0, from.1, from.2)?;
        check(&source)?;
        if !self.has_bucket(to.0) {
            return Err(S3Error::no_such_bucket());
        }
        if source.size > MAX_OBJECT {
            return Err(S3Error::invalid_request(
                "The copy source is larger than 5 GiB; copy it in parts",
            ));
        }
        self.check(to.0, to.1, precondition)?;
        self.new_lock(to.0, lock)?;
        let mut staged = self.stage()?;
        let mut payload = reread(file, source.size);
        if let Some(a) = algorithm.or(source.checksum().map(|c| c.algorithm)) {
            payload.compute(a)?;
        }
        let digests = staged.fill(&mut payload, MAX_OBJECT)?;
        if digests.sha256 != source.sha256 {
            return Err(S3Error::internal("the copy source is damaged"));
        }
        let tags = match tags {
            Some(tags) => tags,
            None => Tags::of(&source).ok_or_else(|| S3Error::internal("unreadable tags"))?,
        };
        let mut meta = Meta {
            key: to.1.to_string(),
            size: digests.length,
            modified: now_ms(),
            md5: digests.md5,
            sha256: digests.sha256,
            headers: headers.unwrap_or(source.headers),
            parts: Vec::new(),
        };
        meta.set_checksum(digests.checksum);
        tags.note(&mut meta.headers)?;
        // The copy is locked as asked, never as its source was.
        self.new_lock(to.0, lock)?.note(&mut meta.headers);
        staged.seal(&meta)?;
        let version = self.commit(to.0, &staged, &meta, precondition)?;
        Ok((meta, version, source_version))
    }

    fn stage(&self) -> Result<Staged> {
        let temp = self.temp();
        let file = File::create_new(&temp.0)?;
        Ok(Staged { temp, file })
    }

    /// Whether a change under `key` would be allowed now.
    fn check(&self, bucket: &str, key: &str, precondition: &Precondition) -> Result<()> {
        let buckets = self.lock();
        let b = buckets.get(bucket).ok_or_else(S3Error::no_such_bucket)?;
        precondition.check(b.objects.get(key).and_then(Versions::current))
    }

    /// Makes a sealed file the object named in its metadata.
    fn commit(
        &self,
        bucket: &str,
        staged: &Staged,
        meta: &Meta,
        precondition: &Precondition,
    ) -> Result<Version> {
        let version = {
            let mut buckets = self.lock();
            let b = buckets
                .get_mut(bucket)
                .ok_or_else(S3Error::no_such_bucket)?;
            // Under the same lock as the change, so nothing comes between.
            precondition.check(b.objects.get(&meta.key).and_then(Versions::current))?;
            self.install(bucket, b, &staged.temp.0, meta, false)?
        };
        sync_if_present(&self.bucket_dir(bucket).join("objects"))?;
        Ok(version)
    }
}

/// Reads a bucket directory into its index.
fn load_bucket(dir: &Path) -> io::Result<Bucket> {
    let created = fs::read_to_string(dir.join("created"))?
        .trim()
        .parse()
        .unwrap_or(0);
    let mut versioning = Versioning::read(dir)?;
    let lock = LockConfig::read(dir)?;
    if lock.is_some() && versioning != Versioning::Enabled {
        eprintln!(
            "girnel: {} has object lock; treating its versioning as enabled",
            dir.display()
        );
        versioning = Versioning::Enabled;
    }
    let directory = dir.join("objects");
    let mut objects = load_objects(dir, &directory)?;
    for (key, versions) in &mut objects {
        // Left by a stop between making a `null` version and removing the one
        // it replaced.
        for old in versions.replaced() {
            let name = old.file_name(key);
            fs::remove_file(directory.join(&name))?;
            versions.remove(old.order);
            sync_dir(&directory)?;
            if old.recorded {
                tags::forget(dir, &name);
            }
        }
        if versioning == Versioning::Never && versions.latest().is_some_and(|v| v.order != (0, 0)) {
            eprintln!(
                "girnel: {} holds versions but no versioning state; treating it as suspended",
                dir.display()
            );
            versioning = Versioning::Suspended;
        }
    }
    Ok(Bucket {
        created,
        versioning,
        lock,
        lifecycle: lifecycle::read(dir)?,
        tags: tags::read_bucket(dir)?,
        cors: cors::read(dir)?,
        objects,
    })
}

/// How many object files are read at once at start. Reading them is mostly
/// waiting for the disk, so more than there are processors.
const LOADERS: usize = 16;

/// Reads the object files in `directory` of the bucket in `dir`.
fn load_objects(dir: &Path, directory: &Path) -> io::Result<BTreeMap<String, Versions>> {
    let files = Mutex::new(fs::read_dir(directory)?);
    let objects = Mutex::new(BTreeMap::<String, Versions>::new());
    let failed = AtomicBool::new(false);
    let load = || -> io::Result<()> {
        let mut paths = Vec::with_capacity(BATCH);
        let mut found = Vec::with_capacity(BATCH);
        while !failed.load(Ordering::Relaxed) {
            for file in held(&files).by_ref().take(BATCH) {
                paths.push(file?.path());
            }
            if paths.is_empty() {
                break;
            }
            for path in paths.drain(..) {
                found.extend(load_object(dir, &path)?);
            }
            let mut objects = held(&objects);
            for (key, version) in found.drain(..) {
                objects.entry(key).or_default().insert(version);
            }
        }
        Ok(())
    };
    std::thread::scope(|scope| {
        let loaders: Vec<_> = (0..LOADERS)
            .map(|_| scope.spawn(|| load().inspect_err(|_| failed.store(true, Ordering::Relaxed))))
            .collect();
        loaders.into_iter().try_for_each(|loader| {
            loader
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
        })
    })?;
    Ok(objects.into_inner().unwrap_or_else(PoisonError::into_inner))
}

/// Files a loader takes at a time.
const BATCH: usize = 64;

fn held<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The version that one object file holds; `None` if it holds none.
fn load_object(dir: &Path, path: &Path) -> io::Result<Option<(String, Version)>> {
    let meta = match File::open(path).and_then(|mut f| read_meta(&mut f)) {
        Ok(meta) => meta,
        // Left in place for the operator; never deleted here.
        Err(e) => {
            eprintln!("girnel: skipping {}: {e}", path.display());
            return Ok(None);
        }
    };
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let Some(mut version) = Version::from_file(name, &meta) else {
        eprintln!("girnel: misplaced object file {}", path.display());
        return Ok(None);
    };
    if let Some(changed) = lock::read_change(dir, name)? {
        version.lock = changed;
    }
    if let Some((stamp, changed)) = tags::read_change(dir, name)?
        && stamp == version.stamp
    {
        version.tags = changed;
        version.recorded = true;
    }
    Ok(Some((meta.key, version)))
}

/// A file being written under `tmp/`.
struct Staged {
    temp: Temp,
    file: File,
}

impl Staged {
    /// Appends the whole payload, of at most `max` bytes.
    fn fill<R: BufRead>(&mut self, payload: &mut Payload<R>, max: u64) -> Result<Digests> {
        let mut chunk = vec![0u8; 256 * 1024];
        let mut written = 0u64;
        loop {
            let n = payload.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            written += n as u64;
            if written > max {
                return Err(S3Error::new(400, "EntityTooLarge", "Object too large"));
            }
            self.file.write_all(&chunk[..n])?;
        }
        payload.digests()
    }

    /// Appends the metadata and flushes.
    fn seal(&mut self, meta: &Meta) -> Result<()> {
        seal(&mut self.file, meta)
    }
}

/// Appends the metadata and footer to a file holding the data, and flushes.
fn seal(file: &mut File, meta: &Meta) -> Result<()> {
    let raw = meta.encode();
    if raw.len() as u64 > MAX_META {
        return Err(S3Error::new(
            400,
            "MetadataTooLarge",
            "Metadata is too large",
        ));
    }
    file.write_all(&raw)?;
    file.write_all(&(raw.len() as u32).to_le_bytes())?;
    file.write_all(&sha256(&raw))?;
    file.write_all(MAGIC)?;
    flush::durable(file)?;
    Ok(())
}

/// `length` bytes of a stored file as a payload.
fn reread(file: File, length: u64) -> Payload<BufReader<Take<File>>> {
    let expect = Expect {
        length: Some(length),
        ..Expect::default()
    };
    let source = BufReader::with_capacity(256 * 1024, file.take(length));
    Payload::new(source, Mode::Plain(None), expect)
}

fn object_name(key: &str) -> String {
    hex(&sha256(key.as_bytes()))
}

/// The bucket can be deleted between a change and the flush of its directory;
/// then there is nothing left to flush.
fn sync_if_present(dir: &Path) -> io::Result<()> {
    match sync_dir(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("girnel-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn put(s: &Store, key: &str, data: &[u8]) -> Result<Meta> {
        let mut p = Payload::new(data, Mode::Plain(None), Expect::default());
        s.put(
            "bkt",
            key,
            vec![("content-type".into(), "a/b".into())],
            Tags::default(),
            ObjectLock::default(),
            &Precondition::default(),
            &mut p,
        )
        .map(|r| r.0)
    }

    fn current(s: &Store, key: &str) -> (Meta, File) {
        let (meta, file, _) = s.get("bkt", key, None).unwrap();
        (meta, file)
    }

    #[test]
    fn objects_survive_reopening() {
        let dir = scratch("reopen");
        let s = Store::open(&dir).unwrap();
        s.create_bucket("bkt").unwrap();
        // Keys that a plain directory tree could not hold side by side.
        for key in ["a", "a/b", "A", "../x", "a/", "ü"] {
            put(&s, key, key.as_bytes()).unwrap();
        }
        assert!(Store::open(&dir).is_err(), "second process must be refused");
        drop(s);
        let s = Store::open(&dir).unwrap();
        let keys: Vec<_> = s.list("bkt", "", "", "", 100).unwrap().items;
        let keys: Vec<_> = keys.iter().map(|k| k.0.as_str()).collect();
        assert_eq!(keys, ["../x", "A", "a", "a/", "a/b", "ü"]);
        let (meta, mut file) = current(&s, "a/b");
        let mut data = vec![0; meta.size as usize];
        file.read_exact(&mut data).unwrap();
        assert_eq!(data, b"a/b");
        assert_eq!(s.list("bkt", "a", "", "a", 1).unwrap().items[0].0, "a/");
        assert!(s.list("bkt", "a", "", "a", 1).unwrap().truncated);
        assert_eq!(s.delete_bucket("bkt").unwrap_err().code, "BucketNotEmpty");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_upload_leaves_the_old_object() {
        let dir = scratch("failed");
        let s = Store::open(&dir).unwrap();
        s.create_bucket("bkt").unwrap();
        put(&s, "k", b"old").unwrap();
        let expect = Expect {
            length: Some(100),
            ..Expect::default()
        };
        let mut p = Payload::new(&b"new"[..], Mode::Plain(None), expect);
        let always = Precondition::default();
        let free = ObjectLock::default();
        assert!(
            s.put(
                "bkt",
                "k",
                Vec::new(),
                Tags::default(),
                free,
                &always,
                &mut p
            )
            .is_err()
        );
        assert_eq!(current(&s, "k").0.size, 3);
        assert_eq!(fs::read_dir(dir.join("tmp")).unwrap().count(), 0);
        fs::remove_dir_all(dir).unwrap();
    }

    /// Of many writers that all want to be first, exactly one is; and of many
    /// that want to replace one version, exactly one does.
    #[test]
    fn conditional_writers_cannot_both_win() {
        let dir = scratch("race");
        let s = Store::open(&dir).unwrap();
        s.create_bucket("bkt").unwrap();
        let race = |precondition: &Precondition| {
            let start = std::sync::Barrier::new(8);
            std::thread::scope(|scope| {
                let writers: Vec<_> = (0..8u8)
                    .map(|n| {
                        let (s, start) = (&s, &start);
                        scope.spawn(move || {
                            let data = [n; 1000];
                            let mut p =
                                Payload::new(&data[..], Mode::Plain(None), Expect::default());
                            start.wait();
                            let free = ObjectLock::default();
                            s.put(
                                "bkt",
                                "k",
                                Vec::new(),
                                Tags::default(),
                                free,
                                precondition,
                                &mut p,
                            )
                            .map_err(|e| e.code)
                            .map(|r| r.0.md5)
                        })
                    })
                    .collect();
                let results: Vec<_> = writers.into_iter().map(|w| w.join().unwrap()).collect();
                let won: Vec<_> = results.iter().filter_map(|r| r.as_ref().ok()).collect();
                assert_eq!(won.len(), 1, "{results:?}");
                assert!(
                    results
                        .iter()
                        .all(|r| matches!(r, Ok(_) | Err("PreconditionFailed")))
                );
                assert_eq!(&current(&s, "k").0.md5, won[0]);
            });
        };
        for _ in 0..20 {
            race(&Precondition {
                if_none_match: Some("*".into()),
                ..Precondition::default()
            });
            put(&s, "k", b"base").unwrap();
            race(&Precondition {
                if_match: Some(current(&s, "k").0.etag()),
                ..Precondition::default()
            });
            s.delete("bkt", "k", None, false, &Precondition::default())
                .unwrap();
        }
        assert_eq!(fs::read_dir(dir.join("tmp")).unwrap().count(), 0);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn damaged_metadata_is_detected_and_kept() {
        let dir = scratch("damaged");
        let s = Store::open(&dir).unwrap();
        s.create_bucket("bkt").unwrap();
        put(&s, "k", b"data").unwrap();
        drop(s);
        let path = dir.join("buckets/bkt/objects").join(object_name("k"));
        let mut raw = fs::read(&path).unwrap();
        raw[10] ^= 1;
        fs::write(&path, raw).unwrap();
        let s = Store::open(&dir).unwrap();
        assert_eq!(s.get("bkt", "k", None).unwrap_err().code, "NoSuchKey");
        assert_eq!(s.delete_bucket("bkt").unwrap_err().code, "BucketNotEmpty");
        assert!(path.exists());
        fs::remove_dir_all(dir).unwrap();
    }

    /// Paging a delimited listing must give what grouping all keys gives.
    #[test]
    fn delimited_paging() {
        let dir = scratch("delimited");
        let s = Store::open(&dir).unwrap();
        s.create_bucket("bkt").unwrap();
        let keys = [
            "a",
            "a/",
            "a/1",
            "a/2",
            "a0",
            "b/c/d",
            "b/c/e",
            "b/f",
            "c//",
            "d\u{d7ff}x",
            "d\u{d7ff}y",
            "e\u{10ffff}1",
            "e\u{10ffff}2",
            "f",
            "//x",
        ];
        for key in keys {
            put(&s, key, b"").unwrap();
        }
        let mut sorted = keys.to_vec();
        sorted.sort_unstable();
        for delimiter in ["", "/", "\u{d7ff}", "\u{10ffff}", "c/", "zz"] {
            for prefix in ["", "a", "a/", "b/", "b/c", "z"] {
                let mut want: Vec<&str> = sorted
                    .iter()
                    .filter(|k| k.starts_with(prefix))
                    .map(|k| rolled_up(k, prefix, delimiter).unwrap_or(k))
                    .collect();
                want.dedup();
                for max in 1..5 {
                    let (mut got, mut after) = (Vec::new(), String::new());
                    loop {
                        let page = s.list("bkt", prefix, delimiter, &after, max).unwrap();
                        let mut items: Vec<String> = page.items.into_iter().map(|o| o.0).collect();
                        items.extend(page.prefixes);
                        items.sort_unstable();
                        assert!(items.len() <= max);
                        got.extend(items);
                        if !page.truncated {
                            break;
                        }
                        after = page.last.unwrap().0;
                    }
                    assert_eq!(got, want, "{prefix:?} {delimiter:?} {max}");
                }
            }
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn bucket_names() {
        for good in ["abc", "a.b-c", "123"] {
            assert!(valid_bucket_name(good), "{good}");
        }
        for bad in [
            "ab", "Abc", "a_c", "-ab", "ab.", "a..b", "a.-b", "a-.b", "1.2.3.4", "a/b", "..",
        ] {
            assert!(!valid_bucket_name(bad), "{bad}");
        }
    }
}
