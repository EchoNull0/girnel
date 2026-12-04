//! Storage.
//!
//! ```text
//! DIR/lock
//! DIR/tmp/                      uploads in progress; emptied at start
//! DIR/buckets/NAME/created      creation time, milliseconds
//! DIR/buckets/NAME/objects/H    one file per object, H = hex SHA-256 of the key
//! ```
//!
//! An object file is the data followed by its metadata and a fixed footer, so
//! data and metadata appear together in one rename. There is no separate
//! database: the key index is rebuilt from the object files at start.
//! Everything is flushed before a request is answered.

use crate::body::{Digests, Payload};
use crate::error::{Result, S3Error};
use crate::util::{hex, now_ms, sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, BufRead, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

const MAGIC: &[u8; 8] = b"GIRNEL01";
const FOOTER: u64 = 4 + 32 + 8;
const MAX_META: u64 = 64 * 1024;
pub const MAX_OBJECT: u64 = 5 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq)]
pub struct Meta {
    pub key: String,
    pub size: u64,
    pub modified: u64,
    pub md5: [u8; 16],
    pub sha256: [u8; 32],
    /// Stored response headers (lower-case names), e.g. `content-type`.
    pub headers: Vec<(String, String)>,
}

impl Meta {
    pub fn etag(&self) -> String {
        format!("\"{}\"", hex(&self.md5))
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
        b.is_empty().then_some(Meta {
            key,
            size,
            modified,
            md5,
            sha256,
            headers,
        })
    }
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
}

impl From<&Meta> for Entry {
    fn from(m: &Meta) -> Entry {
        Entry {
            size: m.size,
            modified: m.modified,
            md5: m.md5,
        }
    }
}

struct Bucket {
    created: u64,
    objects: BTreeMap<String, Entry>,
}

pub struct Listing {
    pub objects: Vec<(String, Entry)>,
    pub truncated: bool,
}

pub struct Store {
    root: PathBuf,
    buckets: Mutex<BTreeMap<String, Bucket>>,
    next_tmp: AtomicU64,
    /// Held for the life of the store: one process per directory.
    _lock: File,
}

fn sync_dir(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

fn write_synced(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut f = File::create(path)?;
    f.write_all(data)?;
    f.sync_all()
}

/// A file under `tmp/` that is removed unless it was renamed away.
struct Temp(PathBuf);

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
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
        for dir in fs::read_dir(root.join("buckets"))? {
            let dir = dir?;
            let Ok(name) = dir.file_name().into_string() else {
                continue;
            };
            if !valid_bucket_name(&name) {
                continue;
            }
            let created = fs::read_to_string(dir.path().join("created"))?
                .trim()
                .parse()
                .unwrap_or(0);
            let mut objects = BTreeMap::new();
            for file in fs::read_dir(dir.path().join("objects"))? {
                let path = file?.path();
                let meta = File::open(&path).and_then(|mut f| read_meta(&mut f));
                match meta {
                    Ok(m) if path.file_name() == Some(object_name(&m.key).as_ref()) => {
                        objects.insert(m.key.clone(), Entry::from(&m));
                    }
                    // Left in place for the operator; never deleted here.
                    Ok(_) => eprintln!("girnel: misplaced object file {}", path.display()),
                    Err(e) => eprintln!("girnel: skipping {}: {e}", path.display()),
                }
            }
            buckets.insert(name, Bucket { created, objects });
        }
        Ok(Store {
            root: root.to_path_buf(),
            buckets: Mutex::new(buckets),
            next_tmp: AtomicU64::new(0),
            _lock: lock,
        })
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
        sync_dir(&staging)?;
        fs::rename(&staging, self.bucket_dir(name))?;
        sync_dir(&self.root.join("buckets"))?;
        buckets.insert(
            name.to_string(),
            Bucket {
                created,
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
    pub fn put<R: BufRead>(
        &self,
        bucket: &str,
        key: &str,
        headers: Vec<(String, String)>,
        payload: &mut Payload<R>,
    ) -> Result<(Meta, Digests)> {
        if !self.has_bucket(bucket) {
            return Err(S3Error::no_such_bucket());
        }
        let temp = self.temp();
        let mut file = File::create_new(&temp.0)?;
        let mut chunk = vec![0u8; 256 * 1024];
        let mut written = 0u64;
        loop {
            let n = payload.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            written += n as u64;
            if written > MAX_OBJECT {
                return Err(S3Error::new(400, "EntityTooLarge", "Object too large"));
            }
            file.write_all(&chunk[..n])?;
        }
        let digests = payload.digests()?;
        let meta = Meta {
            key: key.to_string(),
            size: digests.length,
            modified: now_ms(),
            md5: digests.md5,
            sha256: digests.sha256,
            headers,
        };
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
        file.sync_all()?;

        let objects = self.bucket_dir(bucket).join("objects");
        {
            let mut buckets = self.lock();
            let b = buckets
                .get_mut(bucket)
                .ok_or_else(S3Error::no_such_bucket)?;
            fs::rename(&temp.0, objects.join(object_name(key)))?;
            b.objects.insert(key.to_string(), Entry::from(&meta));
        }
        sync_if_present(&objects)?;
        Ok((meta, digests))
    }

    /// The metadata of an object and its file, positioned at the data.
    pub fn get(&self, bucket: &str, key: &str) -> Result<(Meta, File)> {
        let mut file = {
            let buckets = self.lock();
            let b = buckets.get(bucket).ok_or_else(S3Error::no_such_bucket)?;
            if !b.objects.contains_key(key) {
                return Err(S3Error::no_such_key());
            }
            // Opened under the lock; later replacement does not affect it.
            File::open(
                self.bucket_dir(bucket)
                    .join("objects")
                    .join(object_name(key)),
            )?
        };
        let meta = read_meta(&mut file)?;
        if meta.key != key {
            return Err(S3Error::internal("object file holds a different key"));
        }
        Ok((meta, file))
    }

    /// Deleting a key that does not exist succeeds, as in S3.
    pub fn delete(&self, bucket: &str, key: &str) -> Result<()> {
        let objects = self.bucket_dir(bucket).join("objects");
        {
            let mut buckets = self.lock();
            let b = buckets
                .get_mut(bucket)
                .ok_or_else(S3Error::no_such_bucket)?;
            if !b.objects.contains_key(key) {
                return Ok(());
            }
            fs::remove_file(objects.join(object_name(key)))?;
            b.objects.remove(key);
        }
        sync_if_present(&objects)?;
        Ok(())
    }

    /// Up to `max` objects whose keys start with `prefix` and sort after `after`.
    pub fn list(&self, bucket: &str, prefix: &str, after: &str, max: usize) -> Result<Listing> {
        use std::ops::Bound::{Excluded, Included, Unbounded};
        let buckets = self.lock();
        let b = buckets.get(bucket).ok_or_else(S3Error::no_such_bucket)?;
        let from = if after >= prefix {
            Excluded(after)
        } else {
            Included(prefix)
        };
        let mut matching = b
            .objects
            .range::<str, _>((from, Unbounded))
            .take_while(|(k, _)| k.starts_with(prefix));
        let objects: Vec<_> = matching
            .by_ref()
            .take(max)
            .map(|(k, e)| (k.clone(), e.clone()))
            .collect();
        let truncated = max > 0 && matching.next().is_some();
        Ok(Listing { objects, truncated })
    }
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
    use crate::body::{Expect, Mode};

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
            &mut p,
        )
        .map(|r| r.0)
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
        let keys: Vec<_> = s.list("bkt", "", "", 100).unwrap().objects;
        let keys: Vec<_> = keys.iter().map(|k| k.0.as_str()).collect();
        assert_eq!(keys, ["../x", "A", "a", "a/", "a/b", "ü"]);
        let (meta, mut file) = s.get("bkt", "a/b").unwrap();
        let mut data = vec![0; meta.size as usize];
        file.read_exact(&mut data).unwrap();
        assert_eq!(data, b"a/b");
        assert_eq!(s.list("bkt", "a", "a", 1).unwrap().objects[0].0, "a/");
        assert!(s.list("bkt", "a", "a", 1).unwrap().truncated);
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
        assert!(s.put("bkt", "k", Vec::new(), &mut p).is_err());
        assert_eq!(s.get("bkt", "k").unwrap().0.size, 3);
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
        assert_eq!(s.get("bkt", "k").unwrap_err().code, "NoSuchKey");
        assert_eq!(s.delete_bucket("bkt").unwrap_err().code, "BucketNotEmpty");
        assert!(path.exists());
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
