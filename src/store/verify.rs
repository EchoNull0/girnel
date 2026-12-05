//! Checking stored data against its digest: while it is read, and over a whole
//! data directory.

use super::lock;
use super::multipart::read_info;
use super::*;
use sha2::{Digest, Sha256};
use std::fs::OpenOptions;

const CHUNK: usize = 256 * 1024;

fn damaged() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "stored data does not match its digest",
    )
}

/// A stretch of a stored object. When it is the whole object it is hashed on
/// the way out, and the final chunk is withheld if the digest does not match,
/// so a reader never receives damaged data as a complete answer. A part of an
/// object cannot be checked this way and is returned as stored.
pub struct Data {
    file: File,
    left: u64,
    check: Option<(Box<Sha256>, [u8; 32])>,
    key: String,
}

impl Data {
    /// `length` bytes from `start` of the object that `file` and `meta` describe.
    pub fn new(mut file: File, meta: &Meta, start: u64, length: u64) -> io::Result<Data> {
        file.seek(SeekFrom::Start(start))?;
        let whole = start == 0 && length == meta.size;
        Ok(Data {
            file,
            left: length,
            check: whole.then(|| (Box::new(Sha256::new()), meta.sha256)),
            key: meta.key.clone(),
        })
    }

    /// Bytes still to come.
    pub fn left(&self) -> u64 {
        self.left
    }

    /// The next at most `max` bytes. Call while `left` is not zero, and once
    /// for an empty object so that it is checked too.
    pub fn chunk(&mut self, max: usize) -> io::Result<Vec<u8>> {
        let mut chunk = vec![0; self.left.min(max as u64) as usize];
        self.file.read_exact(&mut chunk)?;
        self.left -= chunk.len() as u64;
        if let Some((hash, want)) = &mut self.check {
            hash.update(&chunk);
            if self.left == 0 && hash.clone().finalize()[..] != want[..] {
                eprintln!("girnel: damaged data in the object {:?}", self.key);
                return Err(damaged());
            }
        }
        Ok(chunk)
    }
}

/// What a scrub looked at and what it found wrong.
#[derive(Debug, Default)]
pub struct Report {
    pub objects: u64,
    pub parts: u64,
    pub bytes: u64,
    pub damaged: Vec<(PathBuf, String)>,
}

impl Report {
    fn bad(&mut self, path: &Path, why: impl ToString) {
        self.damaged.push((path.to_path_buf(), why.to_string()));
    }

    /// Reads a whole object or part file and returns its metadata if sound.
    fn file(&mut self, path: &Path) -> Option<Meta> {
        let checked = File::open(path).and_then(|mut file| {
            let meta = read_meta(&mut file)?;
            let mut data = Data::new(file, &meta, 0, meta.size)?;
            loop {
                data.chunk(CHUNK)?;
                if data.left() == 0 {
                    return Ok(meta);
                }
            }
        });
        match checked {
            Ok(meta) => {
                self.bytes += meta.size;
                Some(meta)
            }
            Err(e) => {
                self.bad(path, e);
                None
            }
        }
    }

    fn bucket(&mut self, dir: &Path) -> io::Result<()> {
        let created = dir.join("created");
        match fs::read_to_string(&created) {
            Ok(text) if text.trim().parse::<u64>().is_ok() => {}
            Ok(_) => self.bad(&created, "not a creation time"),
            Err(e) => self.bad(&created, e),
        }
        for path in entries(&dir.join("objects"))? {
            self.objects += 1;
            if let Some(meta) = self.file(&path)
                && path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .and_then(|n| Version::from_file(n, &meta))
                    .is_none()
            {
                self.bad(&path, "the file name does not belong to its key");
            }
        }
        if let Err(e) = Versioning::read(dir) {
            self.bad(dir, e);
        }
        if let Err(e) = LockConfig::read(dir) {
            self.bad(dir, e);
        }
        if let Err(e) = lifecycle::read(dir) {
            self.bad(dir, e);
        }
        let locks = dir.join(lock::LOCKS);
        if locks.try_exists()? {
            for path in entries(&locks)? {
                let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if let Err(e) = lock::read_change(dir, name) {
                    self.bad(&path, e);
                }
            }
        }
        let changed = dir.join(tags::TAGS);
        if changed.try_exists()? {
            for path in entries(&changed)? {
                let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if let Err(e) = tags::read_change(dir, name) {
                    self.bad(&path, e);
                }
            }
        }
        let uploads = dir.join("uploads");
        if !uploads.try_exists()? {
            return Ok(());
        }
        for upload in entries(&uploads)? {
            let info = upload.join("info");
            // The information file has no data, only metadata with its digest.
            let key = match read_info(&upload) {
                Ok(meta) => Some(meta.key),
                Err(e) => {
                    self.bad(&info, e);
                    None
                }
            };
            for path in entries(&upload)? {
                if path == info {
                    continue;
                }
                self.parts += 1;
                if let Some(meta) = self.file(&path)
                    && key.as_ref().is_some_and(|k| *k != meta.key)
                {
                    self.bad(&path, "the part belongs to another key");
                }
            }
        }
        Ok(())
    }
}

fn entries(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let mut paths = fs::read_dir(dir)?
        .map(|e| e.map(|e| e.path()))
        .collect::<io::Result<Vec<_>>>()?;
    paths.sort();
    Ok(paths)
}

/// Reads every stored byte under the data directory `root` and checks it.
/// Changes nothing. Fails if a server is using the directory.
pub fn scrub(root: &Path) -> io::Result<Report> {
    let lock = OpenOptions::new()
        .read(true)
        .open(root.join("lock"))
        .map_err(|e| io::Error::new(e.kind(), format!("not a girnel data directory: {e}")))?;
    lock.try_lock()
        .map_err(|_| io::Error::other("the data directory is in use by another process"))?;
    let mut report = Report::default();
    for dir in entries(&root.join("buckets"))? {
        let name = dir.file_name().and_then(|n| n.to_str());
        if !name.is_some_and(valid_bucket_name) {
            report.bad(&dir, "not a bucket");
        } else if let Err(e) = report.bucket(&dir) {
            report.bad(&dir, e);
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(s: &Store, key: &str, data: &[u8]) {
        let mut p = Payload::new(data, Mode::Plain(None), Expect::default());
        let free = ObjectLock::default();
        s.put(
            "bkt",
            key,
            Vec::new(),
            Tags::default(),
            free,
            &Precondition::default(),
            &mut p,
        )
        .unwrap();
    }

    fn flip(path: &Path, at: usize) {
        let mut raw = fs::read(path).unwrap();
        raw[at] ^= 1;
        fs::write(path, raw).unwrap();
    }

    fn drain(s: &Store, key: &str, start: u64, length: u64) -> io::Result<u64> {
        let (meta, file, _) = s.get("bkt", key, None).unwrap();
        let mut data = Data::new(file, &meta, start, length)?;
        let mut got = 0;
        loop {
            got += data.chunk(4)?.len() as u64;
            if data.left() == 0 {
                return Ok(got);
            }
        }
    }

    #[test]
    fn damaged_data_is_found() {
        let dir = std::env::temp_dir().join(format!("girnel-test-{}-scrub", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        assert!(scrub(&dir).is_err());
        assert!(!dir.exists(), "a scrub creates nothing");
        let s = Store::open(&dir).unwrap();
        s.create_bucket("bkt").unwrap();
        put(&s, "k", b"0123456789");
        put(&s, "empty", b"");
        let id = s
            .create_upload(
                "bkt",
                "up",
                Vec::new(),
                Tags::default(),
                None,
                ObjectLock::default(),
            )
            .unwrap();
        let mut p = Payload::new(&b"part"[..], Mode::Plain(None), Expect::default());
        s.put_part("bkt", "up", &id, 1, &mut p).unwrap();
        assert!(scrub(&dir).is_err(), "not while the store is open");
        drop(s);

        let report = scrub(&dir).unwrap();
        assert_eq!((report.objects, report.parts, report.bytes), (2, 1, 14));
        assert!(report.damaged.is_empty(), "{:?}", report.damaged);

        let object = dir.join("buckets/bkt/objects").join(object_name("k"));
        let part = dir.join("buckets/bkt/uploads").join(&id).join("part-00001");
        flip(&object, 9);
        flip(&part, 0);
        let report = scrub(&dir).unwrap();
        let found: Vec<_> = report.damaged.iter().map(|d| &d.0).collect();
        assert_eq!(found, [&object, &part]);

        let s = Store::open(&dir).unwrap();
        // The last chunk is withheld.
        assert!(drain(&s, "k", 0, 10).is_err());
        assert_eq!(drain(&s, "k", 2, 8).unwrap(), 8);
        assert_eq!(drain(&s, "empty", 0, 0).unwrap(), 0);
        let always = Precondition::default();
        assert!(
            s.copy(
                ("bkt", "k", None),
                ("bkt", "c"),
                None,
                None,
                None,
                ObjectLock::default(),
                &always,
                |_| Ok(())
            )
            .is_err()
        );
        assert!(
            s.copy_part(("bkt", "k", None), None, ("bkt", "up"), &id, 2, |_| Ok(()))
                .is_err()
        );
        assert_eq!(s.list_parts("bkt", "up", &id).unwrap().len(), 1);
        fs::remove_dir_all(dir).unwrap();
    }
}
