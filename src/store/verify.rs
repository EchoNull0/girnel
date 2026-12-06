//! Checking stored data against its digest: while it is read, and over a whole
//! data directory.

use super::lock;
use super::multipart::read_info;
use super::*;
use sha2::{Digest, Sha256};
use std::fs::OpenOptions;
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicUsize, Ordering};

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
    /// Files and uploads that a server removed during a live scrub, before they
    /// could be checked.
    pub gone: u64,
    pub damaged: Vec<(PathBuf, String)>,
    /// A server may be changing the directory.
    live: bool,
    /// How many files are read at once.
    jobs: usize,
}

/// How often a live scrub looks again at a name that was missing and is back.
const RETRIES: usize = 3;

impl Report {
    fn bad(&mut self, path: &Path, why: impl ToString) {
        self.damaged.push((path.to_path_buf(), why.to_string()));
    }

    /// Whether `error` only says that a running server has removed `path`
    /// since it was seen. The server removes and replaces whole files and
    /// directories, by one rename or unlink each.
    fn removed(&self, path: &Path, error: &io::Error) -> bool {
        self.live
            && error.kind() == io::ErrorKind::NotFound
            && fs::symlink_metadata(path).is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
    }

    /// Runs `read` on `path`; `None` if `path` was removed meanwhile. A name
    /// that is back after it was missing has been written again, and is read
    /// again.
    fn present<T>(
        &self,
        path: &Path,
        read: impl Fn(&Path) -> io::Result<T>,
    ) -> Option<io::Result<T>> {
        let mut tries = 0;
        loop {
            match read(path) {
                Err(e) if self.removed(path, &e) => return None,
                Err(e) if self.live && e.kind() == io::ErrorKind::NotFound && tries < RETRIES => {
                    tries += 1
                }
                other => return Some(other),
            }
        }
    }

    /// For a file that every bucket or upload directory `dir` has: after it
    /// could not be found, reports it unless the directory went with it. The
    /// same directory seen before and after cannot have been moved in between.
    fn required(&mut self, dir: &Path, file: &Path) {
        let seen = || fs::symlink_metadata(dir).ok().map(|m| (m.dev(), m.ino()));
        let before = seen();
        let absent = fs::symlink_metadata(file).is_err_and(|e| e.kind() == io::ErrorKind::NotFound);
        if absent && before.is_some() && seen() == before {
            self.bad(file, "missing");
        }
    }

    /// Calls `check` on each of `paths`, up to `jobs` of them at once, and adds
    /// up what they found, with the damage in the order of `paths`.
    fn each(&mut self, paths: &[PathBuf], check: impl Fn(&mut Report, &Path) + Sync) {
        let jobs = self.jobs.min(paths.len());
        if jobs <= 1 {
            for path in paths {
                check(self, path);
            }
            return;
        }
        let live = self.live;
        let next = AtomicUsize::new(0);
        let work = || {
            let mut report = Report {
                live,
                ..Report::default()
            };
            let mut damaged = Vec::new();
            loop {
                let at = next.fetch_add(1, Ordering::Relaxed);
                let Some(path) = paths.get(at) else {
                    return (report, damaged);
                };
                check(&mut report, path);
                damaged.extend(report.damaged.drain(..).map(|found| (at, found)));
            }
        };
        let mut damaged = Vec::new();
        std::thread::scope(|scope| {
            let workers: Vec<_> = (0..jobs).map(|_| scope.spawn(work)).collect();
            for worker in workers {
                let (report, found) = worker
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
                self.objects += report.objects;
                self.parts += report.parts;
                self.bytes += report.bytes;
                self.gone += report.gone;
                damaged.extend(found);
            }
        });
        damaged.sort_by_key(|(at, _)| *at);
        self.damaged
            .extend(damaged.into_iter().map(|(_, found)| found));
    }

    /// Reads a whole object or part file.
    fn file(&mut self, path: &Path) -> Seen {
        let checked = self.present(path, |path| {
            let mut file = File::open(path)?;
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
            Some(Ok(meta)) => {
                self.bytes += meta.size;
                Seen::Sound(meta)
            }
            Some(Err(e)) => {
                self.bad(path, e);
                Seen::Damaged
            }
            None => {
                self.gone += 1;
                Seen::Gone
            }
        }
    }

    fn bucket(&mut self, dir: &Path) -> io::Result<()> {
        let created = dir.join("created");
        match self.present(&created, |p| fs::read_to_string(p)) {
            Some(Ok(text)) if text.trim().parse::<u64>().is_ok() => {}
            Some(Ok(_)) => self.bad(&created, "not a creation time"),
            Some(Err(e)) => self.bad(&created, e),
            None => self.required(dir, &created),
        }
        self.each(&entries(&dir.join("objects"))?, Report::object);
        if let Err(e) = Versioning::read(dir) {
            self.bad(dir, e);
        }
        if let Err(e) = LockConfig::read(dir) {
            self.bad(dir, e);
        }
        if let Err(e) = lifecycle::read(dir) {
            self.bad(dir, e);
        }
        if let Err(e) = tags::read_bucket(dir) {
            self.bad(dir, e);
        }
        if let Err(e) = cors::read(dir) {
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
            match self.upload(&upload) {
                // Completed or aborted.
                Err(e) if self.removed(&upload, &e) => self.gone += 1,
                other => other?,
            }
        }
        Ok(())
    }

    fn upload(&mut self, upload: &Path) -> io::Result<()> {
        let info = upload.join("info");
        // The information file has no data, only metadata with its digest.
        let key = match self.present(&info, |_| read_info(upload)) {
            Some(Ok(meta)) => Some(meta.key),
            Some(Err(e)) => {
                self.bad(&info, e);
                None
            }
            None => {
                self.required(upload, &info);
                None
            }
        };
        let mut parts = entries(upload)?;
        parts.retain(|path| *path != info);
        self.each(&parts, |report, path| report.part(path, key.as_deref()));
        Ok(())
    }

    fn object(&mut self, path: &Path) {
        let seen = self.file(path);
        self.objects += u64::from(!matches!(seen, Seen::Gone));
        if let Seen::Sound(meta) = seen
            && path
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| Version::from_file(n, &meta))
                .is_none()
        {
            self.bad(path, "the file name does not belong to its key");
        }
    }

    fn part(&mut self, path: &Path, key: Option<&str>) {
        let seen = self.file(path);
        self.parts += u64::from(!matches!(seen, Seen::Gone));
        if let Seen::Sound(meta) = seen
            && key.is_some_and(|k| k != meta.key)
        {
            self.bad(path, "the part belongs to another key");
        }
    }
}

enum Seen {
    Sound(Meta),
    Damaged,
    Gone,
}

fn entries(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let mut paths = fs::read_dir(dir)?
        .map(|e| e.map(|e| e.path()))
        .collect::<io::Result<Vec<_>>>()?;
    paths.sort();
    Ok(paths)
}

/// Reads every stored byte under the data directory `root` and checks it.
/// Changes nothing. Fails if a server is using the directory, unless `live`:
/// then a server may go on changing it, and what is written or removed during
/// the scrub may or may not be checked. Up to `jobs` object or part files are
/// read at once.
pub fn scrub(root: &Path, live: bool, jobs: usize) -> io::Result<Report> {
    let lock = OpenOptions::new()
        .read(true)
        .open(root.join("lock"))
        .map_err(|e| io::Error::new(e.kind(), format!("not a girnel data directory: {e}")))?;
    if !live {
        lock.try_lock()
            .map_err(|_| io::Error::other("the data directory is in use by another process"))?;
    }
    let mut report = Report {
        live,
        jobs,
        ..Report::default()
    };
    let started = std::time::Instant::now();
    let mut told = 0;
    for dir in entries(&root.join("buckets"))? {
        // Progress on stderr once a bucket is done, for a scrub that goes on.
        if started.elapsed().as_secs() >= told + 10 {
            told = started.elapsed().as_secs();
            eprintln!(
                "girnel: scrub: {} objects, {} bytes checked, {told}s so far",
                report.objects, report.bytes
            );
        }
        let name = dir.file_name().and_then(|n| n.to_str());
        if !name.is_some_and(valid_bucket_name) {
            report.bad(&dir, "not a bucket");
        } else if let Err(e) = report.bucket(&dir) {
            if report.removed(&dir, &e) {
                report.gone += 1;
            } else {
                report.bad(&dir, e);
            }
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
        assert!(scrub(&dir, false, 4).is_err());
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
        assert!(
            scrub(&dir, false, 4).is_err(),
            "not while the store is open"
        );
        drop(s);

        let report = scrub(&dir, false, 4).unwrap();
        assert_eq!((report.objects, report.parts, report.bytes), (2, 1, 14));
        assert!(report.damaged.is_empty(), "{:?}", report.damaged);

        let object = dir.join("buckets/bkt/objects").join(object_name("k"));
        let part = dir.join("buckets/bkt/uploads").join(&id).join("part-00001");
        flip(&object, 9);
        flip(&part, 0);
        let report = scrub(&dir, false, 4).unwrap();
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

    #[test]
    fn reading_at_once_finds_the_same_in_the_same_order() {
        let dir = std::env::temp_dir().join(format!("girnel-test-{}-jobs", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let s = Store::open(&dir).unwrap();
        s.create_bucket("bkt").unwrap();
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
        for n in 1..=20 {
            put(&s, &format!("k{n}"), b"0123456789");
            let mut p = Payload::new(&b"part"[..], Mode::Plain(None), Expect::default());
            s.put_part("bkt", "up", &id, n, &mut p).unwrap();
        }
        drop(s);
        let objects = entries(&dir.join("buckets/bkt/objects")).unwrap();
        let upload = dir.join("buckets/bkt/uploads").join(&id);
        let mut broken: Vec<_> = objects.iter().step_by(3).cloned().collect();
        broken.extend(
            (1..=20)
                .step_by(4)
                .map(|n| upload.join(format!("part-{n:05}"))),
        );
        for path in &broken {
            flip(path, 0);
        }
        for jobs in [1, 3, 64] {
            let report = scrub(&dir, false, jobs).unwrap();
            let found: Vec<_> = report.damaged.iter().map(|d| d.0.clone()).collect();
            assert_eq!(found, broken, "{jobs} jobs");
            assert_eq!((report.objects, report.parts), (20, 20));
            assert_eq!(report.bytes, (20 - 7) * 10 + (20 - 5) * 4);
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_live_scrub_forgives_only_what_is_gone() {
        let dir = std::env::temp_dir().join(format!("girnel-test-{}-live", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let s = Store::open(&dir).unwrap();
        s.create_bucket("bkt").unwrap();
        put(&s, "k", b"0123456789");
        let objects = dir.join("buckets/bkt/objects");
        let mut report = Report {
            live: true,
            ..Report::default()
        };
        assert!(matches!(report.file(&objects.join("removed")), Seen::Gone));
        assert!(report.damaged.is_empty());
        // A name that stays and leads nowhere is damage.
        let dangling = objects.join("dangling");
        std::os::unix::fs::symlink(dir.join("nowhere"), &dangling).unwrap();
        assert!(matches!(report.file(&dangling), Seen::Damaged));
        fs::remove_file(&dangling).unwrap();
        // So is a missing file in a bucket that is still there.
        fs::remove_file(dir.join("buckets/bkt/created")).unwrap();
        let found = scrub(&dir, true, 4).unwrap();
        assert_eq!((found.objects, found.damaged.len()), (1, 1));
        let upload = dir.join("buckets/bkt/uploads/left");
        fs::create_dir_all(&upload).unwrap();
        assert_eq!(scrub(&dir, true, 4).unwrap().damaged.len(), 2);
        drop(s);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_live_scrub_finds_nothing_wrong_with_a_busy_store() {
        use std::sync::atomic::AtomicBool;
        let dir = std::env::temp_dir().join(format!("girnel-test-{}-busy", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let s = Store::open(&dir).unwrap();
        s.create_bucket("bkt").unwrap();
        let stop = AtomicBool::new(false);
        let (scrubs, gone) = std::thread::scope(|scope| {
            // Objects that come, change and go.
            scope.spawn(|| {
                let always = Precondition::default();
                for n in 0.. {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let key = format!("k{}", n % 5);
                    put(&s, &key, &[7; 1000]);
                    if n % 3 == 0 {
                        s.delete("bkt", &key, None, false, &always).unwrap();
                    }
                }
            });
            // Uploads and whole buckets that come and go.
            scope.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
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
                    s.abort_upload("bkt", "up", &id).unwrap();
                    s.create_bucket("brief").unwrap();
                    s.delete_bucket("brief").unwrap();
                }
            });
            let started = std::time::Instant::now();
            let (mut scrubs, mut gone, mut found) = (0, 0, Vec::new());
            while found.is_empty() && started.elapsed() < std::time::Duration::from_secs(3) {
                let report = scrub(&dir, true, 4).unwrap();
                scrubs += 1;
                gone += report.gone;
                found = report.damaged;
            }
            stop.store(true, Ordering::Relaxed);
            assert!(found.is_empty(), "{found:?}");
            (scrubs, gone)
        });
        eprintln!("{scrubs} live scrubs, {gone} things gone under them");
        drop(s);
        fs::remove_dir_all(dir).unwrap();
    }
}
