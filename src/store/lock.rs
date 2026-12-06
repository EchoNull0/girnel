//! Object lock: retention periods and legal holds on versions, and the default
//! retention of a bucket.
//!
//! What a version is created with is part of its metadata, so object and
//! protection appear in one rename. A later change is written to
//! `locks/NAME`, named after the file of the version, and takes the place of
//! what the metadata says. A record that cannot be read stops the store from
//! opening: guessing could remove a protection.

use super::*;

/// The private header under which an object file keeps its first lock.
const NOTE: &str = "girnel-lock";
const CONFIG: &str = "object-lock";
pub(super) const LOCKS: &str = "locks";
const DAY: u64 = 24 * 60 * 60 * 1000;
pub const MAX_DAYS: u32 = 36_500;
pub const MAX_YEARS: u32 = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetentionMode {
    /// Can be lifted by a request that says it bypasses governance.
    Governance,
    /// Cannot be shortened or lifted through the API by anyone.
    Compliance,
}

impl RetentionMode {
    pub fn name(self) -> &'static str {
        match self {
            RetentionMode::Governance => "GOVERNANCE",
            RetentionMode::Compliance => "COMPLIANCE",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "GOVERNANCE" => Some(RetentionMode::Governance),
            "COMPLIANCE" => Some(RetentionMode::Compliance),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retention {
    pub mode: RetentionMode,
    /// Milliseconds since 1970.
    pub until: u64,
}

/// The protection of one version.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ObjectLock {
    pub retention: Option<Retention>,
    /// `None`: a legal hold was never set either way.
    pub hold: Option<bool>,
}

impl ObjectLock {
    pub fn is_empty(&self) -> bool {
        *self == ObjectLock::default()
    }

    /// Whether the version may be removed for good at time `now`.
    pub(super) fn allows_removal(&self, bypass: bool, now: u64) -> Result<()> {
        let retained = self
            .retention
            .is_some_and(|r| r.until > now && !(bypass && r.mode == RetentionMode::Governance));
        if retained || self.hold == Some(true) {
            return Err(locked());
        }
        Ok(())
    }

    /// Whether the retention may become `new`: a running one may be extended;
    /// anything else needs a bypass, which compliance does not accept.
    fn allows_retention(&self, new: Option<Retention>, bypass: bool, now: u64) -> Result<()> {
        let Some(old) = self.retention.filter(|r| r.until > now) else {
            return Ok(());
        };
        let extends = new.is_some_and(|n| n.mode == old.mode && n.until >= old.until);
        // Turning governance into compliance takes the bypass too.
        if extends || (bypass && old.mode == RetentionMode::Governance) {
            Ok(())
        } else {
            Err(locked())
        }
    }

    fn encode(&self) -> String {
        let retention = match self.retention {
            Some(r) => format!("{} {}", r.mode.name(), r.until),
            None => "-".into(),
        };
        let hold = match self.hold {
            Some(true) => "on",
            Some(false) => "off",
            None => "-",
        };
        format!("{retention};{hold}")
    }

    fn decode(s: &str) -> Option<ObjectLock> {
        let (retention, hold) = s.split_once(';')?;
        let retention = match retention {
            "-" => None,
            r => {
                let (mode, until) = r.split_once(' ')?;
                Some(Retention {
                    mode: RetentionMode::from_name(mode)?,
                    until: until.parse().ok()?,
                })
            }
        };
        let hold = match hold {
            "on" => Some(true),
            "off" => Some(false),
            "-" => None,
            _ => return None,
        };
        Some(ObjectLock { retention, hold })
    }

    /// The lock noted in the metadata of an object file or upload; `None` if
    /// the note cannot be read.
    pub(super) fn of(meta: &Meta) -> Option<ObjectLock> {
        match meta.note(NOTE) {
            None => Some(ObjectLock::default()),
            Some(s) => ObjectLock::decode(s),
        }
    }

    pub(super) fn note(&self, headers: &mut Vec<(String, String)>) {
        if !self.is_empty() {
            headers.push((NOTE.into(), self.encode()));
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Period {
    Days(u32),
    /// Years of 365 days.
    Years(u32),
}

impl Period {
    fn millis(self) -> u64 {
        match self {
            Period::Days(n) => u64::from(n) * DAY,
            Period::Years(n) => u64::from(n) * 365 * DAY,
        }
    }

    fn valid(self) -> bool {
        match self {
            Period::Days(n) => (1..=MAX_DAYS).contains(&n),
            Period::Years(n) => (1..=MAX_YEARS).contains(&n),
        }
    }
}

/// The object lock configuration of a bucket. Once a bucket has one, object
/// lock cannot be turned off.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LockConfig {
    /// What new objects get that ask for no retention of their own.
    pub default: Option<(RetentionMode, Period)>,
}

impl LockConfig {
    fn encode(&self) -> String {
        match self.default {
            None => "-".into(),
            Some((mode, Period::Days(n))) => format!("{} days {n}", mode.name()),
            Some((mode, Period::Years(n))) => format!("{} years {n}", mode.name()),
        }
    }

    fn decode(s: &str) -> Option<LockConfig> {
        if s == "-" {
            return Some(LockConfig::default());
        }
        let mut fields = s.split(' ');
        let mode = RetentionMode::from_name(fields.next()?)?;
        let unit = fields.next()?;
        let n = fields.next()?.parse().ok()?;
        let period = match unit {
            "days" => Period::Days(n),
            "years" => Period::Years(n),
            _ => return None,
        };
        (fields.next().is_none() && period.valid()).then_some(LockConfig {
            default: Some((mode, period)),
        })
    }

    /// The state kept in the bucket directory `dir`.
    pub(super) fn read(dir: &Path) -> io::Result<Option<LockConfig>> {
        read_record(&dir.join(CONFIG), LockConfig::decode)
    }
}

fn locked() -> S3Error {
    S3Error::access_denied("The object is protected by object lock")
}

fn no_lock_on_bucket() -> S3Error {
    S3Error::invalid_request("Bucket is missing Object Lock Configuration")
}

/// A small file: a line of content and the digest of that line.
pub(super) fn record(content: &str) -> String {
    format!("{content}\n{}\n", hex(&sha256(content.as_bytes())))
}

pub(super) fn read_record<T>(
    path: &Path,
    decode: impl Fn(&str) -> Option<T>,
) -> io::Result<Option<T>> {
    let text = match fs::read_to_string(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        other => other?,
    };
    text.split_once('\n')
        .filter(|(content, _)| record(content) == text)
        .and_then(|(content, _)| decode(content))
        .map(Some)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("damaged record {}", path.display()),
            )
        })
}

/// The lock recorded for the version file `name` of the bucket in `dir`.
pub(super) fn read_change(dir: &Path, name: &str) -> io::Result<Option<ObjectLock>> {
    read_record(&dir.join(LOCKS).join(name), ObjectLock::decode)
}

/// Writes the directory entries and file that make a bucket directory `dir`
/// one with object lock.
pub(super) fn prepare(dir: &Path) -> io::Result<()> {
    fs::create_dir(dir.join(LOCKS))?;
    write_synced(
        &dir.join(CONFIG),
        record(&LockConfig::default().encode()).as_bytes(),
    )
}

/// Forgets what was recorded for a version that has been removed.
pub(super) fn forget(dir: &Path, name: &str) -> io::Result<()> {
    match fs::remove_file(dir.join(LOCKS).join(name)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

impl Store {
    /// The object lock configuration of a bucket, if it has object lock.
    pub fn lock_config(&self, bucket: &str) -> Result<Option<LockConfig>> {
        let buckets = self.lock();
        let b = buckets.get(bucket).ok_or_else(S3Error::no_such_bucket)?;
        Ok(b.lock)
    }

    /// Turns object lock on for a versioned bucket, or changes its default.
    pub fn set_lock_config(&self, bucket: &str, config: LockConfig) -> Result<()> {
        if config.default.is_some_and(|d| !d.1.valid()) {
            return Err(S3Error::new(
                400,
                "InvalidRetentionPeriod",
                "The retention period must be a positive number within bounds",
            ));
        }
        let staged = self.temp();
        write_synced(&staged.0, record(&config.encode()).as_bytes())?;
        let dir = self.bucket_dir(bucket);
        let mut buckets = self.lock();
        let b = buckets
            .get_mut(bucket)
            .ok_or_else(S3Error::no_such_bucket)?;
        if b.versioning != Versioning::Enabled {
            return Err(S3Error::new(
                409,
                "InvalidBucketState",
                "Object lock needs versioning to be enabled",
            ));
        }
        match fs::create_dir(dir.join(LOCKS)) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e.into()),
            _ => {}
        }
        fs::rename(&staged.0, dir.join(CONFIG))?;
        sync_dir(&dir)?;
        b.lock = Some(config);
        Ok(())
    }

    /// What a new object of `bucket` is to be locked with, given what its
    /// request asked for.
    pub(super) fn new_lock(&self, bucket: &str, mut asked: ObjectLock) -> Result<ObjectLock> {
        let Some(config) = self.lock_config(bucket)? else {
            return if asked.is_empty() {
                Ok(asked)
            } else {
                Err(no_lock_on_bucket())
            };
        };
        if asked.retention.is_none()
            && let Some((mode, period)) = config.default
        {
            asked.retention = Some(Retention {
                mode,
                until: now_ms() + period.millis(),
            });
        }
        Ok(asked)
    }

    /// The lock of a version, or without `id` of the current object, and the
    /// id of that version.
    pub fn object_lock(
        &self,
        bucket: &str,
        key: &str,
        id: Option<&str>,
    ) -> Result<(ObjectLock, String)> {
        let buckets = self.lock();
        let b = buckets.get(bucket).ok_or_else(S3Error::no_such_bucket)?;
        if b.lock.is_none() {
            return Err(no_lock_on_bucket());
        }
        let version = version::readable(b.objects.get(key), id)?;
        Ok((version.lock, version.id()))
    }

    /// Sets, extends or, with `None`, lifts the retention of a version.
    pub fn set_retention(
        &self,
        bucket: &str,
        key: &str,
        id: Option<&str>,
        new: Option<Retention>,
        bypass: bool,
    ) -> Result<String> {
        self.change_lock(bucket, key, id, |lock| {
            lock.allows_retention(new, bypass, now_ms())?;
            Ok(ObjectLock {
                retention: new,
                ..lock
            })
        })
    }

    pub fn set_legal_hold(
        &self,
        bucket: &str,
        key: &str,
        id: Option<&str>,
        on: bool,
    ) -> Result<String> {
        self.change_lock(bucket, key, id, |lock| {
            Ok(ObjectLock {
                hold: Some(on),
                ..lock
            })
        })
    }

    /// Changes the lock of a version in one step with the check that allows
    /// the change; nothing is answered before it is on disk.
    fn change_lock(
        &self,
        bucket: &str,
        key: &str,
        id: Option<&str>,
        change: impl FnOnce(ObjectLock) -> Result<ObjectLock>,
    ) -> Result<String> {
        let dir = self.bucket_dir(bucket);
        let staged = self.temp();
        let mut buckets = self.lock();
        let b = buckets
            .get_mut(bucket)
            .ok_or_else(S3Error::no_such_bucket)?;
        if b.lock.is_none() {
            return Err(no_lock_on_bucket());
        }
        let version = version::readable(b.objects.get(key), id)?;
        let (order, id, name) = (version.order, version.id(), version.file_name(key));
        let new = change(version.lock)?;
        write_synced(&staged.0, record(&new.encode()).as_bytes())?;
        fs::rename(&staged.0, dir.join(LOCKS).join(name))?;
        // Under the lock: a failed or unflushed change must not be relied on.
        sync_dir(&dir.join(LOCKS))?;
        if let Some(versions) = b.objects.get_mut(key) {
            versions.set_lock(order, new);
        }
        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::tests::scratch;
    use RetentionMode::{Compliance, Governance};

    fn put(s: &Store, key: &str, lock: ObjectLock) -> Result<String> {
        let mut p = Payload::new(&b"data"[..], Mode::Plain(None), Expect::default());
        s.put(
            "bkt",
            key,
            Vec::new(),
            Tags::default(),
            lock,
            &Precondition::default(),
            &mut p,
        )
        .map(|r| r.2.id())
    }

    fn remove(
        s: &Store,
        key: &str,
        id: &str,
        bypass: bool,
    ) -> std::result::Result<(), &'static str> {
        s.delete("bkt", key, Some(id), bypass, &Precondition::default())
            .map(|_| ())
            .map_err(|e| e.code)
    }

    fn until(mode: RetentionMode, from_now: i64) -> Option<Retention> {
        Some(Retention {
            mode,
            until: now_ms().saturating_add_signed(from_now),
        })
    }

    #[test]
    fn locks_hold_across_reopening() {
        let dir = scratch("locks");
        let s = Store::open(&dir).unwrap();
        s.create_bucket("plain").unwrap();
        s.create_locked_bucket("bkt").unwrap();
        assert_eq!(s.versioning("bkt").unwrap(), Versioning::Enabled);
        assert_eq!(
            s.set_versioning("bkt", Versioning::Suspended)
                .unwrap_err()
                .code,
            "InvalidBucketState"
        );
        assert_eq!(
            s.set_lock_config("plain", LockConfig::default())
                .unwrap_err()
                .code,
            "InvalidBucketState"
        );

        // Set at creation, by the default, and later.
        let born = ObjectLock {
            retention: until(Compliance, DAY as i64),
            hold: None,
        };
        let a = put(&s, "a", born).unwrap();
        s.set_lock_config(
            "bkt",
            LockConfig {
                default: Some((Governance, Period::Days(1))),
            },
        )
        .unwrap();
        let b = put(&s, "b", ObjectLock::default()).unwrap();
        s.set_lock_config("bkt", LockConfig::default()).unwrap();
        let c = put(&s, "c", ObjectLock::default()).unwrap();
        s.set_legal_hold("bkt", "c", None, true).unwrap();
        // A hold set later on a version that was born with a retention.
        s.set_legal_hold("bkt", "a", None, false).unwrap();

        drop(s);
        let s = Store::open(&dir).unwrap();
        assert_eq!(s.object_lock("bkt", "a", None).unwrap().0.hold, Some(false));
        assert_eq!(
            s.object_lock("bkt", "a", None).unwrap().0.retention,
            born.retention
        );
        for bypass in [false, true] {
            assert_eq!(remove(&s, "a", &a, bypass), Err("AccessDenied"));
            assert_eq!(remove(&s, "c", &c, bypass), Err("AccessDenied"));
        }
        assert_eq!(remove(&s, "b", &b, false), Err("AccessDenied"));
        // A delete marker hides but removes nothing.
        s.delete("bkt", "b", None, false, &Precondition::default())
            .unwrap();
        assert_eq!(remove(&s, "b", &b, false), Err("AccessDenied"));
        assert_eq!(remove(&s, "b", &b, true), Ok(()));
        s.set_legal_hold("bkt", "c", Some(&c), false).unwrap();
        assert_eq!(remove(&s, "c", &c, false), Ok(()));
        assert!(
            !dir.join("buckets/bkt/locks")
                .join(object_name("c"))
                .exists()
        );
        assert!(
            crate::store::scrub(&dir, false, 4).is_err(),
            "the store is open"
        );
        drop(s);
        assert!(
            crate::store::scrub(&dir, false, 4)
                .unwrap()
                .damaged
                .is_empty()
        );

        // A damaged record must not read as no protection.
        let locks = dir.join("buckets/bkt/locks");
        let record = fs::read_dir(&locks)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let mut raw = fs::read(&record).unwrap();
        raw[0] ^= 1;
        fs::write(&record, raw).unwrap();
        assert!(Store::open(&dir).is_err());
        assert_eq!(
            crate::store::scrub(&dir, false, 4).unwrap().damaged.len(),
            1
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn retention_changes() {
        let now = 1_000_000;
        let old = |mode, until| ObjectLock {
            retention: Some(Retention { mode, until }),
            hold: None,
        };
        let new = |mode, until| Some(Retention { mode, until });
        let allowed = |o: ObjectLock, n, bypass| o.allows_retention(n, bypass, now).is_ok();
        for mode in [Governance, Compliance] {
            assert!(allowed(old(mode, 2 * now), new(mode, 3 * now), false));
            assert!(allowed(old(mode, 2 * now), new(mode, 2 * now), false));
            // A retention that has run out protects nothing.
            assert!(allowed(old(mode, now), None, false));
        }
        for n in [new(Governance, 2 * now - 1), new(Compliance, 3 * now), None] {
            assert!(!allowed(old(Governance, 2 * now), n, false));
            assert!(allowed(old(Governance, 2 * now), n, true));
        }
        for n in [new(Compliance, 2 * now - 1), new(Governance, 3 * now), None] {
            assert!(!allowed(old(Compliance, 2 * now), n, false));
            assert!(!allowed(old(Compliance, 2 * now), n, true));
        }
    }

    #[test]
    fn records() {
        for retention in [None, until(Governance, 5), until(Compliance, 5)] {
            for hold in [None, Some(true), Some(false)] {
                let lock = ObjectLock { retention, hold };
                assert_eq!(ObjectLock::decode(&lock.encode()), Some(lock));
            }
        }
        for default in [
            None,
            Some((Governance, Period::Days(3))),
            Some((Compliance, Period::Years(100))),
        ] {
            let config = LockConfig { default };
            assert_eq!(LockConfig::decode(&config.encode()), Some(config));
        }
        for bad in ["", "-;", "GOVERNANCE;on", "governance 1;-", "- ;-"] {
            assert_eq!(ObjectLock::decode(bad), None, "{bad}");
        }
    }
}
