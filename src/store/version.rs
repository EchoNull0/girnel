//! Versions of objects.
//!
//! Every version is a file of its own under `objects/`. The one a key had while
//! its bucket was never versioned is named `H`; later ones are named
//! `H.ID[.null][.marker]`, where the first half of `ID` is a sequence number
//! given out while committing. The name alone orders the versions of a key, so
//! a new version appears in one rename.

use super::*;
use std::ops::Bound;

const VERSIONING: &str = "versioning";

/// Whether a bucket keeps versions. Once it has, it can only be suspended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Versioning {
    Never,
    Enabled,
    Suspended,
}

impl Versioning {
    pub fn name(self) -> Option<&'static str> {
        match self {
            Versioning::Never => None,
            Versioning::Enabled => Some("Enabled"),
            Versioning::Suspended => Some("Suspended"),
        }
    }

    /// Writes the state file of a bucket directory being made.
    pub(super) fn write(dir: &Path, state: Versioning) -> io::Result<()> {
        match state.name() {
            Some(name) => write_synced(&dir.join(VERSIONING), name.as_bytes()),
            None => Ok(()),
        }
    }

    /// The state kept in the bucket directory `dir`.
    pub(super) fn read(dir: &Path) -> io::Result<Versioning> {
        match fs::read_to_string(dir.join(VERSIONING)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Versioning::Never),
            Err(e) => Err(e),
            Ok(text) => match text.as_str() {
                "Enabled" => Ok(Versioning::Enabled),
                "Suspended" => Ok(Versioning::Suspended),
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unknown versioning state in {}", dir.display()),
                )),
            },
        }
    }
}

/// Where a version stands among those of its key: its sequence number and a
/// random number that keeps ids from ever being reused. Both are zero for the
/// version from before the bucket was versioned.
pub type Order = (u64, u64);

#[derive(Debug, Clone)]
pub struct Version {
    pub order: Order,
    /// The version known to clients as `null`.
    pub null: bool,
    /// A delete marker: it holds no data and hides the versions before it.
    pub marker: bool,
    pub entry: Entry,
    pub lock: ObjectLock,
    pub tags: Tags,
    /// The digest of the metadata in the file.
    pub(super) stamp: [u8; 32],
    /// Whether a record of changed tags belongs to this version.
    pub(super) recorded: bool,
}

impl Version {
    pub fn id(&self) -> String {
        if self.null {
            "null".into()
        } else {
            format!("{:016x}{:016x}", self.order.0, self.order.1)
        }
    }

    pub(super) fn file_name(&self, key: &str) -> String {
        let mut name = object_name(key);
        if self.order != (0, 0) {
            name += &format!(".{:016x}{:016x}", self.order.0, self.order.1);
            if self.null {
                name += ".null";
            }
            if self.marker {
                name += ".marker";
            }
        }
        name
    }

    /// The version that the file `name`, holding `meta`, is; `None` if the
    /// name does not belong to the key in the metadata.
    pub(super) fn from_file(name: &str, meta: &Meta) -> Option<Version> {
        let rest = name.strip_prefix(object_name(&meta.key).as_str())?;
        let mut version = Version {
            order: (0, 0),
            null: true,
            marker: false,
            entry: Entry::from(meta),
            lock: ObjectLock::of(meta)?,
            tags: Tags::of(meta)?,
            stamp: sha256(&meta.encode()),
            recorded: false,
        };
        if !rest.is_empty() {
            let mut fields = rest.strip_prefix('.')?.split('.');
            version.order = parse_order(fields.next()?)?;
            let mut next = fields.next();
            version.null = next == Some("null");
            if version.null {
                next = fields.next();
            }
            version.marker = next == Some("marker");
            if version.marker {
                next = fields.next();
            }
            if next.is_some() || version.order == (0, 0) || (version.marker && meta.size != 0) {
                return None;
            }
        }
        Some(version)
    }
}

fn parse_order(id: &str) -> Option<Order> {
    if id.len() != 32 || !id.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let all = u128::from_str_radix(id, 16).ok()?;
    Some(((all >> 64) as u64, all as u64))
}

/// The versions of one key, oldest first and never empty.
#[derive(Debug, Default)]
pub(super) struct Versions(Vec<Version>);

impl Versions {
    pub(super) fn latest(&self) -> Option<&Version> {
        self.0.last()
    }

    /// The object a plain read of the key finds.
    pub(super) fn current(&self) -> Option<&Entry> {
        self.latest().filter(|v| !v.marker).map(|v| &v.entry)
    }

    /// Oldest first.
    pub(super) fn all(&self) -> &[Version] {
        &self.0
    }

    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(super) fn find(&self, id: &str) -> Option<&Version> {
        if id == "null" {
            return self.0.iter().find(|v| v.null);
        }
        let order = parse_order(id)?;
        self.0.iter().find(|v| !v.null && v.order == order)
    }

    pub(super) fn insert(&mut self, version: Version) {
        let at = self.0.partition_point(|v| v.order < version.order);
        // Most keys only ever have one version, and a vector would make room
        // for four.
        if self.0.is_empty() {
            self.0.reserve_exact(1);
        }
        self.0.insert(at, version);
    }

    pub(super) fn set_lock(&mut self, order: Order, lock: ObjectLock) {
        if let Some(v) = self.0.iter_mut().find(|v| v.order == order) {
            v.lock = lock;
        }
    }

    pub(super) fn set_tags(&mut self, order: Order, tags: Tags) {
        if let Some(v) = self.0.iter_mut().find(|v| v.order == order) {
            v.tags = tags;
            v.recorded = true;
        }
    }

    pub(super) fn remove(&mut self, order: Order) {
        self.0.retain(|v| v.order != order);
    }

    /// Older `null` versions that a newer one has replaced.
    pub(super) fn replaced(&self) -> Vec<Version> {
        let mut nulls: Vec<Version> = self.0.iter().filter(|v| v.null).cloned().collect();
        nulls.pop();
        // Nothing replaces a locked version.
        nulls.retain(|v| v.lock.is_empty());
        nulls
    }
}

/// The version that a read of `id`, or without one of the object, arrives at.
pub(super) fn readable<'a>(
    versions: Option<&'a Versions>,
    id: Option<&str>,
) -> Result<&'a Version> {
    match id {
        None => {
            let latest = versions
                .and_then(Versions::latest)
                .ok_or_else(S3Error::no_such_key)?;
            if latest.marker {
                return Err(at_marker(S3Error::no_such_key(), latest));
            }
            Ok(latest)
        }
        Some(id) => {
            let named = versions
                .and_then(|v| v.find(id))
                .ok_or_else(no_such_version)?;
            if named.marker {
                let error = S3Error::new(405, "MethodNotAllowed", "A delete marker cannot be read");
                return Err(at_marker(error, named)
                    .header("last-modified", http_date(named.entry.modified)));
            }
            Ok(named)
        }
    }
}

/// What a deletion did.
#[derive(Debug, Default, PartialEq)]
pub struct Deleted {
    /// A delete marker was made, or the version removed was one.
    pub marker: bool,
    /// The id of the marker made or of the version named.
    pub version: Option<String>,
}

/// One line of a listing of versions.
#[derive(Debug, Clone)]
pub struct Listed {
    pub version: Version,
    pub latest: bool,
}

/// One page of a listing.
pub struct Page<T> {
    pub items: Vec<(String, T)>,
    /// Keys rolled up at the delimiter.
    pub prefixes: Vec<String>,
    pub truncated: bool,
    /// The last key (with its item) or rolled-up prefix (without) returned:
    /// where the next page starts.
    pub last: Option<(String, Option<T>)>,
}

/// Up to `max` items and rolled-up prefixes of the keys under `prefix` that
/// sort after `after`, or from `after` itself on when `resume` is set.
/// `items` gives what a key contributes; a key that gives nothing is not there.
pub(super) fn walk<T: Clone>(
    objects: &BTreeMap<String, Versions>,
    (prefix, delimiter): (&str, &str),
    (after, resume): (&str, bool),
    max: usize,
    items: impl Fn(&str, &Versions) -> Vec<T>,
) -> Page<T> {
    use Bound::{Excluded, Included, Unbounded};
    let mut from = if after < prefix {
        Included(prefix.to_string())
    } else if resume {
        Included(after.to_string())
    } else {
        Excluded(after.to_string())
    };
    let mut out = Page {
        items: Vec::new(),
        prefixes: Vec::new(),
        truncated: false,
        last: None,
    };
    let mut count = 0;
    'seek: loop {
        let start = match &from {
            Excluded(s) => Excluded(s.as_str()),
            Included(s) => Included(s.as_str()),
            Unbounded => Unbounded,
        };
        for (key, versions) in objects.range::<str, _>((start, Unbounded)) {
            if !key.starts_with(prefix) {
                break 'seek;
            }
            let found = items(key, versions);
            if found.is_empty() {
                continue;
            }
            if let Some(group) = rolled_up(key, prefix, delimiter) {
                // A prefix at or before the marker was on an earlier page.
                if group > after {
                    if count == max {
                        out.truncated = max > 0;
                        break 'seek;
                    }
                    count += 1;
                    out.last = Some((group.to_string(), None));
                    out.prefixes.push(group.to_string());
                }
                // Jump over everything else under this prefix.
                match beyond(group) {
                    Some(next) => from = Included(next),
                    None => break 'seek,
                }
                continue 'seek;
            }
            for item in found {
                if count == max {
                    out.truncated = max > 0;
                    break 'seek;
                }
                count += 1;
                out.last = Some((key.clone(), Some(item.clone())));
                out.items.push((key.clone(), item));
            }
        }
        break;
    }
    out
}

/// The least string greater than every string that starts with `prefix`.
fn beyond(prefix: &str) -> Option<String> {
    let mut s = prefix.to_string();
    while let Some(c) = s.pop() {
        let next = match c {
            '\u{d7ff}' => Some('\u{e000}'),
            c => char::from_u32(c as u32 + 1),
        };
        if let Some(next) = next {
            s.push(next);
            return Some(s);
        }
    }
    None
}

fn no_such_version() -> S3Error {
    S3Error::new(404, "NoSuchVersion", "The specified version does not exist")
}

/// What a read that arrives at a delete marker is told about it.
fn at_marker(error: S3Error, version: &Version) -> S3Error {
    error
        .header("x-amz-delete-marker", "true")
        .header("x-amz-version-id", version.id())
}

impl Store {
    pub fn versioning(&self, bucket: &str) -> Result<Versioning> {
        let buckets = self.lock();
        let b = buckets.get(bucket).ok_or_else(S3Error::no_such_bucket)?;
        Ok(b.versioning)
    }

    pub fn set_versioning(&self, bucket: &str, state: Versioning) -> Result<()> {
        let Some(name) = state.name() else {
            return Err(S3Error::invalid_argument("Versioning cannot be removed"));
        };
        let staged = self.temp();
        write_synced(&staged.0, name.as_bytes())?;
        let dir = self.bucket_dir(bucket);
        let mut buckets = self.lock();
        let b = buckets
            .get_mut(bucket)
            .ok_or_else(S3Error::no_such_bucket)?;
        if b.lock.is_some() && state != Versioning::Enabled {
            return Err(S3Error::new(
                409,
                "InvalidBucketState",
                "A bucket with object lock cannot suspend versioning",
            ));
        }
        fs::rename(&staged.0, dir.join(VERSIONING))?;
        // Flushed before any change can be made under the new state.
        sync_dir(&dir)?;
        b.versioning = state;
        Ok(())
    }

    /// Makes a sealed file the newest version of the key in `meta`. Called
    /// with the buckets locked; the caller flushes the directory afterwards.
    pub(super) fn install(
        &self,
        bucket: &str,
        b: &mut Bucket,
        staged: &Path,
        meta: &Meta,
        marker: bool,
    ) -> Result<Version> {
        let objects = self.bucket_dir(bucket).join("objects");
        let mut version = Version {
            order: (0, 0),
            null: true,
            marker,
            entry: Entry::from(meta),
            lock: ObjectLock::of(meta)
                .ok_or_else(|| S3Error::internal("unreadable object lock"))?,
            tags: Tags::of(meta).ok_or_else(|| S3Error::internal("unreadable tags"))?,
            stamp: sha256(&meta.encode()),
            recorded: false,
        };
        if b.versioning != Versioning::Never {
            let mut random = [0u8; 8];
            getrandom::fill(&mut random).map_err(|_| S3Error::internal("no random numbers"))?;
            version.order = (self.next_sequence(), u64::from_le_bytes(random));
            version.null = b.versioning == Versioning::Suspended;
        }
        fs::rename(staged, objects.join(version.file_name(&meta.key)))?;
        let versions = b.objects.entry(meta.key.clone()).or_default();
        if b.versioning == Versioning::Never {
            // The new object has the file name of the old one.
            if versions.0.iter().any(|v| v.recorded) {
                tags::forget(&self.bucket_dir(bucket), &version.file_name(&meta.key));
            }
            versions.0.clear();
        }
        versions.insert(version.clone());
        let replaced = versions.replaced();
        if !replaced.is_empty() {
            // The new file must be on disk before the old one is gone.
            sync_dir(&objects)?;
            for old in replaced {
                let name = old.file_name(&meta.key);
                fs::remove_file(objects.join(&name))?;
                versions.remove(old.order);
                if old.recorded {
                    tags::forget(&self.bucket_dir(bucket), &name);
                }
            }
        }
        Ok(version)
    }

    fn next_sequence(&self) -> u64 {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_micros() as u64);
        // Only called with the buckets locked, so nothing comes between.
        let next = now.max(self.sequence.load(Ordering::Relaxed) + 1);
        self.sequence.store(next, Ordering::Relaxed);
        next
    }

    /// The metadata of a version of an object, its file positioned at the data,
    /// and the version's id if the bucket is versioned. Without `id`, the
    /// current object.
    pub fn get(
        &self,
        bucket: &str,
        key: &str,
        id: Option<&str>,
    ) -> Result<(Meta, File, Option<String>)> {
        let (mut file, version, tags) = {
            let buckets = self.lock();
            let b = buckets.get(bucket).ok_or_else(S3Error::no_such_bucket)?;
            let version = readable(b.objects.get(key), id)?;
            let path = self
                .bucket_dir(bucket)
                .join("objects")
                .join(version.file_name(key));
            // Opened under the lock; later changes do not affect it.
            let shown = (b.versioning != Versioning::Never).then(|| version.id());
            (File::open(path)?, shown, version.tags.clone())
        };
        let mut meta = read_meta(&mut file)?;
        if meta.key != key {
            return Err(S3Error::internal("object file holds a different key"));
        }
        // As they are now, not as the object was created with.
        tags.note(&mut meta.headers)?;
        Ok((meta, file, version))
    }

    /// Deletes the version `id`, or without one the object: for good if the
    /// bucket was never versioned, else by putting a delete marker over it.
    ///
    /// Removing a version for good is refused while object lock protects it;
    /// `bypass` lifts a governance retention. Deleting what does not exist
    /// succeeds, as in S3, whatever the precondition: there is nothing it
    /// could protect.
    pub fn delete(
        &self,
        bucket: &str,
        key: &str,
        id: Option<&str>,
        bypass: bool,
        precondition: &Precondition,
    ) -> Result<Deleted> {
        let done = self.delete_if(bucket, key, id, bypass, precondition, &|_| true)?;
        Ok(done.unwrap_or_default())
    }

    /// `delete`, doing nothing and returning `None` unless `still` holds of
    /// the bucket in one step with the change.
    pub(super) fn delete_if(
        &self,
        bucket: &str,
        key: &str,
        id: Option<&str>,
        bypass: bool,
        precondition: &Precondition,
        still: &dyn Fn(&Bucket) -> bool,
    ) -> Result<Option<Deleted>> {
        let objects = self.bucket_dir(bucket).join("objects");
        let mut marker: Option<(Staged, Meta)> = None;
        let mut removed = None;
        let done = loop {
            let mut buckets = self.lock();
            let b = buckets
                .get_mut(bucket)
                .ok_or_else(S3Error::no_such_bucket)?;
            if !still(b) {
                return Ok(None);
            }
            let versions = b.objects.get(key);
            if id.is_none() && b.versioning != Versioning::Never {
                if let Some(latest) = versions.and_then(Versions::latest) {
                    precondition.check(Some(&latest.entry))?;
                } else if !precondition.is_empty() {
                    break Deleted::default();
                }
                let Some((staged, meta)) = &marker else {
                    // Written without holding up other requests.
                    drop(buckets);
                    marker = Some(self.stage_marker(key)?);
                    continue;
                };
                let version = self.install(bucket, b, &staged.temp.0, meta, true)?;
                break Deleted {
                    marker: true,
                    version: Some(version.id()),
                };
            }
            let named = match id {
                None => versions.and_then(Versions::latest),
                Some(id) => versions.and_then(|v| v.find(id)),
            };
            let mut done = Deleted {
                marker: false,
                version: id.map(str::to_string),
            };
            if let Some(version) = named.cloned() {
                precondition.check(Some(&version.entry))?;
                version.lock.allows_removal(bypass, now_ms())?;
                let name = version.file_name(key);
                fs::remove_file(objects.join(&name))?;
                if version.recorded {
                    tags::forget(&self.bucket_dir(bucket), &name);
                }
                if b.lock.is_some() {
                    removed = Some(name);
                }
                done.marker = version.marker;
                if let Some(versions) = b.objects.get_mut(key) {
                    versions.remove(version.order);
                    if versions.is_empty() {
                        b.objects.remove(key);
                    }
                }
            }
            break done;
        };
        // Flushed even when there was nothing to remove: another request may
        // have removed it and not flushed yet.
        sync_if_present(&objects)?;
        // The record goes only once its version is gone for good. One left
        // behind does no harm: no version will have that name again.
        if let Some(name) = removed
            && let Err(e) = lock::forget(&self.bucket_dir(bucket), &name)
        {
            eprintln!("girnel: cannot remove the lock record of {name}: {e}");
        }
        Ok(Some(done))
    }

    fn stage_marker(&self, key: &str) -> Result<(Staged, Meta)> {
        let mut staged = self.stage()?;
        let meta = Meta {
            key: key.to_string(),
            size: 0,
            modified: now_ms(),
            md5: [0; 16],
            sha256: sha256(b""),
            headers: Vec::new(),
            parts: Vec::new(),
        };
        staged.seal(&meta)?;
        Ok((staged, meta))
    }

    /// Up to `max` objects and rolled-up prefixes under `prefix` that sort
    /// after `after`.
    pub fn list(
        &self,
        bucket: &str,
        prefix: &str,
        delimiter: &str,
        after: &str,
        max: usize,
    ) -> Result<Page<Entry>> {
        let buckets = self.lock();
        let b = buckets.get(bucket).ok_or_else(S3Error::no_such_bucket)?;
        Ok(walk(
            &b.objects,
            (prefix, delimiter),
            (after, false),
            max,
            |_, v| v.current().cloned().into_iter().collect(),
        ))
    }

    /// Like `list`, but of every version, by key and then newest first. With
    /// `version_marker`, the page starts after that version of `key_marker`.
    pub fn list_versions(
        &self,
        bucket: &str,
        prefix: &str,
        delimiter: &str,
        key_marker: &str,
        version_marker: Option<&str>,
        max: usize,
    ) -> Result<Page<Listed>> {
        let marker = match version_marker {
            None => None,
            Some("null") => Some(None),
            Some(id) => {
                Some(Some(parse_order(id).ok_or_else(|| {
                    S3Error::invalid_argument("Invalid version id marker")
                })?))
            }
        };
        let buckets = self.lock();
        let b = buckets.get(bucket).ok_or_else(S3Error::no_such_bucket)?;
        Ok(walk(
            &b.objects,
            (prefix, delimiter),
            (key_marker, marker.is_some()),
            max,
            |key, versions| {
                let before = match marker {
                    Some(marker) if key == key_marker => match marker {
                        Some(order) => Some(order),
                        // If the `null` version has gone since, its place is
                        // not known: repeat the key rather than skip any.
                        None => versions.find("null").map(|v| v.order),
                    },
                    _ => None,
                };
                let newest = versions.latest().map(|v| v.order);
                versions
                    .0
                    .iter()
                    .rev()
                    .filter(|v| before.is_none_or(|b| v.order < b))
                    .map(|v| Listed {
                        version: v.clone(),
                        latest: Some(v.order) == newest,
                    })
                    .collect()
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::tests::scratch;

    fn put(s: &Store, key: &str, data: &[u8]) -> Version {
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
        .unwrap()
        .2
    }

    fn delete(s: &Store, key: &str, id: Option<&str>) -> Deleted {
        s.delete("bkt", key, id, false, &Precondition::default())
            .unwrap()
    }

    fn read(s: &Store, key: &str, id: Option<&str>) -> std::result::Result<Vec<u8>, &'static str> {
        let (meta, file, _) = s.get("bkt", key, id).map_err(|e| e.code)?;
        let mut data = Vec::new();
        file.take(meta.size).read_to_end(&mut data).unwrap();
        Ok(data)
    }

    #[test]
    fn a_key_with_one_version_takes_room_for_one() {
        let s = Store::open(&scratch("one-version")).unwrap();
        s.create_bucket("bkt").unwrap();
        put(&s, "k", b"data");
        let held = |s: &Store| s.lock()["bkt"].objects["k"].0.capacity();
        assert_eq!(held(&s), 1);
        put(&s, "k", b"other");
        assert_eq!(held(&s), 1);
    }

    #[test]
    fn versions_of_many_keys_are_found_again() {
        let dir = scratch("many-keys");
        let s = Store::open(&dir).unwrap();
        s.create_bucket("bkt").unwrap();
        s.set_versioning("bkt", Versioning::Enabled).unwrap();
        // Several batches of files, read side by side.
        for round in 0..3 {
            for key in 0..200 {
                put(&s, &format!("k{key:03}"), format!("{round}").as_bytes());
            }
        }
        let before = lines(&s, "", "", 1000);
        assert_eq!(before.len(), 600);
        drop(s);
        assert_eq!(lines(&Store::open(&dir).unwrap(), "", "", 1000), before);
    }

    /// Every line of the listing of versions, read `max` at a time.
    fn lines(s: &Store, prefix: &str, delimiter: &str, max: usize) -> Vec<String> {
        let (mut got, mut key, mut id) = (Vec::new(), String::new(), None::<String>);
        loop {
            let page = s
                .list_versions("bkt", prefix, delimiter, &key, id.as_deref(), max)
                .unwrap();
            assert!(page.items.len() + page.prefixes.len() <= max);
            let mut part: Vec<(String, usize, String)> = page
                .items
                .iter()
                .enumerate()
                .map(|(n, (k, l))| {
                    let line = format!("{k} {} {} {}", l.version.id(), l.latest, l.version.marker);
                    (k.clone(), n, line)
                })
                .collect();
            part.extend(page.prefixes.iter().map(|p| (p.clone(), 0, p.clone())));
            part.sort();
            got.extend(part.into_iter().map(|p| p.2));
            if !page.truncated {
                return got;
            }
            let (next, item) = page.last.unwrap();
            key = next;
            id = item.map(|l| l.version.id());
        }
    }

    #[test]
    fn versions_survive_reopening() {
        let dir = scratch("versions");
        let s = Store::open(&dir).unwrap();
        s.create_bucket("bkt").unwrap();
        put(&s, "k", b"plain");
        assert_eq!(s.get("bkt", "k", None).unwrap().2, None);
        s.set_versioning("bkt", Versioning::Enabled).unwrap();
        assert_eq!(s.get("bkt", "k", None).unwrap().2.as_deref(), Some("null"));
        let one = put(&s, "k", b"one").id();
        let two = put(&s, "k", b"two").id();
        let marker = delete(&s, "k", None).version.unwrap();
        put(&s, "d/x", b"x");
        delete(&s, "d/x", None);
        put(&s, "e/y", b"y");
        assert_eq!(read(&s, "k", None), Err("NoSuchKey"));
        assert_eq!(read(&s, "k", Some(&marker)), Err("MethodNotAllowed"));
        // A prefix with nothing but deleted keys is not listed as objects.
        let page = s.list("bkt", "", "/", "", 10).unwrap();
        assert_eq!((page.items.len(), page.prefixes), (0, vec!["e/".into()]));
        assert_eq!(s.delete_bucket("bkt").unwrap_err().code, "BucketNotEmpty");

        let before = lines(&s, "", "", 100);
        assert_eq!(before.len(), 7);
        for delimiter in ["", "/"] {
            let whole = lines(&s, "", delimiter, 100);
            for max in 1..8 {
                assert_eq!(lines(&s, "", delimiter, max), whole, "{delimiter} {max}");
            }
        }
        drop(s);
        let s = Store::open(&dir).unwrap();
        assert_eq!(s.versioning("bkt").unwrap(), Versioning::Enabled);
        assert_eq!(lines(&s, "", "", 100), before);
        assert!(
            crate::store::scrub(&dir, false, 4).is_err(),
            "the store is open"
        );
        assert_eq!(read(&s, "k", Some("null")), Ok(b"plain".to_vec()));
        assert_eq!(read(&s, "k", Some(&one)), Ok(b"one".to_vec()));

        // A page can start after a version that has been deleted since.
        delete(&s, "k", Some(&two));
        let page = s.list_versions("bkt", "k", "", "k", Some(&two), 10);
        let ids: Vec<_> = page
            .unwrap()
            .items
            .iter()
            .map(|i| i.1.version.id())
            .collect();
        assert_eq!(ids, [one.clone(), "null".into()]);

        // Removing the marker brings the object back.
        assert!(delete(&s, "k", Some(&marker)).marker);
        assert_eq!(read(&s, "k", None), Ok(b"one".to_vec()));

        s.set_versioning("bkt", Versioning::Suspended).unwrap();
        put(&s, "k", b"null again");
        assert_eq!(read(&s, "k", Some("null")), Ok(b"null again".to_vec()));
        assert_eq!(read(&s, "k", Some(&one)), Ok(b"one".to_vec()));
        let removed = delete(&s, "k", None);
        assert_eq!(removed.version.as_deref(), Some("null"));
        assert_eq!(read(&s, "k", Some("null")), Err("MethodNotAllowed"));
        assert_eq!(
            s.list_versions("bkt", "k", "", "", None, 10)
                .unwrap()
                .items
                .len(),
            2
        );
        drop(s);
        let report = crate::store::scrub(&dir, false, 4).unwrap();
        assert!(report.damaged.is_empty(), "{:?}", report.damaged);
        fs::remove_dir_all(dir).unwrap();
    }

    /// A stop between making a `null` version and removing the one it replaced
    /// leaves both; the newer one counts.
    #[test]
    fn replaced_null_versions_are_cleared_at_start() {
        let dir = scratch("nulls");
        let s = Store::open(&dir).unwrap();
        s.create_bucket("bkt").unwrap();
        put(&s, "k", b"old");
        let old = dir.join("buckets/bkt/objects").join(object_name("k"));
        let saved = fs::read(&old).unwrap();
        s.set_versioning("bkt", Versioning::Suspended).unwrap();
        put(&s, "k", b"new");
        assert!(!old.exists());
        drop(s);
        fs::write(&old, saved).unwrap();
        let s = Store::open(&dir).unwrap();
        assert!(!old.exists());
        assert_eq!(read(&s, "k", Some("null")), Ok(b"new".to_vec()));

        // Without its state file the bucket must not forget its versions.
        drop(s);
        fs::remove_file(dir.join("buckets/bkt/versioning")).unwrap();
        let s = Store::open(&dir).unwrap();
        assert_eq!(s.versioning("bkt").unwrap(), Versioning::Suspended);
        fs::remove_dir_all(dir).unwrap();
    }
}
