//! Tags: up to ten pairs of key and value on each version.
//!
//! What a version is created with is part of its metadata, so object and tags
//! appear in one rename. A later change is written to `tags/NAME`, named after
//! the file of the version. The file of an object that was never versioned
//! keeps its name when the object is replaced, so a record also names the
//! digest of the metadata it belongs to, and counts for nothing beside other
//! metadata. To tell apart even objects stored alike at the same moment, the
//! metadata of each new object holds a random number.
//!
//! Lifecycle rules choose by tags, so a record that cannot be read stops the
//! store from opening: guessing could expire an object.

use super::lock::{read_record, record};
use super::*;

/// The private header under which an object file keeps its first tags.
const NOTE: &str = "girnel-tags";
pub(super) const TAGS: &str = "tags";
pub const MAX_TAGS: usize = 10;
const MAX_TAG_KEY: usize = 128;
const MAX_TAG_VALUE: usize = 256;

pub fn invalid_tag(message: &str) -> S3Error {
    S3Error::new(400, "InvalidTag", message)
}

/// A set of tags with distinct keys, in the order they were given.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tags(Vec<(String, String)>);

impl Tags {
    pub fn new(pairs: Vec<(String, String)>) -> Result<Tags> {
        if pairs.len() > MAX_TAGS {
            return Err(invalid_tag("There can be at most 10 tags"));
        }
        for (i, (key, value)) in pairs.iter().enumerate() {
            let length = key.chars().count();
            if length == 0 || length > MAX_TAG_KEY {
                return Err(invalid_tag("A tag key is 1 to 128 characters"));
            }
            if value.chars().count() > MAX_TAG_VALUE {
                return Err(invalid_tag("A tag value is at most 256 characters"));
            }
            if key.chars().chain(value.chars()).any(char::is_control) {
                return Err(invalid_tag("A tag cannot hold control characters"));
            }
            if pairs[..i].iter().any(|(k, _)| k == key) {
                return Err(invalid_tag("A tag key can be given only once"));
            }
        }
        Ok(Tags(pairs))
    }

    pub fn pairs(&self) -> &[(String, String)] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether every tag of `wanted` is among these.
    pub fn include(&self, wanted: &Tags) -> bool {
        wanted.0.iter().all(|pair| self.0.contains(pair))
    }

    /// One word without spaces or newlines.
    pub(super) fn encode(&self) -> String {
        if self.0.is_empty() {
            return "-".into();
        }
        let pairs: Vec<String> = self
            .0
            .iter()
            .map(|(k, v)| format!("{}={}", hex(k.as_bytes()), hex(v.as_bytes())))
            .collect();
        pairs.join(",")
    }

    pub(super) fn decode(s: &str) -> Option<Tags> {
        if s == "-" {
            return Some(Tags::default());
        }
        let pairs = s
            .split(',')
            .map(|pair| {
                let (k, v) = pair.split_once('=')?;
                Some((unescape(k)?, unescape(v)?))
            })
            .collect::<Option<Vec<_>>>()?;
        Tags::new(pairs).ok()
    }

    /// The tags noted in the metadata of an object file or upload; `None` if
    /// the note cannot be read.
    pub fn of(meta: &Meta) -> Option<Tags> {
        match meta.note(NOTE) {
            None => Some(Tags::default()),
            Some(s) => Tags::decode(s.split_once(' ')?.1),
        }
    }

    /// Notes the tags, and a number like no other, in the headers of a new
    /// object or upload.
    pub(super) fn note(&self, headers: &mut Vec<(String, String)>) -> Result<()> {
        let mut random = [0u8; 8];
        getrandom::fill(&mut random).map_err(|_| S3Error::internal("no random numbers"))?;
        headers.retain(|(n, _)| n != NOTE);
        headers.push((NOTE.into(), format!("{} {}", hex(&random), self.encode())));
        Ok(())
    }
}

/// What a record says: the digest of the metadata it belongs to, and the tags.
fn decode_change(s: &str) -> Option<([u8; 32], Tags)> {
    let (stamp, tags) = s.split_once(' ')?;
    let stamp = unescape_bytes(stamp)?.try_into().ok()?;
    Some((stamp, Tags::decode(tags)?))
}

/// The record kept for the file `name` of the bucket in `dir`.
pub(super) fn read_change(dir: &Path, name: &str) -> io::Result<Option<([u8; 32], Tags)>> {
    read_record(&dir.join(TAGS).join(name), decode_change)
}

/// Removes the record of a version that is gone. Called with the buckets
/// locked; the removal of the version is flushed first, or it could come back
/// without its tags.
pub(super) fn forget(dir: &Path, name: &str) {
    let removed =
        sync_dir(&dir.join("objects")).and_then(|()| fs::remove_file(dir.join(TAGS).join(name)));
    if let Err(e) = removed {
        // Left behind it counts for nothing.
        eprintln!("girnel: cannot remove the tag record of {name}: {e}");
    }
}

impl Store {
    /// The tags of a version, or without `id` of the current object, and the
    /// id of that version if the bucket is versioned.
    pub fn tags(
        &self,
        bucket: &str,
        key: &str,
        id: Option<&str>,
    ) -> Result<(Tags, Option<String>)> {
        let buckets = self.lock();
        let b = buckets.get(bucket).ok_or_else(S3Error::no_such_bucket)?;
        let version = version::readable(b.objects.get(key), id)?;
        let shown = (b.versioning != Versioning::Never).then(|| version.id());
        Ok((version.tags.clone(), shown))
    }

    /// Replaces the tags of a version; nothing is answered before they are on
    /// disk. Object lock does not protect tags.
    pub fn set_tags(
        &self,
        bucket: &str,
        key: &str,
        id: Option<&str>,
        tags: Tags,
    ) -> Result<Option<String>> {
        let dir = self.bucket_dir(bucket);
        let staged = self.temp();
        let mut buckets = self.lock();
        let b = buckets
            .get_mut(bucket)
            .ok_or_else(S3Error::no_such_bucket)?;
        let version = version::readable(b.objects.get(key), id)?;
        let (order, name) = (version.order, version.file_name(key));
        let shown = (b.versioning != Versioning::Never).then(|| version.id());
        let content = format!("{} {}", hex(&version.stamp), tags.encode());
        write_synced(&staged.0, record(&content).as_bytes())?;
        match fs::create_dir(dir.join(TAGS)) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e.into()),
            _ => {}
        }
        // Every time: an earlier attempt may have made it and failed here.
        sync_dir(&dir)?;
        fs::rename(&staged.0, dir.join(TAGS).join(name))?;
        sync_dir(&dir.join(TAGS))?;
        if let Some(versions) = b.objects.get_mut(key) {
            versions.set_tags(order, tags);
        }
        Ok(shown)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::tests::scratch;

    fn tags(pairs: &[(&str, &str)]) -> Tags {
        Tags::new(
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        )
        .unwrap()
    }

    fn put(s: &Store, key: &str, with: &Tags) {
        let mut p = Payload::new(&b"data"[..], Mode::Plain(None), Expect::default());
        let free = ObjectLock::default();
        let always = Precondition::default();
        s.put("bkt", key, Vec::new(), with.clone(), free, &always, &mut p)
            .unwrap();
    }

    fn read(s: &Store, key: &str) -> Tags {
        s.tags("bkt", key, None).unwrap().0
    }

    fn delete(s: &Store, key: &str) {
        s.delete("bkt", key, None, false, &Precondition::default())
            .unwrap();
    }

    #[test]
    fn tags_follow_their_object() {
        let dir = scratch("tags");
        let s = Store::open(&dir).unwrap();
        s.create_bucket("bkt").unwrap();
        let born = tags(&[("a", "1"), ("한글 =,\"", "")]);
        let later = tags(&[("b", "2")]);
        for key in ["kept", "changed", "cleared", "replaced", "deleted"] {
            put(&s, key, &born);
        }
        for key in ["changed", "replaced", "deleted"] {
            s.set_tags("bkt", key, None, later.clone()).unwrap();
        }
        s.set_tags("bkt", "cleared", None, Tags::default()).unwrap();
        put(&s, "replaced", &Tags::default());
        delete(&s, "deleted");
        let records = dir.join("buckets/bkt/tags");
        assert!(!records.join(object_name("replaced")).exists());
        assert!(!records.join(object_name("deleted")).exists());
        put(&s, "deleted", &born);

        // As if the server had stopped before removing the record of a
        // replaced object.
        let stale = records.join(object_name("changed"));
        fs::copy(&stale, records.join(object_name("kept"))).unwrap();

        drop(s);
        let s = Store::open(&dir).unwrap();
        assert_eq!(read(&s, "kept"), born);
        assert_eq!(read(&s, "changed"), later);
        assert_eq!(read(&s, "cleared"), Tags::default());
        assert_eq!(read(&s, "replaced"), Tags::default());
        assert_eq!(read(&s, "deleted"), born);
        let (meta, ..) = s.get("bkt", "changed", None).unwrap();
        assert_eq!(Tags::of(&meta), Some(later));
        drop(s);
        assert!(crate::store::scrub(&dir, false).unwrap().damaged.is_empty());

        // A damaged record is not guessed around.
        let mut raw = fs::read(&stale).unwrap();
        raw[0] ^= 1;
        fs::write(&stale, raw).unwrap();
        assert!(Store::open(&dir).is_err());
        assert_eq!(crate::store::scrub(&dir, false).unwrap().damaged.len(), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn each_version_has_its_own_tags() {
        let dir = scratch("version-tags");
        let s = Store::open(&dir).unwrap();
        s.create_bucket("bkt").unwrap();
        put(&s, "k", &Tags::default());
        s.set_tags("bkt", "k", None, tags(&[("v", "null")]))
            .unwrap();
        s.set_versioning("bkt", Versioning::Enabled).unwrap();
        put(&s, "k", &tags(&[("v", "second")]));
        s.set_tags("bkt", "k", Some("null"), tags(&[("v", "first")]))
            .unwrap();
        delete(&s, "k");
        assert_eq!(s.tags("bkt", "k", None).unwrap_err().code, "NoSuchKey");
        drop(s);
        let s = Store::open(&dir).unwrap();
        assert_eq!(
            s.tags("bkt", "k", Some("null")).unwrap().0,
            tags(&[("v", "first")])
        );
        // A null version of a suspended bucket takes the place of the old one.
        s.set_versioning("bkt", Versioning::Suspended).unwrap();
        put(&s, "k", &Tags::default());
        assert_eq!(s.tags("bkt", "k", Some("null")).unwrap().0, Tags::default());
        assert!(!dir.join("buckets/bkt/tags").join(object_name("k")).exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn limits_and_encoding() {
        let long = |n| "é".repeat(n);
        let pair = |k: String, v: String| Tags::new(vec![(k, v)]);
        assert!(pair(long(128), long(256)).is_ok());
        assert!(pair(long(129), long(1)).is_err());
        assert!(pair(long(1), long(257)).is_err());
        assert!(pair(String::new(), long(1)).is_err());
        assert!(pair("a\n".into(), long(1)).is_err());
        let many = |n| (0..n).map(|i| (i.to_string(), String::new())).collect();
        assert!(Tags::new(many(10)).is_ok());
        assert!(Tags::new(many(11)).is_err());
        let twice = vec![("a".into(), "1".into()), ("a".into(), "2".into())];
        assert!(Tags::new(twice).is_err());
        for t in [Tags::default(), tags(&[("k", ""), ("l", "v w")])] {
            assert_eq!(Tags::decode(&t.encode()), Some(t));
        }
        for bad in ["", "61", "61=6", "=61", "61=61,61=61"] {
            assert_eq!(Tags::decode(bad), None, "{bad}");
        }
    }
}
