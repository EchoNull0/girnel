//! Lifecycle rules: expiring objects and old versions, clearing delete markers
//! that hide nothing, and aborting uploads that were left unfinished.
//!
//! Removing data on the server's own initiative gets the same care as a
//! request to remove it. What a sweep finds due is decided again, from the
//! rules and the versions as they are then, in one step with the change; it
//! goes through the ordinary deletion, so object lock holds against it.
//!
//! The rules of a bucket are kept in `buckets/NAME/lifecycle`: the digest of
//! the rest, then a line per rule. Rules that cannot be read stop the store
//! from opening.

use super::*;
use std::ops::Bound;

const RULES: &str = "lifecycle";
pub const DAY: u64 = 24 * 60 * 60 * 1000;
/// Keys looked at while other requests wait.
const BATCH: usize = 1000;

/// Which objects a rule is about, in the form the rule was written: S3 has a
/// plain `Prefix` and a `Filter`, and answers with the one it was given.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Scope {
    pub form: Form,
    pub prefix: Option<String>,
    /// Only objects larger than this.
    pub larger: Option<u64>,
    /// Only objects smaller than this.
    pub smaller: Option<u64>,
    /// Only objects that have all of these.
    pub tags: Tags,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Form {
    /// `<Prefix>` in the rule itself.
    Prefix,
    #[default]
    Filter,
    /// `<And>` in a `<Filter>`.
    And,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expiration {
    Days(u32),
    /// From this midnight (UTC, milliseconds since 1970) on.
    Date(u64),
    /// Whether delete markers that hide nothing are removed at once.
    Marker(bool),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Noncurrent {
    pub days: u32,
    /// This many of the newest noncurrent versions are kept whatever their age.
    pub keep: Option<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rule {
    pub id: String,
    pub enabled: bool,
    pub scope: Scope,
    pub expiration: Option<Expiration>,
    pub noncurrent: Option<Noncurrent>,
    /// Days after which an unfinished multipart upload is aborted.
    pub abort: Option<u32>,
}

impl Rule {
    fn covers_key(&self, key: &str) -> bool {
        self.enabled && key.starts_with(self.scope.prefix.as_deref().unwrap_or(""))
    }

    /// Whether the rule asks about more than the key of an object.
    fn asks_object(&self) -> bool {
        self.scope.larger.is_some() || self.scope.smaller.is_some() || !self.scope.tags.is_empty()
    }

    fn covers_object(&self, version: &Version) -> bool {
        let size = version.entry.size;
        self.scope.larger.is_none_or(|n| size > n)
            && self.scope.smaller.is_none_or(|n| size < n)
            && version.tags.include(&self.scope.tags)
    }
}

/// How long a rule's day is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Clock {
    /// Milliseconds.
    day: u64,
}

impl Default for Clock {
    fn default() -> Clock {
        Clock { day: DAY }
    }
}

impl Clock {
    /// A clock for tests, on which a day passes in `millis`.
    pub fn hurried(millis: u64) -> Clock {
        Clock {
            day: millis.clamp(1, DAY),
        }
    }

    /// When something that happened at `since` is `days` old: as in S3, at the
    /// midnight that follows. A hurried clock has no midnights.
    fn after(self, since: u64, days: u32) -> u64 {
        let due = since.saturating_add(u64::from(days).saturating_mul(self.day));
        if self.day == DAY {
            due.div_ceil(DAY).saturating_mul(DAY)
        } else {
            due
        }
    }
}

/// A change the rules call for. It names the version it was decided about, so
/// that it no longer matches once something else has happened to the key.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Action {
    /// Delete the current object as a request without a version id would.
    Expire(version::Order),
    /// Remove one version, or a delete marker, for good.
    Remove(version::Order, String),
}

/// What the rules call for now under `key`.
fn due(rules: &[Rule], key: &str, versions: &Versions, clock: Clock, now: u64) -> Vec<Action> {
    let rules: Vec<&Rule> = rules.iter().filter(|r| r.covers_key(key)).collect();
    let mut out = Vec::new();
    let all = versions.all();
    let Some((latest, older)) = all.split_last() else {
        return out;
    };
    let expired = |rule: &Rule| match rule.expiration {
        Some(Expiration::Days(n)) => now >= clock.after(latest.entry.modified, n),
        Some(Expiration::Date(date)) => now >= date,
        _ => false,
    };
    if !latest.marker {
        if rules.iter().any(|r| r.covers_object(latest) && expired(r)) {
            out.push(Action::Expire(latest.order));
        }
    } else if older.is_empty() {
        // A marker has no size or tags for a rule that asks about them to judge.
        let clears = |r: &&Rule| {
            !r.asks_object() && (r.expiration == Some(Expiration::Marker(true)) || expired(r))
        };
        if rules.iter().any(clears) {
            out.push(Action::Remove(latest.order, latest.id()));
        }
    }
    // Newest first; each became noncurrent when the one after it was made.
    let successors = all.iter().rev();
    for (rank, (version, successor)) in older.iter().rev().zip(successors).enumerate() {
        let goes = rules.iter().any(|r| {
            r.noncurrent.is_some_and(|n| {
                rank >= n.keep.unwrap_or(0) as usize
                    && now >= clock.after(successor.entry.modified, n.days)
            }) && if version.marker {
                !r.asks_object()
            } else {
                r.covers_object(version)
            }
        });
        if goes && version.lock.allows_removal(false, now).is_ok() {
            out.push(Action::Remove(version.order, version.id()));
        }
    }
    out
}

/// What one sweep did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Swept {
    /// Objects expired: deleted, or hidden behind a delete marker.
    pub expired: u64,
    /// Noncurrent versions and lone delete markers removed.
    pub removed: u64,
    pub aborted: u64,
    pub failed: u64,
}

impl Swept {
    pub fn is_empty(&self) -> bool {
        *self == Swept::default()
    }
}

fn encode(rules: &[Rule]) -> String {
    fn number<T: ToString>(n: Option<T>) -> String {
        n.map_or("-".into(), |n| n.to_string())
    }
    let body: String = rules
        .iter()
        .map(|r| {
            let form = match r.scope.form {
                Form::Prefix => "prefix",
                Form::Filter => "filter",
                Form::And => "and",
            };
            let expiration = match r.expiration {
                None => "-".into(),
                Some(Expiration::Days(n)) => format!("days={n}"),
                Some(Expiration::Date(ms)) => format!("date={ms}"),
                Some(Expiration::Marker(on)) => format!("marker={on}"),
            };
            let mut fields = vec![
                hex(r.id.as_bytes()),
                r.enabled.to_string(),
                form.into(),
                r.scope.prefix.as_deref().map_or("-".into(), |p| {
                    // The mark keeps an empty prefix apart from no prefix.
                    format!("={}", hex(p.as_bytes()))
                }),
                number(r.scope.larger),
                number(r.scope.smaller),
                expiration,
                number(r.noncurrent.map(|n| n.days)),
                number(r.noncurrent.and_then(|n| n.keep)),
                number(r.abort),
            ];
            // Only when there are some: rules without keep their old form.
            if !r.scope.tags.is_empty() {
                fields.push(r.scope.tags.encode());
            }
            fields.join(" ") + "\n"
        })
        .collect();
    format!("{}\n{body}", hex(&sha256(body.as_bytes())))
}

fn decode(text: &str) -> Option<Vec<Rule>> {
    fn number<T: std::str::FromStr>(s: &str) -> Option<Option<T>> {
        match s {
            "-" => Some(None),
            s => s.parse().ok().map(Some),
        }
    }
    let (digest, body) = text.split_once('\n')?;
    if digest != hex(&sha256(body.as_bytes())) {
        return None;
    }
    body.lines()
        .map(|line| {
            let mut fields: Vec<&str> = line.split(' ').collect();
            let tags = match fields.len() {
                11 => Tags::decode(fields.pop()?)?,
                _ => Tags::default(),
            };
            let [
                id,
                enabled,
                form,
                prefix,
                larger,
                smaller,
                expiration,
                days,
                keep,
                abort,
            ] = fields[..]
            else {
                return None;
            };
            let form = match form {
                "prefix" => Form::Prefix,
                "filter" => Form::Filter,
                "and" => Form::And,
                _ => return None,
            };
            let prefix = match prefix {
                "-" => None,
                p => Some(unescape(p.strip_prefix('=')?)?),
            };
            let expiration = match expiration.split_once('=') {
                None if expiration == "-" => None,
                Some(("days", n)) => Some(Expiration::Days(n.parse().ok()?)),
                Some(("date", ms)) => Some(Expiration::Date(ms.parse().ok()?)),
                Some(("marker", on)) => Some(Expiration::Marker(on.parse().ok()?)),
                _ => return None,
            };
            let keep = number(keep)?;
            Some(Rule {
                id: unescape(id)?,
                enabled: enabled.parse().ok()?,
                scope: Scope {
                    form,
                    prefix,
                    larger: number(larger)?,
                    smaller: number(smaller)?,
                    tags,
                },
                expiration,
                noncurrent: number(days)?.map(|days| Noncurrent { days, keep }),
                abort: number(abort)?,
            })
        })
        .collect()
}

/// The rules kept in the bucket directory `dir`; none if it has no lifecycle.
pub(super) fn read(dir: &Path) -> io::Result<Vec<Rule>> {
    let path = dir.join(RULES);
    let text = match fs::read_to_string(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        other => other?,
    };
    decode(&text).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("damaged lifecycle rules {}", path.display()),
        )
    })
}

impl Store {
    /// The lifecycle rules of a bucket; empty if it has none.
    pub fn lifecycle(&self, bucket: &str) -> Result<Vec<Rule>> {
        let buckets = self.lock();
        let b = buckets.get(bucket).ok_or_else(S3Error::no_such_bucket)?;
        Ok(b.lifecycle.clone())
    }

    /// Replaces the lifecycle rules of a bucket; with none, removes them.
    pub fn set_lifecycle(&self, bucket: &str, rules: Vec<Rule>) -> Result<()> {
        let staged = self.temp();
        if !rules.is_empty() {
            write_synced(&staged.0, encode(&rules).as_bytes())?;
        }
        let dir = self.bucket_dir(bucket);
        let mut buckets = self.lock();
        let b = buckets
            .get_mut(bucket)
            .ok_or_else(S3Error::no_such_bucket)?;
        if rules.is_empty() {
            match fs::remove_file(dir.join(RULES)) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
                _ => {}
            }
        } else {
            fs::rename(&staged.0, dir.join(RULES))?;
        }
        // In force from here on, whether or not the flush succeeds.
        b.lifecycle = rules;
        sync_dir(&dir)?;
        Ok(())
    }

    /// When the current object under `key` is to expire, and by which rule.
    pub fn expiry(&self, bucket: &str, key: &str) -> Option<(u64, String)> {
        let buckets = self.lock();
        let b = buckets.get(bucket)?;
        let latest = b.objects.get(key)?.latest().filter(|v| !v.marker)?;
        b.lifecycle
            .iter()
            .filter(|r| r.covers_key(key) && r.covers_object(latest))
            .filter_map(|r| match r.expiration? {
                Expiration::Days(n) => Some((self.clock.after(latest.entry.modified, n), r)),
                Expiration::Date(date) => Some((date, r)),
                Expiration::Marker(_) => None,
            })
            .min_by_key(|(when, _)| *when)
            .map(|(when, r)| (when, r.id.clone()))
    }

    /// Does what the lifecycle rules of every bucket call for at time `now`.
    pub fn sweep(&self, now: u64) -> Swept {
        let names: Vec<String> = self
            .lock()
            .iter()
            .filter(|(_, b)| !b.lifecycle.is_empty())
            .map(|(n, _)| n.clone())
            .collect();
        let mut done = Swept::default();
        for bucket in names {
            if self.writable().is_err() {
                break;
            }
            self.sweep_objects(&bucket, now, &mut done);
            self.sweep_uploads(&bucket, now, &mut done);
        }
        done
    }

    fn sweep_objects(&self, bucket: &str, now: u64, done: &mut Swept) {
        let mut after: Option<String> = None;
        loop {
            let mut found = Vec::new();
            {
                let buckets = self.lock();
                let Some(b) = buckets.get(bucket) else {
                    return;
                };
                let from = after
                    .as_deref()
                    .map_or(Bound::Unbounded, Bound::<&str>::Excluded);
                let mut last = None;
                for (key, versions) in b
                    .objects
                    .range::<str, _>((from, Bound::Unbounded))
                    .take(BATCH)
                {
                    for action in due(&b.lifecycle, key, versions, self.clock, now) {
                        found.push((key.clone(), action));
                    }
                    last = Some(key);
                }
                match last {
                    Some(key) => after = Some(key.clone()),
                    None => return,
                }
            }
            for (key, action) in found {
                if self.writable().is_err() {
                    return;
                }
                let id = match &action {
                    Action::Expire(_) => None,
                    Action::Remove(_, id) => Some(id.as_str()),
                };
                let still = |b: &Bucket| {
                    b.objects.get(&key).is_some_and(|v| {
                        due(&b.lifecycle, &key, v, self.clock, now).contains(&action)
                    })
                };
                let result =
                    self.delete_if(bucket, &key, id, false, &Precondition::default(), &still);
                match result {
                    Ok(None) => {}
                    Ok(Some(_)) if id.is_none() => done.expired += 1,
                    Ok(Some(_)) => done.removed += 1,
                    Err(e) => {
                        eprintln!(
                            "girnel: lifecycle cannot delete from {bucket}: {}",
                            e.message
                        );
                        done.failed += 1;
                    }
                }
            }
        }
    }

    fn sweep_uploads(&self, bucket: &str, now: u64, done: &mut Swept) {
        let Ok(rules) = self.lifecycle(bucket) else {
            return;
        };
        if rules.iter().all(|r| r.abort.is_none()) {
            return;
        }
        let uploads = match self.list_uploads(bucket) {
            Ok(uploads) => uploads,
            Err(e) => {
                eprintln!(
                    "girnel: lifecycle cannot list uploads of {bucket}: {}",
                    e.message
                );
                done.failed += 1;
                return;
            }
        };
        for upload in uploads {
            let overdue = |rules: &[Rule]| {
                rules.iter().any(|r| {
                    r.covers_key(&upload.key)
                        && r.abort
                            .is_some_and(|days| now >= self.clock.after(upload.initiated, days))
                })
            };
            if !overdue(&rules) {
                continue;
            }
            match self.abort_upload_if(bucket, &upload.key, &upload.id, |b| overdue(&b.lifecycle)) {
                Ok(true) => done.aborted += 1,
                Ok(false) => {}
                // Completed or aborted by its owner in the meantime.
                Err(e) if e.code == "NoSuchUpload" => {}
                Err(e) => {
                    eprintln!("girnel: lifecycle cannot abort in {bucket}: {}", e.message);
                    done.failed += 1;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::tests::scratch;

    fn put(s: &Store, key: &str, size: usize) -> Version {
        let data = vec![7; size];
        let mut p = Payload::new(&data[..], Mode::Plain(None), Expect::default());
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

    fn rule(prefix: &str) -> Rule {
        Rule {
            id: "r".into(),
            enabled: true,
            scope: Scope {
                prefix: Some(prefix.into()),
                ..Scope::default()
            },
            ..Rule::default()
        }
    }

    fn versions(s: &Store) -> Vec<(String, bool)> {
        s.list_versions("bkt", "", "", "", None, 1000)
            .unwrap()
            .items
            .into_iter()
            .map(|(k, l)| (k, l.version.marker))
            .collect()
    }

    fn keys(s: &Store) -> Vec<String> {
        s.list("bkt", "", "", "", 1000)
            .unwrap()
            .items
            .into_iter()
            .map(|i| i.0)
            .collect()
    }

    #[test]
    fn days_end_at_midnight() {
        let clock = Clock::default();
        assert_eq!(clock.after(0, 1), DAY);
        assert_eq!(clock.after(1, 1), 2 * DAY);
        assert_eq!(clock.after(DAY - 1, 2), 3 * DAY);
        assert_eq!(Clock::hurried(10).after(1, 2), 21);
        assert!(clock.after(u64::MAX - 1, u32::MAX) > u64::MAX - DAY);
    }

    #[test]
    fn rules_by_tag_follow_changes_of_tags() {
        let dir = scratch("tag-rules");
        let s = Store::open(&dir).unwrap();
        s.create_bucket("bkt").unwrap();
        let wanted = Tags::new(vec![("class".into(), "scratch".into())]).unwrap();
        let mut tagged = rule("");
        tagged.scope.tags = wanted.clone();
        tagged.expiration = Some(Expiration::Days(1));
        s.set_lifecycle("bkt", vec![tagged.clone()]).unwrap();
        for key in ["doomed", "spared", "late"] {
            put(&s, key, 1);
        }
        for key in ["doomed", "spared"] {
            s.set_tags("bkt", key, None, wanted.clone()).unwrap();
        }
        s.set_tags("bkt", "spared", None, Tags::default()).unwrap();
        assert!(s.expiry("bkt", "doomed").is_some());
        assert!(s.expiry("bkt", "spared").is_none());
        drop(s);
        let s = Store::open(&dir).unwrap();
        assert_eq!(s.lifecycle("bkt").unwrap(), [tagged]);
        let swept = s.sweep(now_ms() + 3 * DAY);
        assert_eq!((swept.expired, swept.failed), (1, 0));
        assert!(s.get("bkt", "doomed", None).is_err());
        assert!(s.get("bkt", "spared", None).is_ok());
        assert!(s.get("bkt", "late", None).is_ok());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rules_survive_encoding() {
        let rules = vec![
            Rule {
                id: "a b\nc".into(),
                scope: Scope {
                    form: Form::And,
                    prefix: Some(String::new()),
                    larger: Some(0),
                    smaller: Some(u64::MAX),
                    tags: Tags::new(vec![("k v".into(), "=, -".into())]).unwrap(),
                },
                expiration: Some(Expiration::Date(DAY)),
                noncurrent: Some(Noncurrent {
                    days: 3,
                    keep: Some(2),
                }),
                abort: Some(9),
                ..Rule::default()
            },
            Rule {
                id: String::new(),
                enabled: true,
                scope: Scope {
                    form: Form::Prefix,
                    ..Scope::default()
                },
                expiration: Some(Expiration::Marker(false)),
                ..Rule::default()
            },
        ];
        let text = encode(&rules);
        assert_eq!(decode(&text), Some(rules));
        assert_eq!(decode(&text.replace("true", "false")), None);
        assert_eq!(decode(&text[..text.len() - 1]), None);
    }

    #[test]
    fn plain_objects_expire() {
        let dir = scratch("expire");
        let s = Store::open(&dir).unwrap();
        s.create_bucket("bkt").unwrap();
        for key in ["logs/a", "logs/big", "keep/a"] {
            put(&s, key, if key.ends_with("big") { 100 } else { 1 });
        }
        let mut r = rule("logs/");
        r.expiration = Some(Expiration::Days(2));
        r.scope.smaller = Some(50);
        s.set_lifecycle("bkt", vec![r.clone()]).unwrap();
        let now = now_ms();
        assert!(s.sweep(now + DAY).is_empty());
        let (when, id) = s.expiry("bkt", "logs/a").unwrap();
        assert!(when.is_multiple_of(DAY) && when >= now + 2 * DAY - 1000 && id == "r");
        assert_eq!(s.expiry("bkt", "logs/big"), None);
        assert_eq!(s.sweep(when - 1), Swept::default());
        r.enabled = false;
        s.set_lifecycle("bkt", vec![r.clone()]).unwrap();
        assert!(s.sweep(when).is_empty());
        r.enabled = true;
        s.set_lifecycle("bkt", vec![r]).unwrap();
        drop(s);
        // The rules are still there, and in force, after a restart.
        let s = Store::open(&dir).unwrap();
        assert_eq!(s.sweep(when).expired, 1);
        assert_eq!(keys(&s), ["keep/a", "logs/big"]);
        s.set_lifecycle("bkt", Vec::new()).unwrap();
        drop(s);
        let s = Store::open(&dir).unwrap();
        assert!(s.lifecycle("bkt").unwrap().is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn versions_expire_in_turn() {
        let dir = scratch("noncurrent");
        let s = Store::open(&dir).unwrap();
        s.create_bucket("bkt").unwrap();
        s.set_versioning("bkt", Versioning::Enabled).unwrap();
        for n in 0..5 {
            put(&s, "k", n);
        }
        let mut old = rule("");
        old.noncurrent = Some(Noncurrent {
            days: 1,
            keep: Some(2),
        });
        s.set_lifecycle("bkt", vec![old.clone()]).unwrap();
        let later = now_ms() + 3 * DAY;
        assert_eq!(s.sweep(later).removed, 2);
        assert_eq!(versions(&s).len(), 3);

        // Expiry hides the object behind a marker; what it hid then ages out,
        // and last the marker, which hides nothing any more.
        let mut all = rule("");
        all.expiration = Some(Expiration::Days(1));
        all.noncurrent = Some(Noncurrent {
            days: 1,
            keep: None,
        });
        s.set_lifecycle("bkt", vec![all]).unwrap();
        let swept = s.sweep(later);
        assert_eq!((swept.expired, swept.removed), (1, 2));
        assert_eq!(versions(&s).len(), 2);
        assert!(keys(&s).is_empty());
        // The marker was made just now, so its predecessor is not yet old.
        assert_eq!(s.sweep(now_ms()), Swept::default());
        assert_eq!(s.sweep(later).removed, 1);
        assert_eq!(versions(&s), [("k".to_string(), true)]);
        assert_eq!(s.sweep(later).removed, 1);
        assert!(versions(&s).is_empty());
        s.delete_bucket("bkt").unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn locked_versions_stay() {
        let dir = scratch("lifecycle-lock");
        let s = Store::open(&dir).unwrap();
        s.create_locked_bucket("bkt").unwrap();
        let held = put(&s, "k", 1).id();
        s.set_legal_hold("bkt", "k", Some(&held), true).unwrap();
        put(&s, "k", 2);
        put(&s, "k", 3);
        let mut r = rule("");
        r.expiration = Some(Expiration::Days(1));
        r.noncurrent = Some(Noncurrent {
            days: 1,
            keep: None,
        });
        s.set_lifecycle("bkt", vec![r]).unwrap();
        let later = now_ms() + 3 * DAY;
        for _ in 0..4 {
            assert_eq!(s.sweep(later).failed, 0);
        }
        // The held version, and the marker that hides it.
        assert_eq!(versions(&s).len(), 2);
        assert!(s.get("bkt", "k", Some(&held)).is_ok());
        fs::remove_dir_all(dir).unwrap();
    }

    /// A decision taken before the key changed is not carried out.
    #[test]
    fn stale_decisions_are_dropped() {
        let dir = scratch("stale");
        let mut s = Store::open(&dir).unwrap();
        s.set_clock(Clock::hurried(1000));
        s.create_bucket("bkt").unwrap();
        let mut r = rule("");
        r.expiration = Some(Expiration::Days(1));
        s.set_lifecycle("bkt", vec![r]).unwrap();
        for state in [None, Some(Versioning::Enabled)] {
            if let Some(state) = state {
                s.set_versioning("bkt", state).unwrap();
            }
            put(&s, "k", 1);
            // Just when this one is due, and a later one is not yet.
            let later = s.get("bkt", "k", None).unwrap().0.modified + 1000;
            let found = {
                let buckets = s.lock();
                let b = &buckets["bkt"];
                due(&b.lifecycle, "k", &b.objects["k"], s.clock, later)
            };
            assert_eq!(found.len(), 1);
            std::thread::sleep(std::time::Duration::from_millis(2));
            put(&s, "k", 2);
            let still = |b: &Bucket| {
                due(&b.lifecycle, "k", &b.objects["k"], s.clock, later).contains(&found[0])
            };
            let done = s
                .delete_if("bkt", "k", None, false, &Precondition::default(), &still)
                .unwrap();
            assert_eq!(done, None);
            assert_eq!(keys(&s), ["k"]);
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unfinished_uploads_are_aborted() {
        let dir = scratch("abandoned");
        let s = Store::open(&dir).unwrap();
        s.create_bucket("bkt").unwrap();
        let free = ObjectLock::default();
        for key in ["tmp/a", "keep/a"] {
            s.create_upload("bkt", key, Vec::new(), Tags::default(), None, free)
                .unwrap();
        }
        let mut r = rule("tmp/");
        r.abort = Some(7);
        s.set_lifecycle("bkt", vec![r]).unwrap();
        assert!(s.sweep(now_ms() + 6 * DAY).is_empty());
        assert_eq!(s.sweep(now_ms() + 9 * DAY).aborted, 1);
        let left: Vec<_> = s.list_uploads("bkt").unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].key, "keep/a");
        fs::remove_dir_all(dir).unwrap();
    }
}
