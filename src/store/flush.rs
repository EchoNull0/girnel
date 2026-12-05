//! Flushing to stable storage.
//!
//! On macOS `File::sync_all` asks the drive to empty its whole cache
//! (`F_FULLFSYNC`), which is slow, and concurrent requests doing it one by one
//! each pay for it. fcntl(2) says of that call: "data that had been fsync'd on
//! the same device before is guaranteed to be persisted when this call
//! returns". So each caller hands its own file to the drive with plain
//! `fsync`, and callers that arrive together share one full flush.
//!
//! Elsewhere `sync_all` is `fsync`, and the file system groups the work itself.

use std::fs::File;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};

/// Set by the first flush that fails, for as long as the process runs.
static FAILED: AtomicBool = AtomicBool::new(false);

/// For tests: how many more flushes succeed before one is made to fail.
static FAIL_AFTER: AtomicI64 = AtomicI64::new(-1);

/// Makes the flush after the next `successes` fail, once, as a drive might.
pub fn fail_after(successes: u64) {
    FAIL_AFTER.store(i64::try_from(successes).unwrap_or(-1), Ordering::SeqCst);
}

/// Whether every flush so far has succeeded. After one has not, nothing says
/// which data was lost, and a later success would not bring it back (Linux
/// reports a failed write-back to `fsync` once, then forgets), so nothing more
/// may be changed until the process is restarted.
pub fn healthy() -> io::Result<()> {
    if FAILED.load(Ordering::SeqCst) {
        Err(io::Error::other(
            "an earlier flush to disk failed; restart after checking the disk",
        ))
    } else {
        Ok(())
    }
}

/// Returns once the data and metadata of `file` (or the entries of a
/// directory) are on stable storage. Fails for good after any failure.
pub fn durable(file: &File) -> io::Result<()> {
    healthy()?;
    let injected =
        FAIL_AFTER.load(Ordering::SeqCst) >= 0 && FAIL_AFTER.fetch_sub(1, Ordering::SeqCst) == 0;
    let result = if injected {
        Err(io::Error::other("a flush failure made for a test"))
    } else {
        flush(file)
    };
    if let Err(e) = result {
        FAILED.store(true, Ordering::SeqCst);
        eprintln!("girnel: flush failed; refusing changes until restarted: {e}");
        return Err(e);
    }
    // Another may have failed while this one ran.
    healthy()
}

#[cfg(not(target_os = "macos"))]
fn flush(file: &File) -> io::Result<()> {
    file.sync_all()
}

#[cfg(target_os = "macos")]
fn flush(file: &File) -> io::Result<()> {
    use std::collections::BTreeMap;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::MetadataExt;
    use std::sync::{Arc, Mutex};

    static DEVICES: Mutex<BTreeMap<u64, Arc<Group>>> = Mutex::new(BTreeMap::new());

    // SAFETY: the descriptor is open for as long as `file` is borrowed.
    while unsafe { libc::fsync(file.as_raw_fd()) } != 0 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
    let device = file.metadata()?.dev();
    let group = DEVICES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .entry(device)
        .or_default()
        .clone();
    group.join(|| file.sync_all())
}

#[cfg(any(target_os = "macos", test))]
pub use group::Group;

#[cfg(any(target_os = "macos", test))]
mod group {
    use std::io;
    use std::sync::{Condvar, Mutex, MutexGuard};

    #[derive(Default)]
    struct State {
        /// Flushes are numbered from 1; this is the last one begun.
        begun: u64,
        /// The last one that succeeded.
        done: u64,
        running: bool,
        /// Why a flush failed; no later one is trusted.
        failed: Option<io::ErrorKind>,
    }

    /// Callers sharing flushes of one device.
    #[derive(Default)]
    pub struct Group {
        state: Mutex<State>,
        changed: Condvar,
    }

    /// Ends a flush, as failed unless told otherwise, even if it panicked.
    struct Running<'a> {
        group: &'a Group,
        number: u64,
        failure: Option<io::ErrorKind>,
    }

    impl Drop for Running<'_> {
        fn drop(&mut self) {
            let mut state = self.group.lock();
            state.running = false;
            match self.failure {
                None => state.done = self.number,
                Some(kind) => state.failed = Some(kind),
            }
            self.group.changed.notify_all();
        }
    }

    impl Group {
        fn lock(&self) -> MutexGuard<'_, State> {
            self.state.lock().unwrap_or_else(|e| e.into_inner())
        }

        /// Returns once a flush that began after this call did has succeeded:
        /// either `flush`, run here, or that of another caller.
        ///
        /// After a failed flush nothing says which data was lost, and a later
        /// success would not bring it back, so every caller from then on is
        /// refused until the process is restarted.
        pub fn join(&self, flush: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
            let mut state = self.lock();
            // One already running may have begun before our data was handed over.
            let needed = state.begun + 1;
            loop {
                if state.done >= needed {
                    return Ok(());
                }
                if let Some(kind) = state.failed {
                    return Err(refused(kind));
                }
                if !state.running {
                    break;
                }
                state = self.changed.wait(state).unwrap_or_else(|e| e.into_inner());
            }
            state.running = true;
            state.begun += 1;
            let mut running = Running {
                group: self,
                number: state.begun,
                failure: Some(io::ErrorKind::Other),
            };
            drop(state);
            let result = flush();
            running.failure = result.as_ref().err().map(io::Error::kind);
            result
        }
    }

    fn refused(kind: io::ErrorKind) -> io::Error {
        io::Error::new(
            kind,
            "an earlier flush to disk failed; restart after checking the disk",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;
    use std::sync::{Barrier, mpsc};
    use std::thread;
    use std::time::Duration;

    #[test]
    fn every_caller_is_covered_by_a_flush_begun_after_it() {
        let group = Group::default();
        // What has been handed to a pretend drive, and what it has made safe.
        let written = AtomicU64::new(0);
        let safe = AtomicU64::new(0);
        let flushes = AtomicU64::new(0);
        let threads = 16;
        let rounds = 50;
        thread::scope(|s| {
            for _ in 0..threads {
                s.spawn(|| {
                    for _ in 0..rounds {
                        let mine = written.fetch_add(1, Ordering::SeqCst) + 1;
                        group
                            .join(|| {
                                let covered = written.load(Ordering::SeqCst);
                                thread::sleep(Duration::from_micros(200));
                                safe.fetch_max(covered, Ordering::SeqCst);
                                flushes.fetch_add(1, Ordering::SeqCst);
                                Ok(())
                            })
                            .unwrap();
                        assert!(safe.load(Ordering::SeqCst) >= mine);
                    }
                });
            }
        });
        assert!(flushes.load(Ordering::SeqCst) < threads * rounds);
    }

    #[test]
    fn a_failed_flush_fails_those_waiting_and_all_after() {
        let group = Group::default();
        let (started, has_started) = mpsc::channel();
        let (fail, told_to_fail) = mpsc::channel::<()>();
        let arrived = Barrier::new(5);
        thread::scope(|s| {
            let shared = &group;
            let leader = s.spawn(move || {
                shared.join(move || {
                    started.send(()).unwrap();
                    told_to_fail.recv().unwrap();
                    Err(io::Error::from(io::ErrorKind::StorageFull))
                })
            });
            has_started.recv().unwrap();
            let waiting: Vec<_> = (0..4)
                .map(|_| {
                    s.spawn(|| {
                        arrived.wait();
                        group.join(|| Ok(()))
                    })
                })
                .collect();
            arrived.wait();
            thread::sleep(Duration::from_millis(20));
            fail.send(()).unwrap();
            assert!(leader.join().unwrap().is_err());
            for w in waiting {
                let error = w.join().unwrap().unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::StorageFull);
            }
        });
        assert!(group.join(|| Ok(())).is_err());
    }

    #[test]
    fn a_panicking_flush_does_not_leave_others_waiting() {
        let group = Group::default();
        let panicked =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| group.join(|| panic!("no"))));
        assert!(panicked.is_err());
        assert!(group.join(|| Ok(())).is_err());
    }

    #[test]
    fn a_real_file_and_directory_can_be_made_durable() {
        let path = std::env::temp_dir().join(format!("girnel-flush-{}", std::process::id()));
        std::fs::write(&path, b"x").unwrap();
        durable(&File::open(&path).unwrap()).unwrap();
        durable(&File::open(std::env::temp_dir()).unwrap()).unwrap();
        std::fs::remove_file(path).unwrap();
    }
}
