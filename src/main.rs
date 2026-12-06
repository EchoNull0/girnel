use girnel::auth::Credentials;
use girnel::s3::Service;
use girnel::store::{Clock, Store};
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::mpsc;

const USAGE: &str = "usage: girnel serve DIR [--listen ADDRESS:PORT] [--test-lifecycle-day SECONDS]
                    [--test-fail-flush N]
       girnel scrub DIR [--live] [--jobs N]

Serves the S3 API for the data directory DIR (default address 127.0.0.1:9000).
Credentials come from GIRNEL_ACCESS_KEY and GIRNEL_SECRET_KEY; without them they
are generated once and kept in DIR/credentials.

SIGTERM or SIGINT stops the server: requests in progress get 30 seconds to
finish, and a second signal ends it at once.

Lifecycle rules are applied every hour, the first time a minute after start.
--test-lifecycle-day makes a day of the rules last that many seconds, so that
they DELETE DATA early. It is for tests only.

--test-fail-flush makes the flush to disk after the next N fail, as if the
drive had; the server then refuses changes until restarted. For tests only.

scrub reads and checks everything stored in DIR, changing nothing. It exits
with status 1 if it finds damage. It refuses a directory that a server is using
unless --live is given; then the server goes on serving, and what it writes or
removes during the scrub may or may not be checked. It reads 8 files at once, or
one with --live so as to leave the disk to the server; --jobs sets the number
(1 to 256). On a spinning disk, 1 may be faster.";

fn random_hex(bytes: usize) -> io::Result<String> {
    let mut raw = vec![0; bytes];
    getrandom::fill(&mut raw).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(girnel::util::hex(&raw))
}

fn credentials(dir: &Path) -> io::Result<Credentials> {
    let env = |n| std::env::var(n).ok().filter(|v: &String| !v.is_empty());
    match (env("GIRNEL_ACCESS_KEY"), env("GIRNEL_SECRET_KEY")) {
        (Some(access_key), Some(secret_key)) => {
            return Ok(Credentials {
                access_key,
                secret_key,
            });
        }
        (None, None) => {}
        _ => return Err(io::Error::other("set both credential variables or neither")),
    }
    let path = dir.join("credentials");
    if !path.exists() {
        let staging = dir.join("tmp/credentials");
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&staging)?;
        write!(f, "{}\n{}\n", random_hex(10)?, random_hex(20)?)?;
        f.sync_all()?;
        fs::rename(&staging, &path)?;
        fs::File::open(dir)?.sync_all()?;
        eprintln!("girnel: new credentials written to {}", path.display());
    }
    let text = fs::read_to_string(&path)?;
    let mut lines = text.lines();
    match (lines.next(), lines.next()) {
        (Some(a), Some(s)) if !a.is_empty() && !s.is_empty() => Ok(Credentials {
            access_key: a.to_string(),
            secret_key: s.to_string(),
        }),
        _ => Err(io::Error::other("the credentials file is not usable")),
    }
}

/// Applies lifecycle rules from time to time, for as long as the process runs.
fn sweeper(service: Arc<Service>, first: Duration, every: Duration) {
    std::thread::spawn(move || {
        let mut wait = first;
        loop {
            std::thread::sleep(wait);
            wait = every;
            let done = service.store.sweep(girnel::util::now_ms());
            if !done.is_empty() {
                eprintln!(
                    "girnel: lifecycle expired {} objects, removed {} versions and markers, \
                     aborted {} uploads, failed {} times",
                    done.expired, done.removed, done.aborted, done.failed
                );
            }
        }
    });
}

fn run(
    dir: PathBuf,
    listen: String,
    test_day: Option<u64>,
    test_flush: Option<u64>,
) -> io::Result<()> {
    let mut store = Store::open(&dir)?;
    let (mut first, mut every) = (Duration::from_secs(60), Duration::from_secs(60 * 60));
    if let Some(seconds) = test_day {
        store.set_clock(Clock::hurried(seconds.saturating_mul(1000)));
        first = Duration::from_millis(seconds.saturating_mul(100).clamp(100, 60_000));
        every = first;
        eprintln!("girnel: TEST MODE: a lifecycle day lasts {seconds} seconds");
    }
    if let Some(successes) = test_flush {
        store.fail_flush_after(successes);
        eprintln!("girnel: TEST MODE: a flush will fail after {successes} succeed");
    }
    let service = Arc::new(Service {
        store,
        credentials: credentials(&dir)?,
    });
    sweeper(Arc::clone(&service), first, every);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(async {
        let listener = girnel::server::listen(&listen).await?;
        let stop = signals()?;
        eprintln!("girnel: listening on http://{}", listener.local_addr()?);
        girnel::server::serve(listener, service, stop).await
    });
    // Not waiting for requests that did not finish in time: ending the process
    // in the middle of them is what the store is built to survive.
    runtime.shutdown_background();
    result
}

/// Passes on each SIGTERM and SIGINT.
fn signals() -> io::Result<mpsc::Receiver<()>> {
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let (send, receive) = mpsc::channel(2);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = terminate.recv() => {}
                _ = interrupt.recv() => {}
            }
            if send.send(()).await.is_err() {
                break;
            }
        }
    });
    Ok(receive)
}

/// How many files a scrub reads at once unless told otherwise.
const SCRUB_JOBS: usize = 8;

/// The options after `scrub DIR`; `None` if they are not understood.
fn scrub_options(mut options: &[&str]) -> Option<(bool, usize)> {
    let (mut live, mut jobs) = (false, None);
    loop {
        options = match options {
            [] => break,
            ["--live", rest @ ..] => {
                live = true;
                rest
            }
            ["--jobs", value, rest @ ..] => {
                jobs = Some(value.parse().ok().filter(|n| (1..=256).contains(n))?);
                rest
            }
            _ => return None,
        };
    }
    Some((live, jobs.unwrap_or(if live { 1 } else { SCRUB_JOBS })))
}

fn scrub(dir: &Path, live: bool, jobs: usize) -> ExitCode {
    match girnel::store::scrub(dir, live, jobs) {
        Ok(report) => {
            for (path, why) in &report.damaged {
                println!("damaged: {}: {why}", path.display());
            }
            println!(
                "checked {} objects and {} upload parts, {} bytes: {} damaged",
                report.objects,
                report.parts,
                report.bytes,
                report.damaged.len()
            );
            if report.gone > 0 {
                println!("{} removed before they could be checked", report.gone);
            }
            if report.damaged.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(e) => {
            eprintln!("girnel: {e}");
            ExitCode::from(2)
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let usage = || {
        eprintln!("{USAGE}");
        ExitCode::from(2)
    };
    let (dir, mut options) = match args[..] {
        ["scrub", dir, ref options @ ..] => {
            return match scrub_options(options) {
                Some((live, jobs)) => scrub(Path::new(dir), live, jobs),
                None => usage(),
            };
        }
        ["serve", dir, ref options @ ..] => (dir, options),
        _ => return usage(),
    };
    let (mut listen, mut test_day, mut test_flush) = ("127.0.0.1:9000", None, None);
    while let [name, value, rest @ ..] = options {
        match *name {
            "--listen" => listen = value,
            "--test-lifecycle-day" => match value.parse::<u64>() {
                Ok(n) if n > 0 => test_day = Some(n),
                _ => return usage(),
            },
            "--test-fail-flush" => match value.parse::<u64>() {
                Ok(n) => test_flush = Some(n),
                _ => return usage(),
            },
            _ => return usage(),
        }
        options = rest;
    }
    if !options.is_empty() {
        return usage();
    }
    match run(dir.into(), listen.to_string(), test_day, test_flush) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("girnel: {e}");
            ExitCode::FAILURE
        }
    }
}
