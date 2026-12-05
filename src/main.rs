use girnel::auth::Credentials;
use girnel::s3::Service;
use girnel::store::Store;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

const USAGE: &str = "usage: girnel serve DIR [--listen ADDRESS:PORT]
       girnel scrub DIR

Serves the S3 API for the data directory DIR (default address 127.0.0.1:9000).
Credentials come from GIRNEL_ACCESS_KEY and GIRNEL_SECRET_KEY; without them they
are generated once and kept in DIR/credentials.

scrub reads and checks everything stored in DIR, changing nothing; stop the
server first. It exits with status 1 if it finds damage.";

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

fn run(dir: PathBuf, listen: String) -> io::Result<()> {
    let store = Store::open(&dir)?;
    let service = Arc::new(Service {
        store,
        credentials: credentials(&dir)?,
    });
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let listener = tokio::net::TcpListener::bind(&listen).await?;
        eprintln!("girnel: listening on http://{}", listener.local_addr()?);
        girnel::server::serve(listener, service).await
    })
}

fn scrub(dir: &Path) -> ExitCode {
    match girnel::store::scrub(dir) {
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
    let (dir, listen) = match args[..] {
        ["scrub", dir] => return scrub(Path::new(dir)),
        ["serve", dir] => (dir, "127.0.0.1:9000"),
        ["serve", dir, "--listen", listen] => (dir, listen),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match run(dir.into(), listen.to_string()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("girnel: {e}");
            ExitCode::FAILURE
        }
    }
}
