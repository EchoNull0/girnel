//! HTTP/1.1 on top of hyper. Each request is handled on a blocking thread, which
//! pulls the body as it needs it; an unauthorized body is never kept.

use crate::error::S3Error;
use crate::s3::{Content, Request, Response, Service};
use crate::store::Data;
use http_body_util::BodyExt;
use hyper::body::{Body, Bytes, Frame, Incoming, SizeHint};
use hyper::header::{CONNECTION, HeaderName, HeaderValue};
use hyper::server::conn::http1::Connection;
use hyper::service::{HttpService, service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::io::{self, BufRead, Read};
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::runtime::Handle;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::time::{Instant, Sleep};

const MAX_CONNECTIONS: usize = 256;
/// Open files one connection may need: its socket, and what its request has
/// open at once, with one to spare.
const FILES_PER_CONNECTION: u64 = 4;
/// Open files kept for everything else.
const OTHER_FILES: u64 = 64;
/// Connections that may wait to be accepted, where the system allows as many.
/// The usual 128 is soon full when many clients arrive at once, and one turned
/// away tries again only after a second or more.
const BACKLOG: u32 = 1024;
const HEADER_TIMEOUT: Duration = Duration::from_secs(30);
const BODY_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// How long an answer may wait without the client taking enough of it.
const WRITE_IDLE_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// What a client must have taken of what waits to be sent, in that time, for
/// the wait to go on. A slow reader may take far more than this and the socket
/// still not ask for more: the system wants a large part of its buffer free.
const TAKEN_AT_LEAST: usize = 64 * 1024;
/// How much of a body that nothing asked for is still taken, and for how long.
const LEFTOVER_BYTES: u64 = 256 << 20;
const LEFTOVER_TIMEOUT: Duration = Duration::from_secs(30);
const READ_CHUNK: usize = 128 * 1024;
/// How long a connection with nothing in progress, or one that may be anyone's,
/// is left alone when all places are taken and another client waits for one.
const GRACE: Duration = Duration::from_secs(5);
/// How long requests in progress may take to finish once asked to stop.
pub const STOP_TIMEOUT: Duration = Duration::from_secs(30);

/// What a connection is doing, to tell which one can be closed to make room.
struct Activity {
    state: Mutex<State>,
    /// Asks the connection to close, if it may still be closed to make room.
    close: Notify,
}

struct State {
    opened: Instant,
    /// A request has come with a signature that holds.
    known: bool,
    /// A request is being worked on, and its answer is not yet made.
    handling: bool,
    /// A request is being handled, or its answer handed over.
    answering: bool,
    /// The end of an answer may still be waiting to be written.
    unflushed: bool,
    /// What is left of a body is being thrown away.
    discarding: bool,
    /// When it last had none of the above to do.
    since: Instant,
}

impl Activity {
    fn new() -> Self {
        Activity {
            state: Mutex::new(State {
                opened: Instant::now(),
                known: false,
                handling: false,
                answering: false,
                unflushed: false,
                discarding: false,
                since: Instant::now(),
            }),
            close: Notify::new(),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Since when nothing has been in progress: no request, only the wait for
    /// one, or for the rest of its headers.
    fn idle_since(&self) -> Option<Instant> {
        let s = self.state();
        (!s.answering && !s.unflushed && !s.discarding).then_some(s.since)
    }

    /// Since when it has been open, if it has never shown a valid signature
    /// and no request of it is being worked on: it may be anyone's.
    fn stranger_since(&self) -> Option<Instant> {
        let s = self.state();
        (!s.known && !s.handling).then_some(s.opened)
    }

    /// Whether it may be closed to make room: it has nothing in progress, or it
    /// is a stranger's and has had its time.
    fn may_close(&self) -> bool {
        self.idle_since().is_some()
            || self
                .stranger_since()
                .is_some_and(|opened| opened.elapsed() >= GRACE)
    }

    fn asked(&self) {
        let mut s = self.state();
        s.answering = true;
        s.handling = true;
    }

    /// The answer to a request is made; `signed` if its signature held.
    fn handled(&self, signed: bool) {
        let mut s = self.state();
        s.handling = false;
        s.known |= signed;
    }

    fn answered(&self) {
        let mut s = self.state();
        s.answering = false;
        s.unflushed = true;
        s.since = Instant::now();
    }

    fn flushed(&self) {
        let mut s = self.state();
        if s.unflushed && !s.answering {
            s.unflushed = false;
            s.since = Instant::now();
        }
    }

    fn discarding(&self, on: bool) {
        let mut s = self.state();
        s.discarding = on;
        s.since = Instant::now();
    }
}

/// Asks a connection to close: the one that has been idle longest, and for long
/// enough. With none, the oldest of those that never showed a valid signature,
/// so that someone without the key cannot keep every place by leaving answers
/// unread, going on with a refused upload, or asking again before it is idle.
fn make_room(connections: &[Weak<Activity>]) {
    let open: Vec<_> = connections.iter().filter_map(Weak::upgrade).collect();
    let longest = |since: fn(&Activity) -> Option<Instant>| {
        open.iter()
            .filter_map(|c| since(c).map(|since| (since, c)))
            .filter(|(since, _)| since.elapsed() >= GRACE)
            .min_by_key(|(since, _)| *since)
    };
    if let Some((_, connection)) =
        longest(Activity::idle_since).or_else(|| longest(Activity::stranger_since))
    {
        connection.close.notify_one();
    }
}

/// Serves a connection until it ends, until it is asked to make room and may
/// still be closed for that, or, once the server is stopping, until what it has in
/// progress is done.
async fn serve_one<S>(
    connection: Connection<TokioIo<Impatient<TcpStream>>, S>,
    activity: &Activity,
    mut stopping: watch::Receiver<bool>,
) where
    S: HttpService<Incoming, ResBody = Outgoing>,
    S::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    tokio::pin!(connection);
    loop {
        tokio::select! {
            _ = &mut connection => return,
            () = activity.close.notified() => {
                // It may have got a request since it was chosen.
                if activity.may_close() {
                    return;
                }
            }
            _ = stopping.wait_for(|s| *s) => break,
        }
    }
    if activity.idle_since().is_none() {
        // No further request is taken after the one in progress.
        connection.as_mut().graceful_shutdown();
        let _ = connection.await;
    }
}

/// A stream that may tell how much the system holds of what was written to it
/// and the other side has not yet taken.
trait Unsent {
    fn unsent(&self) -> Option<usize>;
}

impl Unsent for TcpStream {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn unsent(&self) -> Option<usize> {
        let mut bytes: libc::c_int = 0;
        // SAFETY: the descriptor is open as long as `self`, and the request
        // writes one `int` to `bytes`.
        let done = unsafe { libc::ioctl(self.as_raw_fd(), libc::TIOCOUTQ, &raw mut bytes) };
        usize::try_from(bytes).ok().filter(|_| done == 0)
    }

    #[cfg(target_vendor = "apple")]
    fn unsent(&self) -> Option<usize> {
        let mut bytes: libc::c_int = 0;
        let mut size = size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: the descriptor is open as long as `self`, and `size` says how
        // much room `bytes` has.
        let done = unsafe {
            libc::getsockopt(
                self.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_NWRITE,
                (&raw mut bytes).cast(),
                &raw mut size,
            )
        };
        usize::try_from(bytes).ok().filter(|_| done == 0)
    }

    #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
    fn unsent(&self) -> Option<usize> {
        None
    }
}

/// A connection that fails when a write waits for too long while the other side
/// takes next to nothing, so that a client that stops reading does not keep its
/// place for ever.
struct Impatient<S> {
    stream: S,
    patience: Duration,
    /// While a write is waiting: until when, and what was unsent at the start.
    waiting: Option<(Pin<Box<Sleep>>, Option<usize>)>,
    activity: Arc<Activity>,
}

impl<S: Unsent> Impatient<S> {
    fn new(stream: S, patience: Duration, activity: Arc<Activity>) -> Self {
        Impatient {
            stream,
            patience,
            waiting: None,
            activity,
        }
    }

    fn limit<T>(&mut self, cx: &mut Context<'_>, done: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if done.is_ready() {
            self.waiting = None;
            return done;
        }
        let (patience, stream) = (self.patience, &self.stream);
        let (until, before) = self
            .waiting
            .get_or_insert_with(|| (Box::pin(tokio::time::sleep(patience)), stream.unsent()));
        while until.as_mut().poll(cx).is_ready() {
            // Nothing is added while the write waits, so what has gone from
            // the unsent has been taken by the other side.
            let now = stream.unsent();
            match (*before, now) {
                (Some(then), Some(now)) if then.saturating_sub(now) >= TAKEN_AT_LEAST => {}
                _ => return Poll::Ready(Err(io::ErrorKind::TimedOut.into())),
            }
            *before = now;
            until.as_mut().reset(Instant::now() + patience);
        }
        Poll::Pending
    }
}

impl<S: AsyncRead + Unsent + Unpin> AsyncRead for Impatient<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unsent + Unpin> AsyncWrite for Impatient<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let done = Pin::new(&mut self.stream).poll_write(cx, buf);
        self.limit(cx, done)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let done = Pin::new(&mut self.stream).poll_write_vectored(cx, bufs);
        self.limit(cx, done)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let done = Pin::new(&mut self.stream).poll_flush(cx);
        // hyper flushes the stream once its own buffer has been written.
        if matches!(done, Poll::Ready(Ok(()))) {
            self.activity.flushed();
        }
        self.limit(cx, done)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let done = Pin::new(&mut self.stream).poll_shutdown(cx);
        self.limit(cx, done)
    }
}

struct BodyReader {
    body: Incoming,
    runtime: Handle,
    pending: Bytes,
    /// Set once the body is asked for, which is when `100 Continue` goes out.
    wanted: Arc<AtomicBool>,
}

impl BufRead for BodyReader {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        while self.pending.is_empty() {
            self.wanted.store(true, Ordering::Relaxed);
            let body = &mut self.body;
            let frame = self
                .runtime
                .block_on(async { tokio::time::timeout(BODY_IDLE_TIMEOUT, body.frame()).await });
            match frame {
                Err(_) => {
                    return Err(crate::error::S3Error::new(
                        400,
                        "RequestTimeout",
                        "The request body stalled",
                    )
                    .into());
                }
                Ok(None) => break,
                Ok(Some(Err(_))) => return Err(crate::error::S3Error::incomplete_body().into()),
                Ok(Some(Ok(frame))) => {
                    if let Ok(data) = frame.into_data() {
                        self.pending = data;
                    }
                }
            }
        }
        Ok(&self.pending)
    }

    fn consume(&mut self, n: usize) {
        let _ = self.pending.split_to(n);
    }
}

impl Read for BodyReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let data = self.fill_buf()?;
        let n = data.len().min(out.len());
        out[..n].copy_from_slice(&data[..n]);
        self.consume(n);
        Ok(n)
    }
}

/// Takes and throws away the rest of a body, while the answer goes out. Closing
/// with unread data resets the connection, and some clients, Firefox and Safari
/// among them, then lose an answer they had not read: a page sees only a network
/// error where it was refused. Past the limits the connection is closed anyway.
async fn discard(mut body: Incoming) {
    let rest = async {
        let mut left = LEFTOVER_BYTES;
        while let Some(Ok(frame)) = body.frame().await {
            let n = frame.data_ref().map_or(0, |d| d.len() as u64);
            match left.checked_sub(n) {
                Some(l) => left = l,
                None => break,
            }
        }
    };
    let _ = tokio::time::timeout(LEFTOVER_TIMEOUT, rest).await;
}

enum Reply {
    Bytes(Option<Bytes>),
    Stored(Data),
}

impl Body for Reply {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        Poll::Ready(match &mut *self {
            Reply::Bytes(b) => b.take().map(|b| Ok(Frame::data(b))),
            Reply::Stored(data) if data.left() == 0 => None,
            // A short read of a local file; does not wait on the network. An
            // error breaks the connection: the client sees a short body.
            Reply::Stored(data) => Some(data.chunk(READ_CHUNK).map(|c| Frame::data(c.into()))),
        })
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Reply::Bytes(b) => SizeHint::with_exact(b.as_ref().map_or(0, |b| b.len() as u64)),
            Reply::Stored(data) => SizeHint::with_exact(data.left()),
        }
    }
}

/// An answer on its way out. hyper drops it once it has taken all of it.
struct Outgoing {
    reply: Reply,
    activity: Arc<Activity>,
}

impl Body for Outgoing {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        Pin::new(&mut self.reply).poll_frame(cx)
    }

    fn size_hint(&self) -> SizeHint {
        self.reply.size_hint()
    }
}

impl Drop for Outgoing {
    fn drop(&mut self) {
        self.activity.answered();
    }
}

fn plain(status: u16) -> hyper::Response<Reply> {
    let mut r = hyper::Response::new(Reply::Bytes(None));
    *r.status_mut() = status.try_into().unwrap_or_default();
    r
}

async fn respond(
    service: Arc<Service>,
    slot: Arc<OwnedSemaphorePermit>,
    activity: Arc<Activity>,
    request: hyper::Request<Incoming>,
) -> hyper::Response<Reply> {
    let (head, body) = request.into_parts();
    let mut headers = Vec::with_capacity(head.headers.len());
    let mut unreadable = None;
    for (name, value) in &head.headers {
        match std::str::from_utf8(value.as_bytes()) {
            Ok(value) => headers.push((name.as_str().to_string(), value.to_string())),
            Err(_) => unreadable = Some(name.as_str().to_string()),
        }
    }
    let request = Request {
        method: head.method.as_str().to_string(),
        path: head.uri.path().to_string(),
        query: head.uri.query().unwrap_or("").to_string(),
        headers,
    };
    // A client that sent `Expect: 100-continue` and gets its answer without the
    // 100 must not reuse the connection. The AWS SDK for Python otherwise keeps
    // the status of this answer and reports it for the next request, even one
    // that failed or was never answered.
    let expects = request
        .headers
        .iter()
        .any(|(n, v)| n == "expect" && v.eq_ignore_ascii_case("100-continue"));
    let empty = body.is_end_stream();
    if let Some(name) = unreadable {
        let error = S3Error::invalid_argument(format!("The value of header {name} is not UTF-8"));
        let response = service.refuse(&request, error);
        activity.handled(false);
        return finish(response, body, &activity, expects, empty, expects);
    }
    let wanted = Arc::new(AtomicBool::new(false));
    let reader = BodyReader {
        wanted: wanted.clone(),
        body,
        runtime: Handle::current(),
        pending: Bytes::new(),
    };
    let result = tokio::task::spawn_blocking(move || {
        let mut reader = reader;
        let response = service.handle(&request, &mut reader);
        drop(slot);
        (response, reader.body)
    })
    .await;
    let Ok((response, body)) = result else {
        activity.handled(false);
        return plain(500);
    };
    activity.handled(response.signed);
    // A body that waits for a `100 Continue` that never went out stays unsent.
    let unsent = expects && !wanted.load(Ordering::Relaxed);
    finish(response, body, &activity, expects, empty, unsent)
}

fn finish(
    response: Response,
    body: Incoming,
    activity: &Arc<Activity>,
    expects: bool,
    empty: bool,
    unsent: bool,
) -> hyper::Response<Reply> {
    let mut out = plain(response.status);
    for (name, value) in response.headers {
        let (Ok(name), Ok(value)) = (
            HeaderName::try_from(name),
            HeaderValue::from_bytes(value.as_bytes()),
        ) else {
            return plain(500);
        };
        out.headers_mut().append(name, value);
    }
    if expects && (empty || unsent) {
        out.headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
    }
    if !unsent && !body.is_end_stream() {
        let activity = activity.clone();
        activity.discarding(true);
        tokio::spawn(async move {
            discard(body).await;
            activity.discarding(false);
        });
    }
    *out.body_mut() = match response.content {
        Content::Empty => Reply::Bytes(None),
        Content::Bytes(b) => Reply::Bytes(Some(b.into())),
        Content::Stored(data) => Reply::Stored(data),
    };
    out
}

/// Raises the limit on open files towards what `wanted` asks for, as far as the
/// hard limit lets it, and returns the limit then in force. The usual 256 of
/// macOS would otherwise run out well before the connections do.
fn open_files(wanted: u64) -> io::Result<u64> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid place for the call to write to.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if limit.rlim_cur >= wanted {
        return Ok(limit.rlim_cur);
    }
    let raised = libc::rlimit {
        rlim_cur: wanted.min(limit.rlim_max),
        rlim_max: limit.rlim_max,
    };
    // SAFETY: `raised` is a valid limit for the call to read.
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) } != 0 {
        return Ok(limit.rlim_cur);
    }
    Ok(raised.rlim_cur)
}

/// How many connections can be served with `files` open files.
fn connections(files: u64) -> usize {
    let fit = files.saturating_sub(OTHER_FILES) / FILES_PER_CONNECTION;
    usize::try_from(fit).map_or(MAX_CONNECTIONS, |n| n.clamp(1, MAX_CONNECTIONS))
}

/// Listens on the first address `address` stands for that can be bound.
pub async fn listen(address: &str) -> io::Result<TcpListener> {
    let mut failed = io::Error::new(io::ErrorKind::InvalidInput, "no address to listen on");
    for address in tokio::net::lookup_host(address).await? {
        match listen_on(address) {
            Ok(listener) => return Ok(listener),
            Err(e) => failed = e,
        }
    }
    Err(failed)
}

fn listen_on(address: SocketAddr) -> io::Result<TcpListener> {
    let socket = match address {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    // So that a restart need not wait out the connections of the last run.
    socket.set_reuseaddr(true)?;
    socket.bind(address)?;
    socket.listen(BACKLOG)
}

/// Serves until something arrives on `stop`. Then no more connections are
/// taken, those with nothing in progress are closed, and the rest get
/// `STOP_TIMEOUT` to finish, or until something else arrives.
pub async fn serve(
    listener: TcpListener,
    service: Arc<Service>,
    mut stop: mpsc::Receiver<()>,
) -> io::Result<()> {
    let files = open_files(OTHER_FILES + FILES_PER_CONNECTION * MAX_CONNECTIONS as u64)?;
    let most = connections(files);
    if most < MAX_CONNECTIONS {
        eprintln!(
            "girnel: only {files} files may be open; serving at most {most} connections at once"
        );
    }
    let slots = Arc::new(Semaphore::new(most));
    let (stopping, watching) = watch::channel(false);
    tokio::select! {
        failed = accept(listener, service, slots.clone(), watching) => return failed,
        _ = stop.recv() => {}
    }
    // The listener went with `accept`: new clients are refused from here on.
    eprintln!(
        "girnel: stopping; requests in progress have {} seconds to finish (signal again to stop now)",
        STOP_TIMEOUT.as_secs()
    );
    let _ = stopping.send(true);
    // Every place is free once no connection and no request is left.
    let all = u32::try_from(most).map_err(io::Error::other)?;
    tokio::select! {
        done = slots.acquire_many(all) => {
            let _all = done.map_err(io::Error::other)?;
        }
        () = tokio::time::sleep(STOP_TIMEOUT) => {
            eprintln!("girnel: stopping with requests still in progress");
        }
        _ = stop.recv() => eprintln!("girnel: stopping now"),
    }
    Ok(())
}

async fn accept(
    listener: TcpListener,
    service: Arc<Service>,
    slots: Arc<Semaphore>,
    stopping: watch::Receiver<bool>,
) -> io::Result<()> {
    let mut open: Vec<Weak<Activity>> = Vec::new();
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(e) => {
                eprintln!("girnel: accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        // When all places are taken, this one waits for a place, and the
        // others wait to be accepted.
        let slot = loop {
            if let Ok(slot) = slots.clone().try_acquire_owned() {
                break slot;
            }
            make_room(&open);
            let freed = slots.clone().acquire_owned();
            if let Ok(slot) = tokio::time::timeout(Duration::from_millis(100), freed).await {
                break slot.map_err(io::Error::other)?;
            }
        };
        let _ = stream.set_nodelay(true);
        let service = service.clone();
        // Held by the connection and by each request being handled, which goes
        // on, with its files open, if the client leaves in the middle of it.
        let slot = Arc::new(slot);
        let activity = Arc::new(Activity::new());
        open.retain(|c| c.strong_count() > 0);
        open.push(Arc::downgrade(&activity));
        let stopping = stopping.clone();
        tokio::spawn(async move {
            let held = slot.clone();
            let this = activity.clone();
            let handler = service_fn(move |request| {
                let service = service.clone();
                let held = held.clone();
                let activity = this.clone();
                activity.asked();
                async move {
                    let response = respond(service, held, activity.clone(), request).await;
                    Ok::<_, std::convert::Infallible>(
                        response.map(|reply| Outgoing { reply, activity }),
                    )
                }
            });
            let stream = Impatient::new(stream, WRITE_IDLE_TIMEOUT, activity.clone());
            let connection = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_TIMEOUT)
                .serve_connection(TokioIo::new(stream), handler);
            // Errors here are clients going away or speaking nonsense.
            serve_one(connection, &activity, stopping).await;
            drop(slot);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn connections_fit_the_open_files() {
        assert_eq!(connections(0), 1);
        assert_eq!(connections(256), 48);
        assert_eq!(connections(1087), 255);
        assert_eq!(connections(1088), 256);
        assert_eq!(connections(u64::MAX), 256);
    }

    #[test]
    fn only_a_connection_with_nothing_to_do_is_idle() {
        let activity = Activity::new();
        assert!(activity.idle_since().is_some());
        activity.asked();
        activity.flushed();
        assert!(activity.idle_since().is_none());
        activity.discarding(true);
        activity.answered();
        assert!(activity.idle_since().is_none());
        activity.flushed();
        assert!(activity.idle_since().is_none());
        activity.discarding(false);
        assert!(activity.idle_since().is_some());
    }

    #[test]
    fn a_stranger_is_one_that_never_showed_a_signature() {
        let activity = Activity::new();
        assert!(activity.stranger_since().is_some());
        activity.asked();
        assert!(activity.stranger_since().is_none());
        activity.handled(false);
        // Its refusal waits to be read, but it is still anyone's.
        assert!(activity.idle_since().is_none());
        assert!(activity.stranger_since().is_some());
        activity.asked();
        activity.handled(true);
        assert!(activity.stranger_since().is_none());
        activity.asked();
        activity.handled(false);
        assert!(activity.stranger_since().is_none());
    }

    impl Unsent for tokio::io::DuplexStream {
        fn unsent(&self) -> Option<usize> {
            None
        }
    }

    /// A stream that takes no more writes, with a set amount left unsent.
    struct Full(Arc<AtomicUsize>);

    impl Unsent for Full {
        fn unsent(&self) -> Option<usize> {
            Some(self.0.load(Ordering::Relaxed))
        }
    }

    impl AsyncWrite for Full {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn writing_waits_while_what_is_unsent_is_being_taken() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        runtime.block_on(async {
            let patience = Duration::from_secs(300);
            let unsent = Arc::new(AtomicUsize::new(100 * TAKEN_AT_LEAST));
            let activity = Arc::new(Activity::new());
            let mut stream = Impatient::new(Full(unsent.clone()), patience, activity);
            let taker = tokio::spawn(async move {
                tokio::time::sleep(patience / 2).await;
                for _ in 0..4 {
                    unsent.fetch_sub(TAKEN_AT_LEAST, Ordering::Relaxed);
                    tokio::time::sleep(patience).await;
                }
                // Too little to count.
                unsent.fetch_sub(TAKEN_AT_LEAST - 1, Ordering::Relaxed);
            });
            let start = Instant::now();
            let error = stream.write_all(&[0]).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert_eq!(start.elapsed().as_secs(), 5 * patience.as_secs());
            taker.await.unwrap();
        });
    }

    #[test]
    fn writing_gives_up_on_a_reader_that_stops() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let patience = Duration::from_millis(200);
            let (near, mut far) = tokio::io::duplex(16);
            let mut near = Impatient::new(near, patience, Arc::new(Activity::new()));
            // A reader that is slow, but never for as long as the patience,
            // takes all of it, though that lasts longer.
            let reader = tokio::spawn(async move {
                let mut piece = [0; 16];
                for _ in 0..10 {
                    tokio::time::sleep(patience / 5).await;
                    far.read_exact(&mut piece).await.unwrap();
                }
                far
            });
            near.write_all(&[1; 160]).await.unwrap();
            let _far = reader.await.unwrap();
            let error = near.write_all(&[2; 160]).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        });
    }
}
