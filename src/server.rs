//! HTTP/1.1 on top of hyper. Each request is handled on a blocking thread, which
//! pulls the body as it needs it; an unauthorized body is never read.

use crate::s3::{Content, Request, Service};
use http_body_util::BodyExt;
use hyper::body::{Body, Bytes, Frame, Incoming, SizeHint};
use hyper::header::{HeaderName, HeaderValue};
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use std::fs::File;
use std::io::{self, BufRead, Read};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::runtime::Handle;
use tokio::sync::Semaphore;

const MAX_CONNECTIONS: usize = 256;
const HEADER_TIMEOUT: Duration = Duration::from_secs(30);
const BODY_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const READ_CHUNK: u64 = 128 * 1024;

struct BodyReader {
    body: Incoming,
    runtime: Handle,
    pending: Bytes,
}

impl BufRead for BodyReader {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        while self.pending.is_empty() {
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

enum Reply {
    Bytes(Option<Bytes>),
    File { file: File, left: u64 },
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
            Reply::File { left: 0, .. } => None,
            // A short read of a local file; does not wait on the network.
            Reply::File { file, left } => {
                let mut chunk = vec![0; (*left).min(READ_CHUNK) as usize];
                Some(match file.read_exact(&mut chunk) {
                    Ok(()) => {
                        *left -= chunk.len() as u64;
                        Ok(Frame::data(chunk.into()))
                    }
                    // Breaks the connection: the client sees a short body.
                    Err(e) => Err(e),
                })
            }
        })
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Reply::Bytes(b) => SizeHint::with_exact(b.as_ref().map_or(0, |b| b.len() as u64)),
            Reply::File { left, .. } => SizeHint::with_exact(*left),
        }
    }
}

fn plain(status: u16) -> hyper::Response<Reply> {
    let mut r = hyper::Response::new(Reply::Bytes(None));
    *r.status_mut() = status.try_into().unwrap_or_default();
    r
}

async fn respond(
    service: Arc<Service>,
    request: hyper::Request<Incoming>,
) -> hyper::Response<Reply> {
    let (head, body) = request.into_parts();
    let mut headers = Vec::with_capacity(head.headers.len());
    for (name, value) in &head.headers {
        let Ok(value) = std::str::from_utf8(value.as_bytes()) else {
            return plain(400);
        };
        headers.push((name.as_str().to_string(), value.to_string()));
    }
    let request = Request {
        method: head.method.as_str().to_string(),
        path: head.uri.path().to_string(),
        query: head.uri.query().unwrap_or("").to_string(),
        headers,
    };
    let reader = BodyReader {
        body,
        runtime: Handle::current(),
        pending: Bytes::new(),
    };
    let result = tokio::task::spawn_blocking(move || service.handle(&request, reader)).await;
    let Ok(response) = result else {
        return plain(500);
    };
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
    *out.body_mut() = match response.content {
        Content::Empty => Reply::Bytes(None),
        Content::Bytes(b) => Reply::Bytes(Some(b.into())),
        Content::File(file, left) => Reply::File { file, left },
    };
    out
}

pub async fn serve(listener: TcpListener, service: Arc<Service>) -> io::Result<()> {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let slot = slots
            .clone()
            .acquire_owned()
            .await
            .map_err(io::Error::other)?;
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(e) => {
                eprintln!("girnel: accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let service = service.clone();
        tokio::spawn(async move {
            let handler = service_fn(move |request| {
                let service = service.clone();
                async move { Ok::<_, std::convert::Infallible>(respond(service, request).await) }
            });
            // Errors here are clients going away or speaking nonsense.
            let _ = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_TIMEOUT)
                .serve_connection(TokioIo::new(stream), handler)
                .await;
            drop(slot);
        });
    }
}
