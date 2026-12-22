//! A project fetches its own build's artifact (`docs/artifact-fetch.md`): the slots that
//! bound downloads, the body that streams the file, and the CLI socket's write deadlines.

use std::collections::HashSet;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Bytes;
use http_body::{Body, Frame, SizeHint};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UnixStream;
use tokio::time::{Instant, Sleep};

/// Downloads at once, in all.
pub const SLOTS: usize = 2;
/// A write that makes no progress this long ends the connection.
pub const IDLE: Duration = Duration::from_secs(60);
/// A connection whose writes have been waiting, in all, this long ends.
pub const TOTAL: Duration = Duration::from_secs(30 * 60);

/// Who holds a download slot: at most `SLOTS`, one per caller.
#[derive(Clone, Debug, Default)]
pub struct Slots(Arc<Mutex<HashSet<String>>>);

/// A held slot, given back when the body (and with it the connection's response) is dropped.
#[derive(Debug)]
pub struct Slot {
    slots: Slots,
    caller: String,
}

impl Slots {
    pub fn take(&self, caller: &str) -> Result<Slot, &'static str> {
        let mut held = self.0.lock().expect("slots lock poisoned only if a holder panicked");
        if held.contains(caller) {
            return Err("you already have an artifact download running; wait for it to end");
        }
        if held.len() >= SLOTS {
            return Err("another artifact download is running; try again in a few minutes");
        }
        held.insert(caller.to_string());
        Ok(Slot { slots: self.clone(), caller: caller.to_string() })
    }

    pub fn held(&self) -> usize {
        self.0.lock().expect("slots lock poisoned only if a holder panicked").len()
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        if let Ok(mut held) = self.slots.0.lock() {
            held.remove(&self.caller);
        }
    }
}

/// The artifact's bytes, exactly `left` of them, then the end; the slot is held until then.
/// Its exact size hint makes hyper send Content-Length, never chunked (M1).
pub struct FileBody {
    file: tokio::fs::File,
    left: u64,
    buf: Box<[u8]>,
    _slot: Slot,
}

impl FileBody {
    pub fn new(file: std::fs::File, size: u64, slot: Slot) -> FileBody {
        FileBody { file: tokio::fs::File::from_std(file), left: size, buf: vec![0; 64 << 10].into_boxed_slice(), _slot: slot }
    }
}

impl Body for FileBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        let me = self.get_mut();
        if me.left == 0 {
            return Poll::Ready(None);
        }
        let want = me.buf.len().min(usize::try_from(me.left).unwrap_or(usize::MAX));
        let mut rb = ReadBuf::new(&mut me.buf[..want]);
        match Pin::new(&mut me.file).poll_read(cx, &mut rb) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Some(Err(e))),
            Poll::Ready(Ok(())) if rb.filled().is_empty() => Poll::Ready(Some(Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the artifact ended early")))),
            Poll::Ready(Ok(())) => {
                let n = rb.filled().len();
                me.left -= n as u64;
                Poll::Ready(Some(Ok(Frame::data(Bytes::copy_from_slice(rb.filled())))))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.left == 0
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.left)
    }
}

/// The CLI socket's listener: each connection's writes are bounded (M2'). A deadline inside the
/// body never fires for a client that stops reading, since hyper stops asking the body for data
/// once its write buffer is full; a write that can't complete is where it has to be.
pub struct TimedListener {
    inner: tokio::net::UnixListener,
    shutdown: tokio::sync::watch::Receiver<bool>,
}

impl TimedListener {
    pub fn new(inner: tokio::net::UnixListener, shutdown: tokio::sync::watch::Receiver<bool>) -> TimedListener {
        TimedListener { inner, shutdown }
    }
}

impl axum::serve::Listener for TimedListener {
    type Io = TimedIo;
    type Addr = tokio::net::unix::SocketAddr;

    async fn accept(&mut self) -> (TimedIo, Self::Addr) {
        let (s, a) = axum::serve::Listener::accept(&mut self.inner).await;
        (TimedIo::new(s, self.shutdown.clone(), IDLE, TOTAL), a)
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

/// A connection whose writes fail with TimedOut when one has waited `idle` without progress,
/// when they have waited `total` in all, or, while one is waiting, when the server shuts down.
/// Only a write that has to wait is timed: a quick reply, or a long poll that writes nothing
/// until its answer is ready, never comes near either limit.
pub struct TimedIo {
    inner: UnixStream,
    idle: Duration,
    total: Duration,
    /// How long writes have waited so far, before the current wait.
    waited: Duration,
    /// The current wait: when it began, and its idle timer.
    wait: Option<(Instant, Pin<Box<Sleep>>)>,
    shutdown: Pin<Box<dyn Future<Output = ()> + Send>>,
    /// The shutdown future has finished: it must not be polled again.
    stopping: bool,
}

impl TimedIo {
    pub fn new(inner: UnixStream, mut shutdown: tokio::sync::watch::Receiver<bool>, idle: Duration, total: Duration) -> TimedIo {
        let shutdown = Box::pin(async move {
            let _ = shutdown.wait_for(|v| *v).await;
        });
        TimedIo { inner, idle, total, waited: Duration::ZERO, wait: None, shutdown, stopping: false }
    }

    pub fn get_ref(&self) -> &UnixStream {
        &self.inner
    }

    fn timed<T>(&mut self, cx: &mut Context<'_>, r: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if !r.is_pending() {
            if let Some((began, _)) = self.wait.take() {
                self.waited += began.elapsed();
            }
            return r;
        }
        let (idle, total, waited) = (self.idle, self.total, self.waited);
        let (began, sleep) = self.wait.get_or_insert_with(|| {
            let now = Instant::now();
            (now, Box::pin(tokio::time::sleep_until(now + idle.min(total.saturating_sub(waited)))))
        });
        let over = waited + began.elapsed() >= total;
        if over || sleep.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, "the client stopped reading")));
        }
        if self.stopping || self.shutdown.as_mut().poll(cx).is_ready() {
            self.stopping = true;
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, "the server is stopping")));
        }
        Poll::Pending
    }
}

impl AsyncRead for TimedIo {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for TimedIo {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        let r = Pin::new(&mut me.inner).poll_write(cx, buf);
        // Progress resets the idle timer: the next wait starts a fresh one.
        me.timed(cx, r)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        let r = Pin::new(&mut me.inner).poll_flush(cx);
        me.timed(cx, r)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[io::IoSlice<'_>]) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        let r = Pin::new(&mut me.inner).poll_write_vectored(cx, bufs);
        me.timed(cx, r)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn at_most_two_slots_and_one_per_caller() {
        let s = Slots::default();
        let a = s.take("agent-a").unwrap();
        assert!(s.take("agent-a").unwrap_err().contains("already"));
        let b = s.take("agent-b").unwrap();
        assert!(s.take("agent-c").unwrap_err().contains("another"));
        drop(a);
        let _c = s.take("agent-c").unwrap();
        assert_eq!(s.held(), 2);
        drop(b);
        assert_eq!(s.held(), 1);
    }

    fn pair(idle_ms: u64, total_ms: u64) -> (TimedIo, UnixStream, tokio::sync::watch::Sender<bool>) {
        let (a, b) = UnixStream::pair().unwrap();
        let (tx, rx) = tokio::sync::watch::channel(false);
        (TimedIo::new(a, rx, Duration::from_millis(idle_ms), Duration::from_millis(total_ms)), b, tx)
    }

    /// Write until the peer's buffer is full and a write has to wait.
    async fn fill(io: &mut TimedIo) -> io::Result<()> {
        let chunk = vec![0u8; 64 << 10];
        loop {
            io.write_all(&chunk).await?;
        }
    }

    #[tokio::test]
    async fn a_reader_that_stops_is_cut_at_the_idle_deadline() {
        let (mut io, _peer, _tx) = pair(300, 60_000);
        let t = std::time::Instant::now();
        let e = fill(&mut io).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    }

    #[tokio::test]
    async fn shutdown_ends_a_waiting_write_at_once() {
        let (mut io, _peer, tx) = pair(60_000, 600_000);
        let t = std::time::Instant::now();
        let w = tokio::spawn(async move { fill(&mut io).await });
        tokio::time::sleep(Duration::from_millis(200)).await;
        tx.send(true).unwrap();
        let e = w.await.unwrap().unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    }

    #[tokio::test]
    async fn a_trickle_reader_is_cut_at_the_total() {
        // It reads a little every 100 ms, so no wait is idle for 1 s, but the total is 600 ms.
        let (mut io, mut peer, _tx) = pair(1_000, 600);
        tokio::spawn(async move {
            let mut b = [0u8; 4096];
            loop {
                tokio::time::sleep(Duration::from_millis(100)).await;
                if peer.read(&mut b).await.unwrap_or(0) == 0 {
                    break;
                }
            }
        });
        let t = std::time::Instant::now();
        let e = fill(&mut io).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    }

    #[tokio::test]
    async fn a_reader_that_keeps_up_is_never_cut() {
        let (mut io, mut peer, _tx) = pair(300, 1_000);
        let r = tokio::spawn(async move {
            let mut all = Vec::new();
            peer.read_to_end(&mut all).await.map(|_| all.len())
        });
        // 8 MiB, far more than the socket buffer, over longer than the idle limit's worth of waits.
        let chunk = vec![7u8; 64 << 10];
        for _ in 0..128 {
            io.write_all(&chunk).await.unwrap();
        }
        io.shutdown().await.unwrap();
        drop(io);
        assert_eq!(r.await.unwrap().unwrap(), 8 << 20);
    }
}
