// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#[cfg(not(target_os = "windows"))]
use errno::{set_errno, Errno};
use s2n_tls::{
    config::Config,
    connection::{Builder, Connection},
    enums::{Blinding, CallbackResult, Mode},
    error::Error,
};
// Re-exported for use with the early-data APIs.
pub use s2n_tls::enums::EarlyDataStatus;
use std::{
    fmt,
    future::Future,
    io,
    mem::MaybeUninit,
    os::raw::{c_int, c_void},
    pin::Pin,
    task::{
        Context, Poll,
        Poll::{Pending, Ready},
    },
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::{sleep, Duration, Sleep},
};

// TODO use the version from s2n_quic_core
mod task;
use task::waker::debug_assert_contract as debug_assert_waker_contract;

macro_rules! ready {
    ($x:expr) => {
        match $x {
            Ready(r) => r,
            Pending => return Pending,
        }
    };
}

#[derive(Clone)]
pub struct TlsAcceptor<B: Builder = Config>
where
    <B as Builder>::Output: Unpin,
{
    builder: B,
}

impl<B: Builder> TlsAcceptor<B>
where
    <B as Builder>::Output: Unpin,
{
    pub fn new(builder: B) -> Self {
        TlsAcceptor { builder }
    }

    pub async fn accept<S>(&self, stream: S) -> Result<TlsStream<S, B::Output>, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let conn = self.builder.build_connection(Mode::Server)?;
        TlsStream::open(conn, stream).await
    }

    /// Performs a server TLS handshake, accepting client early data (0-RTT).
    ///
    /// Like [`accept`](Self::accept), but reads any early data the client offers during the
    /// handshake, returning it alongside the negotiated [`TlsStream`]. The [`Vec`] is empty
    /// when no early data was offered or it was rejected; check
    /// [`Connection::early_data_status`] to tell those apart. The connection must be
    /// configured for early data — an external PSK (see
    /// [`s2n_tls::psk::Builder::configure_early_data`]) or a resumption ticket issued with
    /// a non-zero max early data size.
    ///
    /// # Warning
    ///
    /// Early data is received before the handshake completes, so it is not forward secret
    /// and is vulnerable to replay attacks. See the
    /// [early data usage guide](https://github.com/aws/s2n-tls/blob/main/docs/usage-guide/topics/ch14-early-data.md)
    /// and implement anti-replay mitigation before accepting it.
    pub async fn accept_with_early_data<S>(
        &self,
        stream: S,
    ) -> Result<(TlsStream<S, B::Output>, Vec<u8>), Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let conn = self.builder.build_connection(Mode::Server)?;
        TlsStream::open_recv_early_data(conn, stream).await
    }
}

#[derive(Clone)]
pub struct TlsConnector<B: Builder = Config>
where
    <B as Builder>::Output: Unpin,
{
    builder: B,
}

impl<B: Builder> TlsConnector<B>
where
    <B as Builder>::Output: Unpin,
{
    pub fn new(builder: B) -> Self {
        TlsConnector { builder }
    }

    pub async fn connect<S>(
        &self,
        domain: &str,
        stream: S,
    ) -> Result<TlsStream<S, B::Output>, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut conn = self.builder.build_connection(Mode::Client)?;
        conn.as_mut().set_server_name(domain)?;
        TlsStream::open(conn, stream).await
    }

    /// Like [`connect`](Self::connect), but sends `early_data` (0-RTT) during the
    /// handshake. Returns the negotiated [`TlsStream`] and an [`EarlyDataStatus`]:
    /// - [`EarlyDataStatus::End`]: accepted and received.
    /// - [`EarlyDataStatus::Rejected`]: rejected; the handshake still completed, so resend
    ///   the data over the returned stream.
    /// - [`EarlyDataStatus::NotRequested`]: none was offered (e.g. not configured for it).
    ///
    /// Requires session resumption or an external PSK configured for early data. See
    /// [`s2n_tls::psk::Builder::configure_early_data`].
    ///
    /// # Warning
    ///
    /// Early data is sent before the handshake completes, so it is not forward secret and
    /// is vulnerable to replay attacks. See the
    /// [early data usage guide](https://github.com/aws/s2n-tls/blob/main/docs/usage-guide/topics/ch14-early-data.md)
    /// and implement anti-replay mitigation before using it.
    pub async fn connect_with_early_data<S>(
        &self,
        domain: &str,
        stream: S,
        early_data: &[u8],
    ) -> Result<(TlsStream<S, B::Output>, EarlyDataStatus), Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut conn = self.builder.build_connection(Mode::Client)?;
        conn.as_mut().set_server_name(domain)?;
        let tls = TlsStream::open_with_early_data(conn, stream, early_data).await?;
        let status = tls.as_ref().early_data_status()?;
        Ok((tls, status))
    }
}

struct TlsHandshake<'a, S, C>
where
    C: AsRef<Connection> + AsMut<Connection> + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    tls: &'a mut TlsStream<S, C>,
    error: Option<Error>,
}

impl<S, C> Future for TlsHandshake<'_, S, C>
where
    C: AsRef<Connection> + AsMut<Connection> + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    type Output = Result<(), Error>;

    fn poll(mut self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<Self::Output> {
        debug_assert_waker_contract(ctx, |ctx| {
            // Retrieve a result, either from the stored error
            // or by polling Connection::poll_negotiate().
            // Connection::poll_negotiate() only completes once,
            // regardless of how often this method is polled.
            let result = match self.error.take() {
                Some(err) => Err(err),
                None => {
                    let handshake_poll = self.tls.with_io(ctx, |context| {
                        let conn = context.get_mut().as_mut();
                        conn.poll_negotiate().map(|r| r.map(|_| ()))
                    });
                    ready!(handshake_poll)
                }
            };
            // If the result isn't a fatal error, return it immediately.
            // Otherwise, poll Connection::poll_shutdown().
            //
            // Shutdown is only best-effort.
            // When Connection::poll_shutdown() completes, even with an error,
            // we return the original Connection::poll_negotiate() error.
            match result {
                Ok(r) => Ok(r).into(),
                Err(e) if e.is_retryable() => Err(e).into(),
                Err(e) => match Pin::new(&mut self.tls).poll_shutdown(ctx) {
                    Pending => {
                        self.error = Some(e);
                        Pending
                    }
                    Ready(_) => Err(e).into(),
                },
            }
        })
    }
}

/// A handshake future that sends client early data (0-RTT) before completing.
///
/// It first drives [`Connection::poll_send_early_data`] until all early data has been
/// sent (or the connection stops accepting it), then drives
/// [`Connection::poll_negotiate`] to complete the handshake. On a fatal error it
/// falls back to shutdown, mirroring [`TlsHandshake`].
struct TlsEarlyDataHandshake<'a, S, C>
where
    C: AsRef<Connection> + AsMut<Connection> + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    tls: &'a mut TlsStream<S, C>,
    early_data: &'a [u8],
    sent: usize,
    early_data_sent: bool,
    error: Option<Error>,
}

impl<S, C> Future for TlsEarlyDataHandshake<'_, S, C>
where
    C: AsRef<Connection> + AsMut<Connection> + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    type Output = Result<(), Error>;

    fn poll(self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<Self::Output> {
        // Self is Unpin (all fields are Unpin), so it is safe to obtain a &mut Self.
        let this = self.get_mut();
        debug_assert_waker_contract(ctx, |ctx| {
            // Phase 1: send early data, re-polling with the not-yet-sent remainder until
            // Ready(Ok). Phase 2: poll_negotiate sends EndOfEarlyData and finishes. A fatal
            // error in phase 1 skips phase 2 and flows to the error handling below.
            let result: Result<(), Error> = 'phases: {
                if let Some(err) = this.error.take() {
                    break 'phases Err(err);
                }

                if !this.early_data_sent {
                    // Pass the not-yet-sent remainder; re-passing sent bytes would resend
                    // them as a duplicate early-data message.
                    let remaining = &this.early_data[this.sent..];
                    let sent = &mut this.sent;
                    let send_poll = this.tls.with_io(ctx, |context| {
                        context
                            .get_mut()
                            .as_mut()
                            .poll_send_early_data(remaining, sent)
                    });
                    match ready!(send_poll) {
                        Ok(()) => this.early_data_sent = true,
                        Err(e) => break 'phases Err(e),
                    }
                }

                let negotiate_poll = this.tls.with_io(ctx, |context| {
                    context
                        .get_mut()
                        .as_mut()
                        .poll_negotiate()
                        .map(|r| r.map(|_| ()))
                });
                ready!(negotiate_poll)
            };

            match result {
                Ok(r) => Ok(r).into(),
                Err(e) if e.is_retryable() => Err(e).into(),
                Err(e) => match Pin::new(&mut this.tls).poll_shutdown(ctx) {
                    Pending => {
                        this.error = Some(e);
                        Pending
                    }
                    Ready(_) => Err(e).into(),
                },
            }
        })
    }
}

/// The buffer size used to receive early data when the connection reports no maximum
/// (for example a resumption PSK that has not been loaded yet). The buffer grows as
/// needed, so this is only the initial allocation.
const DEFAULT_EARLY_DATA_RECV_CAPACITY: usize = 4096;

/// A handshake future that receives client early data (0-RTT) before completing.
///
/// It first drives [`Connection::poll_recv_early_data`] until the client signals the end
/// of early data (or the connection stops accepting it), then drives
/// [`Connection::poll_negotiate`] to complete the handshake. On a fatal error it falls
/// back to shutdown, mirroring [`TlsHandshake`]. The received early data is written into
/// `buf`, which grows as needed; `received` tracks how many bytes are valid.
struct TlsRecvEarlyDataHandshake<'a, S, C>
where
    C: AsRef<Connection> + AsMut<Connection> + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    tls: &'a mut TlsStream<S, C>,
    buf: &'a mut Vec<u8>,
    received: usize,
    early_data_received: bool,
    error: Option<Error>,
}

impl<S, C> Future for TlsRecvEarlyDataHandshake<'_, S, C>
where
    C: AsRef<Connection> + AsMut<Connection> + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    type Output = Result<(), Error>;

    fn poll(self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<Self::Output> {
        // Self is Unpin (all fields are Unpin), so it is safe to obtain a &mut Self.
        let this = self.get_mut();
        debug_assert_waker_contract(ctx, |ctx| {
            // Phase 1: receive early data, re-polling with the not-yet-filled remainder
            // (growing the buffer if it fills) until Ready(Ok). Phase 2: poll_negotiate
            // finishes. A fatal error in phase 1 skips phase 2 and flows to error handling.
            let result: Result<(), Error> = 'phases: {
                if let Some(err) = this.error.take() {
                    break 'phases Err(err);
                }

                if !this.early_data_received {
                    // Grow the buffer if it filled but more data may remain.
                    if this.received == this.buf.len() {
                        let new_len = (this.buf.len() * 2).max(DEFAULT_EARLY_DATA_RECV_CAPACITY);
                        this.buf.resize(new_len, 0);
                    }
                    // Pass the not-yet-filled remainder; poll_recv_early_data writes from
                    // offset 0, so passing filled bytes would overwrite received data.
                    let received = &mut this.received;
                    let start = *received;
                    let buf = &mut this.buf[start..];
                    let recv_poll = this.tls.with_io(ctx, |context| {
                        context
                            .get_mut()
                            .as_mut()
                            .poll_recv_early_data(buf, received)
                    });
                    match ready!(recv_poll) {
                        Ok(()) => this.early_data_received = true,
                        Err(e) => break 'phases Err(e),
                    }
                }

                let negotiate_poll = this.tls.with_io(ctx, |context| {
                    context
                        .get_mut()
                        .as_mut()
                        .poll_negotiate()
                        .map(|r| r.map(|_| ()))
                });
                ready!(negotiate_poll)
            };

            match result {
                Ok(r) => {
                    this.buf.truncate(this.received);
                    Ok(r).into()
                }
                Err(e) if e.is_retryable() => Err(e).into(),
                Err(e) => match Pin::new(&mut this.tls).poll_shutdown(ctx) {
                    Pending => {
                        this.error = Some(e);
                        Pending
                    }
                    Ready(_) => Err(e).into(),
                },
            }
        })
    }
}

pub struct TlsStream<S, C = Connection>
where
    C: AsRef<Connection> + AsMut<Connection> + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    conn: C,
    stream: S,
    blinding: Option<Pin<Box<Sleep>>>,
    shutdown_error: Option<Error>,
}

struct ClearIoOnDrop<'a, S, C>
where
    C: AsRef<Connection> + AsMut<Connection> + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    tls: &'a mut TlsStream<S, C>,
}

impl<S, C> Drop for ClearIoOnDrop<'_, S, C>
where
    C: AsRef<Connection> + AsMut<Connection> + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn drop(&mut self) {
        let conn = self.tls.as_mut();
        let _ = conn.set_receive_callback(None);
        let _ = conn.set_send_callback(None);

        // SAFETY: a null context is never dereferenced by s2n-tls
        unsafe {
            let _ = conn.set_receive_context(std::ptr::null_mut());
            let _ = conn.set_send_context(std::ptr::null_mut());
        }
        let _ = conn.set_waker(None);
    }
}

impl<S, C> TlsStream<S, C>
where
    C: AsRef<Connection> + AsMut<Connection> + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    ///Access a shared reference to the underlaying io stream
    pub fn get_ref(&self) -> &S {
        &self.stream
    }

    ///Access the mutable reference to the underlaying io stream
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.stream
    }

    /// Consumes the `TlsStream`, returning its [`Connection`]
    /// (or [`Builder::Output`](Builder)) and IO stream.
    ///
    /// Inverse of [`TlsStream::from_parts`]. All TLS state, including any data
    /// s2n-tls has already buffered, stays with the returned connection.
    ///
    /// Only call this at a quiescent point: after the handshake and while no
    /// read, write, or shutdown future is in flight. Any in-flight blinding
    /// timer is dropped, but the connection retains its remaining blinding
    /// delay and re-applies it on the next poll.
    pub fn into_parts(self) -> (C, S) {
        (self.conn, self.stream)
    }

    /// Reassembles a `TlsStream` from a [`Connection`] (or
    /// [`Builder::Output`](Builder)) and IO stream from [`TlsStream::into_parts`].
    ///
    /// Inverse of [`TlsStream::into_parts`]. The connection must already be
    /// negotiated; this does not perform a handshake.
    pub fn from_parts(conn: C, stream: S) -> Self {
        TlsStream {
            conn,
            stream,
            blinding: None,
            shutdown_error: None,
        }
    }

    async fn open(conn: C, stream: S) -> Result<Self, Error> {
        let mut tls = TlsStream {
            conn,
            stream,
            blinding: None,
            shutdown_error: None,
        };
        TlsHandshake {
            tls: &mut tls,
            error: None,
        }
        .await?;
        Ok(tls)
    }

    async fn open_with_early_data(conn: C, stream: S, early_data: &[u8]) -> Result<Self, Error> {
        let mut tls = TlsStream {
            conn,
            stream,
            blinding: None,
            shutdown_error: None,
        };
        TlsEarlyDataHandshake {
            tls: &mut tls,
            early_data,
            sent: 0,
            early_data_sent: false,
            error: None,
        }
        .await?;
        Ok(tls)
    }

    /// Completes a server handshake that receives client early data, returning the
    /// negotiated stream along with the early data bytes the client sent (empty if the
    /// early data was rejected or none was offered).
    async fn open_recv_early_data(conn: C, stream: S) -> Result<(Self, Vec<u8>), Error> {
        let mut tls = TlsStream {
            conn,
            stream,
            blinding: None,
            shutdown_error: None,
        };
        // Size the initial buffer from the max early data size when known (external PSKs
        // report it up front); the handshake future grows it as needed, so this only
        // affects reallocations, not correctness.
        let max_size = tls.as_ref().max_early_data_size().unwrap_or(0) as usize;
        let capacity = if max_size == 0 {
            DEFAULT_EARLY_DATA_RECV_CAPACITY
        } else {
            max_size
        };
        let mut buf = vec![0; capacity];
        TlsRecvEarlyDataHandshake {
            tls: &mut tls,
            buf: &mut buf,
            received: 0,
            early_data_received: false,
            error: None,
        }
        .await?;
        Ok((tls, buf))
    }

    fn with_io<F, R>(&mut self, ctx: &mut Context, action: F) -> Poll<Result<R, Error>>
    where
        F: FnOnce(Pin<&mut Self>) -> Poll<Result<R, Error>>,
    {
        // Setting contexts on a connection is considered unsafe
        // because the raw pointers provide no lifetime or memory guarantees.
        // We protect against this by pinning the stream during the action
        // and clearing the context afterwards.
        let guard = ClearIoOnDrop { tls: self };
        let context = (&raw mut *guard.tls).cast::<c_void>();

        let conn = guard.tls.as_mut();
        conn.set_receive_callback(Some(Self::recv_io_cb))?;
        conn.set_send_callback(Some(Self::send_io_cb))?;

        unsafe {
            conn.set_receive_context(context)?;
            conn.set_send_context(context)?;
        }
        conn.set_waker(Some(ctx.waker()))?;
        conn.set_blinding(Blinding::SelfService)?;

        action(Pin::new(&mut *guard.tls))
    }

    fn poll_io<F>(ctx: *mut c_void, action: F) -> c_int
    where
        F: FnOnce(Pin<&mut S>, &mut Context) -> Poll<Result<usize, std::io::Error>>,
    {
        debug_assert_ne!(ctx, std::ptr::null_mut());
        let tls = unsafe { &mut *(ctx as *mut Self) };

        let mut async_context = Context::from_waker(tls.conn.as_ref().waker().unwrap());
        let stream = Pin::new(&mut tls.stream);

        let res = debug_assert_waker_contract(&mut async_context, |async_context| {
            action(stream, async_context)
        });

        match res {
            Poll::Ready(Ok(len)) => len as c_int,
            Poll::Pending => {
                Self::set_io_would_block();
                CallbackResult::Failure.into()
            }
            _ => CallbackResult::Failure.into(),
        }
    }

    /// Signal a "would block" to s2n's C IO layer by setting the CRT `errno` to
    /// EWOULDBLOCK. `s2n_io.c` reads `errno` to distinguish a retriable blocked
    /// read/write from a fatal IO error.
    fn set_io_would_block() {
        #[cfg(not(target_os = "windows"))]
        {
            // The `errno` crate writes the CRT errno, which is what s2n reads.
            set_errno(Errno(libc::EWOULDBLOCK));
        }

        // On Windows the `errno` crate writes the Win32 last-error, not the CRT
        // `errno` that s2n reads, so set the CRT errno directly. s2n and this
        // code share one statically linked CRT, so `_set_errno` and `errno` hit
        // the same thread-local variable.
        #[cfg(target_os = "windows")]
        {
            extern "C" {
                fn _set_errno(value: core::ffi::c_int) -> core::ffi::c_int;
            }
            // SAFETY: `_set_errno` only writes the thread-local CRT errno.
            unsafe {
                let _ = _set_errno(libc::EWOULDBLOCK);
            }
        }
    }

    unsafe extern "C" fn recv_io_cb(ctx: *mut c_void, buf: *mut u8, len: u32) -> c_int {
        Self::poll_io(ctx, |stream, async_context| {
            let len: usize = len.try_into().unwrap();
            // SAFETY: s2n invokes this callback only after reserving `len > 0`
            // contiguous bytes in one input-stuffer allocation. The callback has
            // exclusive access to that non-null, writable range for this call, and
            // MaybeUninit<u8> permits the bytes to have any initialization state.
            let buf = unsafe { std::slice::from_raw_parts_mut(buf.cast::<MaybeUninit<u8>>(), len) };
            let mut dest = ReadBuf::uninit(buf);
            stream
                .poll_read(async_context, &mut dest)
                .map_ok(|_| dest.filled().len())
        })
    }

    unsafe extern "C" fn send_io_cb(ctx: *mut c_void, buf: *const u8, len: u32) -> c_int {
        Self::poll_io(ctx, |stream, async_context| {
            let len: usize = len.try_into().unwrap();
            let src = std::slice::from_raw_parts(buf, len);
            stream.poll_write(async_context, src)
        })
    }

    /// Polls the blinding timer, if there is any.
    ///
    /// s2n has a "blinding" functionality - when a bad behavior from the peer
    /// is detected, sleeps for 10-30 seconds before answering the client
    /// and closing the connection. This mitigates some timing side channels
    /// that could leak information about encrypted data. See the
    /// `s2n_connection_set_blinding` docs for more details.
    ///
    /// For security reasons, to allow for blinding to correctly function,
    /// before dropping an s2n connection, you should wait until either
    /// `poll_blinding` or `poll_shutdown` (which calls `poll_blinding`
    /// internally) returns ready.
    pub fn poll_blinding(self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        debug_assert_waker_contract(ctx, |ctx| {
            let tls = self.get_mut();

            if tls.blinding.is_none() {
                let delay = tls.as_ref().remaining_blinding_delay()?;
                if !delay.is_zero() {
                    // Sleep operates at the milisecond resolution, so add an extra
                    // millisecond to account for any stray nanoseconds.
                    let safety = Duration::from_millis(1);
                    tls.blinding = Some(Box::pin(sleep(delay.saturating_add(safety))));
                }
            };

            if let Some(timer) = tls.blinding.as_mut() {
                ready!(timer.as_mut().poll(ctx));
                tls.blinding = None;
            }

            Poll::Ready(Ok(()))
        })
    }

    pub async fn apply_blinding(&mut self) -> Result<(), Error> {
        ApplyBlinding { stream: self }.await
    }
}

impl<S, C> AsRef<Connection> for TlsStream<S, C>
where
    C: AsRef<Connection> + AsMut<Connection> + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn as_ref(&self) -> &Connection {
        self.conn.as_ref()
    }
}

impl<S, C> AsMut<Connection> for TlsStream<S, C>
where
    C: AsRef<Connection> + AsMut<Connection> + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn as_mut(&mut self) -> &mut Connection {
        self.conn.as_mut()
    }
}

impl<S, C> AsyncRead for TlsStream<S, C>
where
    C: AsRef<Connection> + AsMut<Connection> + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        ctx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let tls = self.get_mut();
        tls.with_io(ctx, |mut context| {
            context
                .conn
                .as_mut()
                // Safe since poll_recv_uninitialized does not
                // deinitialize any bytes.
                .poll_recv_uninitialized(unsafe { buf.unfilled_mut() })
                .map_ok(|size| {
                    unsafe {
                        // Safe since poll_recv_uninitialized guaranteed
                        // us that the first `size` bytes have been
                        // initialized.
                        buf.assume_init(size);
                    }
                    buf.advance(size);
                })
        })
        .map_err(io::Error::from)
    }
}

impl<S, C> AsyncWrite for TlsStream<S, C>
where
    C: AsRef<Connection> + AsMut<Connection> + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        ctx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let tls = self.get_mut();
        tls.with_io(ctx, |mut context| context.conn.as_mut().poll_send(buf))
            .map_err(io::Error::from)
    }

    fn poll_flush(self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let tls = self.get_mut();

        ready!(tls.with_io(ctx, |mut context| {
            context.conn.as_mut().poll_flush().map(|r| r.map(|_| ()))
        }))
        .map_err(io::Error::from)?;

        Pin::new(&mut tls.stream).poll_flush(ctx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<io::Result<()>> {
        debug_assert_waker_contract(ctx, |ctx| {
            ready!(self.as_mut().poll_blinding(ctx))?;

            // s2n_shutdown_send must not be called again if it errors
            if self.shutdown_error.is_none() {
                let result = ready!(self.as_mut().with_io(ctx, |mut context| {
                    context
                        .conn
                        .as_mut()
                        .poll_shutdown_send()
                        .map(|r| r.map(|_| ()))
                }));
                if let Err(error) = result {
                    self.shutdown_error = Some(error);
                    // s2n_shutdown_send only writes, so will never trigger blinding again.
                    // So we do not need to poll_blinding again after this error.
                }
            };

            let tcp_result = ready!(Pin::new(&mut self.as_mut().stream).poll_shutdown(ctx));

            if let Some(err) = self.shutdown_error.take() {
                // poll methods shouldn't be called again after returning Ready, but
                // nothing actually prevents it so poll_shutdown should handle it.
                // s2n_shutdown can be polled indefinitely after succeeding, but not after failing.
                // s2n_tls::error::Error isn't cloneable, so we can't just return the same error
                // if poll_shutdown is called again. Instead, save a different error.
                let next_error = Error::application("Shutdown called again after error".into());
                self.shutdown_error = Some(next_error);

                Ready(Err(io::Error::from(err)))
            } else {
                Ready(tcp_result)
            }
        })
    }
}

impl<S, C> fmt::Debug for TlsStream<S, C>
where
    C: AsRef<Connection> + AsMut<Connection> + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("TlsStream")
            .field("connection", self.as_ref())
            .finish()
    }
}

struct ApplyBlinding<'a, S, C>
where
    C: AsRef<Connection> + AsMut<Connection> + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream: &'a mut TlsStream<S, C>,
}

impl<S, C> Future for ApplyBlinding<'_, S, C>
where
    C: AsRef<Connection> + AsMut<Connection> + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    type Output = Result<(), Error>;

    fn poll(mut self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut *self.as_mut().stream).poll_blinding(ctx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use s2n_tls::security::DEFAULT_TLS13;
    use std::{
        panic::{catch_unwind, AssertUnwindSafe},
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        },
        task::Waker,
    };
    use tokio::io::DuplexStream;

    static CERT_PEM: &[u8] =
        include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../certs/cert.pem"));
    static KEY_PEM: &[u8] =
        include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../certs/key.pem"));

    struct CountingStream {
        inner: DuplexStream,
        reads: Arc<AtomicUsize>,
    }

    impl AsyncRead for CountingStream {
        fn poll_read(
            self: Pin<&mut Self>,
            ctx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            this.reads.fetch_add(1, Ordering::Relaxed);
            Pin::new(&mut this.inner).poll_read(ctx, buf)
        }
    }

    impl AsyncWrite for CountingStream {
        fn poll_write(
            self: Pin<&mut Self>,
            ctx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.get_mut().inner).poll_write(ctx, buf)
        }

        fn poll_flush(self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_flush(ctx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_shutdown(ctx)
        }
    }

    #[tokio::test]
    async fn panic_in_with_io_clears_io_callbacks() -> Result<(), Box<dyn std::error::Error>> {
        let reads = Arc::new(AtomicUsize::new(0));

        let mut server_config = Config::builder();
        server_config.set_security_policy(&DEFAULT_TLS13)?;
        server_config.load_pem(CERT_PEM, KEY_PEM)?;
        let acceptor = TlsAcceptor::new(server_config.build()?);

        let mut client_config = Config::builder();
        client_config.set_security_policy(&DEFAULT_TLS13)?;
        client_config.trust_pem(CERT_PEM)?;
        let connector = TlsConnector::new(client_config.build()?);

        let (server_transport, client_transport) = tokio::io::duplex(1024);
        let server_transport = CountingStream {
            inner: server_transport,
            reads: reads.clone(),
        };

        let (client, server) = tokio::join!(
            connector.connect("localhost", client_transport),
            acceptor.accept(server_transport)
        );
        let _client = client?;
        let mut server = server?;

        assert!(reads.load(Ordering::Relaxed) > 0);

        let panicked = catch_unwind(AssertUnwindSafe(|| {
            let mut ctx = Context::from_waker(Waker::noop());
            server.with_io(&mut ctx, |_| -> Poll<Result<(), Error>> {
                panic!("panic from inside with_io")
            })
        }));
        assert!(panicked.is_err(), "expected the action to panic");

        let reads_before = reads.load(Ordering::Relaxed);
        let mut buf = [0; 64];
        let result = server.as_mut().poll_recv(&mut buf);
        assert!(
            matches!(result, Poll::Ready(Err(_))),
            "expected recv to fail with no IO callback registered, got {result:?}"
        );
        assert_eq!(
            reads.load(Ordering::Relaxed),
            reads_before,
            "a stale IO callback polled the stream after a panic in with_io"
        );

        Ok(())
    }
}
