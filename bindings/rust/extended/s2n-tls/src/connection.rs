// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::missing_safety_doc)] // TODO add safety docs

#[cfg(feature = "unstable-cert_authorities")]
use crate::cert_authorities::CertRequestState;
#[cfg(feature = "unstable-renegotiate")]
use crate::renegotiate::RenegotiateState;
use crate::{
    callbacks::*,
    cert_chain::{CertificateChain, CertificateChainHandle},
    config::Config,
    enums::*,
    error::{Error, Fallible, Pollable},
    psk::Psk,
    security,
    utilities::cstr_to_str,
};

use core::{
    convert::TryInto,
    fmt,
    mem::{self, ManuallyDrop, MaybeUninit},
    pin::Pin,
    ptr::NonNull,
    task::{Poll, Waker},
    time::Duration,
};
use libc::c_void;
use s2n_tls_sys::*;
use std::{
    any::{Any, TypeId},
    collections::HashMap,
    ffi::CStr,
};

mod builder;
pub use builder::*;
pub mod split;

/// return a &str scoped to the lifetime of the surrounding function
///
/// SAFETY: must be called on a null terminated string
///
/// SAFETY: the underlying data must live at least as long as the surrounding scope
// We use a macro instead of a function so that the lifetime of the output is
// automatically inferred to match the surrounding scope.
macro_rules! const_str {
    ($c_chars:expr) => {
        CStr::from_ptr($c_chars)
            .to_str()
            .map_err(|_| Error::INVALID_INPUT)
    };
}

#[non_exhaustive]
#[derive(Debug, PartialEq)]
/// s2n-tls only tracks up to u8::MAX (255) key updates. If any of the fields show
/// 255 updates, then more than 255 updates may have occurred.
pub struct KeyUpdateCount {
    pub send_key_updates: u8,
    pub recv_key_updates: u8,
}

/// Corresponds to [`s2n_connection`].
pub struct Connection {
    connection: NonNull<s2n_connection>,
}

impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let mut debug = f.debug_struct("Connection");
        if let Ok(handshake) = self.handshake_type() {
            debug.field("handshake_type", &handshake);
        }
        if let Ok(cipher) = self.cipher_suite() {
            debug.field("cipher_suite", &cipher);
        }
        if let Ok(version) = self.actual_protocol_version() {
            debug.field("actual_protocol_version", &version);
        }
        if let Some(group_name) = self.selected_key_exchange_group() {
            debug.field("selected_key_exchange_group", &group_name);
        }
        debug.finish_non_exhaustive()
    }
}

/// # Safety
///
/// s2n_connection objects can be sent across threads
unsafe impl Send for Connection {}

/// # Sync
///
/// Although NonNull isn't Sync and allows access to mutable pointers even from
/// immutable references, the Connection interface enforces that all mutating
/// methods correctly require &mut self.
///
/// Developers and reviewers MUST ensure that new methods correctly use
/// either &self or &mut self depending on their behavior. No mechanism enforces this.
///
/// Note: Although non-mutating methods like getters should be thread-safe by definition,
/// technically the only thread safety guarantee provided by the underlying C library
/// is that s2n_send and s2n_recv can be called concurrently.
///
unsafe impl Sync for Connection {}

impl Connection {
    /// # Warning
    ///
    /// The newly created connection uses the default security policy.
    /// Consider changing this depending on your security and compatibility requirements
    /// by calling [`Connection::set_security_policy`].
    /// Alternatively, you can use [`crate::config::Builder`], [`crate::config::Builder::set_security_policy`],
    /// and [`Connection::set_config`] to set the policy on the Config instead of on the Connection.
    /// See the s2n-tls usage guide:
    /// <https://aws.github.io/s2n-tls/usage-guide/ch06-security-policies.html>
    ///
    /// Corresponds to [`s2n_connection_new`].
    pub fn new(mode: Mode) -> Self {
        crate::init::init();

        let connection = unsafe { s2n_connection_new(mode.into()).into_result() }.unwrap();

        unsafe {
            debug_assert! {
                s2n_connection_get_config(connection.as_ptr(), &mut core::ptr::null_mut())
                    .into_result()
                    .is_err()
            }
        }

        let mut connection = Self { connection };
        connection.init_context();
        connection
    }

    fn init_context(&mut self) {
        let context = Box::new(Context::new());
        let context = Box::into_raw(context) as *mut c_void;
        // allocate a new context object
        unsafe {
            // There should never be an existing context
            debug_assert!(s2n_connection_get_ctx(self.connection.as_ptr())
                .into_result()
                .is_err());

            s2n_connection_set_ctx(self.connection.as_ptr(), context)
                .into_result()
                .unwrap();
        }
    }

    pub fn new_client() -> Self {
        Self::new(Mode::Client)
    }

    pub fn new_server() -> Self {
        Self::new(Mode::Server)
    }

    pub(crate) fn as_ptr(&mut self) -> *mut s2n_connection {
        self.connection.as_ptr()
    }

    /// Returns the underlying `s2n_tls_sys::s2n_connection` pointer associated with the
    /// `Connection`.
    ///
    /// #### Warning:
    /// This API is unstable, and may be removed in a future s2n-tls release. Applications should
    /// use the higher level s2n-tls bindings rather than calling the low-level `s2n_tls_sys` APIs
    /// directly.
    #[cfg(s2n_tls_external_build)]
    pub fn unstable_as_ptr(&mut self) -> *mut s2n_connection {
        self.as_ptr()
    }

    /// # Safety
    ///
    /// Caller must ensure s2n_connection is a valid reference to a [`s2n_connection`] object
    pub(crate) unsafe fn from_raw(connection: NonNull<s2n_connection>) -> Self {
        Self { connection }
    }

    /// Returns the mode (client or server) of this connection.
    ///
    /// Corresponds to [`s2n_connection_get_mode`].
    pub fn mode(&self) -> Mode {
        let mode = unsafe { s2n_connection_get_mode(self.connection.as_ptr()) };
        mode.try_into().unwrap()
    }

    /// can be used to configure s2n to either use built-in blinding (set blinding
    /// to Blinding::BuiltIn) or self-service blinding (set blinding to
    /// Blinding::SelfService).
    ///
    /// Corresponds to [`s2n_connection_set_blinding`].
    pub fn set_blinding(&mut self, blinding: Blinding) -> Result<&mut Self, Error> {
        unsafe {
            s2n_connection_set_blinding(self.connection.as_ptr(), blinding.into()).into_result()
        }?;
        Ok(self)
    }

    /// Reports the remaining nanoseconds before the connection may be gracefully shutdown.
    ///
    /// This method is expected to succeed, but could fail if the
    /// [underlying C call](`s2n_connection_get_delay`) encounters errors.
    /// Failure indicates that calls to [`Self::poll_shutdown`] will also fail and
    /// that a graceful two-way shutdown of the connection will not be possible.
    ///
    /// Corresponds to [`s2n_connection_get_delay`].
    pub fn remaining_blinding_delay(&self) -> Result<Duration, Error> {
        let nanos = unsafe { s2n_connection_get_delay(self.connection.as_ptr()).into_result() }?;
        Ok(Duration::from_nanos(nanos))
    }

    /// Sets whether or not a Client Certificate should be required to complete the TLS Connection.
    ///
    /// If this is set to ClientAuthType::Optional the server will request a client certificate
    /// but allow the client to not provide one. Rejecting a client certificate when using
    /// ClientAuthType::Optional will terminate the handshake.
    ///
    /// Corresponds to [`s2n_connection_set_client_auth_type`].
    pub fn set_client_auth_type(
        &mut self,
        client_auth_type: ClientAuthType,
    ) -> Result<&mut Self, Error> {
        unsafe {
            s2n_connection_set_client_auth_type(self.connection.as_ptr(), client_auth_type.into())
                .into_result()
        }?;
        Ok(self)
    }

    /// Attempts to drop the config on the connection.
    ///
    /// # Safety
    ///
    /// The caller must ensure the config associated with the connection was created
    /// with a [`config::Builder`].
    unsafe fn drop_config(&mut self) -> Result<(), Error> {
        let mut prev_config = core::ptr::null_mut();

        // A valid non-null pointer is returned only if the application previously called
        // [`Self::set_config()`].
        if s2n_connection_get_config(self.connection.as_ptr(), &mut prev_config)
            .into_result()
            .is_ok()
        {
            let prev_config = NonNull::new(prev_config).expect(
                "config should exist since the call to s2n_connection_get_config was successful",
            );
            drop(Config::from_raw(prev_config));
        }

        Ok(())
    }

    /// Associates a configuration object with a connection.
    ///
    /// Corresponds to [`s2n_connection_set_config`].
    pub fn set_config(&mut self, mut config: Config) -> Result<&mut Self, Error> {
        unsafe {
            // Retrieve the previous config before attempting to set the new one.
            // We must NOT drop it until we know the new config was successfully installed,
            // because s2n_connection_set_config has failure paths that return early
            // without assigning conn->config. Dropping first would leave a dangling pointer.
            let mut prev_config_ptr = core::ptr::null_mut();
            let _ = s2n_connection_get_config(self.connection.as_ptr(), &mut prev_config_ptr)
                .into_result();

            // Attempt to install the new config. If this fails, conn->config is unchanged
            // and still points to the previous (valid, non-freed) config.
            s2n_connection_set_config(self.connection.as_ptr(), config.as_mut_ptr())
                .into_result()?;

            debug_assert! {
                s2n_connection_get_config(self.connection.as_ptr(), &mut core::ptr::null_mut()).into_result().is_ok(),
                "s2n_connection_set_config was successful"
            };

            // If the C setter was a no-op (same pointer), it didn't take a new
            // reference. Let `config` drop normally to decrement the clone's refcount.
            // Otherwise the C side took ownership — forget `config` and drop the old one.
            let is_same_config = NonNull::new(prev_config_ptr)
                .is_some_and(|prev| prev.as_ptr() == config.as_mut_ptr());
            if !is_same_config {
                if let Some(prev) = NonNull::new(prev_config_ptr) {
                    drop(Config::from_raw(prev));
                }
                mem::forget(config);
            }
        }

        Ok(self)
    }

    pub(crate) fn config(&self) -> Option<Config> {
        let mut raw = core::ptr::null_mut();
        let config = unsafe {
            s2n_connection_get_config(self.connection.as_ptr(), &mut raw)
                .into_result()
                .ok()?;
            let raw = NonNull::new(raw)?;
            Config::from_raw(raw)
        };
        // Because the config pointer is still set on the connection, this is a copy,
        // not the original config. This is fine -- Configs are immutable.
        let _ = ManuallyDrop::new(config.clone());
        Some(config)
    }

    /// Corresponds to [`s2n_connection_set_cipher_preferences`].
    pub fn set_security_policy(&mut self, policy: &security::Policy) -> Result<&mut Self, Error> {
        unsafe {
            s2n_connection_set_cipher_preferences(
                self.connection.as_ptr(),
                policy.as_cstr().as_ptr(),
            )
            .into_result()
        }?;
        Ok(self)
    }

    /// provides a smooth transition from s2n_connection_prefer_low_latency to s2n_connection_prefer_throughput.
    ///
    /// s2n_send uses small TLS records that fit into a single TCP segment for the resize_threshold
    /// bytes (cap to 8M) of data and reset record size back to a single segment after timeout_threshold
    /// seconds of inactivity.
    ///
    /// Corresponds to [`s2n_connection_set_dynamic_record_threshold`].
    pub fn set_dynamic_record_threshold(
        &mut self,
        resize_threshold: u32,
        timeout_threshold: u16,
    ) -> Result<&mut Self, Error> {
        unsafe {
            s2n_connection_set_dynamic_record_threshold(
                self.connection.as_ptr(),
                resize_threshold,
                timeout_threshold,
            )
            .into_result()
        }?;
        Ok(self)
    }

    /// Signals the connection to do a key_update at the next possible opportunity.
    /// Note that the resulting key update message will not be sent until `send` is
    /// called on the connection.
    ///
    /// `peer_request` indicates if a key update should also be requested
    /// of the peer. When set to `KeyUpdateNotRequested`, then only the sending
    /// key of the connection will be updated. If set to `KeyUpdateRequested`, then
    /// the sending key of conn will be updated AND the peer will be requested to
    /// update their sending key. Note that s2n-tls currently only supports
    /// `peer_request` being set to `KeyUpdateNotRequested` and will return an error
    /// if any other value is used.
    ///
    /// Corresponds to [`s2n_connection_request_key_update`].
    pub fn request_key_update(&mut self, peer_request: PeerKeyUpdate) -> Result<&mut Self, Error> {
        unsafe {
            s2n_connection_request_key_update(self.connection.as_ptr(), peer_request.into())
                .into_result()
        }?;
        Ok(self)
    }

    /// Reports the number of times sending and receiving keys have been updated.
    ///
    /// This only applies to TLS1.3. Earlier versions do not support key updates.
    ///
    /// Corresponds to [`s2n_connection_get_key_update_counts`].
    #[cfg(all(feature = "unstable-ktls", not(windows)))]
    pub fn key_update_counts(&self) -> Result<KeyUpdateCount, Error> {
        let mut send_key_updates = 0;
        let mut recv_key_updates = 0;
        unsafe {
            s2n_connection_get_key_update_counts(
                self.connection.as_ptr(),
                &mut send_key_updates,
                &mut recv_key_updates,
            )
            .into_result()?;
        }
        Ok(KeyUpdateCount {
            send_key_updates,
            recv_key_updates,
        })
    }

    /// sets the application protocol preferences on an s2n_connection object.
    ///
    /// protocols is a list in order of preference, with most preferred protocol first, and of
    /// length protocol_count. When acting as a client the protocol list is included in the
    /// Client Hello message as the ALPN extension. As a server, the list is used to negotiate
    /// a mutual application protocol with the client. After the negotiation for the connection has
    /// completed, the agreed upon protocol can be retrieved with s2n_get_application_protocol
    ///
    /// Corresponds to [`s2n_connection_set_protocol_preferences`].
    pub fn set_application_protocol_preference<P: IntoIterator<Item = I>, I: AsRef<[u8]>>(
        &mut self,
        protocols: P,
    ) -> Result<&mut Self, Error> {
        // reset the list
        unsafe {
            s2n_connection_set_protocol_preferences(self.connection.as_ptr(), core::ptr::null(), 0)
                .into_result()
        }?;

        for protocol in protocols {
            self.append_application_protocol_preference(protocol.as_ref())?;
        }

        Ok(self)
    }

    /// Corresponds to [`s2n_connection_append_protocol_preference`].
    pub fn append_application_protocol_preference(
        &mut self,
        protocol: &[u8],
    ) -> Result<&mut Self, Error> {
        unsafe {
            s2n_connection_append_protocol_preference(
                self.connection.as_ptr(),
                protocol.as_ptr(),
                protocol
                    .len()
                    .try_into()
                    .map_err(|_| Error::INVALID_INPUT)?,
            )
            .into_result()
        }?;
        Ok(self)
    }

    /// may be used to receive data with callbacks defined by the user.
    ///
    /// Corresponds to [`s2n_connection_set_recv_cb`].
    pub fn set_receive_callback(&mut self, callback: s2n_recv_fn) -> Result<&mut Self, Error> {
        unsafe { s2n_connection_set_recv_cb(self.connection.as_ptr(), callback).into_result() }?;
        Ok(self)
    }

    /// # Safety
    ///
    /// The `context` pointer must live at least as long as the connection
    ///
    /// Corresponds to [`s2n_connection_set_recv_ctx`].
    pub unsafe fn set_receive_context(&mut self, context: *mut c_void) -> Result<&mut Self, Error> {
        s2n_connection_set_recv_ctx(self.connection.as_ptr(), context).into_result()?;
        Ok(self)
    }

    /// may be used to receive data with callbacks defined by the user.
    ///
    /// Corresponds to [`s2n_connection_set_send_cb`].
    pub fn set_send_callback(&mut self, callback: s2n_send_fn) -> Result<&mut Self, Error> {
        unsafe { s2n_connection_set_send_cb(self.connection.as_ptr(), callback).into_result() }?;
        Ok(self)
    }

    /// # Safety
    ///
    /// The `context` pointer must live at least as long as the connection
    ///
    /// Corresponds to [`s2n_connection_set_send_ctx`].
    pub unsafe fn set_send_context(&mut self, context: *mut c_void) -> Result<&mut Self, Error> {
        s2n_connection_set_send_ctx(self.connection.as_ptr(), context).into_result()?;
        Ok(self)
    }

    /// Sets the callback to use for verifying that a hostname from an X.509 certificate is
    /// trusted.
    ///
    /// The callback may be called more than once during certificate validation as each SAN on
    /// the certificate will be checked.
    ///
    /// Corresponds to [`s2n_connection_set_verify_host_callback`].
    pub fn set_verify_host_callback<T: 'static + VerifyHostNameCallback>(
        &mut self,
        handler: T,
    ) -> Result<&mut Self, Error> {
        unsafe extern "C" fn verify_host_cb_fn(
            host_name: *const ::libc::c_char,
            host_name_len: usize,
            context: *mut ::libc::c_void,
        ) -> u8 {
            let context = &*(context as *const Context);
            let handler = context.verify_host_callback.as_ref().unwrap();
            verify_host(host_name, host_name_len, handler.as_ref())
        }

        self.context_mut().verify_host_callback = Some(Box::new(handler));
        unsafe {
            s2n_connection_set_verify_host_callback(
                self.connection.as_ptr(),
                Some(verify_host_cb_fn),
                self.context_mut() as *mut Context as *mut c_void,
            )
            .into_result()
        }?;
        Ok(self)
    }

    /// Connections preferring low latency will be encrypted using small record sizes that
    /// can be decrypted sooner by the recipient.
    ///
    /// Corresponds to [`s2n_connection_prefer_low_latency`].
    pub fn prefer_low_latency(&mut self) -> Result<&mut Self, Error> {
        unsafe { s2n_connection_prefer_low_latency(self.connection.as_ptr()).into_result() }?;
        Ok(self)
    }

    /// Connections preferring throughput will use large record sizes that minimize overhead.
    ///
    /// Corresponds to [`s2n_connection_prefer_throughput`].
    pub fn prefer_throughput(&mut self) -> Result<&mut Self, Error> {
        unsafe { s2n_connection_prefer_throughput(self.connection.as_ptr()).into_result() }?;
        Ok(self)
    }

    /// Returns the maximum size of outgoing record payloads (the "fragment length").
    ///
    /// Corresponds to [`s2n_connection_get_max_fragment_length`].
    pub fn max_fragment_length(&self) -> Result<u16, Error> {
        let mut max_fragment_length = 0;
        unsafe {
            s2n_connection_get_max_fragment_length(
                self.connection.as_ptr(),
                &mut max_fragment_length,
            )
            .into_result()?;
        }
        Ok(max_fragment_length)
    }

    /// Configure the connection to reduce potentially expensive calls to recv.
    ///
    /// Corresponds to [`s2n_connection_set_recv_buffering`].
    pub fn set_receive_buffering(&mut self, enabled: bool) -> Result<&mut Self, Error> {
        unsafe {
            s2n_connection_set_recv_buffering(self.connection.as_ptr(), enabled).into_result()
        }?;
        Ok(self)
    }

    /// wipes and free the in and out buffers associated with a connection.
    ///
    /// This function may be called when a connection is in keep-alive or idle state to
    /// reduce memory overhead of long lived connections.
    ///
    /// Corresponds to [`s2n_connection_release_buffers`].
    pub fn release_buffers(&mut self) -> Result<&mut Self, Error> {
        unsafe { s2n_connection_release_buffers(self.connection.as_ptr()).into_result() }?;
        Ok(self)
    }

    /// Corresponds to [`s2n_connection_use_corked_io`].
    ///
    /// Not available on Windows: the underlying C implementation is gated
    /// behind `#ifndef _WIN32`.
    #[cfg(not(windows))]
    pub fn use_corked_io(&mut self) -> Result<&mut Self, Error> {
        unsafe { s2n_connection_use_corked_io(self.connection.as_ptr()).into_result() }?;
        Ok(self)
    }

    #[cfg(feature = "unstable-renegotiate")]
    pub(crate) fn wipe_method<F, T>(&mut self, wipe: F) -> Result<(), Error>
    where
        F: FnOnce(&mut Self) -> Result<T, Error>,
    {
        // Safety:
        // We re-init the context after the wipe
        unsafe { self.drop_context()? };

        let result = wipe(self);
        // We must initialize the context again whether or not wipe succeeds.
        // A connection without a context is invalid and has undefined behavior.
        self.init_context();
        result?;

        Ok(())
    }

    /// Resets a connection so that it can be reused.
    ///
    /// This method no longer wipes the existing connection. Instead, it replaces the
    /// connection with a newly allocated one, preserving the mode and config.
    ///
    /// This method should be called after all I/O is completed and `Connection::poll_shutdown`
    /// has been called.
    #[deprecated(
        note = "use `Connection::new()` instead; connection reuse provides negligible performance benefit"
    )]
    pub fn wipe(&mut self) -> Result<&mut Self, Error> {
        // s2n_connection_wipe is a nightmare of a method, with lifetime issues
        // that are incredibly difficult to reason about. We do not expose it in
        // the rust bindings. In our benchmarking, the savings were ~ 2 us, which
        // is less than 1% of the cost of a handshake.
        let clean_connection = {
            let mut connection = Connection::new(self.mode());
            // config will be none if Connection::set_config has yet to be called
            if let Some(config) = self.config() {
                connection.set_config(config)?;
            }
            connection
        };
        *self = clean_connection;

        Ok(self)
    }

    fn trigger_initializer(&mut self) {
        if !core::mem::replace(&mut self.context_mut().connection_initialized, true) {
            if let Some(config) = self.config() {
                if let Some(callback) = config.context().connection_initializer.as_ref() {
                    let future = callback.initialize_connection(self);
                    AsyncCallback::trigger(future, self);
                }
            }
        }
    }

    // Poll the connection future if it exists.
    //
    // If the future returns Pending, then re-set it back on the Connection.
    fn poll_async_task(&mut self) -> Option<Poll<Result<(), Error>>> {
        self.take_async_callback().map(|mut callback| {
            let waker = self.waker().ok_or(Error::MISSING_WAKER)?.clone();
            let mut ctx = core::task::Context::from_waker(&waker);
            match Pin::new(&mut callback).poll(self, &mut ctx) {
                Poll::Ready(result) => Poll::Ready(result),
                Poll::Pending => {
                    // replace the future if it hasn't completed yet
                    self.set_async_callback(callback);
                    Poll::Pending
                }
            }
        })
    }

    pub(crate) fn poll_negotiate_method<F, T>(
        &mut self,
        mut negotiate: F,
    ) -> Poll<Result<(), Error>>
    where
        F: FnMut(&mut Connection) -> Poll<Result<T, Error>>,
    {
        self.trigger_initializer();

        loop {
            // Check whether renegotiate is blocked by any async callbacks
            match self.poll_async_task().unwrap_or(Poll::Ready(Ok(()))) {
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(_)) => {}
            };

            match negotiate(self) {
                Poll::Ready(res) => return Poll::Ready(res.map(|_| ())),
                Poll::Pending => {
                    // If `negotiate` returned `Pending` it could be blocked on a connection future
                    // (i.e. not socket IO) so before we return, we need to make sure we poll
                    // the associated future at least once. Otherwise, we will violate the waker contract.
                    //
                    // See https://github.com/aws/s2n-quic/pull/2248
                    if self.context_mut().async_callback.is_some() {
                        // continuing in the loop will poll the task
                        continue;
                    }

                    // we don't have anything else to poll so return `Pending`
                    return Poll::Pending;
                }
            }
        }
    }

    /// Performs the TLS handshake to completion
    ///
    /// Multiple callbacks can be configured for a connection and config, but
    /// [`Self::poll_negotiate()`] can only execute and block on one callback at a time.
    /// The handshake is sequential, not concurrent, and stops execution when
    /// it encounters an async callback.
    ///
    /// The handshake does not continue execution (and therefore can't call
    /// any other callbacks) until the blocking async task reports completion.
    ///
    /// Corresponds to [`s2n_negotiate`].
    pub fn poll_negotiate(&mut self) -> Poll<Result<&mut Self, Error>> {
        let mut blocked = s2n_blocked_status::NOT_BLOCKED;
        self.poll_negotiate_method(|conn| unsafe {
            s2n_negotiate(conn.as_ptr(), &mut blocked).into_poll()
        })
        .map_ok(|_| self)
    }

    /// Returns whether the TLS handshake is fully complete.
    ///
    /// "Complete" means all handshake messages have been exchanged and
    /// consumed, including the TLS 1.2 server Finished message. Once
    /// this returns `Ok(true)`, the connection is ready for application
    /// data.
    ///
    /// Prefer this over inspecting [`Self::handshake_type`] for
    /// `"NEGOTIATED"` — that string is set before all handshake bytes
    /// are consumed and can cause a loop to exit one iteration too early,
    /// particularly for TLS 1.2.
    ///
    /// Corresponds to [`s2n_connection_handshake_complete`].
    pub fn handshake_complete(&self) -> bool {
        unsafe { s2n_connection_handshake_complete(self.connection.as_ptr()) }
    }

    /// Reports the current state of early data (0-RTT) for the connection.
    ///
    /// See [`EarlyDataStatus`] for all possible states.
    ///
    /// Corresponds to [`s2n_connection_get_early_data_status`].
    pub fn early_data_status(&self) -> Result<EarlyDataStatus, Error> {
        let mut status: s2n_early_data_status_t::Type = s2n_early_data_status_t::NOT_REQUESTED;
        unsafe {
            s2n_connection_get_early_data_status(self.connection.as_ptr(), &mut status)
                .into_result()?;
        }
        EarlyDataStatus::try_from(status)
    }

    /// Reports the remaining size of the early data allowed by the connection.
    ///
    /// If early data was rejected or not requested, the remaining early data size is 0.
    /// Otherwise, the remaining early data size is the maximum early data allowed by the
    /// connection, minus the early data sent or received so far.
    ///
    /// Corresponds to [`s2n_connection_get_remaining_early_data_size`].
    pub fn remaining_early_data_size(&self) -> Result<u32, Error> {
        let mut size = 0;
        unsafe {
            s2n_connection_get_remaining_early_data_size(self.connection.as_ptr(), &mut size)
                .into_result()?;
        }
        Ok(size)
    }

    /// Reports the maximum size of the early data allowed by the connection.
    ///
    /// This is the maximum amount of early data that can ever be sent and received for a
    /// connection. It is not affected by the actual status of the early data, so can be
    /// non-zero even if early data is rejected or not requested.
    ///
    /// Corresponds to [`s2n_connection_get_max_early_data_size`].
    pub fn max_early_data_size(&self) -> Result<u32, Error> {
        let mut size = 0;
        unsafe {
            s2n_connection_get_max_early_data_size(self.connection.as_ptr(), &mut size)
                .into_result()?;
        }
        Ok(size)
    }

    /// Begins negotiation and sends early data (0-RTT) as a client.
    ///
    /// Call this instead of [`Self::poll_negotiate`] to begin a handshake that offers early
    /// data; once it completes, call [`Self::poll_negotiate`] to finish the handshake.
    /// Requires session resumption or an external PSK configured for early data (see
    /// [`crate::psk::Builder::configure_early_data`]).
    ///
    /// Like [`Self::poll_send`], this is a partial-write API: `data` is the not-yet-sent
    /// slice and `sent` accumulates the bytes sent. On [`Poll::Pending`], call it again
    /// with the remainder (advance by `sent`); on `Poll::Ready(Ok(()))` all early data has
    /// been sent (or is no longer accepted), so call [`Self::poll_negotiate`] next. Do NOT
    /// re-pass bytes already reported as sent — s2n resends them as a second message.
    ///
    /// # Warning
    ///
    /// Early data is sent before the handshake completes, so it is not forward secret and
    /// is vulnerable to replay attacks. See the
    /// [early data usage guide](https://github.com/aws/s2n-tls/blob/main/docs/usage-guide/topics/ch14-early-data.md)
    /// and implement anti-replay mitigation before using it.
    ///
    /// Corresponds to [`s2n_send_early_data`].
    pub fn poll_send_early_data(
        &mut self,
        data: &[u8],
        sent: &mut usize,
    ) -> Poll<Result<(), Error>> {
        let data_len: isize = data.len().try_into().map_err(|_| Error::INVALID_INPUT)?;
        // Drive through poll_negotiate_method for the same initializer trigger and
        // async-callback loop as poll_negotiate (e.g. so a ConnectionInitializer can load
        // a resumption ticket before the ClientHello). s2n reports this call's byte count
        // in data_sent (even when blocked) and resets it each call, so accumulate into
        // `sent` in the closure; poll_negotiate_method discards the closure's return value.
        self.poll_negotiate_method(|conn| {
            let mut blocked = s2n_blocked_status::NOT_BLOCKED;
            let mut data_sent: isize = 0;
            let result = unsafe {
                s2n_send_early_data(
                    conn.as_ptr(),
                    data.as_ptr(),
                    data_len,
                    &mut data_sent,
                    &mut blocked,
                )
                .into_poll()
            };
            *sent += data_sent as usize;
            result
        })
    }

    /// Begins negotiation and receives early data (0-RTT) as a server.
    ///
    /// Call this instead of [`Self::poll_negotiate`] to begin a handshake that accepts
    /// early data; once it completes, call [`Self::poll_negotiate`] to finish the
    /// handshake. Requires session resumption or an external PSK configured for early data
    /// (see [`crate::psk::Builder::configure_early_data`]).
    ///
    /// Like [`Self::poll_recv`], this is a partial-read API mirroring
    /// [`Self::poll_send_early_data`]: `buf` is the not-yet-filled remainder and `received`
    /// accumulates the bytes read. On [`Poll::Pending`], call it again with the remainder
    /// (advance by `received`); on `Poll::Ready(Ok(()))` all early data has been received,
    /// so call [`Self::poll_negotiate`] next. You must advance `buf` past bytes already
    /// received — s2n writes from offset 0 and would overwrite them.
    ///
    /// # Warning
    ///
    /// Early data is received before the handshake completes, so it is not forward secret
    /// and is vulnerable to replay attacks. See the
    /// [early data usage guide](https://github.com/aws/s2n-tls/blob/main/docs/usage-guide/topics/ch14-early-data.md)
    /// and implement anti-replay mitigation before accepting it.
    ///
    /// Corresponds to [`s2n_recv_early_data`].
    pub fn poll_recv_early_data(
        &mut self,
        buf: &mut [u8],
        received: &mut usize,
    ) -> Poll<Result<(), Error>> {
        let max_len: isize = buf.len().try_into().map_err(|_| Error::INVALID_INPUT)?;
        let buf_ptr = buf.as_mut_ptr();
        // Drive through poll_negotiate_method for the same initializer trigger and
        // async-callback loop as poll_negotiate. s2n reports this call's byte count in
        // data_received (even when blocked) and resets it each call, so accumulate into
        // `received` in the closure; poll_negotiate_method discards the closure's return.
        self.poll_negotiate_method(move |conn| {
            let mut blocked = s2n_blocked_status::NOT_BLOCKED;
            let mut data_received: isize = 0;
            let result = unsafe {
                s2n_recv_early_data(
                    conn.as_ptr(),
                    buf_ptr,
                    max_len,
                    &mut data_received,
                    &mut blocked,
                )
                .into_poll()
            };
            *received += data_received as usize;
            result
        })
    }

    /// Encrypts and sends data on a connection where
    /// [negotiate](`Self::poll_negotiate`) has succeeded.
    ///
    /// Returns the number of bytes written, and may indicate a partial write.
    ///
    /// Corresponds to [`s2n_send`].
    #[cfg(not(feature = "unstable-renegotiate"))]
    // don't show the renegotiate config in docs.rs, this method has the same signature and docs regardless of that cfg.
    #[cfg_attr(docsrs, doc(cfg(true)))]
    pub fn poll_send(&mut self, buf: &[u8]) -> Poll<Result<usize, Error>> {
        unsafe { self.immutable_poll_send(buf) }
    }

    /// Copy of poll_send using &self
    ///
    /// # Safety
    ///
    /// Exclusively for use with the split Read/WriteHalf APIs. This is safe as we know
    /// that only the write half is able to call this API.
    unsafe fn immutable_poll_send(&self, buf: &[u8]) -> Poll<Result<usize, Error>> {
        let mut blocked = s2n_blocked_status::NOT_BLOCKED;
        let buf_len: isize = buf.len().try_into().map_err(|_| Error::INVALID_INPUT)?;
        let buf_ptr = buf.as_ptr() as *const ::libc::c_void;
        s2n_send(self.connection.as_ptr(), buf_ptr, buf_len, &mut blocked).into_poll()
    }

    #[cfg(not(feature = "unstable-renegotiate"))]
    pub(crate) fn poll_recv_raw(
        &mut self,
        buf_ptr: *mut ::libc::c_void,
        buf_len: isize,
    ) -> Poll<Result<usize, Error>> {
        let mut blocked = s2n_blocked_status::NOT_BLOCKED;
        unsafe { s2n_recv(self.connection.as_ptr(), buf_ptr, buf_len, &mut blocked).into_poll() }
    }

    /// Reads and decrypts data from a connection where
    /// [negotiate](`Self::poll_negotiate`) has succeeded.
    ///
    /// Returns the number of bytes read, and may indicate a partial read.
    /// 0 bytes returned indicates EOF due to connection closure.
    ///
    /// Corresponds to [`s2n_recv`].
    pub fn poll_recv(&mut self, buf: &mut [u8]) -> Poll<Result<usize, Error>> {
        let buf_len: isize = buf.len().try_into().map_err(|_| Error::INVALID_INPUT)?;
        let buf_ptr = buf.as_mut_ptr() as *mut ::libc::c_void;
        self.poll_recv_raw(buf_ptr, buf_len)
    }

    /// Copy of poll_recv using &self
    ///
    /// # Safety
    ///
    /// Exclusively for use with the split Read/WriteHalf APIs. This is safe as we know
    /// that only the read half is able to call this API.
    unsafe fn immutable_poll_recv(&self, buf: &mut [u8]) -> Poll<Result<usize, Error>> {
        let buf_len: isize = buf.len().try_into().map_err(|_| Error::INVALID_INPUT)?;
        let buf_ptr = buf.as_mut_ptr() as *mut ::libc::c_void;
        let mut blocked = s2n_blocked_status::NOT_BLOCKED;
        s2n_recv(self.connection.as_ptr(), buf_ptr, buf_len, &mut blocked).into_poll()
    }

    /// Reads and decrypts data from a connection where
    /// [negotiate](`Self::poll_negotiate`) has succeeded
    /// to a uninitialized buffer.
    ///
    /// Returns the number of bytes read, and may indicate a partial read.
    /// 0 bytes returned indicates EOF due to connection closure.
    ///
    /// Safety: this function is always safe to call, and additionally:
    /// 1. It will never uninitialize any bytes in `buf`.
    /// 2. If it returns `Ok(n)`, then the first `n` bytes of `buf`
    ///    will have been initialized by this function.
    ///
    /// Corresponds to [`s2n_recv`].
    pub fn poll_recv_uninitialized(
        &mut self,
        buf: &mut [MaybeUninit<u8>],
    ) -> Poll<Result<usize, Error>> {
        let buf_len: isize = buf.len().try_into().map_err(|_| Error::INVALID_INPUT)?;
        let buf_ptr = buf.as_mut_ptr() as *mut ::libc::c_void;

        // Safety:
        // 1. s2n_recv never writes uninitialized garbage to `buf`.
        // 2. if s2n_recv returns `+n`, it guarantees that the first
        // `n` bytes of `buf` have been initialized, which allows this
        // function to return `Ok(n)`
        self.poll_recv_raw(buf_ptr, buf_len)
    }

    unsafe fn immutable_poll_recv_uninitialized(
        &self,
        buf: &mut [MaybeUninit<u8>],
    ) -> Poll<Result<usize, Error>> {
        let buf_len: isize = buf.len().try_into().map_err(|_| Error::INVALID_INPUT)?;
        let buf_ptr = buf.as_mut_ptr() as *mut ::libc::c_void;

        // Safety:
        // 1. s2n_recv never writes uninitialized garbage to `buf`.
        // 2. if s2n_recv returns `+n`, it guarantees that the first
        // `n` bytes of `buf` have been initialized, which allows this
        // function to return `Ok(n)`
        let mut blocked = s2n_blocked_status::NOT_BLOCKED;
        s2n_recv(self.connection.as_ptr(), buf_ptr, buf_len, &mut blocked).into_poll()
    }

    /// Attempts to flush any data previously buffered by a call to [send](`Self::poll_send`).
    ///
    /// poll_flush can only flush data that s2n-tls has already encrypted and
    /// buffered for sending. poll_send may need to be called again to fully send
    /// all data. See the [Usage Guide](https://github.com/aws/s2n-tls/blob/main/docs/usage-guide/topics/ch07-io.md)
    /// for more details.
    ///
    /// Corresponds to [`s2n_flush`].
    pub fn poll_flush(&mut self) -> Poll<Result<&mut Self, Error>> {
        let mut blocked = s2n_blocked_status::NOT_BLOCKED;
        unsafe {
            s2n_flush(self.connection.as_ptr(), &mut blocked)
                .into_poll()
                .map_ok(|_| self)
        }
    }

    /// Gets the number of bytes that are currently available in the buffer to be read.
    ///
    /// Corresponds to [`s2n_peek`].
    pub fn peek_len(&self) -> usize {
        unsafe { s2n_peek(self.connection.as_ptr()) as usize }
    }

    /// Gets the number of additional ciphertext bytes available to be read.
    ///
    /// <div class="warning">
    ///
    /// This API is _not_ intuitive, and probably doesn't do what you think
    /// it does. You should rigorously test your assumptions about its behavior.
    ///
    /// </div>
    ///
    /// Corresponds to [`s2n_peek_buffered`].
    pub fn peek_buffered_len(&self) -> usize {
        unsafe { s2n_peek_buffered(self.connection.as_ptr()) as usize }
    }

    /// Attempts a graceful shutdown of the TLS connection.
    ///
    /// The shutdown is not complete until the necessary shutdown messages
    /// have been successfully sent and received. If the peer does not respond
    /// correctly, the graceful shutdown may fail.
    ///
    /// Corresponds to [`s2n_shutdown`].
    pub fn poll_shutdown(&mut self) -> Poll<Result<&mut Self, Error>> {
        if !self.remaining_blinding_delay()?.is_zero() {
            return Poll::Pending;
        }
        let mut blocked = s2n_blocked_status::NOT_BLOCKED;
        unsafe {
            s2n_shutdown(self.connection.as_ptr(), &mut blocked)
                .into_poll()
                .map_ok(|_| self)
        }
    }

    /// Attempts a graceful shutdown of the write side of a TLS connection.
    ///
    /// Unlike Self::poll_shutdown, no response from the peer is necessary.
    /// If using TLS1.3, the connection can continue to be used for reading afterwards.
    ///
    /// Corresponds to [`s2n_shutdown_send`].
    pub fn poll_shutdown_send(&mut self) -> Poll<Result<&mut Self, Error>> {
        if !self.remaining_blinding_delay()?.is_zero() {
            return Poll::Pending;
        }
        let mut blocked = s2n_blocked_status::NOT_BLOCKED;
        unsafe {
            s2n_shutdown_send(self.connection.as_ptr(), &mut blocked)
                .into_poll()
                .map_ok(|_| self)
        }
    }

    /// Copy of poll_shutdown_send using &self that does not return a &mut Self
    ///
    /// # Safety
    ///
    /// Exclusively for use with the split Read/WriteHalf APIs. This is safe as we know
    /// that only the write half is able to call this API.
    unsafe fn immutable_poll_shutdown_send(&self) -> Poll<Result<(), Error>> {
        if !self.remaining_blinding_delay()?.is_zero() {
            return Poll::Pending;
        }
        let mut blocked = s2n_blocked_status::NOT_BLOCKED;

        s2n_shutdown_send(self.connection.as_ptr(), &mut blocked)
            .into_poll()
            .map_ok(|_| ())
    }

    /// Returns the TLS alert code, if any
    ///
    /// Corresponds to [`s2n_connection_get_alert`].
    pub fn alert(&self) -> Option<u8> {
        let alert =
            unsafe { s2n_connection_get_alert(self.connection.as_ptr()).into_result() }.ok()?;
        Some(alert as u8)
    }

    /// Sets the server name value for the connection
    ///
    /// Corresponds to [`s2n_set_server_name`].
    pub fn set_server_name(&mut self, server_name: &str) -> Result<&mut Self, Error> {
        let server_name = std::ffi::CString::new(server_name).map_err(|_| Error::INVALID_INPUT)?;
        unsafe {
            s2n_set_server_name(self.connection.as_ptr(), server_name.as_ptr()).into_result()
        }?;
        Ok(self)
    }

    /// Get the server name associated with the connection client hello.
    ///
    /// Corresponds to [`s2n_get_server_name`].
    pub fn server_name(&self) -> Option<&str> {
        unsafe {
            let server_name = s2n_get_server_name(self.connection.as_ptr());
            match server_name.into_result() {
                Ok(server_name) => CStr::from_ptr(server_name).to_str().ok(),
                Err(_) => None,
            }
        }
    }

    /// Adds a session ticket from a previous TLS connection to create a resumed session
    ///
    /// Corresponds to [`s2n_connection_set_session`].
    pub fn set_session_ticket(&mut self, session: &[u8]) -> Result<&mut Self, Error> {
        unsafe {
            s2n_connection_set_session(self.connection.as_ptr(), session.as_ptr(), session.len())
                .into_result()
        }?;
        Ok(self)
    }

    /// Retrieves the size of the session ticket.
    ///
    /// Corresponds to [`s2n_connection_get_session_length`].
    pub fn session_ticket_length(&self) -> Result<usize, Error> {
        let len =
            unsafe { s2n_connection_get_session_length(self.connection.as_ptr()).into_result()? };
        Ok(len.try_into().unwrap())
    }

    /// Serializes the session state from the connection into `output` and returns
    /// the length of the session ticket.
    ///
    /// If the buffer does not have the size for the session_ticket,
    /// `Error::INVALID_INPUT` is returned.
    ///
    /// Note: This function is not recommended for > TLS1.2 because in TLS1.3
    /// servers can send multiple session tickets and this will return only
    /// the most recently received ticket.
    ///
    /// Corresponds to [`s2n_connection_get_session`].
    pub fn session_ticket(&self, output: &mut [u8]) -> Result<usize, Error> {
        if output.len() < self.session_ticket_length()? {
            return Err(Error::INVALID_INPUT);
        }
        let written = unsafe {
            s2n_connection_get_session(self.connection.as_ptr(), output.as_mut_ptr(), output.len())
                .into_result()?
        };
        Ok(written.try_into().unwrap())
    }

    /// Sets a Waker on the connection context or clears it if `None` is passed.
    pub fn set_waker(&mut self, waker: Option<&Waker>) -> Result<&mut Self, Error> {
        let ctx = self.context_mut();

        if let Some(waker) = waker {
            if let Some(prev_waker) = ctx.waker.as_mut() {
                // only replace the Waker if they don't reference the same task
                if !prev_waker.will_wake(waker) {
                    prev_waker.clone_from(waker);
                }
            } else {
                ctx.waker = Some(waker.clone());
            }
        } else {
            ctx.waker = None;
        }
        Ok(self)
    }

    /// Returns the Waker set on the connection context.
    pub fn waker(&self) -> Option<&Waker> {
        let ctx = self.context();
        ctx.waker.as_ref()
    }

    /// Takes the [`Option::take`] the connection_future stored on the
    /// connection context.
    ///
    /// If the Future returns `Poll::Pending` and has not completed, then it
    /// should be re-set using [`Self::set_connection_future()`]
    fn take_async_callback(&mut self) -> Option<AsyncCallback> {
        let ctx = self.context_mut();
        ctx.async_callback.take()
    }

    /// Sets a `connection_future` on the connection context.
    pub(crate) fn set_async_callback(&mut self, callback: AsyncCallback) {
        let ctx = self.context_mut();
        debug_assert!(ctx.async_callback.is_none());
        ctx.async_callback = Some(callback);
    }

    /// Retrieve a mutable reference to the [`Context`] stored on the connection.
    fn context_mut(&mut self) -> &mut Context {
        unsafe {
            let ctx = s2n_connection_get_ctx(self.connection.as_ptr())
                .into_result()
                .unwrap();
            &mut *(ctx.as_ptr() as *mut Context)
        }
    }

    /// Retrieve a reference to the [`Context`] stored on the connection.
    fn context(&self) -> &Context {
        unsafe {
            let ctx = s2n_connection_get_ctx(self.connection.as_ptr())
                .into_result()
                .unwrap();
            &*(ctx.as_ptr() as *mut Context)
        }
    }

    /// Drop the context
    ///
    /// SAFETY:
    /// A connection without a context is invalid. After calling this method
    /// from anywhere other than Drop, you must reinitialize the context.
    unsafe fn drop_context(&mut self) -> Result<(), Error> {
        let ctx = s2n_connection_get_ctx(self.connection.as_ptr()).into_result();
        if let Ok(ctx) = ctx {
            drop(Box::from_raw(ctx.as_ptr() as *mut Context));
        }
        // Setting a NULL context is important: if we don't also remove the context
        // from the connection, then the invalid memory is still accessible and
        // may even be double-freed.
        s2n_connection_set_ctx(self.connection.as_ptr(), core::ptr::null_mut()).into_result()?;
        Ok(())
    }

    /// Mark that the server_name extension was used to configure the connection.
    ///
    /// Corresponds to [`s2n_connection_server_name_extension_used`].
    pub fn server_name_extension_used(&mut self) {
        // TODO: requiring the application to call this method is a pretty sharp edge.
        // Figure out if its possible to automatically call this from the Rust bindings.
        unsafe {
            s2n_connection_server_name_extension_used(self.connection.as_ptr())
                .into_result()
                .unwrap();
        }
    }

    /// Check if client auth was used for a connection.
    ///
    /// This is especially useful when the server has [`ClientAuthType::Optional`] configured.
    ///
    /// Corresponds to [`s2n_connection_client_cert_used`].
    pub fn client_cert_used(&self) -> bool {
        unsafe { s2n_connection_client_cert_used(self.connection.as_ptr()) == 1 }
    }

    /// Retrieves the raw bytes of the client cert chain received from the peer, if present.
    ///
    /// Corresponds to [`s2n_connection_get_client_cert_chain`].
    pub fn client_cert_chain_bytes(&self) -> Result<Option<&[u8]>, Error> {
        if !self.client_cert_used() {
            return Ok(None);
        }

        let mut chain = std::ptr::null_mut();
        let mut len = 0;
        unsafe {
            s2n_connection_get_client_cert_chain(self.connection.as_ptr(), &mut chain, &mut len)
                .into_result()?;
        }

        if chain.is_null() || len == 0 {
            return Ok(None);
        }

        unsafe { Ok(Some(std::slice::from_raw_parts(chain, len as usize))) }
    }

    // The memory backing the ClientHello is owned by the Connection, so we
    // tie the ClientHello to the lifetime of the Connection. This is validated
    // with a doc test that ensures the ClientHello is invalid once the
    // connection has gone out of scope.
    //
    /// Returns a reference to the ClientHello associated with the connection.
    /// ```compile_fail
    /// use s2n_tls::client_hello::ClientHello;
    /// use s2n_tls::connection::Connection;
    /// use s2n_tls::enums::Mode;
    ///
    /// let mut conn = Connection::new(Mode::Server);
    /// let mut client_hello: &ClientHello = conn.client_hello().unwrap();
    /// drop(conn);
    /// client_hello.raw_message();
    /// ```
    ///
    /// The compilation could be failing for a variety of reasons, so make sure
    /// that the test case is actually good.
    /// ```no_run
    /// use s2n_tls::client_hello::ClientHello;
    /// use s2n_tls::connection::Connection;
    /// use s2n_tls::enums::Mode;
    ///
    /// let mut conn = Connection::new(Mode::Server);
    /// let mut client_hello: &ClientHello = conn.client_hello().unwrap();
    /// client_hello.raw_message();
    /// drop(conn);
    /// ```
    ///
    /// Corresponds to [`s2n_connection_get_client_hello`].
    pub fn client_hello(&self) -> Result<&crate::client_hello::ClientHello, Error> {
        let mut handle =
            unsafe { s2n_connection_get_client_hello(self.connection.as_ptr()).into_result()? };
        Ok(crate::client_hello::ClientHello::from_ptr(unsafe {
            handle.as_mut()
        }))
    }

    /// Corresponds to [`s2n_client_hello_cb_done`].
    pub(crate) fn mark_client_hello_cb_done(&mut self) -> Result<(), Error> {
        unsafe {
            s2n_client_hello_cb_done(self.connection.as_ptr()).into_result()?;
        }
        Ok(())
    }

    /// Access the protocol version selected for the connection.
    ///
    /// Corresponds to [`s2n_connection_get_actual_protocol_version`].
    pub fn actual_protocol_version(&self) -> Result<Version, Error> {
        let version = unsafe {
            s2n_connection_get_actual_protocol_version(self.connection.as_ptr()).into_result()?
        };
        version.try_into()
    }

    /// Detects if the client hello is using the SSLv2 format.
    ///
    /// s2n-tls will not negotiate SSLv2, but will accept SSLv2 ClientHellos
    /// advertising a higher protocol version like SSLv3 or TLS1.0.
    /// [Connection::actual_protocol_version()] can be used to retrieve the
    /// protocol version that is actually used on the connection.
    ///
    /// Corresponds to [`s2n_connection_get_client_hello_version`], but only checks
    /// for SSLv2.
    pub fn client_hello_is_sslv2(&self) -> Result<bool, Error> {
        let version = unsafe {
            s2n_connection_get_client_hello_version(self.connection.as_ptr()).into_result()?
        };
        let version: Version = version.try_into()?;
        Ok(version == Version::SSLV2)
    }

    /// Corresponds to [`s2n_connection_get_handshake_type_name`].
    pub fn handshake_type(&self) -> Result<&str, Error> {
        let handshake = unsafe {
            s2n_connection_get_handshake_type_name(self.connection.as_ptr()).into_result()?
        };
        unsafe {
            // SAFETY: Constructed strings have a null byte appended to them.
            // SAFETY: The data has a 'static lifetime, because it resides in a
            //         static char array, and is never modified after its initial
            //         creation.
            const_str!(handshake)
        }
    }

    /// Corresponds to [`s2n_connection_get_cipher`].
    pub fn cipher_suite(&self) -> Result<&str, Error> {
        let cipher = unsafe { s2n_connection_get_cipher(self.connection.as_ptr()).into_result()? };
        unsafe {
            // SAFETY: The data is null terminated because it is declared as a C
            //         string literal.
            // SAFETY: cipher has a static lifetime because it lives on s2n_cipher_suite,
            //         a static struct.
            const_str!(cipher)
        }
    }

    /// Corresponds to [`s2n_connection_get_kem_name`].
    #[deprecated = "PQ TLS 1.2 KEM Names are no longer supported. Use kem_group_name() to retrieve PQ TLS 1.3 Group name."]
    pub fn kem_name(&self) -> Option<&str> {
        let name_bytes = {
            let name = unsafe { s2n_connection_get_kem_name(self.connection.as_ptr()) };
            if name.is_null() {
                return None;
            }
            name
        };

        let name_str = unsafe {
            // SAFETY: The data is null terminated because it is declared as a C
            //         string literal.
            // SAFETY: kem_name has a static lifetime because it lives on a const
            //         struct s2n_kem with file scope.
            const_str!(name_bytes)
        };

        match name_str {
            Ok("NONE") => None,
            Ok(name) => Some(name),
            Err(_) => {
                // Unreachable: This would indicate a non-utf-8 string literal in
                // the s2n-tls C codebase.
                None
            }
        }
    }

    /// Corresponds to [`s2n_connection_get_kem_group_name`].
    pub fn kem_group_name(&self) -> Option<&str> {
        let name_bytes = {
            let name = unsafe { s2n_connection_get_kem_group_name(self.connection.as_ptr()) };
            if name.is_null() {
                return None;
            }
            name
        };

        let name_str = unsafe {
            // SAFETY: The data is null terminated because it is declared as a C
            //         string literal.
            // SAFETY: kem_name has a static lifetime because it lives on a const
            //         struct s2n_kem with file scope.
            const_str!(name_bytes)
        };

        match name_str {
            Ok("NONE") => None,
            Ok(name) => Some(name),
            Err(_) => {
                // Unreachable: This would indicate a non-utf-8 string literal in
                // the s2n-tls C codebase.
                None
            }
        }
    }

    /// Corresponds to [`s2n_connection_get_curve`].
    #[deprecated = "Use selected_key_exchange_group instead"]
    pub fn selected_curve(&self) -> Result<&str, Error> {
        let curve = unsafe { s2n_connection_get_curve(self.connection.as_ptr()).into_result()? };
        unsafe {
            // SAFETY: The data is null terminated because it is declared as a C
            //         string literal.
            // SAFETY: curve has a static lifetime because it lives on s2n_ecc_named_curve,
            //         which is a static const struct.
            const_str!(curve)
        }
    }

    /// Corresponds to [`s2n_connection_get_key_exchange_group`].
    pub fn selected_key_exchange_group(&self) -> Option<&str> {
        let mut group_name = core::ptr::null();
        unsafe {
            s2n_connection_get_key_exchange_group(self.connection.as_ptr(), &mut group_name)
                .into_result()
                .ok()
        }?;

        unsafe {
            // SAFETY: The data is null terminated because it is declared as a C
            //         string literal.
            // SAFETY: group_name has a static lifetime because it lives on either
            //         s2n_ecc_named_curve or s2n_kem, both of which are static
            //         const structs.
            const_str!(group_name).ok()
        }
    }

    /// Corresponds to [`s2n_connection_get_selected_signature_algorithm`].
    pub fn selected_signature_algorithm(&self) -> Result<SignatureAlgorithm, Error> {
        let mut sig_alg = s2n_tls_signature_algorithm::ANONYMOUS;
        unsafe {
            s2n_connection_get_selected_signature_algorithm(self.connection.as_ptr(), &mut sig_alg)
                .into_result()?;
        }
        sig_alg.try_into()
    }

    /// Return the negotiated signature scheme, e.g. "rsa_pss_rsae_sha256".
    ///
    /// Note that this does not strictly follow IANA naming conventions for ECDSA
    /// signatures and legacy SHA224/SHA1 signatures.
    ///
    /// This will be `None` in the case of session resumption or RSA key exchange.
    ///
    /// Corresponds to [`s2n_connection_get_signature_scheme`].
    pub fn signature_scheme(&self) -> Option<&'static str> {
        let mut sig_alg: *const std::ffi::c_char = std::ptr::null();
        unsafe {
            s2n_connection_get_signature_scheme(self.connection.as_ptr(), &mut sig_alg)
                .into_result()
                .ok()?;
        }
        let result = unsafe {
            // Safety: signature schemes are C string literals in the s2n-tls codebase,
            // so they are null-terminated and static.
            cstr_to_str(sig_alg)
        };
        if result == "none" {
            None
        } else {
            Some(result)
        }
    }

    /// Returns a string describing the public key algorithm and parameters of
    /// the leaf certificate for the given connection `mode`.
    ///
    /// Use [`Mode::Server`] to query the server certificate and [`Mode::Client`]
    /// to query the client certificate. The returned string has one of the
    /// following forms:
    /// - RSA: `"rsa2048"`, `"rsa3072"`, `"rsa4096"`, or `"rsa<keysize>"`
    /// - ECDSA: `"ecdsa_secp256r1"`, `"ecdsa_secp384r1"`, `"ecdsa_secp521r1"`
    /// - ML-DSA: `"mldsa44"`, `"mldsa65"`, `"mldsa87"`
    ///
    /// Querying the peer's certificate ([`Mode::Client`] on a server, or
    /// [`Mode::Server`] on a client) requires that the peer's certificate chain
    /// has been validated during the handshake.
    ///
    /// Corresponds to [`s2n_conn_get_signature_public_key_type`].
    pub fn signature_public_key_type(&self, mode: Mode) -> Result<String, Error> {
        // The API writes a null-terminated string into a caller-provided
        // buffer. 32 bytes comfortably fits every defined output (the longest
        // is "ecdsa_secp256r1" at 16 bytes including the null terminator); a
        // larger output would surface as S2N_ERR_INSUFFICIENT_MEM_SIZE.
        let mut buffer = [0u8; 32];
        let mut output_size = buffer.len() as u32;
        unsafe {
            s2n_conn_get_signature_public_key_type(
                self.connection.as_ptr(),
                mode.into(),
                buffer.as_mut_ptr() as *mut std::ffi::c_char,
                &mut output_size,
            )
            .into_result()?;
        }

        // `output_size` includes the null terminator; drop it before decoding.
        let len = (output_size as usize).saturating_sub(1);
        String::from_utf8(buffer[..len].to_vec()).map_err(|_| Error::INVALID_INPUT)
    }

    /// Corresponds to [`s2n_connection_get_selected_digest_algorithm`].
    pub fn selected_hash_algorithm(&self) -> Result<HashAlgorithm, Error> {
        let mut hash_alg = s2n_tls_hash_algorithm::NONE;
        unsafe {
            s2n_connection_get_selected_digest_algorithm(self.connection.as_ptr(), &mut hash_alg)
                .into_result()?;
        }
        hash_alg.try_into()
    }

    /// Corresponds to [`s2n_connection_get_certificate_match`].
    pub fn certificate_match(&self) -> Result<CertSNIMatch, Error> {
        let mut cert_match = s2n_cert_sni_match::SNI_NO_MATCH;
        unsafe {
            s2n_connection_get_certificate_match(self.connection.as_ptr(), &mut cert_match)
                .into_result()?;
        }
        cert_match.try_into()
    }

    /// Corresponds to [`s2n_connection_get_selected_client_cert_signature_algorithm`].
    pub fn selected_client_signature_algorithm(&self) -> Result<Option<SignatureAlgorithm>, Error> {
        let mut sig_alg = s2n_tls_signature_algorithm::ANONYMOUS;
        unsafe {
            s2n_connection_get_selected_client_cert_signature_algorithm(
                self.connection.as_ptr(),
                &mut sig_alg,
            )
            .into_result()?;
        }
        Ok(match sig_alg {
            s2n_tls_signature_algorithm::ANONYMOUS => None,
            sig_alg => Some(sig_alg.try_into()?),
        })
    }

    /// Corresponds to [`s2n_connection_get_selected_client_cert_digest_algorithm`].
    pub fn selected_client_hash_algorithm(&self) -> Result<Option<HashAlgorithm>, Error> {
        let mut hash_alg = s2n_tls_hash_algorithm::NONE;
        unsafe {
            s2n_connection_get_selected_client_cert_digest_algorithm(
                self.connection.as_ptr(),
                &mut hash_alg,
            )
            .into_result()?;
        }
        Ok(match hash_alg {
            s2n_tls_hash_algorithm::NONE => None,
            hash_alg => Some(hash_alg.try_into()?),
        })
    }

    /// Corresponds to [`s2n_get_application_protocol`].
    pub fn application_protocol(&self) -> Option<&[u8]> {
        let protocol = unsafe { s2n_get_application_protocol(self.connection.as_ptr()) };
        if protocol.is_null() {
            return None;
        }
        Some(unsafe { CStr::from_ptr(protocol).to_bytes() })
    }

    /// Provides access to the TLS-Exporter functionality.
    ///
    /// See https://datatracker.ietf.org/doc/html/rfc5705 and https://www.rfc-editor.org/rfc/rfc8446.
    ///
    /// This is currently only available with TLS 1.3 connections which have finished a handshake.
    ///
    /// Corresponds to [`s2n_connection_tls_exporter`].
    pub fn tls_exporter(
        &self,
        label: &[u8],
        context: &[u8],
        output: &mut [u8],
    ) -> Result<(), Error> {
        unsafe {
            s2n_connection_tls_exporter(
                self.connection.as_ptr(),
                label.as_ptr(),
                label.len().try_into().map_err(|_| Error::INVALID_INPUT)?,
                context.as_ptr(),
                context.len().try_into().map_err(|_| Error::INVALID_INPUT)?,
                output.as_mut_ptr(),
                output.len().try_into().map_err(|_| Error::INVALID_INPUT)?,
            )
            .into_result()
            .map(|_| ())
        }
    }

    /// Returns the validated peer certificate chain.
    ///
    /// Note that this will include the CA from the trust store, even if the CA
    /// was elided in the actual Certificate message.
    // 'static lifetime is because this copies the certificate chain from the connection into a new
    // chain, so the lifetime is independent of the connection.
    ///
    /// Corresponds to [`s2n_connection_get_peer_cert_chain`].
    pub fn peer_cert_chain(&self) -> Result<CertificateChain<'static>, Error> {
        unsafe {
            let chain_handle = CertificateChainHandle::allocate()?;
            s2n_connection_get_peer_cert_chain(
                self.connection.as_ptr(),
                chain_handle.cert.as_ptr(),
            )
            .into_result()
            .map(|_| ())?;
            Ok(CertificateChain::from_allocated(chain_handle))
        }
    }

    /// Get the certificate used during the TLS handshake
    ///
    /// - If `self` is a server connection, the certificate selected will depend on the
    ///   ServerName sent by the client and supported ciphers.
    /// - If `self` is a client connection, the certificate sent in response to a CertificateRequest
    ///   message is returned. Currently s2n-tls supports loading only one certificate in client mode. Note that
    ///   not all TLS endpoints will request a certificate.
    ///
    /// Corresponds to [`s2n_connection_get_selected_cert`].
    pub fn selected_cert(&self) -> Option<CertificateChain<'_>> {
        unsafe {
            // The API only returns null, no error is actually set.
            // Clippy doesn't realize from_ptr_reference is unsafe.
            #[allow(clippy::manual_map)]
            if let Some(ptr) =
                NonNull::new(s2n_connection_get_selected_cert(self.connection.as_ptr()))
            {
                Some(CertificateChain::from_ptr_reference(ptr))
            } else {
                None
            }
        }
    }

    /// Corresponds to [`s2n_connection_get_master_secret`].
    pub fn master_secret(&self) -> Result<Vec<u8>, Error> {
        // TLS1.2 master secrets are always 48 bytes
        let mut secret = vec![0; 48];
        unsafe {
            s2n_connection_get_master_secret(
                self.connection.as_ptr(),
                secret.as_mut_ptr(),
                secret.len(),
            )
            .into_result()?;
        }
        Ok(secret)
    }

    /// Retrieves the size of the serialized connection
    ///
    /// Corresponds to [`s2n_connection_serialization_length`].
    pub fn serialization_length(&self) -> Result<usize, Error> {
        unsafe {
            let mut length = 0;
            s2n_connection_serialization_length(self.connection.as_ptr(), &mut length)
                .into_result()?;
            Ok(length.try_into().unwrap())
        }
    }

    /// Serializes the TLS connection into the provided buffer
    ///
    /// Corresponds to [`s2n_connection_serialize`].
    pub fn serialize(&self, output: &mut [u8]) -> Result<(), Error> {
        unsafe {
            s2n_connection_serialize(
                self.connection.as_ptr(),
                output.as_mut_ptr(),
                output.len().try_into().map_err(|_| Error::INVALID_INPUT)?,
            )
            .into_result()?;
            Ok(())
        }
    }

    /// Deserializes the input buffer into a new TLS connection that can send/recv
    /// data from the original peer.
    ///
    /// Corresponds to [`s2n_connection_deserialize`].
    pub fn deserialize(&mut self, input: &[u8]) -> Result<(), Error> {
        let size = input.len();
        /* This is not ideal, we know that s2n_connection_deserialize will not mutate the
         * input value, however, the mut is needed to use the stuffer functions. */
        let input = input.as_ptr() as *mut u8;
        unsafe {
            s2n_connection_deserialize(
                self.as_ptr(),
                input,
                size.try_into().map_err(|_| Error::INVALID_INPUT)?,
            )
            .into_result()?;
            Ok(())
        }
    }

    /// Determines whether the connection was resumed from an earlier handshake.
    ///
    /// Corresponds to [`s2n_connection_is_session_resumed`].
    pub fn resumed(&self) -> bool {
        unsafe { s2n_connection_is_session_resumed(self.connection.as_ptr()) == 1 }
    }

    /// Append an external psk to a connection.
    ///
    /// This may be called repeatedly to support multiple PSKs.
    ///
    /// All PSKs must be appended before a PSK is chosen for the connection.
    /// Once the handshake has chosen a PSK, this method will error.
    ///
    /// Corresponds to [`s2n_connection_append_psk`].
    pub fn append_psk(&mut self, psk: &Psk) -> Result<(), Error> {
        unsafe {
            // SAFETY: retrieving a *mut s2n_psk from &Psk: s2n-tls does not treat
            // the pointer as mutable, and only holds the reference to copy the
            // PSK onto the connection.
            s2n_connection_append_psk(self.as_ptr(), psk.ptr.as_ptr()).into_result()?
        };
        Ok(())
    }

    /// Corresponds to [`s2n_connection_get_negotiated_psk_identity_length`].
    pub fn negotiated_psk_identity_length(&self) -> Result<usize, Error> {
        let mut length = 0;
        unsafe {
            s2n_connection_get_negotiated_psk_identity_length(self.connection.as_ptr(), &mut length)
                .into_result()?
        };
        Ok(length as usize)
    }

    /// Retrieve the negotiated psk identity. Use [Connection::negotiated_psk_identity_length]
    /// to retrieve the length of the psk identity.
    ///
    /// Corresponds to [`s2n_connection_get_negotiated_psk_identity`].
    pub fn negotiated_psk_identity(&self, destination: &mut [u8]) -> Result<(), Error> {
        unsafe {
            s2n_connection_get_negotiated_psk_identity(
                self.connection.as_ptr(),
                destination.as_mut_ptr(),
                destination.len().min(u16::MAX as usize) as u16,
            )
            .into_result()?;
        }
        Ok(())
    }

    /// Associates arbitrary application contexts with the Connection to be later retrieved via
    /// the [`Self::application_context()`] and [`Self::application_context_mut()`] APIs.
    ///
    /// While multiple application contexts of different types may be set, previous values of the same type will be overridden.
    ///
    /// Corresponds to [`s2n_connection_set_ctx`].
    pub fn set_application_context<T: Send + Sync + 'static>(&mut self, app_context: T) {
        let context_type_id = TypeId::of::<T>();
        self.context_mut()
            .app_context
            .insert(context_type_id, Box::new(app_context));
    }

    /// Removes an application context set on the Connection.
    ///
    /// Returns Some containing the removed context if it exists, or None if no context
    /// of the specified type was previously set.
    pub fn remove_application_context<T: Send + Sync + 'static>(
        &mut self,
    ) -> Option<Box<dyn Any + Send + Sync>> {
        let context_type_id = TypeId::of::<T>();
        self.context_mut().app_context.remove(&context_type_id)
    }

    /// Retrieves a reference to the application context associated with the Connection.
    ///
    /// Returns None if the provided type T does not match the type of any application context set on the Connection.
    ///
    /// To set a context on the connection, use [`Self::set_application_context()`]. To retrieve a
    /// mutable reference to the context, use [`Self::application_context_mut()`].
    ///
    /// Corresponds to [`s2n_connection_get_ctx`].
    pub fn application_context<T: Send + Sync + 'static>(&self) -> Option<&T> {
        let context_type_id = TypeId::of::<T>();
        // The Any trait keeps track of the application context's type. downcast_ref() returns
        // Some only if the correct type is provided:
        // https://doc.rust-lang.org/std/any/trait.Any.html#method.downcast_ref
        self.context()
            .app_context
            .get(&context_type_id)
            .and_then(|app_context| app_context.downcast_ref::<T>())
    }

    /// Retrieves a mutable reference to the application context associated with the Connection.
    ///
    /// Returns None if the provided type T does not match the type of any application context set on the Connection.
    ///
    /// To set a context on the connection, use [`Self::set_application_context()`]. To retrieve an
    /// immutable reference to the context, use [`Self::application_context()`].
    ///
    /// Corresponds to [`s2n_connection_get_ctx`].
    pub fn application_context_mut<T: Send + Sync + 'static>(&mut self) -> Option<&mut T> {
        let context_type_id = TypeId::of::<T>();
        self.context_mut()
            .app_context
            .get_mut(&context_type_id)
            .and_then(|app_context| app_context.downcast_mut::<T>())
    }

    #[cfg(feature = "unstable-cert_authorities")]
    pub(crate) fn cert_request_state(&mut self) -> &mut CertRequestState {
        &mut self.context_mut().cert_request_state
    }

    #[cfg(feature = "unstable-renegotiate")]
    pub(crate) fn renegotiate_state_mut(&mut self) -> &mut RenegotiateState {
        &mut self.context_mut().renegotiate_state
    }

    #[cfg(feature = "unstable-renegotiate")]
    pub(crate) fn renegotiate_state(&self) -> &RenegotiateState {
        &self.context().renegotiate_state
    }
}

struct Context {
    waker: Option<Waker>,
    async_callback: Option<AsyncCallback>,
    verify_host_callback: Option<Box<dyn VerifyHostNameCallback>>,
    connection_initialized: bool,
    app_context: HashMap<TypeId, Box<dyn Any + Send + Sync>>,
    #[cfg(feature = "unstable-renegotiate")]
    pub(crate) renegotiate_state: RenegotiateState,
    #[cfg(feature = "unstable-cert_authorities")]
    pub(crate) cert_request_state: CertRequestState,
}

impl Context {
    fn new() -> Self {
        Context {
            waker: None,
            async_callback: None,
            verify_host_callback: None,
            connection_initialized: false,
            app_context: HashMap::new(),
            #[cfg(feature = "unstable-renegotiate")]
            renegotiate_state: RenegotiateState::default(),
            #[cfg(feature = "unstable-cert_authorities")]
            cert_request_state: CertRequestState::default(),
        }
    }
}

#[cfg(feature = "quic")]
impl Connection {
    /// Corresponds to [`s2n_connection_enable_quic`].
    pub fn enable_quic(&mut self) -> Result<&mut Self, Error> {
        unsafe { s2n_connection_enable_quic(self.connection.as_ptr()).into_result() }?;
        Ok(self)
    }

    /// Corresponds to [`s2n_connection_set_quic_transport_parameters`].
    pub fn set_quic_transport_parameters(&mut self, buffer: &[u8]) -> Result<&mut Self, Error> {
        unsafe {
            s2n_connection_set_quic_transport_parameters(
                self.connection.as_ptr(),
                buffer.as_ptr(),
                buffer.len().try_into().map_err(|_| Error::INVALID_INPUT)?,
            )
            .into_result()
        }?;
        Ok(self)
    }

    /// Corresponds to [`s2n_connection_get_quic_transport_parameters`].
    pub fn quic_transport_parameters(&mut self) -> Result<&[u8], Error> {
        let mut ptr = core::ptr::null();
        let mut len = 0;
        unsafe {
            s2n_connection_get_quic_transport_parameters(
                self.connection.as_ptr(),
                &mut ptr,
                &mut len,
            )
            .into_result()
        }?;

        // A zero length means no parameters were received, so there is nothing to return.
        // A null pointer with a non-zero length is invalid, and must not reach `from_raw_parts`.
        if len == 0 {
            return Ok(&[]);
        }

        if ptr.is_null() {
            return Err(Error::UNEXPECTED_NULL);
        }

        let buffer = unsafe { core::slice::from_raw_parts(ptr, len as _) };
        Ok(buffer)
    }

    /// # Safety
    ///
    /// The `context` pointer must live at least as long as the connection
    ///
    /// Corresponds to [`s2n_connection_set_secret_callback`].
    pub unsafe fn set_secret_callback(
        &mut self,
        callback: s2n_secret_cb,
        context: *mut c_void,
    ) -> Result<&mut Self, Error> {
        s2n_connection_set_secret_callback(self.connection.as_ptr(), callback, context)
            .into_result()?;
        Ok(self)
    }

    /// Corresponds to [`s2n_recv_quic_post_handshake_message`].
    pub fn quic_process_post_handshake_message(&mut self) -> Result<&mut Self, Error> {
        let mut blocked = s2n_blocked_status::NOT_BLOCKED;
        unsafe {
            s2n_recv_quic_post_handshake_message(self.connection.as_ptr(), &mut blocked)
                .into_result()
        }?;
        Ok(self)
    }

    /// Allows the quic library to check if session tickets are expected
    ///
    /// Corresponds to [`s2n_connection_are_session_tickets_enabled`].
    pub fn are_session_tickets_enabled(&self) -> bool {
        unsafe { s2n_connection_are_session_tickets_enabled(self.connection.as_ptr()) }
    }
}

impl AsRef<Connection> for Connection {
    fn as_ref(&self) -> &Connection {
        self
    }
}

impl AsMut<Connection> for Connection {
    fn as_mut(&mut self) -> &mut Connection {
        self
    }
}

impl Drop for Connection {
    /// Corresponds to [`s2n_connection_free`].
    fn drop(&mut self) {
        // ignore failures since there's not much we can do about it
        unsafe {
            // clean up context
            let _ = self.drop_context();

            // cleanup config
            let _ = self.drop_config();

            // cleanup connection
            let _ = s2n_connection_free(self.connection.as_ptr()).into_result();
        }
    }
}

#[cfg(test)]
mod tests {
    use futures_test::task::noop_waker;

    use super::*;
    use crate::{
        security::Policy,
        testing::{
            build_config, config_builder, CertKeyPair, InsecureAcceptAllCertificatesHandler,
            LIFOSessionResumption, SniTestCerts, TestPair,
        },
    };
    use std::{
        collections::VecDeque,
        net::{IpAddr, Ipv4Addr, SocketAddr},
        time::SystemTime,
    };

    // ensure the connection context is send
    #[test]
    fn context_send_test() {
        fn assert_send<T: 'static + Send>() {}
        assert_send::<Context>();
    }

    // ensure the connection context is sync
    #[test]
    fn context_sync_test() {
        fn assert_sync<T: 'static + Sync>() {}
        assert_sync::<Context>();
    }

    /// Test that an application context can be set and retrieved.
    #[test]
    fn test_app_context_set_and_retrieve() {
        let mut connection = Connection::new_server();

        let test_value: u32 = 1142;

        // Before a context is set, None is returned.
        assert!(connection.application_context::<u32>().is_none());

        connection.set_application_context(test_value);

        // After a context is set, the application data is returned.
        assert_eq!(*connection.application_context::<u32>().unwrap(), 1142);
    }

    /// Test that an application context can be modified.
    #[test]
    fn test_app_context_modify() {
        let test_value: u64 = 0;

        let mut connection = Connection::new_server();
        connection.set_application_context(test_value);

        let context_value = connection.application_context_mut::<u64>().unwrap();
        *context_value += 1;

        assert_eq!(*connection.application_context::<u64>().unwrap(), 1);
    }

    /// Test that an application context can be overridden.
    #[test]
    fn test_app_context_override() {
        let mut connection = Connection::new_server();

        let test_value: u16 = 1142;
        connection.set_application_context(test_value);

        assert_eq!(*connection.application_context::<u16>().unwrap(), 1142);

        // Override the context with a new value.
        let test_value: u16 = 10;
        connection.set_application_context(test_value);

        assert_eq!(*connection.application_context::<u16>().unwrap(), 10);

        // Override the context with a new type.
        let test_value: i16 = -20;
        connection.set_application_context(test_value);

        assert_eq!(*connection.application_context::<i16>().unwrap(), -20);
    }

    /// Test that multiple application contexts can be set in a connection
    #[test]
    fn test_multiple_app_contexts() {
        let mut connection = Connection::new_server();

        let first_test_value: u16 = 1142;
        connection.set_application_context(first_test_value);

        assert_eq!(*connection.application_context::<u16>().unwrap(), 1142);

        // Insert the second application context to the connection
        let second_test_value: SocketAddr =
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 8080);
        connection.set_application_context(second_test_value);

        assert_eq!(
            *connection.application_context::<SocketAddr>().unwrap(),
            second_test_value
        );

        // Remove the second application context
        assert_eq!(
            second_test_value,
            *connection
                .remove_application_context::<SocketAddr>()
                .unwrap()
                .downcast::<SocketAddr>()
                .unwrap()
        );

        assert!(connection.application_context::<SocketAddr>().is_none());
    }

    /// Test that a context of another type can't be retrieved.
    #[test]
    fn test_app_context_invalid_type() {
        let mut connection = Connection::new_server();

        let test_value: u32 = 0;
        connection.set_application_context(test_value);

        // A context type that wasn't set shouldn't be returned.
        assert!(connection.application_context::<i16>().is_none());

        // Retrieving the correct type succeeds.
        assert!(connection.application_context::<u32>().is_some());
    }

    /// Test that the `certificate_match` Rust wrapper returns expected enum variant
    /// for different SNI scenarios (None, NoMatch, ExactMatch)
    #[test]
    fn test_certificate_match_variants() -> Result<(), Box<dyn std::error::Error>> {
        let scenarios = vec![
            (None, CertSNIMatch::NoSNI),
            (Some("nonmatching_sni"), CertSNIMatch::NoMatch),
            (Some("127.0.0.1"), CertSNIMatch::ExactMatch),
        ];

        for (sni_opt, expected) in scenarios {
            let config = build_config(&security::DEFAULT_TLS13)?;
            let mut pair = TestPair::from_config(&config);

            if let Some(sni) = sni_opt {
                pair.client.set_server_name(sni)?;
            }

            pair.handshake()?;
            let cert_match = pair.server.certificate_match()?;

            assert_eq!(cert_match, expected,);
        }

        Ok(())
    }

    /// Test that the `certificate_match` Rust wrapper returns WildcardMatch enum
    #[test]
    fn test_certificate_match_returns_wildcard_match() -> Result<(), Box<dyn std::error::Error>> {
        let wildcard_cert = SniTestCerts::WildcardInsectRsa.get();

        let mut builder = crate::config::Builder::new();
        builder.load_pem(wildcard_cert.cert(), wildcard_cert.key())?;
        let server_config = builder.build()?;

        let mut client_builder = crate::config::Builder::new();
        client_builder.trust_pem(wildcard_cert.cert())?;
        let client_config = client_builder.build()?;

        let mut pair = TestPair::from_configs(&client_config, &server_config);

        pair.client.set_server_name("anything.insect.hexapod")?;
        pair.handshake()?;

        let cert_match = pair.server.certificate_match()?;
        assert_eq!(cert_match, CertSNIMatch::WildcardMatch);

        Ok(())
    }

    /// Test that `unstable_as_ptr()` can be used to call an s2n_tls_sys API.
    #[cfg(s2n_tls_external_build)]
    #[test]
    fn test_unstable_as_ptr() -> Result<(), Error> {
        let mut connection = Connection::new_client();

        let test_server_name = "test-server-name";
        connection.set_server_name(test_server_name)?;

        let server_name = unsafe {
            let server_name = s2n_get_server_name(connection.unstable_as_ptr());
            CStr::from_ptr(server_name).to_str().unwrap()
        };

        assert_eq!(server_name, test_server_name);
        Ok(())
    }

    #[test]
    fn signature_scheme_before_handshake() {
        let connection = Connection::new_server();
        assert_eq!(connection.signature_scheme(), None);
    }

    #[test]
    fn signature_scheme_after_handshake() -> Result<(), Box<dyn std::error::Error>> {
        let server_config = {
            // arbitrary policy that negotiates a cipher suite with a signature scheme
            let policy = Policy::from_version("20240503")?;
            let mut builder = config_builder(&policy).unwrap();
            builder.add_session_ticket_key(
                b"a key name",
                b"good enough bytes for test",
                SystemTime::UNIX_EPOCH,
            )?;
            builder.build()?
        };

        let client_config = {
            let session_tickets = LIFOSessionResumption::default();
            let mut builder = config_builder(&security::DEFAULT).unwrap();
            builder.enable_session_tickets(true)?;
            builder.set_session_ticket_callback(session_tickets.clone())?;
            builder.set_connection_initializer(session_tickets.clone())?;
            builder.build()?
        };

        // full handshake: signature is reported
        {
            let mut test_pair = TestPair::from_configs(&client_config, &server_config);
            test_pair.client.set_waker(Some(&noop_waker()))?;
            test_pair.handshake().unwrap();
            // read in session_ticket
            assert!(test_pair.client.poll_recv(&mut [0]).is_pending());

            for conn in [&test_pair.client, &test_pair.server] {
                assert_eq!(conn.signature_scheme(), Some("rsa_pss_rsae_sha256"))
            }
        }

        // session resumption: signature is not reported
        {
            let mut test_pair = TestPair::from_configs(&client_config, &server_config);
            test_pair.client.set_waker(Some(&noop_waker()))?;
            test_pair.handshake().unwrap();
            assert!(test_pair.client.resumed());
            assert_eq!(test_pair.client.signature_scheme(), None);
            assert_eq!(test_pair.server.signature_scheme(), None);
        }
        Ok(())
    }

    #[test]
    fn signature_public_key_type_rsa() -> Result<(), Box<dyn std::error::Error>> {
        // The default test cert is a 4096-bit RSA cert.
        let config = build_config(&security::DEFAULT_TLS13)?;
        let mut pair = TestPair::from_config(&config);
        pair.handshake()?;

        // The server's own certificate and the client's view of the peer
        // (server) certificate should both report "rsa4096".
        assert_eq!(
            pair.server.signature_public_key_type(Mode::Server)?,
            "rsa4096"
        );
        assert_eq!(
            pair.client.signature_public_key_type(Mode::Server)?,
            "rsa4096"
        );

        // No client auth was configured, so there is no validated client
        // certificate to describe.
        let err = pair
            .server
            .signature_public_key_type(Mode::Client)
            .unwrap_err();
        assert_eq!(err.name(), "S2N_ERR_CERT_NOT_VALIDATED");

        Ok(())
    }

    #[test]
    fn signature_public_key_type_ecdsa() -> Result<(), Box<dyn std::error::Error>> {
        // Build a config that serves an ECDSA (secp256r1) certificate so we
        // exercise a non-RSA output and the longest string variant.
        let keypair = SniTestCerts::AlligatorEcdsa.get();
        let config = {
            let mut builder = crate::config::Builder::new();
            builder.set_security_policy(&security::DEFAULT_TLS13)?;
            builder.load_pem(keypair.cert(), keypair.key())?;
            builder.set_verify_host_callback(
                crate::testing::InsecureAcceptAllCertificatesHandler {},
            )?;
            builder.with_system_certs(false)?;
            builder.trust_pem(keypair.cert())?;
            builder.build()?
        };

        let mut pair = TestPair::from_config(&config);
        pair.handshake()?;

        assert_eq!(
            pair.server.signature_public_key_type(Mode::Server)?,
            "ecdsa_secp256r1"
        );
        assert_eq!(
            pair.client.signature_public_key_type(Mode::Server)?,
            "ecdsa_secp256r1"
        );

        Ok(())
    }

    /// Reads the TLS record payload length from a record header in the buffer.
    ///
    /// TLS record header format:
    /// ```
    /// struct RecordHeader {
    ///     content: u8,
    ///     version: u16,
    ///     length: u8
    /// }
    /// ```
    fn read_record_length(buffer: &VecDeque<u8>) -> u16 {
        let high = buffer[3] as u16;
        let low = buffer[4] as u16;
        (high << 8) | low
    }

    /// Confirm that the large (16KB) record size is used by both newly
    /// created connections and wiped (reused) connections.
    #[test]
    #[allow(deprecated)]
    fn max_record_size_configuration() -> Result<(), Box<dyn std::error::Error>> {
        /// Default max payload len
        const MAX_PAYLOAD_LEN: u16 = 8087;
        /// inner content type + GCM auth tag
        const PAYLOAD_OVERHEAD: u16 = 1 + 16;
        const MAX_TLS_RECORD_LEN: u16 = MAX_PAYLOAD_LEN + PAYLOAD_OVERHEAD;
        let config = build_config(&security::DEFAULT_TLS13)?;

        // A buffer large enough to fill a full record.
        let send_data = vec![0u8; (MAX_TLS_RECORD_LEN + 100) as usize];

        let new_conn_record_length = {
            let mut pair = TestPair::from_config(&config);
            pair.handshake()?;
            pair.io.server_tx_stream.borrow_mut().clear();

            assert!(pair.server.poll_send(&send_data).is_ready());

            let server_tx = pair.io.server_tx_stream.borrow();
            read_record_length(&server_tx)
        };
        assert_eq!(new_conn_record_length, MAX_TLS_RECORD_LEN);

        let wiped_conn_record_length = {
            let mut pair = TestPair::from_config(&config);
            pair.handshake()?;

            // Wipe both connections to simulate reuse
            pair.server.wipe()?;
            pair.server.set_config(config.clone())?;
            pair.client.wipe()?;
            pair.client.set_config(config.clone())?;

            // Rebuild the TestPair with the wiped connections to re-register IO
            let mut pair = TestPair::from_connections(pair.client, pair.server);
            pair.handshake()?;
            assert!(pair.server.poll_send(&send_data).is_ready());

            let server_tx = pair.io.server_tx_stream.borrow();
            read_record_length(&server_tx)
        };
        assert_eq!(wiped_conn_record_length, MAX_TLS_RECORD_LEN);

        Ok(())
    }

    #[test]
    fn set_max_fragment_length() -> Result<(), Error> {
        let certs = CertKeyPair::default();

        /// https://www.rfc-editor.org/info/rfc8446/#section-5.1
        /// > The length MUST NOT exceed 2^14 bytes.
        const MAX_PAYLOAD_LEN: u16 = 1 << 14;
        /// inner content type + GCM auth tag
        const PAYLOAD_OVERHEAD: u16 = 1 + 16;

        // A buffer large enough to fill a full record. We are just
        // trying to send enough data to go past our configured max_fragment_length
        let send_data = vec![0u8; MAX_PAYLOAD_LEN as usize];

        // Valid fragment lengths, including the boundary values, produce
        // expected record sizes.
        for max_fragment_length in [1, 1024, 8000, 16384] {
            let config = {
                let mut config = crate::config::Builder::new();
                config.set_security_policy(&security::DEFAULT_TLS13)?;
                config.set_verify_host_callback(InsecureAcceptAllCertificatesHandler {})?;
                config.set_max_fragment_length(max_fragment_length)?;
                config.load_pem(certs.cert(), certs.key())?;
                config.trust_pem(certs.cert())?;
                config.build()?
            };
            let mut pair = TestPair::from_config(&config);
            pair.handshake()?;
            assert_eq!(pair.server.max_fragment_length()?, max_fragment_length);
            assert_eq!(pair.client.max_fragment_length()?, max_fragment_length);

            pair.io.server_tx_stream.borrow_mut().clear();
            assert!(pair.server.poll_send(&send_data).is_ready());

            let server_tx = pair.io.server_tx_stream.borrow();
            let record_length = read_record_length(&server_tx);

            let expected_record_length = max_fragment_length + PAYLOAD_OVERHEAD;
            assert_eq!(record_length, expected_record_length);
        }

        Ok(())
    }

    /// Test that a failed set_config does not cause a use-after-free.
    ///
    /// Previously, set_config would drop the old config before confirming the
    /// new config was successfully installed. If the C setter rejected the new
    /// config, the connection would hold a dangling pointer. This test verifies
    /// the fix: the old config remains valid when set_config fails.
    #[test]
    fn set_config_failure_no_use_after_free() {
        // Create a valid config and install it on a CLIENT connection.
        let good_config = {
            let mut builder = crate::config::Builder::new();
            builder.set_security_policy(&security::DEFAULT).unwrap();
            builder.build().unwrap()
        };
        let mut conn = Connection::new_client();
        conn.set_config(good_config).unwrap();

        // Create a config that will be rejected for a CLIENT connection:
        // loading two certificate chains triggers S2N_ERR_TOO_MANY_CERTIFICATES
        // because "only 1 certificate is supported in client mode".
        let rsa_keypair = crate::testing::CertKeyPair::default();
        let ecdsa_keypair =
            crate::testing::CertKeyPair::from_path("ecdsa_p384_pkcs1_", "cert", "key", "cert");
        let bad_config = {
            let mut builder = crate::config::Builder::new();
            builder.set_security_policy(&security::DEFAULT).unwrap();

            // Use load_chain to add multiple certs (load_pem only allows one).
            let rsa_chain = rsa_keypair.into_certificate_chain();
            let ecdsa_chain = ecdsa_keypair.into_certificate_chain();
            builder.load_chain(rsa_chain).unwrap();
            builder.load_chain(ecdsa_chain).unwrap();
            builder.build().unwrap()
        };

        // This should fail but NOT cause a use-after-free.
        let result = conn.set_config(bad_config);
        let err = result.unwrap_err();
        assert_eq!(err.name(), "S2N_ERR_TOO_MANY_CERTIFICATES");

        // The connection should still be usable (no dangling pointer).
        // Dropping the connection exercises drop_config which would crash
        // if the old config had been freed.
        drop(conn);
    }

    /// `wipe` preserves the mode (client/server) of the connection.
    #[test]
    #[allow(deprecated)]
    fn wipe_preserves_mode() -> Result<(), Box<dyn std::error::Error>> {
        let mut client = Connection::new_client();
        client.wipe()?;
        assert_eq!(client.mode(), Mode::Client);

        let mut server = Connection::new_server();
        server.wipe()?;
        assert_eq!(server.mode(), Mode::Server);
        Ok(())
    }

    /// `wipe` preserves the config set on the connection.
    #[test]
    #[allow(deprecated)]
    fn wipe_preserves_config() -> Result<(), Box<dyn std::error::Error>> {
        use crate::connection::Builder;

        let config = build_config(&security::DEFAULT_TLS13)?;
        let mut conn = config.build_connection(Mode::Server)?;

        let config_ptr_before = conn.config().unwrap().as_mut_ptr();

        conn.wipe()?;

        let config_ptr_after = conn.config().unwrap().as_mut_ptr();

        assert_eq!(config_ptr_before, config_ptr_after);
        Ok(())
    }

    /// `wipe` clears any application context stored on the connection.
    #[test]
    #[allow(deprecated)]
    fn wipe_clears_application_context() -> Result<(), Box<dyn std::error::Error>> {
        let mut conn = Connection::new_server();

        conn.set_application_context(1142_u32);
        assert_eq!(*conn.application_context::<u32>().unwrap(), 1142);

        conn.wipe()?;

        // After a wipe, the previously stored application context is gone.
        assert!(conn.application_context::<u32>().is_none());
        Ok(())
    }

    /// A wiped connection can be reused for a subsequent handshake.
    #[test]
    #[allow(deprecated)]
    fn wipe_allows_connection_reuse() -> Result<(), Box<dyn std::error::Error>> {
        // arbitrary policy. This test has no specific parameter expectations
        let config = build_config(&security::DEFAULT)?;

        let mut pair = TestPair::from_config(&config);
        pair.handshake()?;
        assert_eq!(pair.client.actual_protocol_version()?, Version::TLS13);
        assert_eq!(pair.server.actual_protocol_version()?, Version::TLS13);

        pair.client.wipe()?;
        pair.server.wipe()?;

        // wipe removes IO state: with the send/recv callbacks gone, the
        // handshake can't move any bytes and fails with an IO error.
        let io_error = pair.handshake().unwrap_err();
        assert_eq!(io_error.name(), "S2N_ERR_IO");

        pair.client.wipe()?;
        pair.server.wipe()?;

        // When IO callbacks are set, the handshake succeeds
        let mut reused = TestPair::from_connections(pair.client, pair.server);
        reused.handshake()?;
        assert_eq!(reused.client.actual_protocol_version()?, Version::TLS13);
        assert_eq!(reused.server.actual_protocol_version()?, Version::TLS13);
        Ok(())
    }

    /// Reading the peer's QUIC transport parameters is safe when they are empty.
    #[test]
    #[cfg(feature = "quic")]
    fn empty_quic_transport_parameters() -> Result<(), Box<dyn std::error::Error>> {
        let config = build_config(&security::DEFAULT_TLS13)?;
        let mut pair = TestPair::from_config(&config);
        pair.client.enable_quic()?;
        pair.server.enable_quic()?;
        pair.server
            .set_quic_transport_parameters(b"server params")?;

        // The peer's parameters haven't been received yet.
        assert!(pair.server.quic_transport_parameters()?.is_empty());

        // The client set no parameters, so it sends an empty extension.
        pair.handshake()?;
        assert!(pair.server.quic_transport_parameters()?.is_empty());

        // Non-empty parameters are still returned.
        assert_eq!(pair.client.quic_transport_parameters()?, b"server params");
        Ok(())
    }
}
