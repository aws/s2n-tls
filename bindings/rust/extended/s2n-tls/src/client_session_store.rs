// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use crate::{
    callbacks::{with_context, SessionTicket, SessionTicketCallback},
    config,
    connection::Connection,
    enums::CallbackResult,
    error::{Error, ErrorType, Fallible},
};
use s2n_tls_sys::*;
use std::sync::Arc;

pub(crate) const SESSION_TICKET_CONFLICT: Error = Error::bindings(
    ErrorType::UsageError,
    "SessionTicketConflict",
    "A config can't have both a session cache store and a session ticket callback",
);

/// Trait for a client cache of session tickets and kx hints.
/// This trait is a super trait with SessionTicketCallback,
/// because the cache should also have the ability to retrieve session tickets
/// from the connection.
pub trait SessionCacheStore: SessionTicketCallback {
    /// Called before the client writes its initial ClientHello. To resume a
    /// session, call [`Connection::set_session_ticket`] with a cached ticket.
    ///
    /// Not called if a session ticket was already set on the connection, for
    /// example by a [`ConnectionInitializer`](crate::config::ConnectionInitializer).
    ///
    /// Return an error only if the handshake should fail. A cache miss is not an error.
    fn take_session(&self, connection: &mut Connection) -> Result<(), Error>;

    /// Called before the client writes its initial ClientHello. To send a key share
    /// for a cached group, call [`Connection::set_kx_hint`].
    ///
    /// Not called if a kx hint was already set on the connection.
    ///
    /// Return an error only if the handshake should fail. A cache miss is not an error.
    fn load_kx_hint(&self, connection: &mut Connection) -> Result<(), Error>;

    /// Called once after a TLS1.3 handshake completes, with the IANA value of the
    /// negotiated group. Store it as the kx hint for later handshakes to this server.
    ///
    /// Not called if certificate validation is disabled, because an unauthenticated
    /// server chose the group.
    ///
    /// This doesn't return a result because the handshake has already succeeded.
    fn store_kx_hint(&self, connection: &mut Connection, kx_hint: u16);
}

impl Connection {
    /// Sets the kx hint: the group the client sends a key share for in its
    /// initial ClientHello.
    ///
    /// The kx hint is checked against the security policy when the ClientHello
    /// is written. If the policy doesn't support the group, the default key
    /// shares are sent. 0 clears the kx hint.
    ///
    /// Corresponds to [`s2n_connection_set_kx_hint`].
    pub fn set_kx_hint(&mut self, kx_hint: u16) -> Result<&mut Self, Error> {
        unsafe { s2n_connection_set_kx_hint(self.as_ptr(), kx_hint).into_result() }?;
        Ok(self)
    }
}

impl config::Builder {
    /// Sets a client cache of session tickets and kx hints.
    ///
    /// The store also receives session tickets, so this enables session tickets.
    /// The store is the only receiver of session tickets: this returns an error if
    /// a callback was already set with
    /// [`set_session_ticket_callback`](config::Builder::set_session_ticket_callback),
    /// and a later call to that method also returns an error.
    ///
    /// If [`take_session`](SessionCacheStore::take_session) or
    /// [`load_kx_hint`](SessionCacheStore::load_kx_hint) returns an error, the
    /// handshake fails with `S2N_ERR_CANCELLED`.
    ///
    /// Corresponds to [`s2n_config_set_take_session_cb`],
    /// [`s2n_config_set_set_kx_hint_cb`], [`s2n_config_set_store_kx_hint_cb`],
    /// and [`s2n_config_set_session_ticket_cb`].
    pub fn set_session_cache_store<T: SessionCacheStore>(
        &mut self,
        store: T,
    ) -> Result<&mut Self, Error> {
        unsafe extern "C" fn take_session_cb(
            conn_ptr: *mut s2n_connection,
            _context: *mut libc::c_void,
        ) -> libc::c_int {
            with_context(conn_ptr, |conn, context| {
                let store = context.session_cache_store.as_ref();
                match store.map_or(Ok(()), |s| s.take_session(conn)) {
                    Ok(()) => CallbackResult::Success.into(),
                    Err(_) => CallbackResult::Failure.into(),
                }
            })
        }

        unsafe extern "C" fn set_kx_hint_cb(
            conn_ptr: *mut s2n_connection,
            _context: *mut libc::c_void,
        ) -> libc::c_int {
            with_context(conn_ptr, |conn, context| {
                let store = context.session_cache_store.as_ref();
                match store.map_or(Ok(()), |s| s.load_kx_hint(conn)) {
                    Ok(()) => CallbackResult::Success.into(),
                    Err(_) => CallbackResult::Failure.into(),
                }
            })
        }

        unsafe extern "C" fn store_kx_hint_cb(
            conn_ptr: *mut s2n_connection,
            _context: *mut libc::c_void,
            kx_hint: u16,
        ) -> libc::c_int {
            with_context(conn_ptr, |conn, context| {
                if let Some(store) = context.session_cache_store.as_ref() {
                    store.store_kx_hint(conn, kx_hint);
                }
            });
            CallbackResult::Success.into()
        }

        unsafe extern "C" fn session_ticket_cb(
            conn_ptr: *mut s2n_connection,
            _context: *mut libc::c_void,
            session_ticket: *mut s2n_session_ticket,
        ) -> libc::c_int {
            let session_ticket = SessionTicket::from_ptr(&*session_ticket);
            with_context(conn_ptr, |conn, context| {
                if let Some(store) = context.session_cache_store.as_ref() {
                    // SessionTicketCallback is a supertrait of SessionCacheStore
                    store.on_session_ticket(conn, session_ticket);
                }
            });
            CallbackResult::Success.into()
        }

        if self.config.context().session_ticket_callback.is_some() {
            return Err(SESSION_TICKET_CONFLICT);
        }

        self.enable_session_tickets(true)?;

        let context = unsafe {
            // SAFETY: usage of context_mut is safe in the builder, because while
            // it is being built, the Builder is the only reference to the config.
            self.config.context_mut()
        };
        context.session_cache_store = Some(Arc::new(store));

        unsafe {
            s2n_config_set_take_session_cb(
                self.as_mut_ptr(),
                Some(take_session_cb),
                std::ptr::null_mut(),
            )
            .into_result()?;
            s2n_config_set_set_kx_hint_cb(
                self.as_mut_ptr(),
                Some(set_kx_hint_cb),
                std::ptr::null_mut(),
            )
            .into_result()?;
            s2n_config_set_store_kx_hint_cb(
                self.as_mut_ptr(),
                Some(store_kx_hint_cb),
                std::ptr::null_mut(),
            )
            .into_result()?;
            s2n_config_set_session_ticket_cb(
                self.as_mut_ptr(),
                Some(session_ticket_cb),
                std::ptr::null_mut(),
            )
            .into_result()?;
        }
        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::Builder,
        connection::Builder as _,
        enums::{Mode, Version},
        security::{self, Policy},
        testing::{
            config_builder, Counter, InsecureAcceptAllCertificatesHandler, SniTestCerts, TestPair,
        },
    };
    use moka::{ops::compute::Op, sync::Cache};
    use std::{sync::LazyLock, time::SystemTime};

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    const SECP384R1: u16 = 24;
    /// X25519MLKEM768, the group that two DEFAULT_TLS13 peers negotiate
    const X25519_MLKEM768: u16 = 0x11EC;
    /// Pure MLKEM1024, which the DEFAULT_TLS13 policy doesn't support
    const MLKEM1024: u16 = 0x0202;

    const SERVER_NAME: &str = "localhost";
    const TICKET_KEY_NAME: &[u8] = b"kx hint test key";
    const TICKET_KEY: [u8; 16] = [0; 16];

    /// strongly preferred groups -> [secp384r1]
    static PREFERS_SECP384R1: LazyLock<Policy> =
        LazyLock::new(|| Policy::from_version("20251117").unwrap());

    /// The cache in the tests is bounded.
    const MAX_ENTRIES: u64 = 32;

    #[derive(Clone, Default)]
    struct Entry {
        /// Removed on use, because TLS1.3 tickets are single-use
        ticket: Option<Vec<u8>>,
        /// Survives a ticket take
        kx_hint: Option<u16>,
    }

    /// An application-owned cache keyed by server name.
    #[derive(Clone)]
    struct TestCache {
        entries: Cache<String, Entry>,
        take_session_calls: Counter,
        load_kx_hint_calls: Counter,
        store_kx_hint_calls: Counter,
    }

    impl Default for TestCache {
        fn default() -> Self {
            Self {
                entries: Cache::new(MAX_ENTRIES),
                take_session_calls: Counter::default(),
                load_kx_hint_calls: Counter::default(),
                store_kx_hint_calls: Counter::default(),
            }
        }
    }

    impl TestCache {
        fn key(conn: &Connection) -> String {
            conn.server_name().unwrap_or_default().to_string()
        }

        fn kx_hint(&self, server_name: &str) -> Option<u16> {
            self.entries.get(server_name)?.kx_hint
        }

        fn has_ticket(&self, server_name: &str) -> bool {
            self.entries
                .get(server_name)
                .is_some_and(|e| e.ticket.is_some())
        }

        /// Updates the entry for `server_name`, creating it if it doesn't exist.
        fn update(&self, server_name: &str, update: impl FnOnce(&mut Entry)) {
            self.entries
                .entry_by_ref(server_name)
                .and_upsert_with(|existing| {
                    let mut entry = existing.map(|e| e.into_value()).unwrap_or_default();
                    update(&mut entry);
                    entry
                });
        }

        fn set_cached_kx_hint(&self, server_name: &str, kx_hint: u16) {
            self.update(server_name, |e| e.kx_hint = Some(kx_hint));
        }

        /// Removes the ticket for `server_name` and returns it, keeping the kx hint.
        fn take_ticket(&self, server_name: &str) -> Option<Vec<u8>> {
            let mut ticket = None;
            self.entries
                .entry_by_ref(server_name)
                .and_compute_with(|existing| {
                    let Some(existing) = existing else {
                        return Op::Nop;
                    };
                    let mut entry = existing.into_value();
                    ticket = entry.ticket.take();
                    match ticket {
                        Some(_) => Op::Put(entry),
                        None => Op::Nop,
                    }
                });
            ticket
        }
    }

    impl SessionTicketCallback for TestCache {
        fn on_session_ticket(&self, conn: &mut Connection, ticket: &SessionTicket) {
            let mut data = vec![0; ticket.len().unwrap()];
            ticket.data(&mut data).unwrap();
            self.update(&Self::key(conn), |e| e.ticket = Some(data));
        }
    }

    impl SessionCacheStore for TestCache {
        fn take_session(&self, conn: &mut Connection) -> Result<(), Error> {
            self.take_session_calls.increment();
            if let Some(ticket) = self.take_ticket(&Self::key(conn)) {
                conn.set_session_ticket(&ticket)?;
            }
            Ok(())
        }

        fn load_kx_hint(&self, conn: &mut Connection) -> Result<(), Error> {
            self.load_kx_hint_calls.increment();
            if let Some(kx_hint) = self.kx_hint(&Self::key(conn)) {
                conn.set_kx_hint(kx_hint)?;
            }
            Ok(())
        }

        fn store_kx_hint(&self, conn: &mut Connection, kx_hint: u16) {
            self.store_kx_hint_calls.increment();
            self.set_cached_kx_hint(&Self::key(conn), kx_hint);
        }
    }

    /// A store that caches kx hints but doesn't resume sessions. It drops session
    /// tickets and never sets one.
    #[derive(Default, Clone)]
    struct NoResumptionCache(TestCache);

    impl SessionTicketCallback for NoResumptionCache {
        fn on_session_ticket(&self, _conn: &mut Connection, _ticket: &SessionTicket) {}
    }

    impl SessionCacheStore for NoResumptionCache {
        fn take_session(&self, _conn: &mut Connection) -> Result<(), Error> {
            Ok(())
        }

        fn load_kx_hint(&self, conn: &mut Connection) -> Result<(), Error> {
            self.0.load_kx_hint(conn)
        }

        fn store_kx_hint(&self, conn: &mut Connection, kx_hint: u16) {
            self.0.store_kx_hint(conn, kx_hint)
        }
    }

    /// A store whose methods all do nothing.
    struct NoOpCache;

    impl SessionTicketCallback for NoOpCache {
        fn on_session_ticket(&self, _conn: &mut Connection, _ticket: &SessionTicket) {}
    }

    impl SessionCacheStore for NoOpCache {
        fn take_session(&self, _conn: &mut Connection) -> Result<(), Error> {
            Ok(())
        }

        fn load_kx_hint(&self, _conn: &mut Connection) -> Result<(), Error> {
            Ok(())
        }

        fn store_kx_hint(&self, _conn: &mut Connection, _kx_hint: u16) {}
    }

    /// A store whose callbacks fail.
    #[derive(Clone, Copy)]
    enum FailingCache {
        TakeSession,
        LoadKxHint,
    }

    impl SessionTicketCallback for FailingCache {
        fn on_session_ticket(&self, _conn: &mut Connection, _ticket: &SessionTicket) {}
    }

    impl SessionCacheStore for FailingCache {
        fn take_session(&self, _conn: &mut Connection) -> Result<(), Error> {
            match self {
                FailingCache::TakeSession => Err(crate::testing::test_error("take_session")),
                FailingCache::LoadKxHint => Ok(()),
            }
        }

        fn load_kx_hint(&self, _conn: &mut Connection) -> Result<(), Error> {
            match self {
                FailingCache::TakeSession => Ok(()),
                FailingCache::LoadKxHint => Err(crate::testing::test_error("load_kx_hint")),
            }
        }

        fn store_kx_hint(&self, _conn: &mut Connection, _kx_hint: u16) {}
    }

    fn server_config(policy: &Policy) -> TestResult<config::Config> {
        let mut builder = config_builder(policy)?;
        builder.add_session_ticket_key(TICKET_KEY_NAME, &TICKET_KEY, SystemTime::now())?;
        Ok(builder.build()?)
    }

    fn client_config<T: SessionCacheStore>(
        policy: &Policy,
        store: T,
    ) -> TestResult<config::Config> {
        let mut builder = config_builder(policy)?;
        builder.set_session_cache_store(store)?;
        Ok(builder.build()?)
    }

    #[derive(Debug, PartialEq)]
    struct HandshakeResult {
        handshake_type: String,
        hello_retry: bool,
        resumed: bool,
        group: String,
        version: Version,
    }

    /// Performs a handshake, then reads the session ticket that the server sends after it.
    fn handshake(
        client_config: &config::Config,
        server_config: &config::Config,
    ) -> Result<HandshakeResult, Error> {
        handshake_with(client_config, server_config, true)
    }

    /// Performs a handshake, and optionally reads the session ticket that the
    /// server sends after it.
    fn handshake_with(
        client_config: &config::Config,
        server_config: &config::Config,
        read_ticket: bool,
    ) -> Result<HandshakeResult, Error> {
        let mut client = client_config.build_connection(Mode::Client)?;
        client.set_server_name(SERVER_NAME)?;
        let server = server_config.build_connection(Mode::Server)?;
        let mut pair = TestPair::from_connections(client, server);
        pair.handshake()?;
        if read_ticket {
            // There is no application data, so this only reads the session ticket
            assert!(pair.client.poll_recv(&mut [0]).is_pending());
        }

        Ok(HandshakeResult {
            handshake_type: pair.client.handshake_type()?.to_string(),
            hello_retry: pair
                .client
                .handshake_type()?
                .contains("HELLO_RETRY_REQUEST"),
            resumed: pair.client.resumed(),
            group: pair
                .client
                .selected_key_exchange_group()
                .unwrap()
                .to_string(),
            version: pair.client.actual_protocol_version()?,
        })
    }

    /// How many handshakes the tests run after the first one
    const LATER_HANDSHAKES: usize = 5;

    /// Without a session cache store, the client never learns the server's
    /// group, so every handshake costs a HelloRetryRequest. This shows that the
    /// improvement in `kx_hint_avoids_hello_retry` comes from the store.
    #[test]
    fn hello_retry_every_time_without_store() -> TestResult {
        let server_config = server_config(&PREFERS_SECP384R1)?;
        let client_config = config_builder(&security::DEFAULT_TLS13)?.build()?;

        for _ in 0..=LATER_HANDSHAKES {
            let result = handshake(&client_config, &server_config)?;
            assert!(result.hello_retry);
            assert_eq!(result.group, "secp384r1");
        }
        Ok(())
    }

    /// A store whose methods do nothing must not change the handshake. Every
    /// handshake must be the same as with no store. The client sends its default
    /// key share and never resumes.
    #[test]
    fn no_op_store_matches_no_store() -> TestResult {
        let no_store_config = config_builder(&security::DEFAULT_TLS13)?.build()?;
        let no_op_config = client_config(&security::DEFAULT_TLS13, NoOpCache)?;

        // One server accepts the client's default key share, and one requires another group
        for server_policy in [&security::DEFAULT_TLS13, &*PREFERS_SECP384R1] {
            // The server can issue tickets, so a no-op store really does drop them
            let server_config = server_config(server_policy)?;
            for _ in 0..=LATER_HANDSHAKES {
                let expected = handshake(&no_store_config, &server_config)?;
                let actual = handshake(&no_op_config, &server_config)?;
                assert_eq!(actual, expected);
                assert!(!actual.resumed);
            }
        }
        Ok(())
    }

    /// The client's default key shares are X25519MLKEM768 and secp256r1, but the
    /// server requires secp384r1. The first handshake costs a HelloRetryRequest and stores
    /// secp384r1 in the cache. Every later handshake sends a secp384r1 key share,
    /// so it completes in 1-RTT without a HelloRetryRequest.
    #[test]
    fn kx_hint_avoids_hello_retry() -> TestResult {
        let cache = TestCache::default();
        let server_config = server_config(&PREFERS_SECP384R1)?;
        let client_config = client_config(&security::DEFAULT_TLS13, cache.clone())?;
        assert_eq!(cache.kx_hint(SERVER_NAME), None);

        // First handshake: the cache is empty, so the client sends its default
        // key shares and the server asks for secp384r1
        let result = handshake(&client_config, &server_config)?;
        assert!(result.hello_retry);
        assert!(!result.resumed);
        assert_eq!(result.group, "secp384r1");
        // The ClientHello sent after the HelloRetryRequest doesn't call the callbacks again
        assert_eq!(cache.take_session_calls.count(), 1);
        assert_eq!(cache.load_kx_hint_calls.count(), 1);
        assert_eq!(cache.store_kx_hint_calls.count(), 1);
        // The cache learned the server's group
        assert_eq!(cache.kx_hint(SERVER_NAME), Some(SECP384R1));
        assert!(cache.has_ticket(SERVER_NAME));

        // Later handshakes: the client sends the learned key share
        for i in 2..=LATER_HANDSHAKES + 1 {
            let result = handshake(&client_config, &server_config)?;
            assert!(!result.hello_retry);
            assert!(result.resumed);
            assert_eq!(result.group, "secp384r1");
            assert_eq!(cache.take_session_calls.count(), i);
            assert_eq!(cache.load_kx_hint_calls.count(), i);
            assert_eq!(cache.store_kx_hint_calls.count(), i);
            assert_eq!(cache.kx_hint(SERVER_NAME), Some(SECP384R1));
            // The ticket was taken, and the server sent a new one
            assert!(cache.has_ticket(SERVER_NAME));
        }
        Ok(())
    }

    /// take_session removes the ticket from the cache, because TLS1.3 tickets are
    /// single-use, but the kx hint stays.
    #[test]
    fn ticket_is_single_use() -> TestResult {
        let cache = TestCache::default();
        let server_config = server_config(&PREFERS_SECP384R1)?;
        let client_config = client_config(&security::DEFAULT_TLS13, cache.clone())?;

        handshake(&client_config, &server_config)?;
        assert!(cache.has_ticket(SERVER_NAME));

        // Don't read the new session ticket, so the cache shows what take_session left
        let result = handshake_with(&client_config, &server_config, false)?;
        assert!(result.resumed);
        assert!(!cache.has_ticket(SERVER_NAME));
        assert_eq!(cache.kx_hint(SERVER_NAME), Some(SECP384R1));

        // With no ticket left, the next handshake is a full handshake, but it
        // still uses the kx hint
        let result = handshake(&client_config, &server_config)?;
        assert!(!result.resumed);
        assert!(!result.hello_retry);

        Ok(())
    }

    /// A store that doesn't resume sessions still avoids the HelloRetryRequest
    /// with the kx hint.
    #[test]
    fn kx_hint_without_resumption() -> TestResult {
        let cache = NoResumptionCache::default();
        let server_config = server_config(&PREFERS_SECP384R1)?;
        let client_config = client_config(&security::DEFAULT_TLS13, cache.clone())?;

        let result = handshake(&client_config, &server_config)?;
        assert!(result.hello_retry);
        assert_eq!(cache.0.kx_hint(SERVER_NAME), Some(SECP384R1));

        let result = handshake(&client_config, &server_config)?;
        assert!(!result.hello_retry);
        assert!(!result.resumed);
        assert_eq!(result.group, "secp384r1");

        Ok(())
    }

    /// When the server accepts the client's default key share, that group is stored.
    #[test]
    fn default_key_share_is_stored() -> TestResult {
        let cache = TestCache::default();
        let server_config = server_config(&security::DEFAULT_TLS13)?;
        let client_config = client_config(&security::DEFAULT_TLS13, cache.clone())?;

        let result = handshake(&client_config, &server_config)?;
        assert!(!result.hello_retry);
        assert_eq!(result.group, "X25519MLKEM768");
        assert_eq!(cache.kx_hint(SERVER_NAME), Some(X25519_MLKEM768));

        Ok(())
    }

    /// A kx hint that the client's security policy doesn't support is ignored,
    /// and replaced by the group the handshake negotiates.
    #[test]
    fn unsupported_kx_hint_is_replaced() -> TestResult {
        let cache = TestCache::default();
        cache.set_cached_kx_hint(SERVER_NAME, MLKEM1024);
        let server_config = server_config(&security::DEFAULT_TLS13)?;
        let client_config = client_config(&security::DEFAULT_TLS13, cache.clone())?;

        // The client ignores the hint and sends its default key shares, which
        // the server accepts without a HelloRetryRequest
        let result = handshake(&client_config, &server_config)?;
        assert!(!result.hello_retry);
        assert_eq!(result.group, "X25519MLKEM768");
        assert_eq!(cache.kx_hint(SERVER_NAME), Some(X25519_MLKEM768));

        Ok(())
    }

    /// An unauthenticated server must not choose the kx hint.
    #[test]
    fn no_kx_hint_without_cert_validation() -> TestResult {
        let cache = TestCache::default();
        let server_config = server_config(&PREFERS_SECP384R1)?;
        let mut builder = config_builder(&security::DEFAULT_TLS13)?;
        unsafe { builder.disable_x509_verification()? };
        builder.set_session_cache_store(cache.clone())?;
        let client_config = builder.build()?;

        for _ in 0..2 {
            let result = handshake(&client_config, &server_config)?;
            assert!(result.hello_retry);
        }
        assert_eq!(cache.store_kx_hint_calls.count(), 0);
        assert_eq!(cache.kx_hint(SERVER_NAME), None);

        Ok(())
    }

    /// A server that fails authentication must not choose the kx hint.
    #[test]
    fn no_kx_hint_when_server_auth_fails() -> TestResult {
        // The cache is empty, so the client starts without a kx hint
        let cache = TestCache::default();
        // The server only supports secp384r1
        let server_config = server_config(&PREFERS_SECP384R1)?;

        // The client trusts a CA that did not issue the server's certificate
        let mut builder = Builder::new();
        builder.set_security_policy(&security::DEFAULT_TLS13)?;
        builder.with_system_certs(false)?;
        builder.trust_pem(SniTestCerts::AlligatorEcdsa.get().ca_cert())?;
        // Accept any host name, so the only failure is the untrusted certificate
        builder.set_verify_host_callback(InsecureAcceptAllCertificatesHandler {})?;
        builder.set_session_cache_store(cache.clone())?;
        let client_config = builder.build()?;

        let mut client = client_config.build_connection(Mode::Client)?;
        client.set_server_name(SERVER_NAME)?;
        let server = server_config.build_connection(Mode::Server)?;
        let mut pair = TestPair::from_connections(client, server);

        // The handshake fails because the client can't authenticate the server
        let err = pair.handshake().err().unwrap();
        assert_eq!(err.name(), "S2N_ERR_CERT_UNTRUSTED");

        // The client's default key shares don't include secp384r1, so the server
        // sent a HelloRetryRequest. A negotiated secp384r1 can only come from the
        // server's choice, so the client had a group to learn before it rejected
        // the server's certificate.
        assert!(pair
            .client
            .handshake_type()?
            .contains("HELLO_RETRY_REQUEST"));
        assert_eq!(pair.client.selected_key_exchange_group(), Some("secp384r1"));

        // The client did not store the server's group as a kx hint
        assert_eq!(cache.load_kx_hint_calls.count(), 1);
        assert_eq!(cache.store_kx_hint_calls.count(), 0);
        assert_eq!(cache.kx_hint(SERVER_NAME), None);

        Ok(())
    }

    /// TLS1.2 doesn't use key shares, so there is no kx hint to store.
    #[test]
    fn no_kx_hint_for_tls12() -> TestResult {
        let cache = TestCache::default();
        let server_config = server_config(&security::TESTING_TLS12)?;
        let client_config = client_config(&security::DEFAULT_TLS13, cache.clone())?;

        let result = handshake(&client_config, &server_config)?;
        assert_eq!(result.version, Version::TLS12);
        assert_eq!(cache.load_kx_hint_calls.count(), 1);
        assert_eq!(cache.store_kx_hint_calls.count(), 0);
        assert_eq!(cache.kx_hint(SERVER_NAME), None);

        Ok(())
    }

    /// An error from take_session or load_kx_hint reaches the C library and fails
    /// the handshake.
    #[test]
    fn callback_error_fails_handshake() -> TestResult {
        let server_config = server_config(&security::DEFAULT_TLS13)?;
        for store in [FailingCache::TakeSession, FailingCache::LoadKxHint] {
            let client_config = client_config(&security::DEFAULT_TLS13, store)?;
            let err = handshake(&client_config, &server_config).err().unwrap();
            assert_eq!(err.name(), "S2N_ERR_CANCELLED");
        }
        Ok(())
    }

    /// A config sends session tickets to only one receiver, so a store and a
    /// session ticket callback can't both be set, in either order. The one set
    /// first keeps receiving session tickets.
    #[test]
    fn store_conflicts_with_session_ticket_callback() -> TestResult {
        let server_config = server_config(&security::DEFAULT_TLS13)?;

        // Session ticket callback first, then store
        let callback = TestCache::default();
        let store = TestCache::default();
        let mut builder: Builder = config_builder(&security::DEFAULT_TLS13)?;
        builder.set_session_ticket_callback(callback.clone())?;
        let err = builder
            .set_session_cache_store(store.clone())
            .err()
            .unwrap();
        assert_eq!(err.name(), "SessionTicketConflict");
        let client_config = builder.build()?;
        handshake(&client_config, &server_config)?;
        assert!(callback.has_ticket(SERVER_NAME));
        assert!(!store.has_ticket(SERVER_NAME));
        assert_eq!(store.load_kx_hint_calls.count(), 0);

        // Store first, then session ticket callback
        let callback = TestCache::default();
        let store = TestCache::default();
        let mut builder: Builder = config_builder(&security::DEFAULT_TLS13)?;
        builder.set_session_cache_store(store.clone())?;
        let err = builder
            .set_session_ticket_callback(callback.clone())
            .err()
            .unwrap();
        assert_eq!(err.name(), "SessionTicketConflict");
        let client_config = builder.build()?;
        handshake(&client_config, &server_config)?;
        assert!(store.has_ticket(SERVER_NAME));
        assert!(!callback.has_ticket(SERVER_NAME));

        Ok(())
    }
}
