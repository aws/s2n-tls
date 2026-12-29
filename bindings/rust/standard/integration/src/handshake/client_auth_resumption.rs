// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! TLS1.3 session resumption on servers that request client authentication,
//! with and without `s2n_config_set_client_auth_resumption`.

use crate::capability_check::{required_capability, Capability};
use s2n_tls::{
    callbacks::{ClientHelloCallback, ConnectionFuture},
    config::Builder,
    connection::Connection,
    enums::ClientAuthType,
    error::Error,
    testing::LIFOSessionResumption,
};
use std::{pin::Pin, task::Waker, time::SystemTime};
use tls_harness::{
    cohort::{S2NConfig, S2NConnection},
    harness::TlsConfigBuilder,
    Mode, SigType, TlsConnPair,
};

const SIG: SigType = SigType::Rsa2048;
const SERVER_NAME: &str = "localhost";
const TICKET_KEY: [u8; 16] = [3, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5, 8, 9, 7, 9, 3];

type Pair = TlsConnPair<S2NConnection, S2NConnection>;

/// Keeps its tickets and offers the newest on each new connection.
fn client_config() -> (LIFOSessionResumption, S2NConfig) {
    let resumption = LIFOSessionResumption::default();
    let mut config = Builder::new_test_config(Mode::Client);
    config.set_chain(SIG);
    config.set_trust(SIG);
    config
        .set_client_auth_type(ClientAuthType::Optional)
        .unwrap();
    config.enable_session_tickets(true).unwrap();
    config
        .set_session_ticket_callback(resumption.clone())
        .unwrap();
    config
        .set_connection_initializer(resumption.clone())
        .unwrap();
    (resumption, config.build().unwrap().into())
}

fn server_builder(auth: ClientAuthType, opt_in: bool) -> Builder {
    let mut config = Builder::new_test_config(Mode::Server);
    config.set_chain(SIG);
    config.set_trust(SIG);
    config.set_client_auth_type(auth).unwrap();
    config.set_client_auth_resumption(opt_in).unwrap();
    config.enable_session_tickets(true).unwrap();
    config
        .add_session_ticket_key(b"InsecureTestKey", &TICKET_KEY, SystemTime::UNIX_EPOCH)
        .unwrap();
    config
}

fn server_config(auth: ClientAuthType, opt_in: bool) -> S2NConfig {
    server_builder(auth, opt_in).build().unwrap().into()
}

fn connect(client: &S2NConfig, server: &S2NConfig, name: &str) -> Pair {
    let mut pair = Pair::from_configs(client, server);
    pair.client.connection_mut().set_server_name(name).unwrap();
    // The connection initializer and ClientHello callback are polled, so both sides need a waker
    for conn in [pair.client.connection_mut(), pair.server.connection_mut()] {
        conn.set_waker(Some(Waker::noop())).unwrap();
    }
    pair.handshake().unwrap();
    pair.round_trip_assert(10_000).unwrap();
    assert!(pair.negotiated_tls13());
    pair
}

fn assert_full_client_auth(pair: &Pair) {
    assert!(!pair.client.connection().resumed());
    assert!(!pair.server.connection().resumed());
    assert!(pair.server.connection().client_cert_used());
    assert!(pair
        .server
        .connection()
        .client_cert_chain_bytes()
        .unwrap()
        .is_some());
}

fn assert_resumed_without_client_cert(pair: &Pair) {
    assert!(pair.client.connection().resumed());
    assert!(pair.server.connection().resumed());
    assert!(!pair.server.connection().client_cert_used());
    assert!(pair
        .server
        .connection()
        .client_cert_chain_bytes()
        .unwrap()
        .is_none());
}

fn issue_ticket(resumption: &LIFOSessionResumption, client: &S2NConfig, server: &S2NConfig) {
    let pair = connect(client, server, SERVER_NAME);
    assert!(!pair.server.connection().resumed());
    assert!(!resumption.ticket.lock().unwrap().is_empty());
}

/// Lowers client auth without checking for an offered ticket; the safe API cannot see the PSK extension.
struct LowerClientAuth;

impl ClientHelloCallback for LowerClientAuth {
    fn on_client_hello(
        &self,
        conn: &mut Connection,
    ) -> Result<Option<Pin<Box<dyn ConnectionFuture>>>, Error> {
        conn.set_client_auth_type(ClientAuthType::Optional)?;
        Ok(None)
    }
}

#[test]
fn required_without_opt_in_issues_no_tickets() {
    required_capability(&[Capability::Tls13], || {
        let (resumption, client) = client_config();
        let required = server_config(ClientAuthType::Required, false);

        let pair = connect(&client, &required, SERVER_NAME);
        assert!(pair.server.connection().client_cert_used());
        assert!(resumption.ticket.lock().unwrap().is_empty());
    });
}

#[test]
fn optional_with_opt_in_issues_no_tickets() {
    required_capability(&[Capability::Tls13], || {
        let (resumption, client) = client_config();
        let optional = server_config(ClientAuthType::Optional, true);

        let pair = connect(&client, &optional, SERVER_NAME);
        assert!(pair.server.connection().client_cert_used());
        assert!(resumption.ticket.lock().unwrap().is_empty());
    });
}

#[test]
fn opt_in_resumes_own_ticket_without_client_cert() {
    required_capability(&[Capability::Tls13], || {
        let (resumption, client) = client_config();
        let opt_in = server_config(ClientAuthType::Required, true);

        issue_ticket(&resumption, &client, &opt_in);

        let pair = connect(&client, &opt_in, SERVER_NAME);
        assert_resumed_without_client_cert(&pair);
        assert!(!resumption.ticket.lock().unwrap().is_empty());

        let pair = connect(&client, &opt_in, SERVER_NAME);
        assert_resumed_without_client_cert(&pair);
    });
}

#[test]
fn opt_in_refuses_ticket_from_no_client_auth_server() {
    required_capability(&[Capability::Tls13], || {
        let (resumption, client) = client_config();
        let no_auth = server_config(ClientAuthType::None, false);
        let opt_in = server_config(ClientAuthType::Required, true);

        issue_ticket(&resumption, &client, &no_auth);
        let pair = connect(&client, &opt_in, SERVER_NAME);
        assert_full_client_auth(&pair);
    });
}

#[test]
fn required_without_opt_in_refuses_ticket_from_no_client_auth_server() {
    required_capability(&[Capability::Tls13], || {
        let (resumption, client) = client_config();
        let no_auth = server_config(ClientAuthType::None, false);
        let required = server_config(ClientAuthType::Required, false);

        issue_ticket(&resumption, &client, &no_auth);
        let pair = connect(&client, &required, SERVER_NAME);
        assert_full_client_auth(&pair);
    });
}

#[test]
fn required_without_opt_in_refuses_opt_in_ticket() {
    required_capability(&[Capability::Tls13], || {
        let (resumption, client) = client_config();
        let opt_in = server_config(ClientAuthType::Required, true);
        let required = server_config(ClientAuthType::Required, false);

        issue_ticket(&resumption, &client, &opt_in);
        let pair = connect(&client, &required, SERVER_NAME);
        assert_full_client_auth(&pair);
    });
}

#[test]
fn ticket_resumes_only_for_its_server_name() {
    required_capability(&[Capability::Tls13], || {
        let (resumption, client) = client_config();
        let no_auth = server_config(ClientAuthType::None, false);

        issue_ticket(&resumption, &client, &no_auth);

        let pair = connect(&client, &no_auth, SERVER_NAME);
        assert!(pair.client.connection().resumed());
        assert!(pair.server.connection().resumed());

        let pair = connect(&client, &no_auth, "other.example");
        assert!(!pair.client.connection().resumed());
        assert!(!pair.server.connection().resumed());
    });
}

#[test]
fn client_hello_callback_lowering_client_auth_refuses_opt_in_ticket() {
    required_capability(&[Capability::Tls13], || {
        let (resumption, client) = client_config();
        let opt_in = server_config(ClientAuthType::Required, true);
        let mut lowering = server_builder(ClientAuthType::Required, true);
        lowering.set_client_hello_callback(LowerClientAuth).unwrap();
        let lowering: S2NConfig = lowering.build().unwrap().into();

        issue_ticket(&resumption, &client, &opt_in);
        let pair = connect(&client, &lowering, SERVER_NAME);
        assert_full_client_auth(&pair);
    });
}
