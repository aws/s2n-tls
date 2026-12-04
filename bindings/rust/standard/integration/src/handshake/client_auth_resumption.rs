// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! TLS1.3 session resumption on servers that request client authentication,
//! with and without `s2n_config_set_client_auth_resumption`.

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

/// A client that presents a certificate when asked and keeps its tickets.
/// Tickets are offered automatically, newest first, on each new connection.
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

/// All servers share one ticket key.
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

/// Completes a TLS1.3 handshake.
fn connect(client: &S2NConfig, server: &S2NConfig, name: &str) -> Pair {
    let mut pair = Pair::from_configs(client, server);
    pair.client.connection_mut().set_server_name(name).unwrap();
    // The connection initializer and the ClientHello callback are polled, so both sides need a waker
    for conn in [pair.client.connection_mut(), pair.server.connection_mut()] {
        conn.set_waker(Some(Waker::noop())).unwrap();
    }
    pair.handshake().unwrap();
    // Tickets are sent with the first application data
    pair.round_trip_assert(10_000).unwrap();
    assert!(pair.negotiated_tls13());
    pair
}

/// Neither side resumed, and the server received a client certificate.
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

/// Both sides resumed, and the server has no client certificate.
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

/// Runs a full handshake with `server` and checks that it issued a ticket.
fn issue_ticket(resumption: &LIFOSessionResumption, client: &S2NConfig, server: &S2NConfig) {
    let pair = connect(client, server, SERVER_NAME);
    assert!(!pair.server.connection().resumed());
    assert!(!resumption.ticket.lock().unwrap().is_empty());
}

/// A ticket from a server without client auth is refused without the opt-in.
#[test]
fn ticket_without_client_auth_is_refused_without_opt_in() {
    let (resumption, client) = client_config();
    let no_auth = server_config(ClientAuthType::None, false);
    let required = server_config(ClientAuthType::Required, false);

    issue_ticket(&resumption, &client, &no_auth);
    let pair = connect(&client, &required, SERVER_NAME);
    assert_full_client_auth(&pair);
}

/// Without the opt-in, a server that requires client auth issues no tickets.
#[test]
fn required_without_opt_in_issues_no_tickets() {
    let (resumption, client) = client_config();
    let required = server_config(ClientAuthType::Required, false);

    let pair = connect(&client, &required, SERVER_NAME);
    assert!(pair.server.connection().client_cert_used());
    assert!(resumption.ticket.lock().unwrap().is_empty());
}

/// A server that has opted in refuses a ticket from a server without client auth.
#[test]
fn opt_in_refuses_ticket_without_client_auth() {
    let (resumption, client) = client_config();
    let no_auth = server_config(ClientAuthType::None, false);
    let opt_in = server_config(ClientAuthType::Required, true);

    issue_ticket(&resumption, &client, &no_auth);
    let pair = connect(&client, &opt_in, SERVER_NAME);
    assert_full_client_auth(&pair);
}

/// A ticket resumes without a client certificate, and the resumed connection issues another.
#[test]
fn opt_in_ticket_resumes_without_client_cert() {
    let (resumption, client) = client_config();
    let opt_in = server_config(ClientAuthType::Required, true);

    issue_ticket(&resumption, &client, &opt_in);

    let pair = connect(&client, &opt_in, SERVER_NAME);
    assert_resumed_without_client_cert(&pair);
    assert!(!resumption.ticket.lock().unwrap().is_empty());

    let pair = connect(&client, &opt_in, SERVER_NAME);
    assert_resumed_without_client_cert(&pair);
}

/// Without the opt-in, a server that requires client auth refuses an opted-in server's ticket.
#[test]
fn required_without_opt_in_refuses_opt_in_ticket() {
    let (resumption, client) = client_config();
    let opt_in = server_config(ClientAuthType::Required, true);
    let required = server_config(ClientAuthType::Required, false);

    issue_ticket(&resumption, &client, &opt_in);
    let pair = connect(&client, &required, SERVER_NAME);
    assert_full_client_auth(&pair);
}

/// A server with optional client auth issues no tickets, even with a client certificate.
#[test]
fn optional_with_opt_in_issues_no_tickets() {
    let (resumption, client) = client_config();
    let optional = server_config(ClientAuthType::Optional, true);

    let pair = connect(&client, &optional, SERVER_NAME);
    assert!(pair.server.connection().client_cert_used());
    assert!(resumption.ticket.lock().unwrap().is_empty());
}

/// Tickets are bound to the server name.
#[test]
fn ticket_is_bound_to_server_name() {
    let (resumption, client) = client_config();
    let no_auth = server_config(ClientAuthType::None, false);

    issue_ticket(&resumption, &client, &no_auth);

    let pair = connect(&client, &no_auth, SERVER_NAME);
    assert!(pair.client.connection().resumed());
    assert!(pair.server.connection().resumed());

    let pair = connect(&client, &no_auth, "other.example");
    assert!(!pair.client.connection().resumed());
    assert!(!pair.server.connection().resumed());
}

/// Lowers client auth to optional for every connection. The safe API cannot see the
/// pre_shared_key extension, so this does not check for an offered ticket.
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

/// A ClientHello callback that lowers client auth to optional disables resumption of a client auth ticket.
#[test]
fn client_hello_callback_lowering_client_auth_disables_resumption() {
    let (resumption, client) = client_config();
    let opt_in = server_config(ClientAuthType::Required, true);
    let mut lowering = server_builder(ClientAuthType::Required, true);
    lowering.set_client_hello_callback(LowerClientAuth).unwrap();
    let lowering: S2NConfig = lowering.build().unwrap().into();

    issue_ticket(&resumption, &client, &opt_in);
    let pair = connect(&client, &lowering, SERVER_NAME);
    assert_full_client_auth(&pair);
}
