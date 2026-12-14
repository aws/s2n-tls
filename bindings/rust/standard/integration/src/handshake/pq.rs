// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use crate::{
    capability_check::{required_capability, Capability},
    utilities::certs::{self, CertMaterials},
};
use openssl::ssl::SslContextBuilder;
use s2n_tls::{
    enums::SignatureAlgorithm,
    security::{Policy, DEFAULT_PQ},
};
use tls_harness::{
    cohort::{s2n_tls::HostNameHandler, OpenSslConnection, S2NConnection},
    harness::TlsConfigBuilderPair,
    TlsConnPair,
};

#[test]
fn s2n_mldsa_client() {
    required_capability(&[Capability::MLDsa], || {
        let mldsa87 = &certs::ML_DSA_87;

        let mut pair: TlsConnPair<S2NConnection, OpenSslConnection> = {
            let mut configs =
                TlsConfigBuilderPair::<s2n_tls::config::Builder, SslContextBuilder>::default();

            // Setup s2n-tls client with 20250721, which supports ML-DSA
            configs
                .client
                .set_security_policy(&Policy::from_version("20250721").unwrap())
                .unwrap();
            configs.client.set_max_blinding_delay(0).unwrap();

            // This test uses the RFC ML-DSA certificate ("LAMPS WG").
            // In the 20250721 / MLDSA path the expected hostname
            // is "LAMPS WG", so we install a host-verify callback that
            // accepts that value.
            configs
                .client
                .set_verify_host_callback(HostNameHandler::new("LAMPS WG"))
                .unwrap();
            configs.client.trust_pem(&mldsa87.ca()).unwrap();

            // Setup OpenSSL server with ML-DSA certs
            configs
                .server
                .set_private_key_file(&mldsa87.server_key_path, openssl::ssl::SslFiletype::PEM)
                .unwrap();
            configs
                .server
                .set_certificate_chain_file(&mldsa87.server_chain_path)
                .unwrap();

            configs.connection_pair()
        };

        pair.handshake().unwrap();

        let conn = pair.client.connection();
        assert_eq!(
            conn.selected_signature_algorithm().unwrap(),
            SignatureAlgorithm::MLDSA
        );
    });
}

#[test]
fn s2n_mldsa_server() {
    required_capability(&[Capability::MLDsa], || {
        let mldsa87 = &certs::ML_DSA_87;

        let mut pair: TlsConnPair<OpenSslConnection, S2NConnection> = {
            let mut configs =
                TlsConfigBuilderPair::<SslContextBuilder, s2n_tls::config::Builder>::default_without_certs();

            // Setup OpenSSL client
            configs.client.set_ca_file(&mldsa87.ca_path).unwrap();

            // Setup s2n-tls server with ML-DSA certs
            configs
                .server
                .set_security_policy(&Policy::from_version("20250721").unwrap())
                .unwrap();
            configs.server.set_max_blinding_delay(0).unwrap();
            configs
                .server
                .load_pem(&mldsa87.server_chain(), &mldsa87.server_key())
                .unwrap();

            configs.connection_pair()
        };

        pair.handshake().unwrap();

        let conn = pair.server.connection();
        // TODO: use `signature_scheme` api after https://github.com/aws/s2n-tls/pull/5708
        // is merged
        assert_eq!(
            conn.selected_signature_algorithm().unwrap(),
            SignatureAlgorithm::MLDSA
        );
    });
}

#[test]
fn s2n_mlkem_client() {
    required_capability(&[Capability::MLKem], || {
        let certs = CertMaterials::from_permutation("ec_ecdsa_p256_sha384");

        let mut pair: TlsConnPair<S2NConnection, OpenSslConnection> = {
            let mut configs =
                TlsConfigBuilderPair::<s2n_tls::config::Builder, SslContextBuilder>::default();

            // Setup s2n-tls client with 20250721, which supports ML-DSA
            configs.client.set_security_policy(&DEFAULT_PQ).unwrap();
            configs.client.set_max_blinding_delay(0).unwrap();
            configs.client.trust_pem(&certs.ca()).unwrap();

            // Setup OpenSSL server restricted to SecP384r1MLKEM1024
            configs
                .server
                .set_private_key_file(&certs.server_key_path, openssl::ssl::SslFiletype::PEM)
                .unwrap();
            configs
                .server
                .set_certificate_chain_file(&certs.server_chain_path)
                .unwrap();
            configs
                .server
                .set_groups_list("SecP384r1MLKEM1024")
                .unwrap();

            configs.connection_pair()
        };

        pair.handshake().unwrap();

        let conn = pair.client.connection();
        let kem_group = conn.kem_group_name().unwrap();
        assert_eq!(kem_group, "SecP384r1MLKEM1024");
    });
}

#[test]
fn s2n_mlkem_server() {
    required_capability(&[Capability::MLKem], || {
        let certs = CertMaterials::from_permutation("ec_ecdsa_p256_sha384");

        let mut pair: TlsConnPair<OpenSslConnection, S2NConnection> = {
            let mut configs =
                TlsConfigBuilderPair::<SslContextBuilder, s2n_tls::config::Builder>::default_without_certs();

            // Setup OpenSSL client restricted to SecP384r1MLKEM1024
            configs.client.set_ca_file(&certs.ca_path).unwrap();
            configs
                .client
                .set_groups_list("SecP384r1MLKEM1024")
                .unwrap();

            // Setup s2n-tls server
            configs.server.set_security_policy(&DEFAULT_PQ).unwrap();
            configs.server.set_max_blinding_delay(0).unwrap();
            configs
                .server
                .load_pem(&certs.server_chain(), &certs.server_key())
                .unwrap();

            configs.connection_pair()
        };

        pair.handshake().unwrap();

        let conn = pair.server.connection();
        let kem_group = conn.kem_group_name().unwrap();
        assert_eq!(kem_group, "SecP384r1MLKEM1024");
    });
}

#[test]
fn s2n_pure_mlkem768_client() {
    required_capability(&[Capability::Tls13, Capability::MLKem], || {
        let mut configs =
            TlsConfigBuilderPair::<s2n_tls::config::Builder, SslContextBuilder>::default();
        configs
            .client
            .set_security_policy(&Policy::from_version("test_pq_only").unwrap())
            .unwrap();
        configs.server.set_groups_list("MLKEM768").unwrap();

        let mut pair: TlsConnPair<S2NConnection, OpenSslConnection> = configs.connection_pair();
        pair.handshake().unwrap();
        assert_eq!(
            pair.client.connection().selected_key_exchange_group(),
            Some("MLKEM768")
        );
    });
}

#[test]
fn s2n_pure_mlkem768_server() {
    required_capability(&[Capability::Tls13, Capability::MLKem], || {
        let mut configs =
            TlsConfigBuilderPair::<SslContextBuilder, s2n_tls::config::Builder>::default();
        configs.client.set_groups_list("MLKEM768").unwrap();
        configs
            .server
            .set_security_policy(&Policy::from_version("test_pq_only").unwrap())
            .unwrap();

        let mut pair: TlsConnPair<OpenSslConnection, S2NConnection> = configs.connection_pair();
        pair.handshake().unwrap();
        assert_eq!(
            pair.server.connection().selected_key_exchange_group(),
            Some("MLKEM768")
        );
    });
}

#[test]
fn s2n_pure_mlkem_client() {
    required_capability(&[Capability::MLKem, Capability::MLDsa], || {
        let mldsa87 = &certs::ML_DSA_87;

        let mut pair: TlsConnPair<S2NConnection, OpenSslConnection> = {
            let mut configs =
                TlsConfigBuilderPair::<s2n_tls::config::Builder, SslContextBuilder>::default();

            // Setup s2n-tls client with CNSA 2.0 policy
            let cnsa2_policy = Policy::from_version("cnsa_2").unwrap();
            configs.client.set_security_policy(&cnsa2_policy).unwrap();
            configs.client.set_max_blinding_delay(0).unwrap();
            // This test uses the RFC ML-DSA certificate with the hostname "LAMPS WG".
            configs
                .client
                .set_verify_host_callback(HostNameHandler::new("LAMPS WG"))
                .unwrap();
            configs.client.set_max_blinding_delay(0).unwrap();
            configs.client.trust_pem(&mldsa87.ca()).unwrap();

            // Setup OpenSSL server restricted to MLKEM1024
            configs
                .server
                .set_private_key_file(&mldsa87.server_key_path, openssl::ssl::SslFiletype::PEM)
                .unwrap();
            configs
                .server
                .set_certificate_chain_file(&mldsa87.server_chain_path)
                .unwrap();
            configs.server.set_groups_list("MLKEM1024").unwrap();

            configs.connection_pair()
        };

        pair.handshake().unwrap();

        let conn = pair.client.connection();
        let kem_group = conn.kem_group_name().unwrap();
        assert_eq!(kem_group, "MLKEM1024");
        assert_eq!(conn.signature_scheme(), Some("mldsa87"));
    });
}

#[test]
fn s2n_pure_mlkem_server() {
    required_capability(&[Capability::MLKem, Capability::MLDsa], || {
        let mldsa87 = &certs::ML_DSA_87;

        let mut pair: TlsConnPair<OpenSslConnection, S2NConnection> = {
            let mut configs =
                TlsConfigBuilderPair::<SslContextBuilder, s2n_tls::config::Builder>::default_without_certs();

            // Setup OpenSSL client restricted to MLKEM1024
            configs.client.set_ca_file(&mldsa87.ca_path).unwrap();
            configs.client.set_groups_list("MLKEM1024").unwrap();

            // Setup s2n-tls server with CNSA 2.0 policy
            let cnsa2_policy = Policy::from_version("cnsa_2").unwrap();
            configs.server.set_security_policy(&cnsa2_policy).unwrap();
            configs.server.set_max_blinding_delay(0).unwrap();
            configs
                .server
                .load_pem(&mldsa87.server_chain(), &mldsa87.server_key())
                .unwrap();

            configs.connection_pair()
        };

        pair.handshake().unwrap();

        let conn = pair.server.connection();
        let kem_group = conn.kem_group_name().unwrap();
        assert_eq!(kem_group, "MLKEM1024");
        assert_eq!(conn.signature_scheme(), Some("mldsa87"));
    });
}
