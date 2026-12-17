#!/usr/bin/env bash

# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

# Generates a leaf whose subject equals its issuer's subject, signed by the CA with SHA-256.

# immediately bail if any command fails
set -e

echo "generating CA"
openssl req -new -noenc -x509 \
        -newkey ec \
        -pkeyopt ec_paramgen_curve:P-384 \
        -keyout ca-key.pem \
        -out ca-cert.pem \
        -days 65536 \
        -SHA384 \
        -subj "/C=US/CN=root" \
        -addext "basicConstraints = critical,CA:true" \
        -addext "keyUsage = critical,keyCertSign"

echo "generating leaf private key and CSR"
openssl req -new -noenc \
        -newkey ec \
        -pkeyopt ec_paramgen_curve:P-384 \
        -keyout leaf-key.pem \
        -out leaf.csr \
        -subj "/C=US/CN=root" \
        -addext "subjectAltName = DNS:localhost"

echo "generating leaf certificate and signing it"
openssl x509 -days 65536 \
        -req -in leaf.csr \
        -SHA256 \
        -CA ca-cert.pem \
        -CAkey ca-key.pem \
        -CAcreateserial \
        -out leaf-cert.pem \
        -copy_extensions=copyall

echo "verifying leaf certificate"
openssl verify -CAfile ca-cert.pem leaf-cert.pem

# certificate signing requests are never used after the certs are generated
rm leaf.csr
rm ca-cert.srl

# the private keys are never needed after signing
rm ca-key.pem
rm leaf-key.pem
