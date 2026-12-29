/*
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may not use this file except in compliance with the License.
 * A copy of the License is located at
 *
 *  http://aws.amazon.com/apache2.0
 *
 * or in the "license" file accompanying this file. This file is distributed
 * on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either
 * express or implied. See the License for the specific language governing
 * permissions and limitations under the License.
 */

#pragma once

#include <s2n.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Called before the client writes its initial ClientHello, so that the application
 * can call `s2n_connection_set_session()` with a cached session.
 *
 * Not called for the ClientHello sent after a HelloRetryRequest, for renegotiation
 * handshakes, or if a session or PSK was already set on the connection.
 *
 * @param conn The client connection.
 * @param ctx The context passed to `s2n_config_set_take_session_cb()`.
 * @returns S2N_SUCCESS to continue the handshake, or S2N_FAILURE to fail it.
 *          A missing or unusable cached session should not fail the handshake.
 */
typedef int (*s2n_take_session_fn)(struct s2n_connection *conn, void *ctx);

/**
 * Called before the client writes its initial ClientHello, so that the application
 * can call `s2n_connection_set_kx_hint()` with a cached kx hint.
 *
 * Not called for the ClientHello sent after a HelloRetryRequest, for renegotiation
 * handshakes, or if a kx hint was already set on the connection.
 *
 * @param conn The client connection.
 * @param ctx The context passed to `s2n_config_set_set_kx_hint_cb()`.
 * @returns S2N_SUCCESS to continue the handshake, or S2N_FAILURE to fail it.
 */
typedef int (*s2n_set_kx_hint_fn)(struct s2n_connection *conn, void *ctx);

/**
 * Called once after a TLS1.3 client handshake completes, with the IANA value of
 * the negotiated group as the kx hint for later handshakes.
 *
 * Not called if certificate validation is disabled, because an unauthenticated
 * server chose the group.
 *
 * @param conn The client connection.
 * @param ctx The context passed to `s2n_config_set_store_kx_hint_cb()`.
 * @param kx_hint The IANA value of the negotiated group.
 * @returns The return value is ignored. The handshake already succeeded, and failing
 *          to store the kx hint only means a later handshake can't use it.
 */
typedef int (*s2n_store_kx_hint_fn)(struct s2n_connection *conn, void *ctx, uint16_t kx_hint);

/**
 * Sets the callback that supplies a cached session to new client connections.
 *
 * @param config The configuration object being updated.
 * @param callback The callback, or NULL to remove it.
 * @param ctx A pointer passed to the callback.
 * @returns S2N_SUCCESS on success. S2N_FAILURE on failure.
 */
S2N_API int s2n_config_set_take_session_cb(struct s2n_config *config, s2n_take_session_fn callback, void *ctx);

/**
 * Sets the callback that supplies a cached kx hint to new client connections.
 *
 * @param config The configuration object being updated.
 * @param callback The callback, or NULL to remove it.
 * @param ctx A pointer passed to the callback.
 * @returns S2N_SUCCESS on success. S2N_FAILURE on failure.
 */
S2N_API int s2n_config_set_set_kx_hint_cb(struct s2n_config *config, s2n_set_kx_hint_fn callback, void *ctx);

/**
 * Sets the callback that receives the kx hint from completed client handshakes.
 *
 * @param config The configuration object being updated.
 * @param callback The callback, or NULL to remove it.
 * @param ctx A pointer passed to the callback.
 * @returns S2N_SUCCESS on success. S2N_FAILURE on failure.
 */
S2N_API int s2n_config_set_store_kx_hint_cb(struct s2n_config *config, s2n_store_kx_hint_fn callback, void *ctx);

/**
 * Sets the kx hint: the group the client sends a key share for in its initial ClientHello.
 *
 * A curve replaces the default ECC key share and a KEM group (hybrid or pure PQ)
 * replaces the default PQ key share. The other key share and the supported_groups
 * extension are unchanged.
 *
 * The kx hint is checked against the security policy when the ClientHello is written.
 * If the policy doesn't support the group, the default key shares are sent.
 *
 * @param conn The client connection.
 * @param kx_hint The IANA value of the group. 0 clears the kx hint.
 * @returns S2N_SUCCESS on success. S2N_FAILURE on failure.
 */
S2N_API int s2n_connection_set_kx_hint(struct s2n_connection *conn, uint16_t kx_hint);

#ifdef __cplusplus
}
#endif
