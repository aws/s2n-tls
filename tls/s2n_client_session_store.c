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

#include "tls/s2n_client_session_store.h"

#include "error/s2n_errno.h"
#include "tls/s2n_config.h"
#include "tls/s2n_connection.h"
#include "tls/s2n_handshake.h"
#include "tls/s2n_tls13.h"

int s2n_config_set_take_session_cb(struct s2n_config *config, s2n_take_session_fn callback, void *ctx)
{
    POSIX_ENSURE_MUT(config);
    config->take_session_cb = callback;
    config->take_session_ctx = ctx;
    return S2N_SUCCESS;
}

int s2n_config_set_set_kx_hint_cb(struct s2n_config *config, s2n_set_kx_hint_fn callback, void *ctx)
{
    POSIX_ENSURE_MUT(config);
    config->set_kx_hint_cb = callback;
    config->set_kx_hint_ctx = ctx;
    return S2N_SUCCESS;
}

int s2n_config_set_store_kx_hint_cb(struct s2n_config *config, s2n_store_kx_hint_fn callback, void *ctx)
{
    POSIX_ENSURE_MUT(config);
    config->store_kx_hint_cb = callback;
    config->store_kx_hint_ctx = ctx;
    return S2N_SUCCESS;
}

int s2n_connection_set_kx_hint(struct s2n_connection *conn, uint16_t kx_hint)
{
    POSIX_ENSURE_REF(conn);
    POSIX_ENSURE(conn->mode == S2N_CLIENT, S2N_ERR_SERVER_MODE);
    conn->kx_hint = kx_hint;
    return S2N_SUCCESS;
}

S2N_RESULT s2n_client_session_store_on_client_hello(struct s2n_connection *conn)
{
    RESULT_ENSURE_REF(conn);
    struct s2n_config *config = conn->config;
    RESULT_ENSURE_REF(config);

    /* Only the initial ClientHello asks for a session and kx hint. The ClientHello
     * sent after a HelloRetryRequest must keep the session offered by the first one,
     * and a renegotiation handshake runs on a connection that already completed a handshake.
     */
    if (s2n_is_hello_retry_handshake(conn) || s2n_handshake_is_renegotiation(conn)) {
        return S2N_RESULT_OK;
    }

    /* A session or PSK set directly on the connection takes precedence */
    bool session_set = conn->set_session || conn->psk_params.psk_list.len > 0;
    if (config->take_session_cb && !session_set) {
        RESULT_ENSURE(config->take_session_cb(conn, config->take_session_ctx) >= S2N_SUCCESS,
                S2N_ERR_CANCELLED);
    }

    /* A kx hint set directly on the connection takes precedence */
    if (config->set_kx_hint_cb && conn->kx_hint == 0) {
        RESULT_ENSURE(config->set_kx_hint_cb(conn, config->set_kx_hint_ctx) >= S2N_SUCCESS,
                S2N_ERR_CANCELLED);
    }

    return S2N_RESULT_OK;
}

S2N_RESULT s2n_client_session_store_on_handshake_complete(struct s2n_connection *conn)
{
    RESULT_ENSURE_REF(conn);
    struct s2n_config *config = conn->config;

    if (conn->mode != S2N_CLIENT || config == NULL || config->store_kx_hint_cb == NULL) {
        return S2N_RESULT_OK;
    }

    /* s2n_negotiate can return success before the handshake is complete, for example
     * when it pauses for early data. It also keeps returning success after the
     * handshake completes, so only the first success after completion counts.
     */
    if (!s2n_handshake_is_complete(conn) || conn->kx_hint_stored) {
        return S2N_RESULT_OK;
    }
    conn->kx_hint_stored = true;

    /* Only TLS1.3 uses key shares. Only an authenticated server may set the kx hint:
     * otherwise an attacker could make the client offer a weaker key share to the
     * real server in later handshakes.
     */
    if (conn->actual_protocol_version < S2N_TLS13 || conn->x509_validator.skip_cert_validation) {
        return S2N_RESULT_OK;
    }

    /* Exactly one of these is set after a successful TLS1.3 handshake */
    const struct s2n_kem_group *kem_group = conn->kex_params.server_kem_group_params.kem_group;
    const struct s2n_ecc_named_curve *curve = conn->kex_params.server_ecc_evp_params.negotiated_curve;
    uint16_t kx_hint = 0;
    if (kem_group) {
        kx_hint = kem_group->iana_id;
    } else if (curve) {
        kx_hint = curve->iana_id;
    } else {
        return S2N_RESULT_OK;
    }

    /* The handshake already succeeded, so a failure to store the kx hint is not an error */
    (void) config->store_kx_hint_cb(conn, config->store_kx_hint_ctx, kx_hint);

    return S2N_RESULT_OK;
}
