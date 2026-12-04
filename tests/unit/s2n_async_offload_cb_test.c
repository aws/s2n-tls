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

#include <pthread.h>

#include "api/s2n.h"
#include "error/s2n_errno.h"
#include "s2n_test.h"
#include "testlib/s2n_testlib.h"
#include "tls/s2n_async_offload.h"
#include "tls/s2n_cipher_suites.h"
#include "tls/s2n_connection.h"
#include "tls/s2n_security_policies.h"
#include "utils/s2n_safety.h"

#define S2N_ASYNC_OFFLOAD_OP_NONE 0

struct s2n_async_offload_cb_test {
    unsigned async_test : 1;
    int result;
    int invoked_count;
    struct s2n_async_offload_op *last_seen_op;
};

int s2n_async_offload_test_callback(struct s2n_connection *conn, struct s2n_async_offload_op *op, void *ctx)
{
    EXPECT_NOT_NULL(op);
    struct s2n_async_offload_cb_test *data = (struct s2n_async_offload_cb_test *) ctx;
    data->invoked_count += 1;
    data->last_seen_op = op;

    if (!data->async_test) {
        EXPECT_SUCCESS(s2n_async_offload_op_perform(op));
    }
    return data->result;
}

/* A perform that always fails. s2n_async_offload_op_perform() only advances the
 * op to S2N_ASYNC_COMPLETE on success, so using this leaves the op stuck in
 * S2N_ASYNC_INVOKED, reproducing the failed-perform state that broke teardown. */
static S2N_RESULT s2n_async_offload_test_failing_perform(struct s2n_async_offload_op *op)
{
    RESULT_BAIL(S2N_ERR_VERIFY_SIGNATURE);
}

/* Frees the heap allocation owned by the op below, so this regression test also
 * exercises the op_data_free path (and lets valgrind confirm no leak). */
static S2N_RESULT s2n_async_offload_test_op_data_free(struct s2n_async_offload_op *op)
{
    RESULT_ENSURE_REF(op);
    RESULT_GUARD_POSIX(s2n_free(&op->op_data.async_pkey_verify.signature));
    return S2N_RESULT_OK;
}

struct s2n_async_offload_test_perform_args {
    struct s2n_async_offload_op *op;
    int result;
};

static void *s2n_async_offload_test_perform_thread(void *arg)
{
    struct s2n_async_offload_test_perform_args *args = (struct s2n_async_offload_test_perform_args *) arg;
    args->result = s2n_async_offload_op_perform(args->op);
    return NULL;
}

/* Performs the op on a separate thread and joins it before returning, which forces
 * the "perform thread wins" ordering. */
static int s2n_async_offload_test_thread_wins_callback(struct s2n_connection *conn,
        struct s2n_async_offload_op *op, void *ctx)
{
    EXPECT_NOT_NULL(op);
    struct s2n_async_offload_cb_test *data = (struct s2n_async_offload_cb_test *) ctx;
    data->invoked_count += 1;

    pthread_t perform_thread = { 0 };
    struct s2n_async_offload_test_perform_args args = { .op = op, .result = S2N_FAILURE };
    EXPECT_EQUAL(pthread_create(&perform_thread, NULL, s2n_async_offload_test_perform_thread, &args), 0);
    EXPECT_EQUAL(pthread_join(perform_thread, NULL), 0);
    EXPECT_SUCCESS(args.result);

    return S2N_SUCCESS;
}

static S2N_RESULT s2n_async_offload_test_noop_perform(struct s2n_async_offload_op *op)
{
    return S2N_RESULT_OK;
}

struct s2n_async_offload_nested_test {
    struct s2n_connection *inner_conn;
    bool inner_ok;
    int inner_errno;
};

/* Stands in for a callback that calls s2n_negotiate() on another connection without
 * performing its own op. Records the nested result so the outer result is still checked. */
static int s2n_async_offload_test_nested_callback(struct s2n_connection *conn,
        struct s2n_async_offload_op *op, void *ctx)
{
    struct s2n_async_offload_nested_test *data = (struct s2n_async_offload_nested_test *) ctx;
    struct s2n_connection *inner_conn = data->inner_conn;
    data->inner_ok = s2n_result_is_ok(s2n_async_offload_cb_invoke(inner_conn, &inner_conn->async_offload_op));
    data->inner_errno = s2n_errno;
    return S2N_SUCCESS;
}

static int s2n_test_handshake_async(struct s2n_connection *server_conn, struct s2n_connection *client_conn,
        struct s2n_async_offload_cb_test *data)
{
    for (size_t retry = 0; retry < 20; retry++) {
        int ret_val = s2n_negotiate_test_server_and_client(server_conn, client_conn);

        if (ret_val != S2N_SUCCESS && s2n_errno == S2N_ERR_ASYNC_BLOCKED) {
            /* Handshake remains blocked as long as op_perform() is not invoked. */
            EXPECT_FAILURE_WITH_ERRNO(s2n_negotiate_test_server_and_client(server_conn, client_conn),
                    S2N_ERR_ASYNC_BLOCKED);

            EXPECT_SUCCESS(s2n_async_offload_op_perform(data->last_seen_op));
            /* Each operation can only be performed once. */
            EXPECT_FAILURE_WITH_ERRNO(s2n_async_offload_op_perform(data->last_seen_op), S2N_ERR_INVALID_STATE);
        } else {
            return ret_val;
        }
    }

    FAIL_MSG("Async offload operation does not terminate");
}

int main(int argc, char *argv[])
{
    BEGIN_TEST();

    DEFER_CLEANUP(struct s2n_cert_chain_and_key *chain_and_key = NULL, s2n_cert_chain_and_key_ptr_free);
    EXPECT_SUCCESS(s2n_test_cert_chain_and_key_new(&chain_and_key,
            S2N_DEFAULT_TEST_CERT_CHAIN, S2N_DEFAULT_TEST_PRIVATE_KEY));

    /* Safety Check */
    {
        struct s2n_async_offload_cb_test test_data = { 0 };
        EXPECT_FAILURE_WITH_ERRNO(
                s2n_config_set_async_offload_callback(NULL, S2N_ASYNC_OFFLOAD_ALLOW_ALL,
                        s2n_async_offload_test_callback, &test_data),
                S2N_ERR_NULL);

        DEFER_CLEANUP(struct s2n_config *test_config = s2n_config_new(), s2n_config_ptr_free);
        EXPECT_NOT_NULL(test_config);
        EXPECT_EQUAL(test_config->async_offload_allow_list, S2N_ASYNC_OFFLOAD_OP_NONE);
        EXPECT_FAILURE_WITH_ERRNO(
                s2n_config_set_async_offload_callback(test_config, S2N_ASYNC_OFFLOAD_ALLOW_ALL,
                        NULL, &test_data),
                S2N_ERR_NULL);

        EXPECT_SUCCESS(s2n_config_set_async_offload_callback(test_config, S2N_ASYNC_OFFLOAD_PKEY_VERIFY,
                s2n_async_offload_test_callback, &test_data));
        EXPECT_TRUE(s2n_async_offload_op_is_in_allow_list(test_config, S2N_ASYNC_OFFLOAD_PKEY_VERIFY));

        EXPECT_FAILURE_WITH_ERRNO(s2n_async_offload_op_perform(NULL), S2N_ERR_NULL);
        struct s2n_async_offload_op test_op = { 0 };
        EXPECT_FAILURE_WITH_ERRNO(s2n_async_offload_op_perform(&test_op), S2N_ERR_INVALID_STATE);
    }

    /* clang-format off */
    struct s2n_async_offload_test_case {
        bool async_test;
        s2n_async_offload_op_type allow_list;
        int cb_return;
        int cb_invoked;
        bool client_auth;
        s2n_error expected_error;
    } test_cases[] = {
        /* Default option: no op type is allowed. */
        {
            .async_test = false,
            .allow_list = S2N_ASYNC_OFFLOAD_OP_NONE,
            .cb_return = S2N_SUCCESS,
            .cb_invoked = 0,
            .client_auth = true,
            .expected_error = S2N_ERR_OK,
        },
        /* Test a random value that has not been used by any op type. */
        /* Changing return value does not fail the handshake because the callback is not invoked. */
        {
            .async_test = false,
            .allow_list = 0x70000000,
            .cb_return = S2N_FAILURE,
            .cb_invoked = 0,
            .client_auth = true,
            .expected_error = S2N_ERR_OK,
        },
        /* Async PKEY_VERIFY allowed. Client auth enabled. A successful handshake performs pkey_verify() twice. */
        {
            .async_test = false,
            .allow_list = S2N_ASYNC_OFFLOAD_PKEY_VERIFY,
            .cb_return = S2N_SUCCESS,
            .cb_invoked = 2,
            .client_auth = true,
            .expected_error = S2N_ERR_OK,
        },
        /* Any op type is allowed. Handshake failed because the callback failed in the first attempt. */
        {
            .async_test = false,
            .allow_list = S2N_ASYNC_OFFLOAD_ALLOW_ALL,
            .cb_return = S2N_FAILURE,
            .cb_invoked = 1,
            .client_auth = true,
            .expected_error = S2N_ERR_CANCELLED,
        },
        /* Client auth is enabled. pkey_verify() is performed by both server side and client side. */
        {
            .async_test = true,
            .allow_list = S2N_ASYNC_OFFLOAD_PKEY_VERIFY,
            .cb_return = S2N_SUCCESS,
            .cb_invoked = 2,
            .client_auth = true,
            .expected_error = S2N_ERR_ASYNC_BLOCKED,
        },
        /* Client auth is not enabled. pkey_verify() is performed only by client side. */
        {
            .async_test = true,
            .allow_list = S2N_ASYNC_OFFLOAD_ALLOW_ALL,
            .cb_return = S2N_SUCCESS,
            .cb_invoked = 1,
            .client_auth = false,
            .expected_error = S2N_ERR_ASYNC_BLOCKED,
        },
    };
    /* clang-format on */

    /* Test with both TLS 1.2 and TLS 1.3 policies */
    const char *versions[] = { "20240501", "default_tls13" };

    for (int test_idx = 0; test_idx < s2n_array_len(test_cases); test_idx++) {
        for (int version_idx = 0; version_idx < s2n_array_len(versions); version_idx++) {
            DEFER_CLEANUP(struct s2n_config *config = s2n_config_new(), s2n_config_ptr_free);
            EXPECT_NOT_NULL(config);
            EXPECT_SUCCESS(s2n_config_add_cert_chain_and_key_to_store(config, chain_and_key));
            EXPECT_SUCCESS(s2n_config_set_verification_ca_location(config, S2N_DEFAULT_TEST_CERT_CHAIN, NULL));
            EXPECT_SUCCESS(s2n_config_set_cipher_preferences(config, versions[version_idx]));

            struct s2n_async_offload_test_case test_case = test_cases[test_idx];
            if (test_case.client_auth) {
                EXPECT_SUCCESS(s2n_config_set_client_auth_type(config, S2N_CERT_AUTH_REQUIRED));
            }

            struct s2n_async_offload_cb_test data = { .async_test = test_case.async_test, .result = test_case.cb_return };
            if (test_case.allow_list != S2N_ASYNC_OFFLOAD_OP_NONE) {
                EXPECT_SUCCESS(s2n_config_set_async_offload_callback(config, test_case.allow_list,
                        s2n_async_offload_test_callback, &data));
            }

            DEFER_CLEANUP(struct s2n_connection *server_conn = s2n_connection_new(S2N_SERVER), s2n_connection_ptr_free);
            EXPECT_NOT_NULL(server_conn);
            EXPECT_SUCCESS(s2n_connection_set_config(server_conn, config));

            DEFER_CLEANUP(struct s2n_connection *client_conn = s2n_connection_new(S2N_CLIENT), s2n_connection_ptr_free);
            EXPECT_NOT_NULL(client_conn);
            EXPECT_SUCCESS(s2n_connection_set_config(client_conn, config));
            EXPECT_SUCCESS(s2n_connection_set_blinding(client_conn, S2N_SELF_SERVICE_BLINDING));
            EXPECT_SUCCESS(s2n_set_server_name(client_conn, "localhost"));

            DEFER_CLEANUP(struct s2n_test_io_pair io_pair = { 0 }, s2n_io_pair_close);
            EXPECT_SUCCESS(s2n_io_pair_init_non_blocking(&io_pair));
            EXPECT_SUCCESS(s2n_connection_set_io_pair(client_conn, &io_pair));
            EXPECT_SUCCESS(s2n_connection_set_io_pair(server_conn, &io_pair));

            s2n_error expected_error = test_case.expected_error;
            if (test_case.async_test) {
                EXPECT_SUCCESS(s2n_test_handshake_async(server_conn, client_conn, &data));
            } else if (expected_error == S2N_ERR_OK) {
                EXPECT_SUCCESS(s2n_negotiate_test_server_and_client(server_conn, client_conn));
            } else {
                EXPECT_FAILURE_WITH_ERRNO(s2n_negotiate_test_server_and_client(server_conn, client_conn), expected_error);
            }
            EXPECT_EQUAL(data.invoked_count, test_case.cb_invoked);

            if (s2n_is_tls13_fully_supported() && version_idx == 1) {
                EXPECT_EQUAL(s2n_connection_get_actual_protocol_version(server_conn), S2N_TLS13);
            } else {
                EXPECT_EQUAL(s2n_connection_get_actual_protocol_version(server_conn), S2N_TLS12);
            }
        }
    }

    /* Regression test: an offloaded op must block s2n_negotiate(), even if the perform
     * thread finishes before the callback returns. Previously s2n-tls read op->async_state
     * while that thread wrote it, and could complete the handshake inline. */
    for (size_t version_idx = 0; version_idx < s2n_array_len(versions); version_idx++) {
        DEFER_CLEANUP(struct s2n_config *config = s2n_config_new(), s2n_config_ptr_free);
        EXPECT_NOT_NULL(config);
        EXPECT_SUCCESS(s2n_config_add_cert_chain_and_key_to_store(config, chain_and_key));
        EXPECT_SUCCESS(s2n_config_set_verification_ca_location(config, S2N_DEFAULT_TEST_CERT_CHAIN, NULL));
        EXPECT_SUCCESS(s2n_config_set_cipher_preferences(config, versions[version_idx]));
        EXPECT_SUCCESS(s2n_config_set_client_auth_type(config, S2N_CERT_AUTH_REQUIRED));

        struct s2n_async_offload_cb_test data = { 0 };
        EXPECT_SUCCESS(s2n_config_set_async_offload_callback(config, S2N_ASYNC_OFFLOAD_PKEY_VERIFY,
                s2n_async_offload_test_thread_wins_callback, &data));

        DEFER_CLEANUP(struct s2n_connection *server_conn = s2n_connection_new(S2N_SERVER), s2n_connection_ptr_free);
        EXPECT_NOT_NULL(server_conn);
        EXPECT_SUCCESS(s2n_connection_set_config(server_conn, config));

        DEFER_CLEANUP(struct s2n_connection *client_conn = s2n_connection_new(S2N_CLIENT), s2n_connection_ptr_free);
        EXPECT_NOT_NULL(client_conn);
        EXPECT_SUCCESS(s2n_connection_set_config(client_conn, config));
        EXPECT_SUCCESS(s2n_connection_set_blinding(client_conn, S2N_SELF_SERVICE_BLINDING));
        EXPECT_SUCCESS(s2n_set_server_name(client_conn, "localhost"));

        DEFER_CLEANUP(struct s2n_test_io_pair io_pair = { 0 }, s2n_io_pair_close);
        EXPECT_SUCCESS(s2n_io_pair_init_non_blocking(&io_pair));
        EXPECT_SUCCESS(s2n_connection_set_io_pair(client_conn, &io_pair));
        EXPECT_SUCCESS(s2n_connection_set_io_pair(server_conn, &io_pair));

        /* Every offloaded op blocks exactly once; retrying then makes progress
         * because the perform thread has already completed the op. */
        int blocked_count = 0;
        bool handshake_done = false;
        for (size_t retry = 0; retry < 20 && !handshake_done; retry++) {
            if (s2n_negotiate_test_server_and_client(server_conn, client_conn) == S2N_SUCCESS) {
                handshake_done = true;
            } else {
                EXPECT_EQUAL(s2n_errno, S2N_ERR_ASYNC_BLOCKED);
                blocked_count++;
            }
        }
        EXPECT_TRUE(handshake_done);

        /* With client auth, pkey_verify is offloaded on both the client and the server. */
        EXPECT_EQUAL(data.invoked_count, 2);
        EXPECT_EQUAL(blocked_count, data.invoked_count);
    }

    /* Regression test: a nested async offload callback is rejected, and cannot make the
     * outer op continue without being performed. */
    {
        /* The inner callback performs its op inline. */
        struct s2n_async_offload_cb_test inner_data = { .async_test = false, .result = S2N_SUCCESS };
        DEFER_CLEANUP(struct s2n_config *inner_config = s2n_config_new(), s2n_config_ptr_free);
        EXPECT_NOT_NULL(inner_config);
        EXPECT_SUCCESS(s2n_config_set_async_offload_callback(inner_config, S2N_ASYNC_OFFLOAD_PKEY_VERIFY,
                s2n_async_offload_test_callback, &inner_data));
        DEFER_CLEANUP(struct s2n_connection *inner_conn = s2n_connection_new(S2N_SERVER), s2n_connection_ptr_free);
        EXPECT_NOT_NULL(inner_conn);
        EXPECT_SUCCESS(s2n_connection_set_config(inner_conn, inner_config));
        struct s2n_async_offload_op *inner_op = &inner_conn->async_offload_op;
        inner_op->conn = inner_conn;
        inner_op->type = S2N_ASYNC_OFFLOAD_PKEY_VERIFY;
        inner_op->perform = s2n_async_offload_test_noop_perform;
        inner_op->op_data_free = s2n_async_offload_test_op_data_free;

        struct s2n_async_offload_nested_test outer_data = { .inner_conn = inner_conn };
        DEFER_CLEANUP(struct s2n_config *outer_config = s2n_config_new(), s2n_config_ptr_free);
        EXPECT_NOT_NULL(outer_config);
        EXPECT_SUCCESS(s2n_config_set_async_offload_callback(outer_config, S2N_ASYNC_OFFLOAD_PKEY_VERIFY,
                s2n_async_offload_test_nested_callback, &outer_data));
        DEFER_CLEANUP(struct s2n_connection *outer_conn = s2n_connection_new(S2N_SERVER), s2n_connection_ptr_free);
        EXPECT_NOT_NULL(outer_conn);
        EXPECT_SUCCESS(s2n_connection_set_config(outer_conn, outer_config));
        outer_conn->async_offload_op.perform = s2n_async_offload_test_failing_perform;
        outer_conn->async_offload_op.op_data_free = s2n_async_offload_test_op_data_free;

        EXPECT_ERROR_WITH_ERRNO(s2n_async_offload_cb_invoke(outer_conn, &outer_conn->async_offload_op),
                S2N_ERR_ASYNC_BLOCKED);
        EXPECT_FALSE(outer_data.inner_ok);
        EXPECT_EQUAL(outer_data.inner_errno, S2N_ERR_REENTRANCY);
    }

    /* Regression test: a failed s2n_async_offload_op_perform() leaves the op in
     * S2N_ASYNC_INVOKED. s2n_connection_free() must still fully tear the
     * connection down (returning S2N_SUCCESS) rather than short-circuiting on the
     * in-flight op and leaking the connection. */
    {
        struct s2n_connection *conn = s2n_connection_new(S2N_SERVER);
        EXPECT_NOT_NULL(conn);

        struct s2n_async_offload_op *op = &conn->async_offload_op;
        op->conn = conn;
        op->type = S2N_ASYNC_OFFLOAD_PKEY_VERIFY;
        op->perform = s2n_async_offload_test_failing_perform;
        op->op_data_free = s2n_async_offload_test_op_data_free;

        /* Give the op some owned data so teardown has something real to free. */
        uint8_t sig_bytes[] = "test-signature";
        EXPECT_SUCCESS(s2n_alloc(&op->op_data.async_pkey_verify.signature, sizeof(sig_bytes)));

        /* Drive the op to INVOKED, then fail perform. Because perform fails, the
         * op stays INVOKED instead of advancing to COMPLETE. */
        op->async_state = S2N_ASYNC_INVOKED;
        EXPECT_FAILURE_WITH_ERRNO(s2n_async_offload_op_perform(op), S2N_ERR_VERIFY_SIGNATURE);
        EXPECT_EQUAL(op->async_state, S2N_ASYNC_INVOKED);

        /* The fix: teardown is not short-circuited by the in-flight op. */
        EXPECT_SUCCESS(s2n_connection_free(conn));
    }

    END_TEST();
}
