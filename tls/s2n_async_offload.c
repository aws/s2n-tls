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
#include "tls/s2n_async_offload.h"

#include "api/s2n.h"
#include "crypto/s2n_hash.h"
#include "crypto/s2n_signature.h"
#include "error/s2n_errno.h"
#include "tls/s2n_connection.h"
#include "tls/s2n_handshake.h"
#include "utils/s2n_blob.h"
#include "utils/s2n_mem.h"
#include "utils/s2n_result.h"
#include "utils/s2n_safety.h"

/* An op performed on another thread must always block s2n_negotiate(), even if it finishes
 * first. stored_op is the op whose callback is running on this thread, and op_performed_inline
 * is set when op_perform() is called with that op (inline), on the s2n_negotiate() thread.
 * A perform on another thread sees its own stored_op (NULL) and never sets the flag.
 * Both variables are thread-local. */
static __thread struct s2n_async_offload_op *stored_op = NULL;
static __thread bool op_performed_inline = false;

S2N_RESULT s2n_async_offload_cb_invoke(struct s2n_connection *conn, struct s2n_async_offload_op *op)
{
    RESULT_ENSURE_REF(conn);
    RESULT_ENSURE_REF(conn->config);
    RESULT_ENSURE_REF(conn->config->async_offload_cb);

    RESULT_ENSURE_REF(op);
    RESULT_ENSURE_REF(op->perform);
    RESULT_ENSURE_REF(op->op_data_free);
    RESULT_ENSURE(op->async_state == S2N_ASYNC_NOT_INVOKED, S2N_ERR_ASYNC_MORE_THAN_ONE);
    /* Reject nested callbacks (e.g. the callback negotiates another connection) */
    RESULT_ENSURE(stored_op == NULL, S2N_ERR_REENTRANCY);

    op->async_state = S2N_ASYNC_INVOKED;

    stored_op = op;
    op_performed_inline = false;
    int cb_result = conn->config->async_offload_cb(conn, op, conn->config->async_offload_ctx);
    stored_op = NULL;

    RESULT_ENSURE(cb_result == S2N_SUCCESS, S2N_ERR_CANCELLED);

    /* Continue only if the callback performed the op inline. Otherwise, block s2n_negotiate. */
    if (op_performed_inline) {
        return S2N_RESULT_OK;
    }
    RESULT_BAIL(S2N_ERR_ASYNC_BLOCKED);
}

int s2n_async_offload_op_perform(struct s2n_async_offload_op *op)
{
    POSIX_ENSURE_REF(op);
    POSIX_ENSURE(op->async_state == S2N_ASYNC_INVOKED, S2N_ERR_INVALID_STATE);
    POSIX_ENSURE(op->type != 0, S2N_ERR_INVALID_STATE);

    POSIX_ENSURE_REF(op->conn);
    POSIX_ENSURE_REF(op->perform);

    POSIX_GUARD_RESULT(op->perform(op));
    op->async_state = S2N_ASYNC_COMPLETE;

    /* Inline from this op's callback, on the s2n_negotiate() thread: synchronous case. */
    if (stored_op == op) {
        op_performed_inline = true;
    }
    return S2N_SUCCESS;
}

/**
 * Unconditionally releases the op's resources, regardless of async_state.
 *
 * This is the connection teardown path (s2n_connection_free / s2n_connection_wipe).
 * It MUST always fully free the op, even if a failed s2n_async_offload_op_perform()
 * left the op in S2N_ASYNC_INVOKED; otherwise the remainder of teardown is skipped
 * and the connection leaks.
 */
S2N_RESULT s2n_async_offload_op_free(struct s2n_async_offload_op *op)
{
    RESULT_ENSURE_REF(op);
    if (op->op_data_free == NULL) {
        return S2N_RESULT_OK;
    }

    RESULT_GUARD(op->op_data_free(op));
    RESULT_CHECKED_MEMSET(op, 0, sizeof(struct s2n_async_offload_op));
    return S2N_RESULT_OK;
}

/**
 * MUST be called at the end of each handshake state handler that may invoke async_offload_cb
 * to clean up the op object for its next use.
 *
 * Unlike s2n_async_offload_op_free(), this is the handshake-path cleanup and refuses
 * to free an op that is still in flight (S2N_ASYNC_INVOKED): s2n still holds
 * references to its data, so wiping mid-negotiation would be a logic error.
 */
S2N_RESULT s2n_async_offload_op_reset(struct s2n_async_offload_op *op)
{
    RESULT_ENSURE_REF(op);
    /* Sync case without the callback: async_offload_cb not invoked in the current state */
    if (op->async_state == S2N_ASYNC_NOT_INVOKED) {
        return S2N_RESULT_OK;
    }

    RESULT_ENSURE(op->async_state == S2N_ASYNC_COMPLETE, S2N_ERR_INVALID_STATE);
    RESULT_GUARD(s2n_async_offload_op_free(op));
    return S2N_RESULT_OK;
}

bool s2n_async_offload_op_is_in_allow_list(struct s2n_config *config, s2n_async_offload_op_type op_type)
{
    return config && (config->async_offload_allow_list & op_type);
}
