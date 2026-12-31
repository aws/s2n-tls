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

#include "stuffer/s2n_stuffer.h"
#include "tls/s2n_connection.h"

extern const s2n_extension_type s2n_client_key_share_extension;

/* The framing of the client's KeyShareEntry list, shared by the handshake and
 * s2n_client_hello_get_key_share_groups() so both treat the same list framing as malformed.
 *
 * s2n_client_key_share_validate_list_size() reads the list length and requires it to
 * equal the bytes remaining in `extension`. Then, while bytes remain,
 * s2n_client_key_share_parse_entry() reads one entry and points `key_share` at its
 * key_exchange bytes inside `extension`; it does not check the share against its group.
 *
 * s2n_client_key_share_parse_count() does both for the whole list and counts the
 * entries. On success it leaves `extension` at the first entry, so the caller can read
 * `count` entries with s2n_client_key_share_parse_entry(), each of which then succeeds.
 */
S2N_RESULT s2n_client_key_share_validate_list_size(struct s2n_stuffer *extension);
S2N_RESULT s2n_client_key_share_parse_entry(struct s2n_stuffer *extension, uint16_t *named_group,
        struct s2n_blob *key_share);
S2N_RESULT s2n_client_key_share_parse_count(struct s2n_stuffer *extension, uint16_t *count);

/* Old-style extension functions -- remove after extensions refactor is complete */
int s2n_extensions_client_key_share_recv(struct s2n_connection *conn, struct s2n_stuffer *extension);
