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

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @file alpn.h
 *
 * The following API controls how an s2n-tls server handles a client whose
 * Application-Layer Protocol Negotiation (ALPN) list has no protocol in common
 * with the server's configured protocol preferences.
 */

/**
 * Configures whether an s2n-tls server rejects a handshake when the client's ALPN
 * list has no overlap with the server's protocol preferences.
 *
 * By default, s2n-tls completes the handshake without selecting an application
 * protocol, so `s2n_get_application_protocol()` returns NULL just as if the client
 * had not sent the ALPN extension at all.
 *
 * When enabled, the server instead follows RFC 7301 section 3.2: it fails the
 * handshake with `S2N_ERR_NO_APPLICATION_PROTOCOL` and sends a fatal
 * "no_application_protocol" alert. Clients that do not send the ALPN extension,
 * and servers with no protocol preferences configured, are not affected.
 *
 * @param config The configuration object being updated.
 * @param enabled Set to `true` to reject handshakes with no common application protocol.
 * @returns S2N_SUCCESS on success, S2N_FAILURE on failure.
 */
S2N_API extern int s2n_config_set_strict_alpn(struct s2n_config *config, bool enabled);

#ifdef __cplusplus
}
#endif
