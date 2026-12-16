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

#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>

#include "api/s2n.h"
#include "s2n_test.h"
#include "testlib/s2n_testlib.h"
#include "tls/s2n_connection.h"
#include "tls/s2n_tls13.h"

/* An application may be streaming data to its peer when the peer sends a final
 * message and closes the connection without reading the rest of the stream.
 * For example, an HTTP server may send a complete error response and close
 * instead of reading the remainder of a large request body.
 *
 * The application's next s2n_send() then fails because the underlying socket
 * write fails. These tests verify that the failed write does not close the read
 * side of the s2n_connection, so the application can still s2n_recv() the data
 * that the peer sent before it closed.
 *
 * These tests use real sockets so that the default s2n-tls socket IO callbacks
 * and the operating system's errno values are exercised.
 */

#define S2N_TEST_INADDR_LOOPBACK 0x7f000001 /* 127.0.0.1 */
#define S2N_TEST_POLL_TIMEOUT_MS 5000
#define S2N_TEST_MAX_IO_ATTEMPTS 1000

typedef enum {
    /* AF_UNIX socketpair, peer calls close() */
    S2N_TEST_UNIX_CLOSE,
    /* TCP loopback, peer calls close() with unread data, which resets the connection */
    S2N_TEST_TCP_CLOSE,
    /* TCP loopback, peer sets SO_LINGER to {1, 0} before close() for an abortive close */
    S2N_TEST_TCP_ABORTIVE_CLOSE,
} s2n_test_transport;

static S2N_RESULT s2n_test_tcp_pair_init(struct s2n_test_io_pair *io_pair)
{
    RESULT_ENSURE_REF(io_pair);

    int listener = socket(AF_INET, SOCK_STREAM, 0);
    RESULT_ENSURE_GTE(listener, 0);

    struct sockaddr_in addr = { 0 };
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(S2N_TEST_INADDR_LOOPBACK);
    addr.sin_port = 0;

    socklen_t addr_len = sizeof(addr);
    RESULT_ENSURE_EQ(bind(listener, (struct sockaddr *) &addr, addr_len), 0);
    RESULT_ENSURE_EQ(getsockname(listener, (struct sockaddr *) &addr, &addr_len), 0);
    RESULT_ENSURE_EQ(listen(listener, 1), 0);

    io_pair->client = socket(AF_INET, SOCK_STREAM, 0);
    RESULT_ENSURE_GTE(io_pair->client, 0);
    RESULT_ENSURE_EQ(connect(io_pair->client, (struct sockaddr *) &addr, addr_len), 0);
    io_pair->server = accept(listener, NULL, NULL);
    RESULT_ENSURE_GTE(io_pair->server, 0);
    RESULT_ENSURE_EQ(close(listener), 0);

    RESULT_GUARD_POSIX(s2n_fd_set_non_blocking(io_pair->client));
    RESULT_GUARD_POSIX(s2n_fd_set_non_blocking(io_pair->server));
    return S2N_RESULT_OK;
}

static S2N_RESULT s2n_test_io_pair_init(struct s2n_test_io_pair *io_pair, s2n_test_transport transport)
{
    if (transport == S2N_TEST_UNIX_CLOSE) {
        RESULT_GUARD_POSIX(s2n_io_pair_init_non_blocking(io_pair));
    } else {
        RESULT_GUARD(s2n_test_tcp_pair_init(io_pair));
    }
    return S2N_RESULT_OK;
}

static S2N_RESULT s2n_test_close_server(struct s2n_test_io_pair *io_pair, s2n_test_transport transport)
{
    if (transport == S2N_TEST_TCP_ABORTIVE_CLOSE) {
        struct linger abortive = { .l_onoff = 1, .l_linger = 0 };
        RESULT_ENSURE_EQ(setsockopt(io_pair->server, SOL_SOCKET, SO_LINGER, &abortive, sizeof(abortive)), 0);
    }
    RESULT_GUARD_POSIX(s2n_io_pair_close_one_end(io_pair, S2N_SERVER));
    return S2N_RESULT_OK;
}

static S2N_RESULT s2n_test_negotiate(struct s2n_connection *server, struct s2n_connection *client,
        struct s2n_test_io_pair *io_pair)
{
    RESULT_ENSURE_REF(io_pair);

    /* Handshake messages are not always immediately available on a real socket.
     * If the handshake blocks, wait for the next message to arrive and try again.
     */
    for (size_t attempt = 0; attempt < S2N_TEST_MAX_IO_ATTEMPTS; attempt++) {
        if (s2n_negotiate_test_server_and_client(server, client) == S2N_SUCCESS) {
            return S2N_RESULT_OK;
        }
        RESULT_ENSURE_EQ(s2n_errno, S2N_ERR_IO_BLOCKED);

        struct pollfd pfds[] = {
            { .fd = io_pair->client, .events = POLLIN },
            { .fd = io_pair->server, .events = POLLIN },
        };
        RESULT_ENSURE_GT(poll(pfds, s2n_array_len(pfds), S2N_TEST_POLL_TIMEOUT_MS), 0);
    }
    RESULT_BAIL(S2N_ERR_IO_BLOCKED);
}

static S2N_RESULT s2n_test_wait_for_fd(int fd, short events)
{
    struct pollfd pfd = { .fd = fd, .events = events };
    RESULT_ENSURE_GT(poll(&pfd, 1, S2N_TEST_POLL_TIMEOUT_MS), 0);
    return S2N_RESULT_OK;
}

int main(int argc, char **argv)
{
    BEGIN_TEST();

    /* s2n-tls does not handle SIGPIPE. See the usage guide. */
    EXPECT_NOT_EQUAL(signal(SIGPIPE, SIG_IGN), SIG_ERR);

    DEFER_CLEANUP(struct s2n_cert_chain_and_key *chain_and_key = NULL, s2n_cert_chain_and_key_ptr_free);
    EXPECT_SUCCESS(s2n_test_cert_chain_and_key_new(&chain_and_key,
            S2N_DEFAULT_ECDSA_TEST_CERT_CHAIN, S2N_DEFAULT_ECDSA_TEST_PRIVATE_KEY));

    DEFER_CLEANUP(struct s2n_config *tls12_config = s2n_config_new(), s2n_config_ptr_free);
    EXPECT_NOT_NULL(tls12_config);
    EXPECT_OK(s2n_config_set_tls12_security_policy(tls12_config));
    EXPECT_SUCCESS(s2n_config_add_cert_chain_and_key_to_store(tls12_config, chain_and_key));
    EXPECT_SUCCESS(s2n_config_disable_x509_verification(tls12_config));

    DEFER_CLEANUP(struct s2n_config *tls13_config = s2n_config_new(), s2n_config_ptr_free);
    EXPECT_NOT_NULL(tls13_config);
    EXPECT_SUCCESS(s2n_config_set_cipher_preferences(tls13_config, "default_tls13"));
    EXPECT_SUCCESS(s2n_config_add_cert_chain_and_key_to_store(tls13_config, chain_and_key));
    EXPECT_SUCCESS(s2n_config_disable_x509_verification(tls13_config));

    struct {
        struct s2n_config *config;
        uint8_t protocol_version;
    } test_cases[] = {
        { .config = tls12_config, .protocol_version = S2N_TLS12 },
        { .config = tls13_config, .protocol_version = S2N_TLS13 },
    };

    const s2n_test_transport transports[] = {
        S2N_TEST_UNIX_CLOSE,
        S2N_TEST_TCP_CLOSE,
        S2N_TEST_TCP_ABORTIVE_CLOSE,
    };

    const uint8_t final_message[] = "final message sent before the peer closed";
    const uint8_t stream_data[1024] = { 0 };

    for (size_t i = 0; i < s2n_array_len(test_cases); i++) {
        if (test_cases[i].protocol_version == S2N_TLS13 && !s2n_is_tls13_fully_supported()) {
            continue;
        }

        for (size_t t = 0; t < s2n_array_len(transports); t++) {
            s2n_test_transport transport = transports[t];
            s2n_blocked_status blocked = S2N_NOT_BLOCKED;

            DEFER_CLEANUP(struct s2n_connection *client = s2n_connection_new(S2N_CLIENT), s2n_connection_ptr_free);
            EXPECT_NOT_NULL(client);
            EXPECT_SUCCESS(s2n_connection_set_config(client, test_cases[i].config));

            DEFER_CLEANUP(struct s2n_connection *server = s2n_connection_new(S2N_SERVER), s2n_connection_ptr_free);
            EXPECT_NOT_NULL(server);
            EXPECT_SUCCESS(s2n_connection_set_config(server, test_cases[i].config));

            DEFER_CLEANUP(struct s2n_test_io_pair io_pair = { 0 }, s2n_io_pair_close);
            EXPECT_OK(s2n_test_io_pair_init(&io_pair, transport));
            EXPECT_SUCCESS(s2n_connections_set_io_pair(client, server, &io_pair));
            EXPECT_OK(s2n_test_negotiate(server, client, &io_pair));
            EXPECT_EQUAL(client->actual_protocol_version, test_cases[i].protocol_version);

            /* The client starts streaming. The server never reads this data. */
            EXPECT_EQUAL(s2n_send(client, stream_data, sizeof(stream_data), &blocked), sizeof(stream_data));

            /* The server sends its final message, then closes the socket. */
            EXPECT_EQUAL(s2n_send(server, final_message, sizeof(final_message), &blocked), sizeof(final_message));
            EXPECT_OK(s2n_test_close_server(&io_pair, transport));

            /* The client keeps streaming until a write fails. */
            ssize_t send_result = 0;
            int send_errno = 0;
            for (size_t attempt = 0; attempt < S2N_TEST_MAX_IO_ATTEMPTS; attempt++) {
                send_result = s2n_send(client, stream_data, sizeof(stream_data), &blocked);
                if (send_result >= 0) {
                    continue;
                }
                if (s2n_error_get_type(s2n_errno) == S2N_ERR_T_BLOCKED) {
                    EXPECT_OK(s2n_test_wait_for_fd(io_pair.client, POLLOUT));
                    continue;
                }
                send_errno = errno;
                break;
            }
            EXPECT_EQUAL(send_result, S2N_FAILURE);
            EXPECT_EQUAL(s2n_error_get_type(s2n_errno), S2N_ERR_T_IO);
            EXPECT_TRUE(send_errno == EPIPE || send_errno == ECONNRESET);

            /* A failed write does not close the connection or trigger blinding */
            EXPECT_EQUAL(client->write_fd_broken, send_errno == EPIPE);
            EXPECT_TRUE(s2n_connection_check_io_status(client, S2N_IO_FULL_DUPLEX));
            EXPECT_EQUAL(s2n_connection_get_delay(client), 0);
            RESET_ERRNO();

            /* The client can still read the server's final message */
            uint8_t received[sizeof(final_message)] = { 0 };
            size_t received_size = 0;
            for (size_t attempt = 0; attempt < S2N_TEST_MAX_IO_ATTEMPTS; attempt++) {
                if (received_size == sizeof(received)) {
                    break;
                }
                ssize_t recv_result = s2n_recv(client, received + received_size, sizeof(received) - received_size,
                        &blocked);
                if (recv_result < 0 && s2n_error_get_type(s2n_errno) == S2N_ERR_T_BLOCKED) {
                    EXPECT_OK(s2n_test_wait_for_fd(io_pair.client, POLLIN));
                    continue;
                }
                EXPECT_TRUE(recv_result > 0);
                received_size += recv_result;
            }
            EXPECT_EQUAL(received_size, sizeof(final_message));
            EXPECT_BYTEARRAY_EQUAL(received, final_message, sizeof(final_message));

            /* With nothing left to read, the next s2n_recv reports the transport closure.
             * Depending on the platform and the transport, the socket read either returns
             * end-of-file or fails with a connection reset. Neither is a close_notify,
             * so neither is reported as a clean shutdown.
             */
            uint8_t extra = 0;
            EXPECT_EQUAL(s2n_recv(client, &extra, sizeof(extra), &blocked), S2N_FAILURE);
            int next_error_type = s2n_error_get_type(s2n_errno);
            EXPECT_TRUE(next_error_type == S2N_ERR_T_CLOSED || next_error_type == S2N_ERR_T_IO);
            RESET_ERRNO();
        }
    }

    END_TEST();
}
