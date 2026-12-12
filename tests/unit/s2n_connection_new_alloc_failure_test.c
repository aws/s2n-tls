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

#include <openssl/crypto.h>
#include <openssl/err.h>

#include "crypto/s2n_openssl.h"
#include "s2n_test.h"

/* The custom libcrypto allocator signature below matches OpenSSL 1.1.0+ and AWS-LC */
#if S2N_OPENSSL_VERSION_AT_LEAST(1, 1, 0) && !defined(OPENSSL_IS_BORINGSSL) && !defined(LIBRESSL_VERSION_NUMBER)
    #define S2N_TEST_LIBCRYPTO_MEM_HOOKS 1
#endif

/* s2n's allocator and libcrypto's share one counter, so each allocation can be failed in turn */
static int64_t live_allocations = 0;
static uint32_t allocation_count = 0;
static uint32_t fail_allocation = 0;

static int test_mem_init(void)
{
    return S2N_SUCCESS;
}

static int test_mem_cleanup(void)
{
    return S2N_SUCCESS;
}

static int test_mem_malloc(void **ptr, uint32_t requested, uint32_t *allocated)
{
    if (++allocation_count == fail_allocation) {
        return S2N_FAILURE;
    }
    *ptr = malloc(requested);
    if (*ptr == NULL) {
        return S2N_FAILURE;
    }
    *allocated = requested;
    live_allocations++;
    return S2N_SUCCESS;
}

static int test_mem_free(void *ptr, uint32_t size)
{
    (void) size;
    if (ptr) {
        live_allocations--;
    }
    free(ptr);
    return S2N_SUCCESS;
}

#ifdef S2N_TEST_LIBCRYPTO_MEM_HOOKS
static void *test_crypto_malloc(size_t size, const char *file, int line)
{
    (void) file;
    (void) line;
    if (++allocation_count == fail_allocation) {
        return NULL;
    }
    void *ptr = malloc(size);
    if (ptr) {
        live_allocations++;
    }
    return ptr;
}

static void *test_crypto_realloc(void *ptr, size_t size, const char *file, int line)
{
    if (ptr == NULL) {
        return test_crypto_malloc(size, file, line);
    }
    if (++allocation_count == fail_allocation) {
        return NULL;
    }
    return realloc(ptr, size);
}

static void test_crypto_free(void *ptr, const char *file, int line)
{
    (void) file;
    (void) line;
    if (ptr) {
        live_allocations--;
    }
    free(ptr);
}
#endif

int main(int argc, char **argv)
{
    BEGIN_TEST_NO_INIT();

    /* The hooks must be installed before s2n or libcrypto allocates anything */
#ifdef S2N_TEST_LIBCRYPTO_MEM_HOOKS
    CRYPTO_set_mem_functions(test_crypto_malloc, test_crypto_realloc, test_crypto_free);
#endif
    EXPECT_SUCCESS(s2n_mem_set_callbacks(test_mem_init, test_mem_cleanup, test_mem_malloc, test_mem_free));
    EXPECT_SUCCESS(s2n_init());

    /* s2n_connection_new must not leak when any allocation fails */
    s2n_mode modes[] = { S2N_CLIENT, S2N_SERVER };
    for (size_t m = 0; m < s2n_array_len(modes); m++) {
        /* Let libcrypto fill any one-time caches before counting.
         * A successful s2n_connection_new must also leave s2n_errno unset. */
        s2n_errno = S2N_ERR_OK;
        struct s2n_connection *warm_up = s2n_connection_new(modes[m]);
        EXPECT_NOT_NULL(warm_up);
        EXPECT_EQUAL(s2n_errno, S2N_ERR_OK);
        EXPECT_SUCCESS(s2n_connection_free(warm_up));

        /* Fail each allocation in turn until the call no longer hits a failure */
        bool succeeded = false;
        for (uint32_t i = 1; i < 1000 && !succeeded; i++) {
            int64_t live_before = live_allocations;
            allocation_count = 0;
            fail_allocation = i;

            struct s2n_connection *conn = s2n_connection_new(modes[m]);
            fail_allocation = 0;
            succeeded = (conn != NULL && allocation_count < i);
            if (conn) {
                EXPECT_SUCCESS(s2n_connection_free(conn));
            }

            /* OpenSSL 3 keeps allocations for queued errors until the queue is cleared */
            ERR_clear_error();
            EXPECT_EQUAL(live_allocations, live_before);
        }
        EXPECT_TRUE(succeeded);
    }

    END_TEST();
}
