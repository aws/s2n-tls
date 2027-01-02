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

#include "crypto/s2n_dhe.h"
#include "crypto/s2n_openssl.h"
#include "s2n_test.h"
#include "stuffer/s2n_stuffer.h"
#include "testlib/s2n_testlib.h"

/* The custom libcrypto allocator signature below matches OpenSSL 1.1.0+ and AWS-LC */
#if S2N_OPENSSL_VERSION_AT_LEAST(1, 1, 0) && !defined(OPENSSL_IS_BORINGSSL) && !defined(LIBRESSL_VERSION_NUMBER)
    #define S2N_TEST_LIBCRYPTO_MEM_HOOKS 1
#endif

static int64_t live_allocations = 0;
static uint32_t allocation_count = 0;
static uint32_t fail_allocation = 0;

#ifdef S2N_TEST_LIBCRYPTO_MEM_HOOKS
static void *test_malloc(size_t size, const char *file, int line)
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

static void *test_realloc(void *ptr, size_t size, const char *file, int line)
{
    if (ptr == NULL) {
        return test_malloc(size, file, line);
    }
    if (++allocation_count == fail_allocation) {
        return NULL;
    }
    return realloc(ptr, size);
}

static void test_free(void *ptr, const char *file, int line)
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

    /* The hooks must be installed before libcrypto allocates anything, so before s2n_init */
    bool hooks_installed = false;
#ifdef S2N_TEST_LIBCRYPTO_MEM_HOOKS
    hooks_installed = CRYPTO_set_mem_functions(test_malloc, test_realloc, test_free);
#endif

    EXPECT_SUCCESS(s2n_init());

    /* Without the hooks, allocation failures can't be injected */
    if (!hooks_installed) {
        END_TEST();
    }

    /* s2n_dh_p_g_Ys_to_dh_params must not leak when any libcrypto allocation fails */
    /* 2048-bit p: the values only need to parse into BIGNUMs and pass the DH checks */
    uint8_t p_data[256] = { 0 };
    memset(p_data, 0xff, sizeof(p_data));
    uint8_t g_data[] = { 2 };
    uint8_t ys_data[] = { 3 };

    struct s2n_blob p = { 0 }, g = { 0 }, ys = { 0 };
    EXPECT_SUCCESS(s2n_blob_init(&p, p_data, sizeof(p_data)));
    EXPECT_SUCCESS(s2n_blob_init(&g, g_data, sizeof(g_data)));
    EXPECT_SUCCESS(s2n_blob_init(&ys, ys_data, sizeof(ys_data)));

    /* Fail each allocation in turn until the call no longer hits a failure */
    bool succeeded = false;
    for (uint32_t i = 1; i < 100 && !succeeded; i++) {
        int64_t live_before = live_allocations;
        allocation_count = 0;
        fail_allocation = i;

        struct s2n_dh_params params = { 0 };
        succeeded = (s2n_dh_p_g_Ys_to_dh_params(&params, &p, &g, &ys) == S2N_SUCCESS);
        fail_allocation = 0;
        EXPECT_SUCCESS(s2n_dh_params_free(&params));

        /* OpenSSL 3 keeps allocations for queued errors until the queue is cleared */
        ERR_clear_error();
        EXPECT_EQUAL(live_allocations, live_before);
    }
    EXPECT_TRUE(succeeded);

    /* s2n_dh_compute_shared_secret_as_client must not leak when writing the public key fails */
    {
        char dhparams_pem[S2N_MAX_TEST_PEM_SIZE] = { 0 };
        EXPECT_SUCCESS(s2n_read_test_pem(S2N_DEFAULT_TEST_DHPARAMS, dhparams_pem, sizeof(dhparams_pem)));

        DEFER_CLEANUP(struct s2n_stuffer pem_in = { 0 }, s2n_stuffer_free);
        DEFER_CLEANUP(struct s2n_stuffer pem_out = { 0 }, s2n_stuffer_free);
        EXPECT_SUCCESS(s2n_stuffer_alloc(&pem_in, sizeof(dhparams_pem)));
        EXPECT_SUCCESS(s2n_stuffer_alloc(&pem_out, sizeof(dhparams_pem)));
        EXPECT_SUCCESS(s2n_stuffer_write_bytes(&pem_in, (uint8_t *) dhparams_pem, strlen(dhparams_pem) + 1));
        EXPECT_SUCCESS(s2n_stuffer_dhparams_from_pem(&pem_in, &pem_out));

        struct s2n_blob pkcs3 = { 0 };
        uint32_t pkcs3_size = s2n_stuffer_data_available(&pem_out);
        EXPECT_SUCCESS(s2n_blob_init(&pkcs3, s2n_stuffer_raw_read(&pem_out, pkcs3_size), pkcs3_size));

        DEFER_CLEANUP(struct s2n_dh_params server_params = { 0 }, s2n_dh_params_free);
        EXPECT_SUCCESS(s2n_pkcs3_to_dh_params(&server_params, &pkcs3));
        EXPECT_SUCCESS(s2n_dh_generate_ephemeral_key(&server_params));

        /* A stuffer that cannot hold the public key length */
        uint8_t yc_data[1] = { 0 };
        struct s2n_blob yc_blob = { 0 };
        struct s2n_stuffer yc_out = { 0 };
        EXPECT_SUCCESS(s2n_blob_init(&yc_blob, yc_data, sizeof(yc_data)));
        EXPECT_SUCCESS(s2n_stuffer_init(&yc_out, &yc_blob));

        struct s2n_blob shared_key = { 0 };
        int64_t live_before = live_allocations;
        EXPECT_FAILURE(s2n_dh_compute_shared_secret_as_client(&server_params, &yc_out, &shared_key));
        EXPECT_SUCCESS(s2n_free(&shared_key));
        ERR_clear_error();
        EXPECT_EQUAL(live_allocations, live_before);
    }

    END_TEST();
}
