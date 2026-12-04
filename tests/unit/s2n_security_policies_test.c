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

#include "tls/s2n_security_policies.h"

#include "crypto/s2n_hmac.h"
#include "crypto/s2n_mldsa.h"
#include "crypto/s2n_pq.h"
#include "crypto/s2n_rsa_pss.h"
#include "s2n_test.h"
#include "testlib/s2n_testlib.h"
#include "tls/s2n_kem.h"
#include "tls/s2n_kex.h"
#include "tls/s2n_signature_algorithms.h"
#include "tls/s2n_tls.h"

#define S2N_TEST_CERT_UNSUPPORTED UINT64_MAX

static S2N_RESULT s2n_test_security_policies_compatible_for_policy(const struct s2n_security_policy *policy,
        const struct s2n_security_policy *other_policy, struct s2n_cert_chain_and_key *cert_chain)
{
    DEFER_CLEANUP(struct s2n_config *server_config = s2n_config_new(),
            s2n_config_ptr_free);
    RESULT_GUARD_POSIX(s2n_config_add_cert_chain_and_key_to_store(server_config, cert_chain));
    RESULT_GUARD_POSIX(s2n_config_set_max_blinding_delay(server_config, 0));

    DEFER_CLEANUP(struct s2n_config *client_config = s2n_config_new(),
            s2n_config_ptr_free);
    RESULT_GUARD_POSIX(s2n_config_set_unsafe_for_testing(client_config));
    RESULT_GUARD_POSIX(s2n_config_set_max_blinding_delay(client_config, 0));

    DEFER_CLEANUP(struct s2n_connection *server = s2n_connection_new(S2N_SERVER),
            s2n_connection_ptr_free);
    RESULT_GUARD_POSIX(s2n_connection_set_config(server, server_config));
    RESULT_GUARD_POSIX(s2n_connection_set_security_policy(server, other_policy));

    DEFER_CLEANUP(struct s2n_connection *client = s2n_connection_new(S2N_CLIENT),
            s2n_connection_ptr_free);
    RESULT_GUARD_POSIX(s2n_connection_set_config(client, client_config));
    RESULT_GUARD_POSIX(s2n_connection_set_security_policy(client, policy));

    DEFER_CLEANUP(struct s2n_test_io_pair test_io_pair = { 0 },
            s2n_io_pair_close);
    RESULT_GUARD_POSIX(s2n_io_pair_init_non_blocking(&test_io_pair));
    RESULT_GUARD_POSIX(s2n_connections_set_io_pair(client, server, &test_io_pair));
    RESULT_GUARD_POSIX(s2n_negotiate_test_server_and_client(server, client));

    return S2N_RESULT_OK;
}

static S2N_RESULT s2n_test_security_policies_compatible(const struct s2n_security_policy *policy,
        const char *version, struct s2n_cert_chain_and_key *cert_chain)
{
    const struct s2n_security_policy *other_policy = NULL;
    RESULT_GUARD_POSIX(s2n_find_security_policy_from_version(version, &other_policy));
    RESULT_GUARD(s2n_test_security_policies_compatible_for_policy(policy, other_policy, cert_chain));
    return S2N_RESULT_OK;
}

static S2N_RESULT s2n_test_default_backwards_compatible_for_policy(const struct s2n_security_policy *default_policy,
        const struct s2n_security_policy **versioned_policies, size_t versioned_policies_count,
        const struct s2n_test_cert_chain_list *cert_chains)
{
    RESULT_ENSURE_REF(default_policy);
    RESULT_ENSURE_REF(versioned_policies);
    RESULT_ENSURE_REF(cert_chains);

    for (size_t policy_i = 0; policy_i < versioned_policies_count; policy_i++) {
        for (size_t cert_i = 0; cert_i < cert_chains->count; cert_i++) {
            if (policy_i < cert_chains->chains[cert_i].supported) {
                continue;
            }
            RESULT_GUARD(s2n_test_security_policies_compatible_for_policy(
                    versioned_policies[policy_i],
                    default_policy,
                    cert_chains->chains[cert_i].chain));
        }
    }

    return S2N_RESULT_OK;
}

static S2N_RESULT s2n_test_default_backwards_compatible(const char *default_version,
        const struct s2n_security_policy **versioned_policies, size_t versioned_policies_count,
        const struct s2n_test_cert_chain_list *cert_chains)
{
    /* The list of versioned policies MUST be kept up to date so that
     * we continue testing against all past defaults.
     */
    const struct s2n_security_policy *current = NULL;
    RESULT_GUARD_POSIX(s2n_find_security_policy_from_version(default_version, &current));
    if (versioned_policies[versioned_policies_count - 1] != current) {
        fprintf(stdout, "Missing latest version of '%s'\n", default_version);
        FAIL_MSG("New default policy MUST be added to versioning test");
    }

    const struct s2n_security_policy *default_policy = NULL;
    RESULT_GUARD_POSIX(s2n_find_security_policy_from_version(default_version, &default_policy));
    RESULT_GUARD(s2n_test_default_backwards_compatible_for_policy(default_policy,
            versioned_policies, versioned_policies_count, cert_chains));

    return S2N_RESULT_OK;
}

int main(int argc, char **argv)
{
    BEGIN_TEST();
    EXPECT_SUCCESS(s2n_disable_tls13_in_test());

    DEFER_CLEANUP(struct s2n_cert_chain_and_key *rsa_chain_and_key = NULL, s2n_cert_chain_and_key_ptr_free);
    EXPECT_SUCCESS(s2n_test_cert_chain_and_key_new(&rsa_chain_and_key,
            S2N_DEFAULT_TEST_CERT_CHAIN, S2N_DEFAULT_TEST_PRIVATE_KEY));

    DEFER_CLEANUP(struct s2n_cert_chain_and_key *ecdsa_chain_and_key = NULL, s2n_cert_chain_and_key_ptr_free);
    EXPECT_SUCCESS(s2n_test_cert_chain_and_key_new(&ecdsa_chain_and_key,
            S2N_DEFAULT_ECDSA_TEST_CERT_CHAIN, S2N_DEFAULT_ECDSA_TEST_PRIVATE_KEY));

    DEFER_CLEANUP(struct s2n_cert_chain_and_key *ecdsa_sha384_chain_and_key = NULL, s2n_cert_chain_and_key_ptr_free);
    EXPECT_SUCCESS(s2n_test_cert_permutation_load_server_chain(&ecdsa_sha384_chain_and_key, "ec", "ecdsa", "p384", "sha384"));

    DEFER_CLEANUP(struct s2n_cert_chain_and_key *ecdsa_sha256_chain_and_key = NULL, s2n_cert_chain_and_key_ptr_free);
    EXPECT_SUCCESS(s2n_test_cert_permutation_load_server_chain(&ecdsa_sha256_chain_and_key, "ec", "ecdsa", "p256", "sha256"));

    DEFER_CLEANUP(struct s2n_cert_chain_and_key *rsa_pss_chain_and_key = NULL, s2n_cert_chain_and_key_ptr_free);
    if (s2n_is_rsa_pss_certs_supported()) {
        EXPECT_SUCCESS(s2n_test_cert_chain_and_key_new(&rsa_pss_chain_and_key,
                S2N_RSA_PSS_2048_SHA256_LEAF_CERT, S2N_RSA_PSS_2048_SHA256_LEAF_KEY));
    }

    /* Perform basic checks on all Security Policies. */
    for (size_t policy_index = 0; security_policy_selection[policy_index].version != NULL; policy_index++) {
        const struct s2n_security_policy *security_policy = security_policy_selection[policy_index].security_policy;

        /* TLS 1.3 + PQ checks */
        if (security_policy->kem_preferences->tls13_kem_group_count > 0) {
            /* Ensure that no TLS 1.3 KEM group preference lists go over max supported limit */
            EXPECT_TRUE(security_policy->kem_preferences->tls13_kem_group_count <= S2N_KEM_GROUPS_COUNT);

            /* Ensure all TLS 1.3 KEM groups in all policies are in the global list of all supported KEM groups */
            for (size_t i = 0; i < security_policy->kem_preferences->tls13_kem_group_count; i++) {
                const struct s2n_kem_group *kem_group = security_policy->kem_preferences->tls13_kem_groups[i];

                bool kem_group_is_supported = false;
                for (size_t j = 0; j < kem_preferences_all.tls13_kem_group_count; j++) {
                    if (kem_group->iana_id == kem_preferences_all.tls13_kem_groups[j]->iana_id) {
                        kem_group_is_supported = true;
                        break;
                    }
                }
                EXPECT_TRUE(kem_group_is_supported);
            }
        }

        /* TLS 1.3 cipher suites should be ordered before non-TLS 1.3 cipher suites.
         *
         * The "test_all*" are exempt: they are master lookup tables that must 
         * remain sorted by IANA value (see s2n_cipher_suite_from_iana)
         */
        const struct s2n_cipher_preferences *cipher_prefs = security_policy->cipher_preferences;
        bool is_iana_ordered_lookup_table = (cipher_prefs == &cipher_preferences_test_all
                || cipher_prefs == &cipher_preferences_test_all_fips);
        if (!is_iana_ordered_lookup_table) {
            bool seen_non_tls_13_cipher = false;
            for (size_t i = 0; i < cipher_prefs->count; i++) {
                bool is_tls_13_cipher = (cipher_prefs->suites[i]->minimum_required_tls_version == S2N_TLS13);
                if (is_tls_13_cipher) {
                    /* A TLS 1.3 cipher must not appear after a non-TLS 1.3 cipher. */
                    EXPECT_FALSE(seen_non_tls_13_cipher);
                } else {
                    seen_non_tls_13_cipher = true;
                }
            }
        }

        /* TLS 1.3 Cipher suites have TLS 1.3 Signature Algorithms Test */
        bool has_tls_13_cipher = false;
        for (size_t i = 0; i < security_policy->cipher_preferences->count; i++) {
            if (security_policy->cipher_preferences->suites[i]->minimum_required_tls_version == S2N_TLS13) {
                has_tls_13_cipher = true;
                break;
            }
        }

        if (has_tls_13_cipher) {
            bool has_tls_13_sig_alg = false;
            bool has_tls_12_rsa = false;
            bool has_rsa_pss = false;

            for (size_t i = 0; i < security_policy->signature_preferences->count; i++) {
                int min = security_policy->signature_preferences->signature_schemes[i]->minimum_protocol_version;
                int max = security_policy->signature_preferences->signature_schemes[i]->maximum_protocol_version;
                if (max == S2N_UNKNOWN_PROTOCOL_VERSION) {
                    max = S2N_TLS13;
                }
                s2n_signature_algorithm sig_alg = security_policy->signature_preferences->signature_schemes[i]->sig_alg;

                if (min <= S2N_TLS13 && max >= S2N_TLS13) {
                    has_tls_13_sig_alg = true;
                }

                if (sig_alg == S2N_SIGNATURE_RSA) {
                    has_tls_12_rsa = true;
                }

                if (sig_alg == S2N_SIGNATURE_RSA_PSS_PSS || sig_alg == S2N_SIGNATURE_RSA_PSS_RSAE) {
                    has_rsa_pss = true;
                }
            }

            EXPECT_TRUE(has_tls_13_sig_alg);
            /* RSA signature algorithm IDs are different between TLS 1.2 and TLS 1.3. If RSA signatures
             * are supported in TLS 1.2, and there are TLS 1.3 ciphers, RSA_PSS should be required for
             * forwards compatibility with TLS 1.3 (since RSA in TLS 1.3 only allows RSA_PSS). */
            if (has_tls_12_rsa) {
                EXPECT_TRUE(has_rsa_pss);
            }
        }
    }

    const struct s2n_security_policy *security_policy = NULL;

    /* Test Deprecated Security Policies */
    {
        /* Ensure that every policy in the deprecated list has been removed from the supported policies list */
        for (size_t i = 0; i < deprecated_security_policies_len; i++) {
            EXPECT_FAILURE_WITH_ERRNO(s2n_find_security_policy_from_version(deprecated_security_policies[i], &security_policy), S2N_ERR_DEPRECATED_SECURITY_POLICY);
        }

        /* Spot check a few deprecated security policies to ensure S2N_ERR_DEPRECATED_SECURITY_POLICY is returned as expected. */
        EXPECT_FAILURE_WITH_ERRNO(s2n_find_security_policy_from_version("PQ-SIKE-TEST-TLS-1-0-2019-11", &security_policy), S2N_ERR_DEPRECATED_SECURITY_POLICY);
        EXPECT_FAILURE_WITH_ERRNO(s2n_find_security_policy_from_version("PQ-SIKE-TEST-TLS-1-0-2020-02", &security_policy), S2N_ERR_DEPRECATED_SECURITY_POLICY);
    }

    /* Test common known good cipher suites for expected configuration */
    {
        EXPECT_SUCCESS(s2n_find_security_policy_from_version("default", &security_policy));
        EXPECT_TRUE(s2n_ecc_is_extension_required(security_policy));
        EXPECT_FALSE(s2n_pq_kem_is_extension_required(security_policy));
        EXPECT_NULL(security_policy->kem_preferences->kems);
        EXPECT_EQUAL(0, security_policy->kem_preferences->kem_count);
        EXPECT_EQUAL(security_policy->kem_preferences, &kem_preferences_pq_tls_1_3_ietf_2025_07);
        EXPECT_EQUAL(3, security_policy->kem_preferences->tls13_kem_group_count);
        EXPECT_TRUE(s2n_security_policy_supports_tls13(security_policy));

        security_policy = NULL;
        EXPECT_SUCCESS(s2n_find_security_policy_from_version("default_tls13", &security_policy));
        EXPECT_TRUE(s2n_ecc_is_extension_required(security_policy));
        EXPECT_FALSE(s2n_pq_kem_is_extension_required(security_policy));
        EXPECT_TRUE(s2n_security_policy_supports_tls13(security_policy));
        EXPECT_EQUAL(0, security_policy->kem_preferences->kems);
        EXPECT_NULL(security_policy->kem_preferences->tls13_kem_groups);
        EXPECT_EQUAL(0, security_policy->kem_preferences->tls13_kem_group_count);
        EXPECT_NULL(security_policy->kem_preferences->kems);

        /* The "all" security policy contains both TLS 1.2 KEM extension and TLS 1.3 KEM SupportedGroup entries*/
        security_policy = NULL;
        EXPECT_SUCCESS(s2n_find_security_policy_from_version("test_all", &security_policy));
        EXPECT_TRUE(s2n_ecc_is_extension_required(security_policy));
        EXPECT_FALSE(s2n_pq_kem_is_extension_required(security_policy));
        EXPECT_EQUAL(0, security_policy->kem_preferences->kem_count);
        EXPECT_NULL(security_policy->kem_preferences->kems);
        EXPECT_EQUAL(security_policy->kem_preferences->tls13_kem_groups, ALL_SUPPORTED_KEM_GROUPS);
        /* All supported kem groups should be in the preference list, but not all of them may be available. */
        EXPECT_EQUAL(S2N_KEM_GROUPS_COUNT, security_policy->kem_preferences->tls13_kem_group_count);
        uint32_t available_groups = 0;
        EXPECT_OK(s2n_kem_preferences_groups_available(security_policy->kem_preferences, &available_groups));
        if (s2n_libcrypto_supports_evp_kem() && s2n_is_evp_apis_supported()) {
            if (s2n_libcrypto_supports_mlkem()) {
                EXPECT_EQUAL(4, available_groups);
            } else {
                EXPECT_EQUAL(4, available_groups);
            }
        } else if (s2n_libcrypto_supports_evp_kem() && !s2n_is_evp_apis_supported()) {
            if (s2n_libcrypto_supports_mlkem()) {
                EXPECT_EQUAL(3, available_groups);
            } else {
                EXPECT_EQUAL(0, available_groups);
            }
        } else {
            EXPECT_EQUAL(0, available_groups);
        }

        security_policy = NULL;
        EXPECT_SUCCESS(s2n_find_security_policy_from_version("KMS-TLS-1-0-2018-10", &security_policy));
        EXPECT_TRUE(s2n_ecc_is_extension_required(security_policy));
        EXPECT_FALSE(s2n_pq_kem_is_extension_required(security_policy));
        EXPECT_EQUAL(0, security_policy->kem_preferences->kem_count);
        EXPECT_NULL(security_policy->kem_preferences->kems);
        EXPECT_NULL(security_policy->kem_preferences->tls13_kem_groups);
        EXPECT_EQUAL(0, security_policy->kem_preferences->tls13_kem_group_count);

        security_policy = NULL;
        EXPECT_SUCCESS(s2n_find_security_policy_from_version("20141001", &security_policy));
        EXPECT_FALSE(s2n_ecc_is_extension_required(security_policy));
        EXPECT_FALSE(s2n_pq_kem_is_extension_required(security_policy));
        EXPECT_EQUAL(0, security_policy->kem_preferences->kem_count);
        EXPECT_NULL(security_policy->kem_preferences->kems);
        EXPECT_NULL(security_policy->kem_preferences->tls13_kem_groups);
        EXPECT_EQUAL(0, security_policy->kem_preferences->tls13_kem_group_count);

        security_policy = NULL;
        EXPECT_SUCCESS(s2n_find_security_policy_from_version("20201021", &security_policy));
        EXPECT_TRUE(s2n_ecc_is_extension_required(security_policy));
        EXPECT_FALSE(s2n_pq_kem_is_extension_required(security_policy));
        EXPECT_EQUAL(0, security_policy->kem_preferences->kem_count);
        EXPECT_NULL(security_policy->kem_preferences->kems);
        EXPECT_NULL(security_policy->kem_preferences->tls13_kem_groups);
        EXPECT_EQUAL(0, security_policy->kem_preferences->tls13_kem_group_count);
    }

    {
        char tls12_only_security_policy_strings[][255] = {
            "ELBSecurityPolicy-TLS-1-0-2015-04",
            "ELBSecurityPolicy-TLS-1-0-2015-05",
            "ELBSecurityPolicy-2016-08",
            "ELBSecurityPolicy-TLS-1-1-2017-01",
            "ELBSecurityPolicy-TLS-1-2-2017-01",
            "ELBSecurityPolicy-TLS-1-2-Ext-2018-06",
            "ELBSecurityPolicy-FS-2018-06",
            "ELBSecurityPolicy-FS-1-2-2019-08",
            "ELBSecurityPolicy-FS-1-1-2019-08",
            "ELBSecurityPolicy-FS-1-2-Res-2019-08",
            "CloudFront-Upstream",
            "CloudFront-Upstream-TLS-1-0",
            "CloudFront-Upstream-TLS-1-1",
            "CloudFront-Upstream-TLS-1-2",
            /* CloudFront legacy viewer facing policies (max TLS 1.2)  */
            "CloudFront-SSL-v-3-Legacy",
            "CloudFront-TLS-1-0-2014-Legacy",
            "CloudFront-TLS-1-0-2016-Legacy",
            "CloudFront-TLS-1-1-2016-Legacy",
            "CloudFront-TLS-1-2-2018-Legacy",
            "CloudFront-TLS-1-2-2019-Legacy",
            "KMS-TLS-1-0-2018-10",
            "KMS-FIPS-TLS-1-2-2018-10",
            "20140601",
            "20141001",
            "20150202",
            "20150214",
            "20150306",
            "20160411",
            "20160804",
            "20160824",
            "20170210",
            "20170328",
            "20190214",
            "20170405",
            "20170718",
            "20190120",
            "20190121",
            "20190122",
            "20201021",
            "20240331",
            "test_all_ecdsa",
            "test_ecdsa_priority",
            "test_all_tls12",
        };

        for (size_t i = 0; i < s2n_array_len(tls12_only_security_policy_strings); i++) {
            security_policy = NULL;
            EXPECT_SUCCESS(s2n_find_security_policy_from_version(tls12_only_security_policy_strings[i], &security_policy));
            EXPECT_FALSE(s2n_security_policy_supports_tls13(security_policy));
        }

        char tls13_security_policy_strings[][255] = {
            "default",
            "default_fips",
            "default_tls13",
            "test_all",
            "test_all_tls13",
            "20190801",
            "20190802",
            "KMS-TLS-1-2-2023-06",
            "20230317",
            /* CloudFront viewer facing */
            "CloudFront-SSL-v-3",
            "CloudFront-TLS-1-0-2014",
            "CloudFront-TLS-1-0-2014-PQ-Beta",
            "CloudFront-TLS-1-0-2016",
            "CloudFront-TLS-1-1-2016",
            "CloudFront-TLS-1-2-2017",
            "CloudFront-TLS-1-2-2018",
            "CloudFront-TLS-1-2-2019",
            "CloudFront-TLS-1-2-2021-no-sha1-PQ-Beta",
            "CloudFront-TLS-1-2-2021-no-sha1",
            "CloudFront-TLS-1-2-2021",
            "CloudFront-TLS-1-2-2021-ChaCha20-Boosted",
            "CloudFront-TLS-1-2-2025",
            "CloudFront-TLS-1-3-2025",
            /* CloudFront upstream facing */
            "CloudFront-Upstream-2025",
            "CloudFront-Upstream-2025-PQ",
            "CloudFront-Upstream-TLS-1-0-2025",
            "CloudFront-Upstream-TLS-1-0-2025-PQ",
            "CloudFront-Upstream-TLS-1-1-2025",
            "CloudFront-Upstream-TLS-1-1-2025-PQ",
            "CloudFront-Upstream-TLS-1-2-2025",
            "CloudFront-Upstream-TLS-1-2-2025-PQ",
            "CloudFront-Upstream-TLS-1-3-2025",
            "CloudFront-Upstream-TLS-1-3-2025-PQ",
            "CloudFront-Upstream-2025-PQ-KX",
            "CloudFront-Upstream-TLS-1-0-2025-PQ-KX",
            "CloudFront-Upstream-TLS-1-1-2025-PQ-KX",
            "CloudFront-Upstream-TLS-1-2-2025-PQ-KX",
            "CloudFront-Upstream-TLS-1-3-2025-PQ-KX",
            /* AWS Common Runtime SDK */
            "AWS-CRT-SDK-SSLv3.0",
            "AWS-CRT-SDK-TLSv1.0",
            "AWS-CRT-SDK-TLSv1.1",
            "AWS-CRT-SDK-TLSv1.2",
            "AWS-CRT-SDK-TLSv1.3",
            "AWS-CRT-SDK-SSLv3.0-2023",
            "AWS-CRT-SDK-TLSv1.0-2023",
            "AWS-CRT-SDK-TLSv1.1-2023",
            "AWS-CRT-SDK-TLSv1.2-2023",
            "AWS-CRT-SDK-TLSv1.3-2023",
            /* PQ TLS */
            "PQ-TLS-1-2-2024-10-07",
            "PQ-TLS-1-2-2024-10-08",
            "PQ-TLS-1-2-2024-10-08_gcm",
            "PQ-TLS-1-2-2024-10-09",
            "20260520",
            "20260520_gcm",
            "20260521",
            "20260521_gcm",
            "20260522",
            "20260522_gcm",
            "20260523",
            "20260523_gcm",
        };
        for (size_t i = 0; i < s2n_array_len(tls13_security_policy_strings); i++) {
            security_policy = NULL;
            EXPECT_SUCCESS(s2n_find_security_policy_from_version(tls13_security_policy_strings[i], &security_policy));
            EXPECT_TRUE(s2n_security_policy_supports_tls13(security_policy));
        }
    }

    /* Test CloudFront security policies */
    {
        security_policy = NULL;
        EXPECT_SUCCESS(s2n_find_security_policy_from_version("CloudFront-TLS-1-0-2014-PQ-Beta", &security_policy));
        EXPECT_EQUAL(0, security_policy->kem_preferences->kem_count);
        EXPECT_EQUAL(security_policy->kem_preferences, &kem_preferences_pq_tls_1_3_ietf_2024_10);
        EXPECT_TRUE(s2n_security_policy_supports_tls13(security_policy));
        EXPECT_TRUE(s2n_ecc_is_extension_required(security_policy));
        EXPECT_FALSE(s2n_pq_kem_is_extension_required(security_policy));
        EXPECT_EQUAL(security_policy->minimum_protocol_version, S2N_TLS10);

        security_policy = NULL;
        EXPECT_SUCCESS(s2n_find_security_policy_from_version("CloudFront-TLS-1-2-2021-no-sha1-PQ-Beta", &security_policy));
        EXPECT_EQUAL(0, security_policy->kem_preferences->kem_count);
        EXPECT_EQUAL(security_policy->kem_preferences, &kem_preferences_pq_tls_1_3_ietf_2024_10);
        EXPECT_TRUE(s2n_security_policy_supports_tls13(security_policy));
        EXPECT_TRUE(s2n_ecc_is_extension_required(security_policy));
        EXPECT_FALSE(s2n_pq_kem_is_extension_required(security_policy));
        EXPECT_EQUAL(security_policy->minimum_protocol_version, S2N_TLS12);

        security_policy = NULL;
        EXPECT_SUCCESS(s2n_find_security_policy_from_version("CloudFront-TLS-1-2-2025", &security_policy));
        EXPECT_EQUAL(0, security_policy->kem_preferences->kem_count);
        EXPECT_TRUE(s2n_ecc_is_extension_required(security_policy));
        EXPECT_FALSE(s2n_pq_kem_is_extension_required(security_policy));
        EXPECT_OK(s2n_test_security_policies_compatible(security_policy, "default_fips", rsa_chain_and_key));
        EXPECT_OK(s2n_test_security_policies_compatible(security_policy, "default_fips", ecdsa_chain_and_key));
        EXPECT_EQUAL(security_policy->signature_preferences, &s2n_signature_preferences_20250813);

        security_policy = NULL;
        EXPECT_SUCCESS(s2n_find_security_policy_from_version("CloudFront-TLS-1-3-2025", &security_policy));
        EXPECT_EQUAL(0, security_policy->kem_preferences->kem_count);
        EXPECT_TRUE(s2n_ecc_is_extension_required(security_policy));
        EXPECT_FALSE(s2n_pq_kem_is_extension_required(security_policy));
        EXPECT_EQUAL(security_policy->minimum_protocol_version, S2N_TLS13);
        EXPECT_EQUAL(security_policy->signature_preferences, &s2n_signature_preferences_20250813);
    }

    /* Test CloudFront security policies for pq support */
    {
        char pq_enabled_cloudfront_security_policy_strings[][255] = {
            /* CloudFront viewer facing */
            "CloudFront-SSL-v-3",
            "CloudFront-TLS-1-0-2014",
            "CloudFront-TLS-1-0-2014-sha256",
            "CloudFront-TLS-1-0-2016",
            "CloudFront-TLS-1-1-2016",
            "CloudFront-TLS-1-2-2017",
            "CloudFront-TLS-1-2-2018-no-sha1",
            "CloudFront-TLS-1-2-2019-no-sha1",
            "CloudFront-TLS-1-2-2021-no-sha1",
            "CloudFront-TLS-1-2-2025",
            "CloudFront-TLS-1-3-2025",
            /* CloudFront undocumented policies for testing */
            "CloudFront-TLS-1-0-2014-PQ-Beta",
            "CloudFront-TLS-1-2-2021-no-sha1-PQ-Beta",
        };

        for (size_t i = 0; i < s2n_array_len(pq_enabled_cloudfront_security_policy_strings); i++) {
            security_policy = NULL;
            EXPECT_SUCCESS(s2n_find_security_policy_from_version(pq_enabled_cloudfront_security_policy_strings[i], &security_policy));
            EXPECT_EQUAL(0, security_policy->kem_preferences->kem_count);
            EXPECT_EQUAL(security_policy->kem_preferences, &kem_preferences_pq_tls_1_3_ietf_2024_10);
            EXPECT_TRUE(s2n_security_policy_supports_tls13(security_policy));
        }

        char pq_disabled_cloudfront_security_policy_strings[][255] = {
            /* CloudFront upstream  */
            "CloudFront-Upstream",
            "CloudFront-Upstream-TLS-1-0",
            "CloudFront-Upstream-TLS-1-1",
            "CloudFront-Upstream-TLS-1-2",
            /* CloudFront viewer facing */
            "CloudFront-SSL-v-3-no-pq",
            "CloudFront-TLS-1-0-2014-no-pq",
            "CloudFront-TLS-1-0-2014-sha256-no-pq",
            "CloudFront-TLS-1-0-2016-no-pq",
            "CloudFront-TLS-1-1-2016-no-pq",
            "CloudFront-TLS-1-2-2017-no-pq",
            "CloudFront-TLS-1-2-2018-no-sha1-no-pq",
            "CloudFront-TLS-1-2-2019-no-sha1-no-pq",
            "CloudFront-TLS-1-2-2021-no-sha1-no-pq",
            "CloudFront-TLS-1-2-2025-no-pq",
            "CloudFront-TLS-1-3-2025-no-pq",
            /* CloudFront undocumented policies for testing */
            "CloudFront-TLS-1-2-2018-Beta",
            "CloudFront-TLS-1-2-2021-Chacha20-Boosted",
            /* CloudFront legacy viewer facing policies */
            "CloudFront-SSL-v-3-Legacy",
            "CloudFront-TLS-1-0-2014-Legacy",
            "CloudFront-TLS-1-0-2016-Legacy",
            "CloudFront-TLS-1-1-2016-Legacy",
            "CloudFront-TLS-1-2-2018-Legacy",
            "CloudFront-TLS-1-2-2019-Legacy",
            "CloudFront-TLS-1-2-2018",
            "CloudFront-TLS-1-2-2019",
            "CloudFront-TLS-1-2-2021",
        };

        for (size_t i = 0; i < s2n_array_len(pq_disabled_cloudfront_security_policy_strings); i++) {
            security_policy = NULL;
            EXPECT_SUCCESS(s2n_find_security_policy_from_version(pq_disabled_cloudfront_security_policy_strings[i], &security_policy));
            EXPECT_EQUAL(security_policy->kem_preferences, &kem_preferences_null);
        }
    }

    /* Test that null fails */
    {
        security_policy = NULL;
        EXPECT_FALSE(s2n_ecc_is_extension_required(security_policy));
        EXPECT_FALSE(s2n_pq_kem_is_extension_required(security_policy));
        EXPECT_FALSE(s2n_security_policy_supports_tls13(security_policy));
    }

    /* Test signature preferences for CloudFront 2025 no PQ policies */
    {
        security_policy = NULL;
        EXPECT_SUCCESS(s2n_find_security_policy_from_version("CloudFront-TLS-1-2-2025-no-pq", &security_policy));
        EXPECT_EQUAL(security_policy->signature_preferences, &s2n_signature_preferences_20250813);

        security_policy = NULL;
        EXPECT_SUCCESS(s2n_find_security_policy_from_version("CloudFront-TLS-1-3-2025-no-pq", &security_policy));
        EXPECT_EQUAL(security_policy->signature_preferences, &s2n_signature_preferences_20250813);
    }

    /* Test that security policies have valid chacha20 boosting configurations when chacha20 is available */
    if (s2n_chacha20_poly1305.is_available()) {
        for (size_t i = 0; security_policy_selection[i].version != NULL; i++) {
            const struct s2n_security_policy *sec_policy = security_policy_selection[i].security_policy;
            EXPECT_NOT_NULL(sec_policy);
            const struct s2n_cipher_preferences *cipher_preference = sec_policy->cipher_preferences;
            EXPECT_NOT_NULL(cipher_preference);

            /* No need to check cipher preferences with chacha20 boosting disabled */
            if (!cipher_preference->allow_chacha20_boosting) {
                continue;
            }

            bool cipher_preferences_has_chacha20_cipher_suite = false;

            /* Iterate over cipher preferences and try to find a chacha20 ciphersuite */
            for (size_t j = 0; j < cipher_preference->count; j++) {
                struct s2n_cipher_suite *cipher = cipher_preference->suites[j];
                EXPECT_NOT_NULL(cipher);

                if (s2n_cipher_suite_uses_chacha20_alg(cipher)) {
                    cipher_preferences_has_chacha20_cipher_suite = true;
                    break;
                }
            }

            /* If chacha20 boosting support is enabled, then the cipher preference must have at least one chacha20 cipher suite */
            EXPECT_TRUE(cipher_preferences_has_chacha20_cipher_suite);
        }
    }

    /* Test a security policy not on the official list */
    {
        struct s2n_cipher_suite *fake_suites[] = {
            &s2n_tls13_chacha20_poly1305_sha256,
        };

        const struct s2n_cipher_preferences fake_cipher_preference = {
            .count = s2n_array_len(fake_suites),
            .suites = fake_suites,
        };

        const struct s2n_kem_preferences fake_kem_preference = {
            .kem_count = 1,
            .kems = NULL,
        };

        const struct s2n_security_policy fake_security_policy = {
            .minimum_protocol_version = S2N_TLS10,
            .cipher_preferences = &fake_cipher_preference,
            .kem_preferences = &fake_kem_preference,
        };

        security_policy = &fake_security_policy;
        EXPECT_TRUE(s2n_ecc_is_extension_required(security_policy));
        EXPECT_FALSE(s2n_pq_kem_is_extension_required(security_policy));
        EXPECT_TRUE(s2n_security_policy_supports_tls13(security_policy));
    }
    {
        struct s2n_config *config = s2n_config_new();

        EXPECT_SUCCESS(s2n_config_set_cipher_preferences(config, "20170210"));
        EXPECT_EQUAL(config->security_policy, &security_policy_20170210);
        EXPECT_EQUAL(config->security_policy->cipher_preferences, &cipher_preferences_20170210);
        EXPECT_EQUAL(config->security_policy->kem_preferences, &kem_preferences_null);
        EXPECT_EQUAL(config->security_policy->signature_preferences, &s2n_signature_preferences_20140601);
        EXPECT_EQUAL(config->security_policy->ecc_preferences, &s2n_ecc_preferences_20140601);

        EXPECT_SUCCESS(s2n_config_set_cipher_preferences(config, "20190801"));
        EXPECT_EQUAL(config->security_policy, &security_policy_20190801);
        EXPECT_EQUAL(config->security_policy->cipher_preferences, &cipher_preferences_20190801);
        EXPECT_EQUAL(config->security_policy->kem_preferences, &kem_preferences_null);
        EXPECT_EQUAL(config->security_policy->signature_preferences, &s2n_signature_preferences_20200207);
        EXPECT_EQUAL(config->security_policy->ecc_preferences, &s2n_ecc_preferences_20200310);

        EXPECT_SUCCESS(s2n_config_set_cipher_preferences(config, "null"));
        EXPECT_EQUAL(config->security_policy, &security_policy_null);
        EXPECT_EQUAL(config->security_policy->cipher_preferences, &cipher_preferences_null);
        EXPECT_EQUAL(config->security_policy->kem_preferences, &kem_preferences_null);
        EXPECT_EQUAL(config->security_policy->signature_preferences, &s2n_signature_preferences_null);
        EXPECT_EQUAL(config->security_policy->ecc_preferences, &s2n_ecc_preferences_null);

        EXPECT_SUCCESS(s2n_config_set_cipher_preferences(config, "test_all"));
        EXPECT_EQUAL(config->security_policy, &security_policy_test_all);
        EXPECT_EQUAL(config->security_policy->cipher_preferences, &cipher_preferences_test_all);
        EXPECT_EQUAL(config->security_policy->kem_preferences, &kem_preferences_all);
        EXPECT_EQUAL(config->security_policy->signature_preferences, &s2n_signature_preferences_all);
        EXPECT_EQUAL(config->security_policy->ecc_preferences, &s2n_ecc_preferences_test_all);

        EXPECT_SUCCESS(s2n_config_set_cipher_preferences(config, "test_all_tls12"));
        EXPECT_EQUAL(config->security_policy, &security_policy_test_all_tls12);
        EXPECT_EQUAL(config->security_policy->cipher_preferences, &cipher_preferences_test_all_tls12);
        EXPECT_EQUAL(config->security_policy->kem_preferences, &kem_preferences_null);
        EXPECT_EQUAL(config->security_policy->signature_preferences, &s2n_signature_preferences_20201021);
        EXPECT_EQUAL(config->security_policy->ecc_preferences, &s2n_ecc_preferences_20201021);

        EXPECT_SUCCESS(s2n_config_set_cipher_preferences(config, "AWS-CRT-SDK-SSLv3.0"));
        EXPECT_EQUAL(config->security_policy, &security_policy_aws_crt_sdk_ssl_v3);
        EXPECT_EQUAL(config->security_policy->cipher_preferences, &cipher_preferences_aws_crt_sdk_ssl_v3);
        EXPECT_EQUAL(config->security_policy->kem_preferences, &kem_preferences_null);
        EXPECT_EQUAL(config->security_policy->signature_preferences, &s2n_signature_preferences_20200207);
        EXPECT_EQUAL(config->security_policy->ecc_preferences, &s2n_ecc_preferences_20200310);

        EXPECT_SUCCESS(s2n_config_set_cipher_preferences(config, "AWS-CRT-SDK-TLSv1.0"));
        EXPECT_EQUAL(config->security_policy, &security_policy_aws_crt_sdk_tls_10);
        EXPECT_EQUAL(config->security_policy->cipher_preferences, &cipher_preferences_aws_crt_sdk_default);
        EXPECT_EQUAL(config->security_policy->kem_preferences, &kem_preferences_null);
        EXPECT_EQUAL(config->security_policy->signature_preferences, &s2n_signature_preferences_20200207);
        EXPECT_EQUAL(config->security_policy->ecc_preferences, &s2n_ecc_preferences_20200310);

        EXPECT_SUCCESS(s2n_config_set_cipher_preferences(config, "AWS-CRT-SDK-TLSv1.1"));
        EXPECT_EQUAL(config->security_policy, &security_policy_aws_crt_sdk_tls_11);
        EXPECT_EQUAL(config->security_policy->cipher_preferences, &cipher_preferences_aws_crt_sdk_default);
        EXPECT_EQUAL(config->security_policy->kem_preferences, &kem_preferences_null);
        EXPECT_EQUAL(config->security_policy->signature_preferences, &s2n_signature_preferences_20200207);
        EXPECT_EQUAL(config->security_policy->ecc_preferences, &s2n_ecc_preferences_20200310);

        EXPECT_SUCCESS(s2n_config_set_cipher_preferences(config, "AWS-CRT-SDK-TLSv1.2"));
        EXPECT_EQUAL(config->security_policy, &security_policy_aws_crt_sdk_tls_12);
        EXPECT_EQUAL(config->security_policy->cipher_preferences, &cipher_preferences_aws_crt_sdk_default);
        EXPECT_EQUAL(config->security_policy->kem_preferences, &kem_preferences_null);
        EXPECT_EQUAL(config->security_policy->signature_preferences, &s2n_signature_preferences_20200207);
        EXPECT_EQUAL(config->security_policy->ecc_preferences, &s2n_ecc_preferences_20200310);

        if (s2n_is_tls13_fully_supported()) {
            EXPECT_SUCCESS(s2n_config_set_cipher_preferences(config, "AWS-CRT-SDK-TLSv1.3"));
            EXPECT_EQUAL(config->security_policy, &security_policy_aws_crt_sdk_tls_13);
            EXPECT_EQUAL(config->security_policy->cipher_preferences, &cipher_preferences_aws_crt_sdk_tls_13);
            EXPECT_EQUAL(config->security_policy->kem_preferences, &kem_preferences_null);
            EXPECT_EQUAL(config->security_policy->signature_preferences, &s2n_signature_preferences_20200207);
            EXPECT_EQUAL(config->security_policy->ecc_preferences, &s2n_ecc_preferences_20200310);
        } else {
            EXPECT_FAILURE(s2n_config_set_cipher_preferences(config, "AWS-CRT-SDK-TLSv1.3"));
        }

        EXPECT_FAILURE(s2n_config_set_cipher_preferences(config, NULL));

        EXPECT_FAILURE_WITH_ERRNO(s2n_config_set_cipher_preferences(config, "notathing"),
                S2N_ERR_INVALID_SECURITY_POLICY);

        s2n_config_free(config);
    }
    {
        struct s2n_config *config = s2n_config_new();

        struct s2n_connection *conn = s2n_connection_new(S2N_CLIENT);
        s2n_connection_set_config(conn, config);

        EXPECT_SUCCESS(s2n_connection_set_cipher_preferences(conn, "20170210"));
        EXPECT_SUCCESS(s2n_connection_get_security_policy(conn, &security_policy));
        EXPECT_EQUAL(security_policy, &security_policy_20170210);
        EXPECT_EQUAL(security_policy->cipher_preferences, &cipher_preferences_20170210);
        EXPECT_EQUAL(security_policy->kem_preferences, &kem_preferences_null);
        EXPECT_EQUAL(security_policy->signature_preferences, &s2n_signature_preferences_20140601);
        EXPECT_EQUAL(security_policy->ecc_preferences, &s2n_ecc_preferences_20140601);

        EXPECT_SUCCESS(s2n_connection_set_cipher_preferences(conn, "20190801"));
        EXPECT_SUCCESS(s2n_connection_get_security_policy(conn, &security_policy));
        EXPECT_EQUAL(security_policy, &security_policy_20190801);
        EXPECT_EQUAL(security_policy->cipher_preferences, &cipher_preferences_20190801);
        EXPECT_EQUAL(security_policy->kem_preferences, &kem_preferences_null);
        EXPECT_EQUAL(security_policy->signature_preferences, &s2n_signature_preferences_20200207);
        EXPECT_EQUAL(security_policy->ecc_preferences, &s2n_ecc_preferences_20200310);

        EXPECT_SUCCESS(s2n_connection_set_cipher_preferences(conn, "test_all"));
        EXPECT_SUCCESS(s2n_connection_get_security_policy(conn, &security_policy));
        EXPECT_EQUAL(security_policy, &security_policy_test_all);
        EXPECT_EQUAL(security_policy->cipher_preferences, &cipher_preferences_test_all);
        EXPECT_EQUAL(security_policy->kem_preferences, &kem_preferences_all);
        EXPECT_EQUAL(security_policy->signature_preferences, &s2n_signature_preferences_all);
        EXPECT_EQUAL(security_policy->ecc_preferences, &s2n_ecc_preferences_test_all);

        EXPECT_SUCCESS(s2n_connection_set_cipher_preferences(conn, "test_all_tls12"));
        EXPECT_SUCCESS(s2n_connection_get_security_policy(conn, &security_policy));
        EXPECT_EQUAL(security_policy, &security_policy_test_all_tls12);
        EXPECT_EQUAL(security_policy->cipher_preferences, &cipher_preferences_test_all_tls12);
        EXPECT_EQUAL(security_policy->kem_preferences, &kem_preferences_null);
        EXPECT_EQUAL(security_policy->signature_preferences, &s2n_signature_preferences_20201021);
        EXPECT_EQUAL(security_policy->ecc_preferences, &s2n_ecc_preferences_20201021);

        EXPECT_FAILURE_WITH_ERRNO(s2n_connection_set_cipher_preferences(conn, "notathing"),
                S2N_ERR_INVALID_SECURITY_POLICY);

        s2n_config_free(config);
        s2n_connection_free(conn);
    }

    /* All signature preferences are valid */
    {
        for (int i = 0; security_policy_selection[i].version != NULL; i++) {
            security_policy = security_policy_selection[i].security_policy;
            EXPECT_NOT_NULL(security_policy);
            EXPECT_NOT_NULL(security_policy->signature_preferences);

            for (int j = 0; j < security_policy->signature_preferences->count; j++) {
                const struct s2n_signature_scheme *scheme = security_policy->signature_preferences->signature_schemes[j];

                EXPECT_NOT_NULL(scheme);

                uint8_t max_version = scheme->maximum_protocol_version;
                uint8_t min_version = scheme->minimum_protocol_version;

                EXPECT_TRUE(max_version == S2N_UNKNOWN_PROTOCOL_VERSION || min_version <= max_version);

                /* If scheme will be used for tls1.3 */
                if (max_version == S2N_UNKNOWN_PROTOCOL_VERSION || max_version >= S2N_TLS13) {
                    EXPECT_NOT_EQUAL(scheme->hash_alg, S2N_HASH_SHA1);
                    EXPECT_NOT_EQUAL(scheme->sig_alg, S2N_SIGNATURE_RSA);
                    if (scheme->sig_alg == S2N_SIGNATURE_ECDSA) {
                        EXPECT_NOT_NULL(scheme->signature_curve);
                    }
                }

                /* If scheme will be used for legacy versions */
                if (min_version < S2N_TLS12) {
                    EXPECT_NOT_EQUAL(scheme->sig_alg, S2N_SIGNATURE_RSA_PSS_PSS);
                }
            }
        }
    }

    /* Failure case when s2n_ecc_preference lists contains a curve not present in s2n_all_supported_curves_list */
    {
        const struct s2n_ecc_named_curve test_curve = {
            .iana_id = 12345,
            .libcrypto_nid = 0,
            .name = "test_curve",
            .share_size = 0
        };

        const struct s2n_ecc_named_curve *const s2n_ecc_pref_list_test[] = {
            &test_curve,
        };

        const struct s2n_ecc_preferences s2n_ecc_preferences_new_list = {
            .count = s2n_array_len(s2n_ecc_pref_list_test),
            .ecc_curves = s2n_ecc_pref_list_test,
        };

        EXPECT_FAILURE(s2n_check_ecc_preferences_curves_list(&s2n_ecc_preferences_new_list));
    }

    /* Positive and negative cases for s2n_validate_kem_preferences() */
    {
        EXPECT_FAILURE_WITH_ERRNO(s2n_validate_kem_preferences(NULL, 0), S2N_ERR_NULL);
        EXPECT_FAILURE_WITH_ERRNO(s2n_validate_kem_preferences(&kem_preferences_null, 1), S2N_ERR_INVALID_SECURITY_POLICY);
        EXPECT_SUCCESS(s2n_validate_kem_preferences(&kem_preferences_null, 0));

        const struct s2n_kem_preferences invalid_kem_prefs[] = {
            {
                    .kem_count = 1,
                    .kems = NULL,
                    .tls13_kem_group_count = 0,
                    .tls13_kem_groups = NULL,
            },
            {
                    .kem_count = 0,
                    .kems = NULL,
                    .tls13_kem_group_count = 1,
                    .tls13_kem_groups = NULL,
            },
            {
                    .kem_count = 0,
                    .kems = NULL,
                    .tls13_kem_group_count = 0,
                    .tls13_kem_groups = kem_preferences_all.tls13_kem_groups,
            },
        };

        for (size_t i = 0; i < s2n_array_len(invalid_kem_prefs); i++) {
            EXPECT_FAILURE_WITH_ERRNO(s2n_validate_kem_preferences(&invalid_kem_prefs[i], 1), S2N_ERR_INVALID_SECURITY_POLICY);
        }

        EXPECT_SUCCESS(s2n_validate_kem_preferences(&kem_preferences_pq_tls_1_3_ietf_2025_07, 0));
    }

    /* Checks that NUM_RSA_PSS_SCHEMES accurately represents the number of rsa_pss signature schemes usable in a
     * certificate_signature_preferences list */
    {
        for (size_t i = 0; security_policy_selection[i].version != NULL; i++) {
            security_policy = security_policy_selection[i].security_policy;
            EXPECT_NOT_NULL(security_policy);

            if (security_policy->certificate_signature_preferences != NULL) {
                size_t num_rsa_pss = 0;
                for (size_t j = 0; j < security_policy->certificate_signature_preferences->count; j++) {
                    if (security_policy->certificate_signature_preferences->signature_schemes[j]->libcrypto_nid == NID_rsassaPss) {
                        num_rsa_pss += 1;
                    }
                }
                EXPECT_TRUE(num_rsa_pss <= NUM_RSA_PSS_SCHEMES);
            }
        }
    }

    /* s2n_validate_certificate_signature_preferences will succeed if there are no rsa_pss schemes in the preference list */
    {
        const struct s2n_signature_scheme *const test_sig_scheme_pref_list[] = {
            &s2n_rsa_pkcs1_sha256,
        };

        const struct s2n_signature_preferences test_certificate_signature_preferences = {
            .count = s2n_array_len(test_sig_scheme_pref_list),
            .signature_schemes = test_sig_scheme_pref_list,
        };

        EXPECT_OK(s2n_validate_certificate_signature_preferences(&test_certificate_signature_preferences));
    }

    /* s2n_validate_certificate_signature_preferences will succeed if all rsa_pss schemes are included in the preference list */
    {
        const struct s2n_signature_scheme *const test_sig_scheme_pref_list[] = {
            &s2n_rsa_pss_pss_sha256,
            &s2n_rsa_pss_pss_sha384,
            &s2n_rsa_pss_pss_sha512,
            &s2n_rsa_pss_rsae_sha256,
            &s2n_rsa_pss_rsae_sha384,
            &s2n_rsa_pss_rsae_sha512,
        };

        const struct s2n_signature_preferences test_certificate_signature_preferences = {
            .count = s2n_array_len(test_sig_scheme_pref_list),
            .signature_schemes = test_sig_scheme_pref_list,
        };

        EXPECT_OK(s2n_validate_certificate_signature_preferences(&test_certificate_signature_preferences));
    }

    /* s2n_validate_certificate_signature_preferences will fail if not all rsa_pss schemes are included in the preference list */
    {
        const struct s2n_signature_scheme *const test_sig_scheme_pref_list[] = {
            &s2n_rsa_pss_pss_sha256,
            &s2n_rsa_pss_pss_sha384,
        };

        const struct s2n_signature_preferences test_certificate_signature_preferences = {
            .count = s2n_array_len(test_sig_scheme_pref_list),
            .signature_schemes = test_sig_scheme_pref_list,
        };

        EXPECT_ERROR_WITH_ERRNO(s2n_validate_certificate_signature_preferences(&test_certificate_signature_preferences), S2N_ERR_INVALID_SECURITY_POLICY);
    }

    EXPECT_SUCCESS(s2n_reset_tls13_in_test());

    /* Test that security policies are compatible with other policies */
    {
        /* 20230317 */
        {
            EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20230317, "default", rsa_chain_and_key));
            EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20230317, "default_tls13", rsa_chain_and_key));
            EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20230317, "default_fips", rsa_chain_and_key));
            EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20230317, "20230317", rsa_chain_and_key));

            EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20230317, "default_tls13", ecdsa_chain_and_key));
            EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20230317, "default_fips", ecdsa_chain_and_key));
            EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20230317, "20230317", ecdsa_chain_and_key));

            if (s2n_is_rsa_pss_certs_supported()) {
                EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20230317, "default_tls13", rsa_pss_chain_and_key));
                EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20230317, "20230317", rsa_pss_chain_and_key));
            }

            if (s2n_is_tls13_fully_supported()) {
                EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20230317,
                        "test_all_tls13", rsa_chain_and_key));
                EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20230317,
                        "test_all_tls13", rsa_pss_chain_and_key));
                EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20230317,
                        "test_all_tls13", ecdsa_chain_and_key));
            }
        };

        /* 20240331 */
        {
            EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20240331,
                    "default", rsa_chain_and_key));
            EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20240331,
                    "default_tls13", rsa_chain_and_key));
            EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20240331,
                    "default_fips", rsa_chain_and_key));
            EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20240331,
                    "20230317", rsa_chain_and_key));
            EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20240331,
                    "20240331", rsa_chain_and_key));

            EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20240331,
                    "default_tls13", ecdsa_chain_and_key));
            EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20240331,
                    "default_fips", ecdsa_chain_and_key));
            EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20240331,
                    "20230317", ecdsa_chain_and_key));
            EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20240331,
                    "20240331", ecdsa_chain_and_key));

            /* Can't negotiate TLS1.3 */
            EXPECT_ERROR_WITH_ERRNO(
                    s2n_test_security_policies_compatible(&security_policy_20240331,
                            "test_all_tls13", rsa_chain_and_key),
                    S2N_ERR_CIPHER_NOT_SUPPORTED);
            EXPECT_ERROR_WITH_ERRNO(
                    s2n_test_security_policies_compatible(&security_policy_20240331,
                            "test_all_tls13", ecdsa_chain_and_key),
                    S2N_ERR_CIPHER_NOT_SUPPORTED);
        };

        /* We know of customers that expect to move between the policies in
         * this section without multi-phased rollouts, so avoid inadvertant
         * breakage by verifying compatibility.
         */
        if (s2n_is_tls13_fully_supported()) {
            /* 20250211 */
            {
                EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20250429, "default_tls13", ecdsa_sha384_chain_and_key));
                EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20250429, "default_fips", ecdsa_sha384_chain_and_key));
                EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20250429, "20250211", ecdsa_sha384_chain_and_key));

                /* default_tls13 is currently 20240503 */
                EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20240503, "rfc9151", ecdsa_sha384_chain_and_key));
                /* default_fips is currently 20240502 */
                EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20240502, "rfc9151", ecdsa_sha384_chain_and_key));
                EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20250211, "rfc9151", ecdsa_sha384_chain_and_key));

                /* default_tls13 > 20250211
                */
                EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20240503, "20250211", ecdsa_chain_and_key));

                /* note this ended up requiring a sha384 key, fixed in 20250414. */
                EXPECT_ERROR_WITH_ERRNO(s2n_test_security_policies_compatible(&security_policy_20240503, "20250211", ecdsa_sha256_chain_and_key),
                        S2N_ERR_NO_VALID_SIGNATURE_SCHEME);
            };

            /* 20250414 */
            {
                EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20250429, "default_tls13", ecdsa_sha384_chain_and_key));
                EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20250429, "default_fips", ecdsa_sha384_chain_and_key));
                EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20250429, "20250414", ecdsa_sha384_chain_and_key));

                /* default_tls13 is currently 20240503 */
                EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20240503, "rfc9151", ecdsa_sha384_chain_and_key));
                /* default_fips is currently 20240502 */
                EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20240502, "rfc9151", ecdsa_sha384_chain_and_key));
                EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20250414, "rfc9151", ecdsa_sha384_chain_and_key));

                /* default_tls13 > 20250414 (with either p-256 or p-384 cert) */
                EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20240503, "20250414", ecdsa_sha384_chain_and_key));
                EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20240503, "20250414", ecdsa_sha256_chain_and_key));

                /* 20250211 > 20250414 (with p-384 cert only) */
                EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20250211, "20250414", ecdsa_sha384_chain_and_key));

                /* 20250414 > 20260513 (with either p-256 or p-384 cert) */
                EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20250414, "20260513", ecdsa_sha384_chain_and_key));
                EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20250414, "20260513", ecdsa_sha256_chain_and_key));
            };

            /* 20260513 */
            if (s2n_mldsa_is_supported()) {
                DEFER_CLEANUP(struct s2n_cert_chain_and_key *mldsa87_chain_and_key = NULL, s2n_cert_chain_and_key_ptr_free);
                EXPECT_SUCCESS(s2n_test_cert_chain_and_key_new(&mldsa87_chain_and_key, S2N_MLDSA87_CERT, S2N_MLDSA87_KEY));
                /* 20260513 supports ML-DSA-87 certs */
                EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20260513, "20260513", mldsa87_chain_and_key));

                /* Mixed cert chain (e.g. P-256 root → ML-DSA-87 leaf) should also work with 20260513 */
                DEFER_CLEANUP(struct s2n_cert_chain_and_key *p256_mldsa87_chain = NULL, s2n_cert_chain_and_key_ptr_free);
                EXPECT_SUCCESS(s2n_test_cert_chain_and_key_new(&p256_mldsa87_chain,
                        "../pems/mixed_chains/p256_root_mldsa87_leaf/server-chain.pem",
                        "../pems/mixed_chains/p256_root_mldsa87_leaf/server-key.pem"));
                EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20260513, "20260513", p256_mldsa87_chain));

                /* 20260513 > 20260220 (CNSA 2.0 interop) with either ML-DSA-87 or p-384 cert */
                EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20260513, "20260220", mldsa87_chain_and_key));
                EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20260513, "20260220", ecdsa_sha384_chain_and_key));

                /* 20260513 > 20260219 (CNSA 2.0 strict) with ML-DSA-87 cert only */
                EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20260513, "20260219", mldsa87_chain_and_key));
                EXPECT_ERROR_WITH_ERRNO(s2n_test_security_policies_compatible(&security_policy_20260513, "20260219", ecdsa_sha384_chain_and_key),
                        S2N_ERR_SECURITY_POLICY_INCOMPATIBLE_CERT);
            }

            /* ELB CNSA 2.0 interop policies */
            if (s2n_mldsa_is_supported()) {
                DEFER_CLEANUP(struct s2n_cert_chain_and_key *mldsa87_chain_and_key = NULL, s2n_cert_chain_and_key_ptr_free);
                EXPECT_SUCCESS(s2n_test_cert_chain_and_key_new(&mldsa87_chain_and_key, S2N_MLDSA87_CERT, S2N_MLDSA87_KEY));

                /* Handshake with each other using ML-DSA-87 certs */
                EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20260220, "20260720", mldsa87_chain_and_key));
                EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20260220, "20260722", mldsa87_chain_and_key));
                EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20260722, "20260720", mldsa87_chain_and_key));

                /* CNSA2-INTEROP1 can only negotiate TLS 1.3, not TLS 1.2 */
                EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20251014, "20260720", ecdsa_sha384_chain_and_key));
                EXPECT_ERROR_WITH_ERRNO(s2n_test_security_policies_compatible(&security_policy_20240501, "20260720", ecdsa_sha384_chain_and_key),
                        S2N_ERR_PROTOCOL_VERSION_UNSUPPORTED);

                /* CNSA2-INTEROP3 can negotiate with RFC9151 interop4 using p-384 cert, but not ML-DSA-87 */
                EXPECT_OK(s2n_test_security_policies_compatible(&security_policy_20251115, "20260722", ecdsa_sha384_chain_and_key));
                EXPECT_ERROR_WITH_ERRNO(s2n_test_security_policies_compatible(&security_policy_20251115, "20260722", mldsa87_chain_and_key),
                        S2N_ERR_INVALID_SIGNATURE_SCHEME);
            }

            /* CloudFront upstream PQ-KX policies do not negotiate ML-DSA, unlike the CloudFront upstream PQ policies */
            if (s2n_mldsa_is_supported()) {
                DEFER_CLEANUP(struct s2n_cert_chain_and_key *mldsa87_chain_and_key = NULL, s2n_cert_chain_and_key_ptr_free);
                EXPECT_SUCCESS(s2n_test_cert_chain_and_key_new(&mldsa87_chain_and_key, S2N_MLDSA87_CERT, S2N_MLDSA87_KEY));

                const struct s2n_security_policy *pq = NULL;
                EXPECT_SUCCESS(s2n_find_security_policy_from_version("CloudFront-Upstream-TLS-1-3-2025-PQ", &pq));
                EXPECT_OK(s2n_test_security_policies_compatible(pq, "default_pq", mldsa87_chain_and_key));

                const struct s2n_security_policy *pq_kx = NULL;
                EXPECT_SUCCESS(s2n_find_security_policy_from_version("CloudFront-Upstream-TLS-1-3-2025-PQ-KX", &pq_kx));
                EXPECT_ERROR_WITH_ERRNO(s2n_test_security_policies_compatible(pq_kx, "default_pq", mldsa87_chain_and_key),
                        S2N_ERR_INVALID_SIGNATURE_SCHEME);
                EXPECT_OK(s2n_test_security_policies_compatible(pq_kx, "default_pq", ecdsa_chain_and_key));
            }
        };
    };

    /* Sanity check that changes to default security policies are not completely
     * backwards incompatible.
     *
     * If we get into a situation where the current default has NO options in
     * common with a past version of the default, then updating s2n-tls becomes
     * very dangerous. Fleets with a mix of the old default and the new default
     * may be unable to communicate.
     *
     * This check only performs one basic handshake, so isn't exhaustive.
     */
    {
        /* "default" */
        {
            const struct s2n_security_policy *versioned_policies[] = {
                &security_policy_20170210,
                &security_policy_20240501,
                &security_policy_20251014,
            };

            DEFER_CLEANUP(struct s2n_test_cert_chain_list cert_chains = { 0 },
                    s2n_test_cert_chains_free);
            EXPECT_OK(s2n_test_cert_chains_init(&cert_chains));
            EXPECT_OK(s2n_test_cert_chains_set_supported(&cert_chains,
                    S2N_PKEY_TYPE_ECDSA, 1));
            EXPECT_OK(s2n_test_cert_chains_set_supported(&cert_chains,
                    S2N_PKEY_TYPE_RSA_PSS, S2N_TEST_CERT_UNSUPPORTED));
            EXPECT_OK(s2n_test_cert_chains_set_supported(&cert_chains,
                    S2N_PKEY_TYPE_MLDSA, S2N_TEST_CERT_UNSUPPORTED));

            EXPECT_OK(s2n_test_default_backwards_compatible("default",
                    versioned_policies, s2n_array_len(versioned_policies),
                    &cert_chains));
        };

        /* "default_tls13" */
        if (s2n_is_rsa_pss_certs_supported()) {
            const struct s2n_security_policy *versioned_policies[] = {
                &security_policy_20240417,
                &security_policy_20240503,
            };

            DEFER_CLEANUP(struct s2n_test_cert_chain_list cert_chains = { 0 },
                    s2n_test_cert_chains_free);
            EXPECT_OK(s2n_test_cert_chains_init(&cert_chains));
            EXPECT_OK(s2n_test_cert_chains_set_supported(&cert_chains,
                    S2N_PKEY_TYPE_MLDSA, S2N_TEST_CERT_UNSUPPORTED));

            EXPECT_OK(s2n_test_default_backwards_compatible("default_tls13",
                    versioned_policies, s2n_array_len(versioned_policies),
                    &cert_chains));
        };

        /* "default_fips" */
        {
            const struct s2n_security_policy *versioned_policies[] = {
                &security_policy_20240502,
                &security_policy_20251015,
            };

            DEFER_CLEANUP(struct s2n_test_cert_chain_list cert_chains = { 0 },
                    s2n_test_cert_chains_free);
            EXPECT_OK(s2n_test_cert_chains_init(&cert_chains));
            EXPECT_OK(s2n_test_cert_chains_set_supported(&cert_chains,
                    S2N_PKEY_TYPE_RSA_PSS, S2N_TEST_CERT_UNSUPPORTED));
            EXPECT_OK(s2n_test_cert_chains_set_supported(&cert_chains,
                    S2N_PKEY_TYPE_MLDSA, S2N_TEST_CERT_UNSUPPORTED));

            EXPECT_OK(s2n_test_default_backwards_compatible("default_fips",
                    versioned_policies, s2n_array_len(versioned_policies),
                    &cert_chains));
        };

        /* "default_pq" */
        {
            const struct s2n_security_policy *versioned_policies[] = {
                &security_policy_20241001,
                &security_policy_20250512,
                &security_policy_20250721,
            };

            DEFER_CLEANUP(struct s2n_test_cert_chain_list cert_chains = { 0 },
                    s2n_test_cert_chains_free);
            EXPECT_OK(s2n_test_cert_chains_init(&cert_chains));
            EXPECT_OK(s2n_test_cert_chains_set_supported(&cert_chains,
                    S2N_PKEY_TYPE_MLDSA, 2));

            EXPECT_OK(s2n_test_default_backwards_compatible("default_pq",
                    versioned_policies, s2n_array_len(versioned_policies),
                    &cert_chains));
        };

        /* "rfc9151" */
        {
            const struct s2n_security_policy *versioned_policies[] = {
                &security_policy_20250429,
                &security_policy_20251013,
            };

            struct s2n_test_cert_chain_list cert_chains = {
                .chains = { { .chain = ecdsa_sha384_chain_and_key } },
                .count = 1,
            };

            EXPECT_OK(s2n_test_default_backwards_compatible("rfc9151",
                    versioned_policies, s2n_array_len(versioned_policies),
                    &cert_chains));
        };
    };

    /* Test that default_pq always matches default_tls13 */
    {
        const struct s2n_security_policy *default_pq = NULL;
        EXPECT_SUCCESS(s2n_find_security_policy_from_version("default_pq", &default_pq));
        EXPECT_NOT_EQUAL(default_pq->kem_preferences, &kem_preferences_null);

        const struct s2n_security_policy *default_tls13 = NULL;
        EXPECT_SUCCESS(s2n_find_security_policy_from_version("default_tls13", &default_tls13));
        EXPECT_EQUAL(default_tls13->kem_preferences, &kem_preferences_null);

        /* Except for PQ algorithms, the two policies should match */

        /* Most fields can be compared directly. We just ignore kem_preferences. */
        EXPECT_EQUAL(default_pq->minimum_protocol_version, default_tls13->minimum_protocol_version);
        EXPECT_EQUAL(default_pq->cipher_preferences, default_tls13->cipher_preferences);
        EXPECT_EQUAL(default_pq->ecc_preferences, default_tls13->ecc_preferences);
        EXPECT_EQUAL(default_pq->certificate_key_preferences, default_tls13->certificate_key_preferences);
        EXPECT_EQUAL(default_pq->certificate_preferences_apply_locally,
                default_tls13->certificate_preferences_apply_locally);

        /* The signature preferences match,
         * EXCEPT for the added PQ algorithms, which should come first.
         */
        {
            const struct s2n_signature_preferences *pq_sig_prefs = default_pq->signature_preferences;
            const struct s2n_signature_preferences *tls13_sig_prefs = default_tls13->signature_preferences;

            /* Count how many PQ sig schemes */
            size_t pq_count = 0;
            while (pq_count < pq_sig_prefs->count) {
                if (pq_sig_prefs->signature_schemes[pq_count]->sig_alg
                        == S2N_SIGNATURE_MLDSA) {
                    pq_count++;
                } else {
                    break;
                }
            }
            EXPECT_TRUE(pq_count > 0);

            /* Compare the two preference lists, minus the PQ sig schemes */
            EXPECT_EQUAL(pq_sig_prefs->count - pq_count, tls13_sig_prefs->count);
            for (size_t i = 0; i < default_tls13->signature_preferences->count; i++) {
                EXPECT_EQUAL(pq_sig_prefs->signature_schemes[i + pq_count],
                        tls13_sig_prefs->signature_schemes[i]);
            }
        }

        /* The certificate signature preferences match,
         * EXCEPT for the added PQ algorithms, which should come first.
         */
        {
            const struct s2n_signature_preferences *pq_sig_prefs = default_pq->certificate_signature_preferences;
            const struct s2n_signature_preferences *tls13_sig_prefs = default_tls13->certificate_signature_preferences;

            /* Count how many PQ sig schemes */
            size_t pq_count = 0;
            while (pq_count < pq_sig_prefs->count) {
                if (pq_sig_prefs->signature_schemes[pq_count]->sig_alg
                        == S2N_SIGNATURE_MLDSA) {
                    pq_count++;
                } else {
                    break;
                }
            }
            EXPECT_TRUE(pq_count > 0);

            /* Compare the two preference lists, minus the PQ sig schemes */
            EXPECT_EQUAL(pq_sig_prefs->count - pq_count, tls13_sig_prefs->count);
            for (size_t i = 0; i < default_tls13->signature_preferences->count; i++) {
                EXPECT_EQUAL(pq_sig_prefs->signature_schemes[i + pq_count],
                        tls13_sig_prefs->signature_schemes[i]);
            }
        }
    };

    /* s2n_find_version_from_security_policy */
    {
        /* SAFETY: null pointer */
        {
            EXPECT_STRING_EQUAL(s2n_find_version_from_security_policy(NULL), "unknown");
        };

        /* Returns correct version for a dated policy */
        {
            const struct s2n_security_policy *policy = NULL;
            EXPECT_SUCCESS(s2n_find_security_policy_from_version("20240501", &policy));
            EXPECT_STRING_EQUAL(s2n_find_version_from_security_policy(policy), "20240501");
        };

        /* Returns correct version for default_tls13 */
        {
            const struct s2n_security_policy *policy = NULL;
            EXPECT_SUCCESS(s2n_find_security_policy_from_version("default_tls13", &policy));
            EXPECT_STRING_EQUAL(s2n_find_version_from_security_policy(policy), "default_tls13");
        };

        /* Returns "unknown" for a policy not in the selection table */
        {
            struct s2n_security_policy unknown_policy = security_policy_null;
            EXPECT_STRING_EQUAL(s2n_find_version_from_security_policy(&unknown_policy), "unknown");
        };

        /* For duplicate policy pointers, the first version in the table is returned */
        {
            const struct s2n_security_policy *policy = NULL;
            /* ELBSecurityPolicy-TLS-1-0-2015-05 and 2016-08 share the same policy pointer */
            EXPECT_SUCCESS(s2n_find_security_policy_from_version("ELBSecurityPolicy-2016-08", &policy));
            const char *version = s2n_find_version_from_security_policy(policy);
            /* The first entry in the table for this pointer should be returned */
            EXPECT_STRING_EQUAL(version, "ELBSecurityPolicy-TLS-1-0-2015-05");
        };

        /* All policies in the table return a non-"unknown" version */
        {
            for (int i = 0; security_policy_selection[i].version != NULL; i++) {
                const char *version = s2n_find_version_from_security_policy(security_policy_selection[i].security_policy);
                EXPECT_NOT_NULL(version);
                EXPECT_NOT_EQUAL(strcmp(version, "unknown"), 0);
            }
        };
    };

    /* ELB TLS1.3 policies prefer ECDSA signature schemes over RSA */
    {
        const char prefix[] = "ELBSecurityPolicy-TLS13-";
        for (size_t i = 0; security_policy_selection[i].version != NULL; i++) {
            if (strncmp(security_policy_selection[i].version, prefix, sizeof(prefix) - 1) != 0) {
                continue;
            }

            const struct s2n_security_policy *sec_policy = security_policy_selection[i].security_policy;
            EXPECT_NOT_NULL(sec_policy);
            EXPECT_NOT_NULL(sec_policy->signature_preferences);

            bool seen_ecdsa = false;
            for (size_t j = 0; j < sec_policy->signature_preferences->count; j++) {
                s2n_signature_algorithm sig_alg =
                        sec_policy->signature_preferences->signature_schemes[j]->sig_alg;
                if (sig_alg == S2N_SIGNATURE_MLDSA) {
                    continue;
                }
                if (sig_alg == S2N_SIGNATURE_ECDSA) {
                    seen_ecdsa = true;
                }
                if (sig_alg == S2N_SIGNATURE_RSA || sig_alg == S2N_SIGNATURE_RSA_PSS_RSAE
                        || sig_alg == S2N_SIGNATURE_RSA_PSS_PSS) {
                    EXPECT_TRUE(seen_ecdsa);
                }
            }
        }
    }

    /* ELB policies that negotiate TLS 1.2 or below prefer ECDHE-ECDSA cipher suites over their ECDHE-RSA twins */
    {
        const char prefix[] = "ELBSecurityPolicy-";
        for (size_t i = 0; security_policy_selection[i].version != NULL; i++) {
            const char *version = security_policy_selection[i].version;
            if (strncmp(version, prefix, sizeof(prefix) - 1) != 0) {
                continue;
            }

            const struct s2n_security_policy *sec_policy = security_policy_selection[i].security_policy;
            EXPECT_NOT_NULL(sec_policy);
            if (sec_policy->minimum_protocol_version >= S2N_TLS13) {
                continue;
            }

            const struct s2n_cipher_preferences *cipher_preferences = sec_policy->cipher_preferences;
            EXPECT_NOT_NULL(cipher_preferences);

            int first_ecdsa = -1;
            int first_rsa = -1;
            for (size_t j = 0; j < cipher_preferences->count; j++) {
                const struct s2n_cipher_suite *suite = cipher_preferences->suites[j];
                if (suite->key_exchange_alg != &s2n_ecdhe) {
                    continue;
                }
                if (first_ecdsa < 0 && suite->auth_method == S2N_AUTHENTICATION_ECDSA) {
                    first_ecdsa = (int) j;
                }
                if (first_rsa < 0 && suite->auth_method == S2N_AUTHENTICATION_RSA) {
                    first_rsa = (int) j;
                }
            }
            if (first_ecdsa >= 0 && first_rsa >= 0) {
                EXPECT_TRUE(first_ecdsa < first_rsa);
            }

            for (size_t r = 0; r < cipher_preferences->count; r++) {
                const struct s2n_cipher_suite *rsa_suite = cipher_preferences->suites[r];
                if (rsa_suite->key_exchange_alg != &s2n_ecdhe
                        || rsa_suite->auth_method != S2N_AUTHENTICATION_RSA) {
                    continue;
                }
                for (size_t e = r + 1; e < cipher_preferences->count; e++) {
                    const struct s2n_cipher_suite *ecdsa_suite = cipher_preferences->suites[e];
                    EXPECT_FALSE(ecdsa_suite->key_exchange_alg == &s2n_ecdhe
                            && ecdsa_suite->auth_method == S2N_AUTHENTICATION_ECDSA
                            && ecdsa_suite->all_record_algs[0] == rsa_suite->all_record_algs[0]);
                }
            }
        }
    }
    /* Test s2n_security_policy_get_required_hash_algs */
    {
        /* The set must cover every transcript hash a policy could need before
         * the cipher suite and protocol version are negotiated */
        for (size_t i = 0; security_policy_selection[i].version != NULL; i++) {
            const struct s2n_security_policy *policy = security_policy_selection[i].security_policy;

            uint8_t required[S2N_HASH_ALGS_COUNT] = { 0 };
            EXPECT_OK(s2n_security_policy_get_required_hash_algs(policy, required));

            /* An incomplete policy falls back to requiring everything */
            if (policy->cipher_preferences == NULL || policy->cipher_preferences->suites == NULL
                    || policy->signature_preferences == NULL
                    || policy->signature_preferences->signature_schemes == NULL) {
                for (size_t j = 0; j < S2N_HASH_ALGS_COUNT; j++) {
                    EXPECT_EQUAL(required[j], 1);
                }
                continue;
            }

            /* The negotiated cipher suite defines the TLS1.2 and TLS1.3 PRF hash,
             * so every suite in the policy contributes its PRF hash */
            for (size_t j = 0; j < policy->cipher_preferences->count; j++) {
                s2n_hash_algorithm prf_hash = S2N_HASH_NONE;
                EXPECT_SUCCESS(s2n_hmac_hash_alg(policy->cipher_preferences->suites[j]->prf_alg, &prf_hash));
                EXPECT_EQUAL(required[prf_hash], 1);
            }

            /* The TLS1.0 and TLS1.1 PRF needs MD5, SHA1 and the combined hash, and
             * the pre-TLS1.2 default signature schemes need SHA1 or the combined
             * hash. None of those are reachable if the policy requires TLS1.2.
             * No signature scheme in any preference list uses MD5 or the combined
             * hash, so the protocol version alone determines these. */
            uint8_t legacy_possible = (policy->minimum_protocol_version < S2N_TLS12);
            EXPECT_EQUAL(required[S2N_HASH_MD5], legacy_possible);
            EXPECT_EQUAL(required[S2N_HASH_MD5_SHA1], legacy_possible);
            if (legacy_possible) {
                EXPECT_EQUAL(required[S2N_HASH_SHA1], 1);
            }

            /* The TLS1.2 CertificateVerify hash is the negotiated signature
             * scheme's hash, and that scheme always comes from the policy's
             * signature preferences. TLS1.3 CertificateVerify signs the cipher
             * suite's PRF hash instead, so a policy that requires TLS1.3 needs
             * nothing from its signature preferences. */
            bool tls13_only = (policy->minimum_protocol_version >= S2N_TLS13);
            for (size_t j = 0; j < policy->signature_preferences->count; j++) {
                const struct s2n_signature_scheme *scheme =
                        policy->signature_preferences->signature_schemes[j];
                if (tls13_only || scheme->minimum_protocol_version >= S2N_TLS13) {
                    continue;
                }
                EXPECT_EQUAL(required[scheme->hash_alg], 1);
            }

            /* These have no handshake transcript state, so they can never be required */
            EXPECT_EQUAL(required[S2N_HASH_NONE], 0);
            EXPECT_EQUAL(required[S2N_HASH_SHAKE256_64], 0);
        }

        /* A TLS1.3-only policy needs only the PRF hashes of its cipher suites.
         * 20250414 requires TLS1.3 and AES-256, so TLS_AES_256_GCM_SHA384 is its
         * only cipher suite and SHA384 is the only hash it can ever need. */
        {
            const struct s2n_security_policy *policy = NULL;
            EXPECT_SUCCESS(s2n_find_security_policy_from_version("20250414", &policy));
            EXPECT_EQUAL(policy->minimum_protocol_version, S2N_TLS13);

            uint8_t required[S2N_HASH_ALGS_COUNT] = { 0 };
            EXPECT_OK(s2n_security_policy_get_required_hash_algs(policy, required));
            for (size_t j = 0; j < S2N_HASH_ALGS_COUNT; j++) {
                EXPECT_EQUAL(required[j], (j == S2N_HASH_SHA384));
            }
        }

        /* default_tls13 still permits TLS1.2, so its TLS1.2 signature preferences
         * contribute hashes beyond the two possible PRF hashes */
        {
            const struct s2n_security_policy *policy = NULL;
            EXPECT_SUCCESS(s2n_find_security_policy_from_version("default_tls13", &policy));
            EXPECT_EQUAL(policy->minimum_protocol_version, S2N_TLS12);

            uint8_t required[S2N_HASH_ALGS_COUNT] = { 0 };
            EXPECT_OK(s2n_security_policy_get_required_hash_algs(policy, required));
            EXPECT_EQUAL(required[S2N_HASH_MD5], 0);
            EXPECT_EQUAL(required[S2N_HASH_SHA1], 0);
            EXPECT_EQUAL(required[S2N_HASH_SHA224], 0);
            EXPECT_EQUAL(required[S2N_HASH_SHA256], 1);
            EXPECT_EQUAL(required[S2N_HASH_SHA384], 1);
            EXPECT_EQUAL(required[S2N_HASH_SHA512], 1);
            EXPECT_EQUAL(required[S2N_HASH_MD5_SHA1], 0);
        }

        /* A policy that allows TLS1.0 keeps the legacy hashes */
        {
            const struct s2n_security_policy *policy = NULL;
            EXPECT_SUCCESS(s2n_find_security_policy_from_version("20170210", &policy));
            EXPECT_TRUE(policy->minimum_protocol_version < S2N_TLS12);

            uint8_t required[S2N_HASH_ALGS_COUNT] = { 0 };
            EXPECT_OK(s2n_security_policy_get_required_hash_algs(policy, required));
            EXPECT_EQUAL(required[S2N_HASH_MD5], 1);
            EXPECT_EQUAL(required[S2N_HASH_SHA1], 1);
            EXPECT_EQUAL(required[S2N_HASH_MD5_SHA1], 1);
        }

        /* A policy that is not in the selection table is computed on the fly and
         * must match the equivalent table entry */
        {
            const struct s2n_security_policy *table_policy = NULL;
            EXPECT_SUCCESS(s2n_find_security_policy_from_version("default_tls13", &table_policy));

            struct s2n_security_policy copy = *table_policy;
            EXPECT_NOT_EQUAL(&copy, table_policy);

            uint8_t from_table[S2N_HASH_ALGS_COUNT] = { 0 };
            uint8_t computed[S2N_HASH_ALGS_COUNT] = { 0 };
            EXPECT_OK(s2n_security_policy_get_required_hash_algs(table_policy, from_table));
            EXPECT_OK(s2n_security_policy_get_required_hash_algs(&copy, computed));
            EXPECT_BYTEARRAY_EQUAL(from_table, computed, S2N_HASH_ALGS_COUNT);
        }

        /* A policy missing its preferences cannot be narrowed */
        {
            struct s2n_security_policy no_ciphers = *(&security_policy_20170210);
            no_ciphers.cipher_preferences = NULL;
            uint8_t required[S2N_HASH_ALGS_COUNT] = { 0 };
            EXPECT_OK(s2n_security_policy_get_required_hash_algs(&no_ciphers, required));
            for (size_t j = 0; j < S2N_HASH_ALGS_COUNT; j++) {
                EXPECT_EQUAL(required[j], 1);
            }

            struct s2n_security_policy no_sigs = *(&security_policy_20170210);
            no_sigs.signature_preferences = NULL;
            uint8_t required_no_sigs[S2N_HASH_ALGS_COUNT] = { 0 };
            EXPECT_OK(s2n_security_policy_get_required_hash_algs(&no_sigs, required_no_sigs));
            for (size_t j = 0; j < S2N_HASH_ALGS_COUNT; j++) {
                EXPECT_EQUAL(required_no_sigs[j], 1);
            }
        }

        /* Null arguments are rejected */
        {
            uint8_t required[S2N_HASH_ALGS_COUNT] = { 0 };
            EXPECT_ERROR(s2n_security_policy_get_required_hash_algs(NULL, required));
            EXPECT_ERROR(s2n_security_policy_get_required_hash_algs(&security_policy_20170210, NULL));
        }
    };

    END_TEST();
}
