// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Z-bit Systems, LLC

#include "asymcred/asymcred_leaf.h"
#include "leaf_cert.h"
#include "support/leaf_vectors.h"
#include "unity.h"

#include <string.h>

/* The LEAF certificate profile, against an OpenSSL-issued certificate and
 * single-byte mutations of it. Each mutation keeps the DER well formed,
 * so a rejection is the profile doing its job, not the DER reader. */

static uint8_t              cert[sizeof LEAF_CARD_CERT + 8U];
static asymcred_leaf_cert_t parsed;

void setUp(void)
{
    (void)memcpy(cert, LEAF_CARD_CERT, sizeof LEAF_CARD_CERT);
    (void)memset(&parsed, 0, sizeof parsed);
}

void tearDown(void) { }

static asymcred_status_t parse(void)
{
    return asymcred_leaf_cert_parse(cert, sizeof LEAF_CARD_CERT, &parsed);
}

static void test_openssl_certificate_parses(void)
{
    TEST_ASSERT_EQUAL(ASYMCRED_OK, parse());

    TEST_ASSERT_TRUE(parsed.open_id == LEAF_OPEN_ID);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(LEAF_CARD_PUB, parsed.public_key,
                                 sizeof LEAF_CARD_PUB);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(LEAF_CERT_SIG, parsed.signature,
                                 sizeof LEAF_CERT_SIG);
    TEST_ASSERT_EQUAL_PTR(&cert[LEAF_TBS_OFFSET], parsed.tbs);
    TEST_ASSERT_EQUAL(LEAF_TBS_LEN, parsed.tbs_len);
}

static void test_sha384_signature_algorithm_is_rejected(void)
{
    /* ecdsa-with-SHA256 ...04 03 02 -> ecdsa-with-SHA384 ...04 03 03, in
     * both places so the inner/outer match check is not what fires. */
    cert[LEAF_OFF_INNER_SIG_ALG_LAST] = 0x03U;
    cert[LEAF_OFF_OUTER_SIG_ALG_LAST] = 0x03U;

    TEST_ASSERT_EQUAL(ASYMCRED_ERR_BAD_CERT, parse());
}

static void test_mismatched_signature_algorithms_are_rejected(void)
{
    /* Only the copy inside tbsCertificate changes. */
    cert[LEAF_OFF_INNER_SIG_ALG_LAST] = 0x03U;

    TEST_ASSERT_EQUAL(ASYMCRED_ERR_BAD_CERT, parse());
}

static void test_other_curve_is_rejected(void)
{
    /* prime256v1 ...03 01 07 -> ...03 01 06 (prime239v3). */
    cert[LEAF_OFF_CURVE_OID_LAST] = 0x06U;

    TEST_ASSERT_EQUAL(ASYMCRED_ERR_BAD_CERT, parse());
}

static void test_missing_open_id_is_rejected(void)
{
    /* serialNumber 2.5.4.5 -> 2.5.4.6 (countryName). */
    cert[LEAF_OFF_SERIAL_OID_LAST] = 0x06U;

    TEST_ASSERT_EQUAL(ASYMCRED_ERR_BAD_CERT, parse());
}

static void test_non_digit_open_id_is_rejected(void)
{
    cert[LEAF_OFF_OPEN_ID_DIGITS] = (uint8_t)'A';

    TEST_ASSERT_EQUAL(ASYMCRED_ERR_BAD_CERT, parse());
}

static void test_open_id_above_38_bits_is_rejected(void)
{
    /* 160000000000 -> 960000000000, which is 12 digits but above 2^38. */
    cert[LEAF_OFF_OPEN_ID_DIGITS] = (uint8_t)'9';

    TEST_ASSERT_EQUAL(ASYMCRED_ERR_BAD_CERT, parse());
}

static void test_leading_zero_open_id_is_accepted(void)
{
    /* 160000000000 -> 060000000000: twelve digits, value 6e10. */
    cert[LEAF_OFF_OPEN_ID_DIGITS] = (uint8_t)'0';

    TEST_ASSERT_EQUAL(ASYMCRED_OK, parse());
    TEST_ASSERT_TRUE(parsed.open_id == UINT64_C(60000000000));
}

static void test_compressed_public_key_is_rejected(void)
{
    /* The 0x04 marker sits after the BIT STRING's unused-bits byte. */
    size_t at = 0U;

    for (size_t i = 0U; i + 1U < sizeof LEAF_CARD_CERT; i++) {
        if (memcmp(&cert[i], &LEAF_CARD_PUB[1], 8U) == 0) {
            at = i - 1U;
            break;
        }
    }
    TEST_ASSERT_EQUAL_HEX8(0x04U, cert[at]);
    cert[at] = 0x02U;

    TEST_ASSERT_EQUAL(ASYMCRED_ERR_BAD_CERT, parse());
}

static void test_trailing_bytes_are_rejected(void)
{
    cert[sizeof LEAF_CARD_CERT] = 0x00U;

    TEST_ASSERT_EQUAL(ASYMCRED_ERR_BAD_TLV,
        asymcred_leaf_cert_parse(cert, sizeof LEAF_CARD_CERT + 1U, &parsed));
}

static void test_truncated_certificate_is_rejected(void)
{
    TEST_ASSERT_EQUAL(ASYMCRED_ERR_BAD_TLV,
        asymcred_leaf_cert_parse(cert, sizeof LEAF_CARD_CERT - 1U, &parsed));
}

static void test_corrupted_inner_length_is_rejected(void)
{
    /* tbsCertificate's length 01 39 -> 02 39: now overruns its parent. */
    cert[LEAF_TBS_OFFSET + 2U] = 0x02U;

    TEST_ASSERT_EQUAL(ASYMCRED_ERR_BAD_TLV, parse());
}

static void test_garbage_in_extensions_is_rejected(void)
{
    /* The byte after the public key starts the [3] extensions element;
     * make it a high-tag-number form the DER reader refuses. */
    size_t ext = LEAF_TBS_OFFSET + LEAF_TBS_LEN - 82U;

    TEST_ASSERT_EQUAL_HEX8(0xA3U, cert[ext]);
    cert[ext] = 0xBFU;

    TEST_ASSERT_EQUAL(ASYMCRED_ERR_BAD_TLV, parse());
}

static void test_not_a_sequence_is_rejected(void)
{
    cert[0] = 0x31U;

    TEST_ASSERT_EQUAL(ASYMCRED_ERR_BAD_CERT, parse());
}

int main(void)
{
    UNITY_BEGIN();

    RUN_TEST(test_openssl_certificate_parses);
    RUN_TEST(test_sha384_signature_algorithm_is_rejected);
    RUN_TEST(test_mismatched_signature_algorithms_are_rejected);
    RUN_TEST(test_other_curve_is_rejected);
    RUN_TEST(test_missing_open_id_is_rejected);
    RUN_TEST(test_non_digit_open_id_is_rejected);
    RUN_TEST(test_open_id_above_38_bits_is_rejected);
    RUN_TEST(test_leading_zero_open_id_is_accepted);
    RUN_TEST(test_compressed_public_key_is_rejected);
    RUN_TEST(test_trailing_bytes_are_rejected);
    RUN_TEST(test_truncated_certificate_is_rejected);
    RUN_TEST(test_corrupted_inner_length_is_rejected);
    RUN_TEST(test_garbage_in_extensions_is_rejected);
    RUN_TEST(test_not_a_sequence_is_rejected);

    return UNITY_END();
}
