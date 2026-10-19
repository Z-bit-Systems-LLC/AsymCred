// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Z-bit Systems, LLC

#include "asymcred/asymcred_der.h"
#include "support/leaf_vectors.h"
#include "unity.h"

#include <string.h>

/* The certificate's signatureValue: BIT STRING header (03 48 00) after the
 * tbsCertificate and the 12-byte AlgorithmIdentifier. What follows is the
 * DER ECDSA-Sig-Value, 30 45 02 21 00 <r> 02 20 <s>. */
#define CERT_SIG_DER_OFFSET (LEAF_TBS_OFFSET + LEAF_TBS_LEN + 12U + 3U)
#define CERT_SIG_DER_LEN    (sizeof LEAF_CARD_CERT - CERT_SIG_DER_OFFSET)

void setUp(void) { }
void tearDown(void) { }

/* ---- asymcred_der_next --------------------------------------------------- */

static void test_short_form_element_is_read_and_skipped(void)
{
    static const uint8_t buf[] = { 0x02U, 0x02U, 0x12U, 0x34U, 0x05U, 0x00U };
    asymcred_der_t       e;
    size_t               pos = 0U;

    TEST_ASSERT_EQUAL(ASYMCRED_OK, asymcred_der_next(buf, sizeof buf, &pos, &e));
    TEST_ASSERT_EQUAL_HEX8(ASYMCRED_DER_INTEGER, e.tag);
    TEST_ASSERT_EQUAL(2U, e.len);
    TEST_ASSERT_EQUAL_PTR(&buf[2], e.value);
    TEST_ASSERT_EQUAL_PTR(&buf[0], e.raw);
    TEST_ASSERT_EQUAL(4U, e.raw_len);
    TEST_ASSERT_EQUAL(4U, pos);

    /* NULL (05 00): zero length, no value pointer. */
    TEST_ASSERT_EQUAL(ASYMCRED_OK, asymcred_der_next(buf, sizeof buf, &pos, &e));
    TEST_ASSERT_EQUAL(0U, e.len);
    TEST_ASSERT_NULL(e.value);

    TEST_ASSERT_EQUAL(ASYMCRED_ERR_TRUNCATED,
                      asymcred_der_next(buf, sizeof buf, &pos, &e));
}

static void test_long_forms_are_read(void)
{
    uint8_t        buf[4U + 0x100U];
    asymcred_der_t e;
    size_t         pos = 0U;

    (void)memset(buf, 0xEEU, sizeof buf);

    /* 81 80: the smallest value that needs a long form. */
    buf[0] = 0x04U;
    buf[1] = 0x81U;
    buf[2] = 0x80U;
    TEST_ASSERT_EQUAL(ASYMCRED_OK, asymcred_der_next(buf, 3U + 0x80U, &pos, &e));
    TEST_ASSERT_EQUAL(0x80U, e.len);
    TEST_ASSERT_EQUAL(3U + 0x80U, pos);

    /* 82 01 00: the smallest that needs two octets. */
    pos    = 0U;
    buf[1] = 0x82U;
    buf[2] = 0x01U;
    buf[3] = 0x00U;
    TEST_ASSERT_EQUAL(ASYMCRED_OK, asymcred_der_next(buf, sizeof buf, &pos, &e));
    TEST_ASSERT_EQUAL(0x100U, e.len);
    TEST_ASSERT_EQUAL(sizeof buf, pos);
}

static void test_real_certificate_walks_cleanly(void)
{
    asymcred_der_t cert;
    asymcred_der_t child;
    size_t         pos = 0U;
    size_t         in  = 0U;
    size_t         n   = 0U;

    TEST_ASSERT_EQUAL(ASYMCRED_OK,
        asymcred_der_next(LEAF_CARD_CERT, sizeof LEAF_CARD_CERT, &pos, &cert));
    TEST_ASSERT_EQUAL_HEX8(ASYMCRED_DER_SEQUENCE, cert.tag);
    TEST_ASSERT_EQUAL(sizeof LEAF_CARD_CERT, pos);

    while (asymcred_der_next(cert.value, cert.len, &in, &child) == ASYMCRED_OK) {
        if (n == 0U) {
            /* tbsCertificate, whose raw span is what the CA signed. */
            TEST_ASSERT_EQUAL_PTR(&LEAF_CARD_CERT[LEAF_TBS_OFFSET], child.raw);
            TEST_ASSERT_EQUAL(LEAF_TBS_LEN, child.raw_len);
        }
        n++;
    }

    TEST_ASSERT_EQUAL(3U, n); /* tbsCertificate, algorithm, signature */
    TEST_ASSERT_EQUAL(cert.len, in);
}

static void test_non_minimal_lengths_are_rejected(void)
{
    static const uint8_t one[] = { 0x04U, 0x81U, 0x05U, 1, 2, 3, 4, 5 };
    static const uint8_t two[] = { 0x04U, 0x82U, 0x00U, 0x05U, 1, 2, 3, 4, 5 };
    asymcred_der_t       e;
    size_t               pos = 0U;

    TEST_ASSERT_EQUAL(ASYMCRED_ERR_BAD_TLV,
                      asymcred_der_next(one, sizeof one, &pos, &e));
    pos = 0U;
    TEST_ASSERT_EQUAL(ASYMCRED_ERR_BAD_TLV,
                      asymcred_der_next(two, sizeof two, &pos, &e));
}

static void test_indefinite_and_oversized_lengths_are_rejected(void)
{
    static const uint8_t indefinite[] = { 0x30U, 0x80U, 0x00U, 0x00U };
    static const uint8_t three[]      = { 0x04U, 0x83U, 0x01U, 0x00U, 0x00U };
    asymcred_der_t       e;
    size_t               pos = 0U;

    TEST_ASSERT_EQUAL(ASYMCRED_ERR_BAD_TLV,
                      asymcred_der_next(indefinite, sizeof indefinite, &pos, &e));
    pos = 0U;
    TEST_ASSERT_EQUAL(ASYMCRED_ERR_BAD_TLV,
                      asymcred_der_next(three, sizeof three, &pos, &e));
}

static void test_high_tag_number_form_is_rejected(void)
{
    static const uint8_t buf[] = { 0x1FU, 0x81U, 0x00U, 0x00U };
    asymcred_der_t       e;
    size_t               pos = 0U;

    TEST_ASSERT_EQUAL(ASYMCRED_ERR_BAD_TLV,
                      asymcred_der_next(buf, sizeof buf, &pos, &e));
}

static void test_overrunning_value_is_rejected(void)
{
    static const uint8_t buf[] = { 0x04U, 0x05U, 0x01U, 0x02U };
    asymcred_der_t       e;
    size_t               pos = 0U;

    TEST_ASSERT_EQUAL(ASYMCRED_ERR_BAD_TLV,
                      asymcred_der_next(buf, sizeof buf, &pos, &e));
    TEST_ASSERT_EQUAL(0U, pos);
}

static void test_dangling_byte_is_corruption_not_end(void)
{
    static const uint8_t buf[] = { 0x05U, 0x00U, 0x04U };
    asymcred_der_t       e;
    size_t               pos = 0U;

    TEST_ASSERT_EQUAL(ASYMCRED_OK, asymcred_der_next(buf, sizeof buf, &pos, &e));
    TEST_ASSERT_EQUAL(ASYMCRED_ERR_BAD_TLV,
                      asymcred_der_next(buf, sizeof buf, &pos, &e));
}

static void test_position_past_end_is_a_caller_error(void)
{
    static const uint8_t buf[] = { 0x05U, 0x00U };
    asymcred_der_t       e;
    size_t               pos = 3U;

    TEST_ASSERT_EQUAL(ASYMCRED_ERR_INVALID_ARG,
                      asymcred_der_next(buf, sizeof buf, &pos, &e));
}

/* ---- asymcred_der_total_len ------------------------------------------- */

static void test_total_length_from_certificate_prefix(void)
{
    size_t total = 0U;

    TEST_ASSERT_EQUAL(ASYMCRED_OK,
        asymcred_der_total_len(LEAF_CARD_CERT, 8U, &total));
    TEST_ASSERT_EQUAL(sizeof LEAF_CARD_CERT, total);
}

static void test_total_length_needs_the_length_octets(void)
{
    size_t total = 0U;

    TEST_ASSERT_EQUAL(ASYMCRED_ERR_TRUNCATED,
        asymcred_der_total_len(LEAF_CARD_CERT, 3U, &total));
    TEST_ASSERT_EQUAL(ASYMCRED_ERR_TRUNCATED,
        asymcred_der_total_len(LEAF_CARD_CERT, 1U, &total));
}

static void test_total_length_rejects_malformed_header(void)
{
    static const uint8_t indefinite[] = { 0x30U, 0x80U, 0x00U, 0x00U };
    size_t               total = 0U;

    TEST_ASSERT_EQUAL(ASYMCRED_ERR_BAD_TLV,
        asymcred_der_total_len(indefinite, sizeof indefinite, &total));
}

/* ---- asymcred_der_ecdsa_sig_to_raw -------------------------------------- */

static void test_certificate_signature_converts_to_raw(void)
{
    uint8_t raw[ASYMCRED_P256_SIG_LEN];

    /* This one's R has a sign-padding zero (02 21 00 DF...). */
    TEST_ASSERT_EQUAL_HEX8(0x21U, LEAF_CARD_CERT[CERT_SIG_DER_OFFSET + 3U]);

    TEST_ASSERT_EQUAL(ASYMCRED_OK,
        asymcred_der_ecdsa_sig_to_raw(&LEAF_CARD_CERT[CERT_SIG_DER_OFFSET],
                                      CERT_SIG_DER_LEN, raw));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(LEAF_CERT_SIG, raw, sizeof raw);
}

static void test_short_scalars_are_left_padded(void)
{
    /* r = 0x01, s = 0x7F 00..00 (31 bytes): both narrower than 32. */
    uint8_t der[2U + 3U + 33U];
    uint8_t raw[ASYMCRED_P256_SIG_LEN];
    uint8_t want[ASYMCRED_P256_SIG_LEN];

    der[0] = 0x30U;
    der[1] = (uint8_t)(sizeof der - 2U);
    der[2] = 0x02U;
    der[3] = 0x01U;
    der[4] = 0x01U;
    der[5] = 0x02U;
    der[6] = 0x1FU;
    (void)memset(&der[7], 0x00U, 31U);
    der[7] = 0x7FU;

    (void)memset(want, 0, sizeof want);
    want[31] = 0x01U;
    want[33] = 0x7FU;

    TEST_ASSERT_EQUAL(ASYMCRED_OK,
        asymcred_der_ecdsa_sig_to_raw(der, sizeof der, raw));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, raw, sizeof raw);
}

static void test_negative_scalar_is_rejected(void)
{
    static const uint8_t der[] = {
        0x30U, 0x06U, 0x02U, 0x01U, 0x80U, 0x02U, 0x01U, 0x01U
    };
    uint8_t raw[ASYMCRED_P256_SIG_LEN];

    TEST_ASSERT_EQUAL(ASYMCRED_ERR_BAD_TLV,
        asymcred_der_ecdsa_sig_to_raw(der, sizeof der, raw));
}

static void test_superfluous_leading_zero_is_rejected(void)
{
    static const uint8_t der[] = {
        0x30U, 0x07U, 0x02U, 0x02U, 0x00U, 0x01U, 0x02U, 0x01U, 0x01U
    };
    uint8_t raw[ASYMCRED_P256_SIG_LEN];

    TEST_ASSERT_EQUAL(ASYMCRED_ERR_BAD_TLV,
        asymcred_der_ecdsa_sig_to_raw(der, sizeof der, raw));
}

static void test_oversized_scalar_is_rejected(void)
{
    /* 33 significant bytes: 00 then a 32-byte value with its top bit set
     * would be fine, so make it 34 bytes long instead. */
    uint8_t der[2U + 2U + 34U + 3U];
    uint8_t raw[ASYMCRED_P256_SIG_LEN];

    der[0] = 0x30U;
    der[1] = (uint8_t)(sizeof der - 2U);
    der[2] = 0x02U;
    der[3] = 34U;
    der[4] = 0x00U;
    (void)memset(&der[5], 0xFFU, 33U);
    der[38] = 0x02U;
    der[39] = 0x01U;
    der[40] = 0x01U;

    TEST_ASSERT_EQUAL(ASYMCRED_ERR_BAD_TLV,
        asymcred_der_ecdsa_sig_to_raw(der, sizeof der, raw));
}

static void test_signature_with_trailing_bytes_is_rejected(void)
{
    uint8_t der[80];
    uint8_t raw[ASYMCRED_P256_SIG_LEN];

    (void)memcpy(der, &LEAF_CARD_CERT[CERT_SIG_DER_OFFSET], CERT_SIG_DER_LEN);
    der[CERT_SIG_DER_LEN] = 0x00U;

    TEST_ASSERT_EQUAL(ASYMCRED_ERR_BAD_TLV,
        asymcred_der_ecdsa_sig_to_raw(der, CERT_SIG_DER_LEN + 1U, raw));
}

static void test_third_integer_is_rejected(void)
{
    static const uint8_t der[] = {
        0x30U, 0x09U, 0x02U, 0x01U, 0x01U, 0x02U, 0x01U, 0x01U,
        0x02U, 0x01U, 0x01U
    };
    uint8_t raw[ASYMCRED_P256_SIG_LEN];

    TEST_ASSERT_EQUAL(ASYMCRED_ERR_BAD_TLV,
        asymcred_der_ecdsa_sig_to_raw(der, sizeof der, raw));
}

static void test_empty_integer_is_rejected(void)
{
    static const uint8_t der[] = {
        0x30U, 0x05U, 0x02U, 0x00U, 0x02U, 0x01U, 0x01U
    };
    uint8_t raw[ASYMCRED_P256_SIG_LEN];

    TEST_ASSERT_EQUAL(ASYMCRED_ERR_BAD_TLV,
        asymcred_der_ecdsa_sig_to_raw(der, sizeof der, raw));
}

static void test_truncated_signature_is_rejected(void)
{
    uint8_t raw[ASYMCRED_P256_SIG_LEN];

    TEST_ASSERT_EQUAL(ASYMCRED_ERR_BAD_TLV,
        asymcred_der_ecdsa_sig_to_raw(&LEAF_CARD_CERT[CERT_SIG_DER_OFFSET],
                                      CERT_SIG_DER_LEN - 1U, raw));
}

int main(void)
{
    UNITY_BEGIN();

    RUN_TEST(test_short_form_element_is_read_and_skipped);
    RUN_TEST(test_long_forms_are_read);
    RUN_TEST(test_real_certificate_walks_cleanly);
    RUN_TEST(test_non_minimal_lengths_are_rejected);
    RUN_TEST(test_indefinite_and_oversized_lengths_are_rejected);
    RUN_TEST(test_high_tag_number_form_is_rejected);
    RUN_TEST(test_overrunning_value_is_rejected);
    RUN_TEST(test_dangling_byte_is_corruption_not_end);
    RUN_TEST(test_position_past_end_is_a_caller_error);

    RUN_TEST(test_total_length_from_certificate_prefix);
    RUN_TEST(test_total_length_needs_the_length_octets);
    RUN_TEST(test_total_length_rejects_malformed_header);

    RUN_TEST(test_certificate_signature_converts_to_raw);
    RUN_TEST(test_short_scalars_are_left_padded);
    RUN_TEST(test_negative_scalar_is_rejected);
    RUN_TEST(test_superfluous_leading_zero_is_rejected);
    RUN_TEST(test_oversized_scalar_is_rejected);
    RUN_TEST(test_signature_with_trailing_bytes_is_rejected);
    RUN_TEST(test_third_integer_is_rejected);
    RUN_TEST(test_empty_integer_is_rejected);
    RUN_TEST(test_truncated_signature_is_rejected);

    return UNITY_END();
}
