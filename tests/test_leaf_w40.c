// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Z-bit Systems, LLC

#include "asymcred/asymcred_leaf.h"
#include "unity.h"

/* W40-2 against the three validation vectors in the onboarding guide's
 * "Reader-to-Controller Output Specification", plus the edges. */

void setUp(void) { }
void tearDown(void) { }

static void expect_w40(uint64_t open_id, const uint8_t want[5])
{
    uint8_t out[ASYMCRED_LEAF_W40_LEN];
    size_t  written = 0U;
    size_t  bits    = 0U;

    TEST_ASSERT_EQUAL(ASYMCRED_OK,
        asymcred_leaf_w40(open_id, out, sizeof out, &written, &bits));
    TEST_ASSERT_EQUAL(ASYMCRED_LEAF_W40_LEN, written);
    TEST_ASSERT_EQUAL(ASYMCRED_LEAF_W40_BITS, bits);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, out, ASYMCRED_LEAF_W40_LEN);
}

static void test_guide_worked_example(void)
{
    /* 160,000,000,000 -> 0x4A817C8000 (both parity bits 0). */
    static const uint8_t want[] = { 0x4AU, 0x81U, 0x7CU, 0x80U, 0x00U };

    expect_w40(UINT64_C(160000000000), want);
}

static void test_guide_vector_one(void)
{
    static const uint8_t want[] = { 0x00U, 0x00U, 0x00U, 0x00U, 0x02U };

    expect_w40(1U, want);
}

static void test_guide_vector_max(void)
{
    /* 2^38 - 1: nineteen ones up front set the even bit; thirty-nine ones
     * through bit 38 leave the odd bit clear. */
    static const uint8_t want[] = { 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFEU };

    expect_w40(ASYMCRED_LEAF_OPEN_ID_MAX, want);
}

static void test_zero_sets_only_the_odd_bit(void)
{
    static const uint8_t want[] = { 0x00U, 0x00U, 0x00U, 0x00U, 0x01U };

    expect_w40(0U, want);
}

static void test_even_parity_covers_only_the_top_nineteen_bits(void)
{
    /* A single Open ID bit landing on frame bit 19, the last bit the even
     * parity covers: E = 1, so bits 0..38 hold two ones and O = 1. */
    static const uint8_t inside[]  = { 0x80U, 0x00U, 0x10U, 0x00U, 0x01U };

    /* The same bit one place later, frame bit 20, outside the span:
     * E = 0, one one in bits 0..38, O = 0. */
    static const uint8_t outside[] = { 0x00U, 0x00U, 0x08U, 0x00U, 0x00U };

    expect_w40(UINT64_C(1) << (ASYMCRED_LEAF_OPEN_ID_BITS - 19U), inside);
    expect_w40(UINT64_C(1) << (ASYMCRED_LEAF_OPEN_ID_BITS - 20U), outside);
}

static void test_open_id_above_38_bits_is_rejected(void)
{
    uint8_t out[ASYMCRED_LEAF_W40_LEN];
    size_t  written = 0U;

    TEST_ASSERT_EQUAL(ASYMCRED_ERR_BAD_LENGTH,
        asymcred_leaf_w40(ASYMCRED_LEAF_OPEN_ID_MAX + 1U, out, sizeof out,
                          &written, NULL));
}

static void test_small_buffer_is_rejected(void)
{
    uint8_t out[4];
    size_t  written = 0U;

    TEST_ASSERT_EQUAL(ASYMCRED_ERR_BUFFER_TOO_SMALL,
        asymcred_leaf_w40(1U, out, sizeof out, &written, NULL));
}

static void test_bit_length_is_optional(void)
{
    uint8_t out[ASYMCRED_LEAF_W40_LEN];
    size_t  written = 0U;

    TEST_ASSERT_EQUAL(ASYMCRED_OK,
        asymcred_leaf_w40(1U, out, sizeof out, &written, NULL));
}

int main(void)
{
    UNITY_BEGIN();

    RUN_TEST(test_guide_worked_example);
    RUN_TEST(test_guide_vector_one);
    RUN_TEST(test_guide_vector_max);
    RUN_TEST(test_zero_sets_only_the_odd_bit);
    RUN_TEST(test_even_parity_covers_only_the_top_nineteen_bits);
    RUN_TEST(test_open_id_above_38_bits_is_rejected);
    RUN_TEST(test_small_buffer_is_rejected);
    RUN_TEST(test_bit_length_is_optional);

    return UNITY_END();
}
