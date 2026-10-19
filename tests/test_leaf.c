// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Z-bit Systems, LLC

#include "asymcred/asymcred_apdu.h"
#include "asymcred/asymcred_leaf.h"
#include "support/leaf_vectors.h"
#include "support/test_crypto.h"
#include "unity.h"

#include <string.h>

/* The LEAF Verified transaction against a scripted card.
 *
 * The C-APDUs are asserted byte for byte against the onboarding guide's
 * command reference. The certificate and both signatures are the
 * OpenSSL-generated vectors in support/leaf_vectors.h, so the digests
 * handed to verification are checked against values computed by a tool
 * that shares no code with this library. */

/* ---- A DESFire-behaved fake card ---------------------------------------- */

#define FAKE_MAX_LOG 16U

typedef struct fake_card {
    /* File 2. */
    const uint8_t *file;
    size_t         file_len;

    /* ReadData output is cut into frames of at most this many bytes,
     * each but the last answered 91 AF, as a DESFire card does. */
    size_t         frame;

    /* Status words, and fault injection. */
    uint16_t       select_sw;
    uint16_t       read_sw;      /* final frame of a read */
    uint16_t       auth_sw;
    size_t         read_extra;   /* bytes appended to the final frame */
    size_t         read_short;   /* bytes withheld from the final frame */
    const uint8_t *auth_body;    /* NULL: the genuine response */
    size_t         auth_body_len;

    /* An outstanding read. */
    size_t         pend_off;
    size_t         pend_left;

    /* Every command received. */
    size_t         count;
    uint8_t        log[FAKE_MAX_LOG][32];
    size_t         log_len[FAKE_MAX_LOG];
} fake_card_t;

static asymcred_crypto_t      crypto;
static test_crypto_t          crypto_state;
static fake_card_t            card;
static asymcred_leaf_t        leaf;
static asymcred_leaf_config_t cfg;
static uint8_t                cert_buf[ASYMCRED_LEAF_CERT_BUF_LEN];

static const uint8_t (*const ANCHORS)[ASYMCRED_P256_PUBKEY_LEN] = &LEAF_CA_PUB;

/* The response the guide documents: 7C 54 81 10 <RndB> 82 40 <R||S>. */
static size_t genuine_auth_body(uint8_t *out)
{
    size_t pos = 0U;

    out[pos++] = 0x7CU;
    out[pos++] = 0x54U;
    out[pos++] = 0x81U;
    out[pos++] = 0x10U;
    (void)memcpy(&out[pos], LEAF_RND_B, sizeof LEAF_RND_B);
    pos += sizeof LEAF_RND_B;
    out[pos++] = 0x82U;
    out[pos++] = 0x40U;
    (void)memcpy(&out[pos], LEAF_CARD_SIG, sizeof LEAF_CARD_SIG);
    pos += sizeof LEAF_CARD_SIG;

    return pos;
}

static size_t put_sw(uint8_t *rsp, size_t pos, uint16_t sw)
{
    rsp[pos++] = (uint8_t)(sw >> 8);
    rsp[pos++] = (uint8_t)(sw & 0xFFU);
    return pos;
}

static size_t send_frame(uint8_t *rsp)
{
    size_t n   = (card.pend_left < card.frame) ? card.pend_left : card.frame;
    size_t pos = 0U;

    (void)memcpy(rsp, &card.file[card.pend_off], n);
    card.pend_off  += n;
    card.pend_left -= n;
    pos             = n;

    if (card.pend_left != 0U) {
        return put_sw(rsp, pos, ASYMCRED_LEAF_SW_MORE_FRAMES);
    }

    if (card.read_short != 0U) {
        pos -= card.read_short;
    }
    for (size_t i = 0U; i < card.read_extra; i++) {
        rsp[pos++] = 0xEEU;
    }

    return put_sw(rsp, pos, card.read_sw);
}

static asymcred_status_t fake_transceive(void *user,
                                         const uint8_t *cmd, size_t cmd_len,
                                         uint8_t *rsp, size_t rsp_cap,
                                         size_t *rsp_len)
{
    (void)user;
    (void)rsp_cap;

    if (card.count < FAKE_MAX_LOG) {
        (void)memcpy(card.log[card.count], cmd, cmd_len);
        card.log_len[card.count] = cmd_len;
    }
    card.count++;

    if (cmd[0] == 0x90U && cmd[1] == 0x5AU) {
        *rsp_len = put_sw(rsp, 0U, card.select_sw);
    } else if (cmd[0] == 0x90U && cmd[1] == 0xADU) {
        size_t off = (size_t)cmd[6] | ((size_t)cmd[7] << 8) |
                     ((size_t)cmd[8] << 16);
        size_t len = (size_t)cmd[9] | ((size_t)cmd[10] << 8) |
                     ((size_t)cmd[11] << 16);

        if (cmd[5] != ASYMCRED_LEAF_CERT_FILE) {
            *rsp_len = put_sw(rsp, 0U, 0x91F0U); /* FILE_NOT_FOUND */
        } else if (off + len > card.file_len) {
            *rsp_len = put_sw(rsp, 0U, 0x91BEU); /* BOUNDARY_ERROR */
        } else {
            card.pend_off  = off;
            card.pend_left = len;
            *rsp_len       = send_frame(rsp);
        }
    } else if (cmd[0] == 0x90U && cmd[1] == 0xAFU) {
        *rsp_len = send_frame(rsp);
    } else if (cmd[0] == 0x00U && cmd[1] == 0x88U) {
        size_t pos;

        if (card.auth_body != NULL) {
            (void)memcpy(rsp, card.auth_body, card.auth_body_len);
            pos = card.auth_body_len;
        } else {
            pos = genuine_auth_body(rsp);
        }
        *rsp_len = put_sw(rsp, pos, card.auth_sw);
    } else {
        *rsp_len = put_sw(rsp, 0U, 0x6D00U);
    }

    return ASYMCRED_OK;
}

/* Index in the card's log of the first command with this INS, or -1. */
static int find_command(uint8_t ins)
{
    for (size_t i = 0U; i < card.count && i < FAKE_MAX_LOG; i++) {
        if (card.log[i][1] == ins) {
            return (int)i;
        }
    }
    return -1;
}

void setUp(void)
{
    test_crypto_init(&crypto, &crypto_state);

    (void)memset(&card, 0, sizeof card);
    card.file      = LEAF_CARD_CERT;
    card.file_len  = sizeof LEAF_CARD_CERT;
    card.frame     = 59U; /* a classic DESFire frame: forces 91 AF */
    card.select_sw = ASYMCRED_LEAF_SW_DESFIRE_OK;
    card.read_sw   = ASYMCRED_LEAF_SW_DESFIRE_OK;
    card.auth_sw   = ASYMCRED_SW_SUCCESS;

    (void)memset(&cfg, 0, sizeof cfg);
    (void)memset(cert_buf, 0, sizeof cert_buf);
    cfg.trust_anchors      = ANCHORS;
    cfg.trust_anchor_count = 1U;
    cfg.cert_buf           = cert_buf;
    cfg.cert_cap           = sizeof cert_buf;
}

void tearDown(void) { }

static void begin(void)
{
    TEST_ASSERT_EQUAL(ASYMCRED_OK,
        asymcred_leaf_begin_with_challenge(&leaf, &cfg, &crypto, LEAF_RND_A));
}

/* Exchange one APDU with the fake card. */
static asymcred_status_t step(void)
{
    uint8_t cmd[ASYMCRED_LEAF_MAX_CAPDU];
    uint8_t rsp[ASYMCRED_LEAF_MAX_RAPDU + 16U];
    size_t  cmd_len = 0U;
    size_t  rsp_len = 0U;

    TEST_ASSERT_EQUAL(ASYMCRED_OK,
        asymcred_leaf_next_apdu(&leaf, cmd, sizeof cmd, &cmd_len));
    TEST_ASSERT_EQUAL(ASYMCRED_OK,
        fake_transceive(NULL, cmd, cmd_len, rsp, sizeof rsp, &rsp_len));

    return asymcred_leaf_feed(&leaf, rsp, rsp_len);
}

static asymcred_status_t run(void)
{
    asymcred_status_t st;

    while (asymcred_leaf_pending(&leaf)) {
        st = step();
        if (st != ASYMCRED_OK) {
            return st;
        }
    }

    return asymcred_leaf_error(&leaf);
}

static void advance_to(asymcred_leaf_state_t target)
{
    begin();
    while (asymcred_leaf_state(&leaf) != target) {
        TEST_ASSERT_EQUAL(ASYMCRED_OK, step());
    }
}

/* ---- Wire format -------------------------------------------------------- */

static void test_select_apdu_matches_guide(void)
{
    static const uint8_t want[] = {
        0x90U, 0x5AU, 0x00U, 0x00U, 0x03U, 0xD6U, 0x1CU, 0xF5U, 0x00U
    };
    uint8_t buf[ASYMCRED_LEAF_MAX_CAPDU];
    size_t  written = 0U;

    begin();
    TEST_ASSERT_EQUAL(ASYMCRED_OK,
        asymcred_leaf_next_apdu(&leaf, buf, sizeof buf, &written));
    TEST_ASSERT_EQUAL(sizeof want, written);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, buf, sizeof want);
}

static void test_first_read_asks_for_the_header(void)
{
    /* File 2, offset 0, length 8 - three-byte fields, LSB first. */
    static const uint8_t want[] = {
        0x90U, 0xADU, 0x00U, 0x00U, 0x07U,
        0x02U, 0x00U, 0x00U, 0x00U, 0x08U, 0x00U, 0x00U,
        0x00U
    };
    uint8_t buf[ASYMCRED_LEAF_MAX_CAPDU];
    size_t  written = 0U;

    advance_to(ASYMCRED_LEAF_STATE_READ);
    TEST_ASSERT_EQUAL(ASYMCRED_OK,
        asymcred_leaf_next_apdu(&leaf, buf, sizeof buf, &written));
    TEST_ASSERT_EQUAL(sizeof want, written);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, buf, sizeof want);
}

static void test_additional_frame_apdu_matches_guide(void)
{
    static const uint8_t want[] = { 0x90U, 0xAFU, 0x00U, 0x00U, 0x00U };
    uint8_t buf[ASYMCRED_LEAF_MAX_CAPDU];
    size_t  written = 0U;

    advance_to(ASYMCRED_LEAF_STATE_READ_MORE);
    TEST_ASSERT_EQUAL(ASYMCRED_OK,
        asymcred_leaf_next_apdu(&leaf, buf, sizeof buf, &written));
    TEST_ASSERT_EQUAL(sizeof want, written);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, buf, sizeof want);
}

static void test_authenticate_apdu_matches_guide(void)
{
    uint8_t want[28];
    uint8_t buf[ASYMCRED_LEAF_MAX_CAPDU];
    size_t  written = 0U;

    /* Lc 0x16 - the guide's prose says 0x14, its code and Proxmark3 send
     * the 22 bytes that actually follow. */
    static const uint8_t head[] = {
        0x00U, 0x88U, 0x00U, 0x00U, 0x16U,
        0x80U, 0x00U, 0x7CU, 0x12U, 0x81U, 0x10U
    };
    (void)memcpy(want, head, sizeof head);
    (void)memcpy(&want[sizeof head], LEAF_RND_A, sizeof LEAF_RND_A);
    want[27] = 0x00U;

    advance_to(ASYMCRED_LEAF_STATE_AUTH);
    TEST_ASSERT_EQUAL(ASYMCRED_OK,
        asymcred_leaf_next_apdu(&leaf, buf, sizeof buf, &written));
    TEST_ASSERT_EQUAL(sizeof want, written);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, buf, sizeof want);
}

static void test_next_apdu_does_not_advance(void)
{
    uint8_t a[ASYMCRED_LEAF_MAX_CAPDU];
    uint8_t b[ASYMCRED_LEAF_MAX_CAPDU];
    size_t  la = 0U;
    size_t  lb = 0U;

    advance_to(ASYMCRED_LEAF_STATE_READ);
    TEST_ASSERT_EQUAL(ASYMCRED_OK, asymcred_leaf_next_apdu(&leaf, a, sizeof a, &la));
    TEST_ASSERT_EQUAL(ASYMCRED_OK, asymcred_leaf_next_apdu(&leaf, b, sizeof b, &lb));
    TEST_ASSERT_EQUAL(la, lb);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(a, b, la);
    TEST_ASSERT_EQUAL(ASYMCRED_LEAF_STATE_READ, asymcred_leaf_state(&leaf));
}

static void test_next_apdu_rejects_small_buffer(void)
{
    uint8_t buf[8];
    size_t  written = 0U;

    begin();
    TEST_ASSERT_EQUAL(ASYMCRED_ERR_BUFFER_TOO_SMALL,
        asymcred_leaf_next_apdu(&leaf, buf, sizeof buf, &written));
}

/* ---- The whole exchange ------------------------------------------------- */

static void test_full_transaction_completes(void)
{
    asymcred_leaf_result_t res;

    begin();
    TEST_ASSERT_EQUAL(ASYMCRED_OK, run());
    TEST_ASSERT_EQUAL(ASYMCRED_LEAF_STATE_COMPLETE, asymcred_leaf_state(&leaf));

    TEST_ASSERT_EQUAL(ASYMCRED_OK, asymcred_leaf_result(&leaf, &res));
    TEST_ASSERT_TRUE(res.open_id == LEAF_OPEN_ID);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(LEAF_CARD_PUB, res.public_key,
                                 sizeof LEAF_CARD_PUB);
    TEST_ASSERT_EQUAL(0U, res.anchor_index);
    TEST_ASSERT_EQUAL_PTR(cert_buf, res.certificate);
    TEST_ASSERT_EQUAL(sizeof LEAF_CARD_CERT, res.certificate_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(LEAF_CARD_CERT, res.certificate,
                                 sizeof LEAF_CARD_CERT);
}

static void test_certificate_is_verified_over_tbs_with_the_anchor(void)
{
    begin();
    TEST_ASSERT_EQUAL(ASYMCRED_OK, run());

    TEST_ASSERT_EQUAL(2U, crypto_state.verify_count);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(LEAF_CA_PUB, crypto_state.calls[0].pub,
                                 sizeof LEAF_CA_PUB);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(LEAF_TBS_DIGEST, crypto_state.calls[0].digest,
                                 sizeof LEAF_TBS_DIGEST);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(LEAF_CERT_SIG, crypto_state.calls[0].sig,
                                 sizeof LEAF_CERT_SIG);
}

static void test_card_is_verified_over_both_randoms_with_its_key(void)
{
    begin();
    TEST_ASSERT_EQUAL(ASYMCRED_OK, run());

    /* F0 F0 80 00 || RndB || RndA, hashed - computed by openssl. */
    TEST_ASSERT_EQUAL_HEX8_ARRAY(LEAF_CARD_PUB, crypto_state.calls[1].pub,
                                 sizeof LEAF_CARD_PUB);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(LEAF_AUTH_DIGEST,
                                 crypto_state.calls[1].digest,
                                 sizeof LEAF_AUTH_DIGEST);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(LEAF_CARD_SIG, crypto_state.calls[1].sig,
                                 sizeof LEAF_CARD_SIG);
}

static void test_reads_follow_the_der_length_in_chunks(void)
{
    begin();
    TEST_ASSERT_EQUAL(ASYMCRED_OK, run());

    /* 8-byte header read, then offset 8 for 255, then offset 263 for the
     * remaining 144 of the 407-byte certificate. */
    {
        size_t reads = 0U;

        for (size_t i = 0U; i < card.count; i++) {
            const uint8_t *c = card.log[i];

            if (c[1] != 0xADU) {
                continue;
            }
            switch (reads++) {
            case 0:
                TEST_ASSERT_EQUAL_HEX8(0x00U, c[6]);
                TEST_ASSERT_EQUAL_HEX8(0x08U, c[9]);
                break;
            case 1:
                TEST_ASSERT_EQUAL_HEX8(0x08U, c[6]);
                TEST_ASSERT_EQUAL_HEX8(0xFFU, c[9]);
                break;
            case 2:
                TEST_ASSERT_EQUAL_HEX8(0x07U, c[6]); /* 263 = 0x0107 */
                TEST_ASSERT_EQUAL_HEX8(0x01U, c[7]);
                TEST_ASSERT_EQUAL_HEX8(0x90U, c[9]); /* 144 */
                break;
            default:
                TEST_FAIL_MESSAGE("more ReadData commands than expected");
                break;
            }
        }
        TEST_ASSERT_EQUAL(3U, reads);
    }

    /* 59-byte frames: 255 -> 5 frames (4 x 91 AF), 144 -> 3 (2 x 91 AF). */
    TEST_ASSERT_TRUE(find_command(0xAFU) >= 0);
}

static void test_card_that_never_frames_needs_no_additional_frame(void)
{
    card.frame = ASYMCRED_LEAF_READ_CHUNK;

    begin();
    TEST_ASSERT_EQUAL(ASYMCRED_OK, run());
    TEST_ASSERT_EQUAL(-1, find_command(0xAFU));
}

static void test_iso_success_status_is_accepted_too(void)
{
    card.select_sw = ASYMCRED_SW_SUCCESS;
    card.read_sw   = ASYMCRED_SW_SUCCESS;
    card.auth_sw   = ASYMCRED_LEAF_SW_DESFIRE_OK;

    begin();
    TEST_ASSERT_EQUAL(ASYMCRED_OK, run());
}

static void test_run_drives_the_whole_exchange(void)
{
    asymcred_leaf_result_t res;

    begin();
    TEST_ASSERT_EQUAL(ASYMCRED_OK,
        asymcred_leaf_run(&leaf, fake_transceive, NULL, &res));
    TEST_ASSERT_TRUE(res.open_id == LEAF_OPEN_ID);
}

/* ---- Trust ----------------------------------------------------------- */

static void test_untrusted_certificate_fails_before_authenticate(void)
{
    asymcred_leaf_result_t res;

    crypto_state.verify_result = ASYMCRED_ERR_BAD_SIGNATURE;

    begin();
    TEST_ASSERT_EQUAL(ASYMCRED_ERR_UNTRUSTED, run());
    TEST_ASSERT_EQUAL(ASYMCRED_ERR_UNTRUSTED, asymcred_leaf_error(&leaf));
    TEST_ASSERT_EQUAL(ASYMCRED_LEAF_STATE_FAILED, asymcred_leaf_state(&leaf));

    /* The card was never asked to sign. */
    TEST_ASSERT_EQUAL(-1, find_command(0x88U));
    TEST_ASSERT_EQUAL(1U, crypto_state.verify_count);

    TEST_ASSERT_EQUAL(ASYMCRED_ERR_INVALID_STATE,
                      asymcred_leaf_result(&leaf, &res));
}

static void test_later_anchor_is_tried_and_reported(void)
{
    static const uint8_t other[ASYMCRED_P256_PUBKEY_LEN] = { 0x04U, 0x11U };
    uint8_t              anchors[2][ASYMCRED_P256_PUBKEY_LEN];
    asymcred_leaf_result_t res;

    (void)memcpy(anchors[0], other, sizeof other);
    (void)memcpy(anchors[1], LEAF_CA_PUB, sizeof LEAF_CA_PUB);
    cfg.trust_anchors      = (const uint8_t (*)[ASYMCRED_P256_PUBKEY_LEN])anchors;
    cfg.trust_anchor_count = 2U;

    crypto_state.verify_script[0]  = ASYMCRED_ERR_BAD_SIGNATURE;
    crypto_state.verify_script_len = 1U;

    begin();
    TEST_ASSERT_EQUAL(ASYMCRED_OK, run());
    TEST_ASSERT_EQUAL(ASYMCRED_OK, asymcred_leaf_result(&leaf, &res));
    TEST_ASSERT_EQUAL(1U, res.anchor_index);

    TEST_ASSERT_EQUAL(3U, crypto_state.verify_count);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(other, crypto_state.calls[0].pub, sizeof other);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(LEAF_CA_PUB, crypto_state.calls[1].pub,
                                 sizeof LEAF_CA_PUB);
}

static void test_verifier_fault_is_not_mistaken_for_wrong_anchor(void)
{
    uint8_t anchors[2][ASYMCRED_P256_PUBKEY_LEN];

    (void)memcpy(anchors[0], LEAF_CA_PUB, sizeof LEAF_CA_PUB);
    (void)memcpy(anchors[1], LEAF_CA_PUB, sizeof LEAF_CA_PUB);
    cfg.trust_anchors      = (const uint8_t (*)[ASYMCRED_P256_PUBKEY_LEN])anchors;
    cfg.trust_anchor_count = 2U;

    crypto_state.verify_script[0]  = ASYMCRED_ERR_INVALID_ARG;
    crypto_state.verify_script_len = 1U;

    begin();
    TEST_ASSERT_EQUAL(ASYMCRED_ERR_INVALID_ARG, run());
    TEST_ASSERT_EQUAL(1U, crypto_state.verify_count);
}

static void test_bad_card_signature_fails_and_withholds_result(void)
{
    asymcred_leaf_result_t res;

    crypto_state.verify_script[0]  = ASYMCRED_OK;
    crypto_state.verify_script[1]  = ASYMCRED_ERR_BAD_SIGNATURE;
    crypto_state.verify_script_len = 2U;

    begin();
    TEST_ASSERT_EQUAL(ASYMCRED_ERR_BAD_SIGNATURE, run());
    TEST_ASSERT_EQUAL(ASYMCRED_LEAF_STATE_FAILED, asymcred_leaf_state(&leaf));
    TEST_ASSERT_EQUAL(ASYMCRED_ERR_INVALID_STATE,
                      asymcred_leaf_result(&leaf, &res));
}

/* ---- Card faults --------------------------------------------------------- */

static void test_select_refused_reports_no_applet(void)
{
    card.select_sw = 0x91A0U; /* APPLICATION_NOT_FOUND */

    begin();
    TEST_ASSERT_EQUAL(ASYMCRED_ERR_NO_APPLET, run());
    TEST_ASSERT_EQUAL_HEX16(0x91A0U, asymcred_leaf_card_sw(&leaf));
}

static void test_read_error_reports_card_status(void)
{
    /* The certificate claims 407 bytes; the file holds 300. */
    card.file_len = 300U;

    begin();
    TEST_ASSERT_EQUAL(ASYMCRED_ERR_CARD_STATUS, run());
    TEST_ASSERT_EQUAL_HEX16(0x91BEU, asymcred_leaf_card_sw(&leaf));
    TEST_ASSERT_EQUAL(-1, find_command(0x88U));
}

static void test_certificate_larger_than_buffer_is_refused(void)
{
    cfg.cert_cap = 300U;

    begin();
    TEST_ASSERT_EQUAL(ASYMCRED_ERR_BUFFER_TOO_SMALL, run());
}

static void test_card_sending_more_than_asked_is_rejected(void)
{
    card.read_extra = 1U;

    begin();
    TEST_ASSERT_EQUAL(ASYMCRED_ERR_BAD_LENGTH, run());
}

static void test_short_read_is_rejected(void)
{
    card.read_short = 1U;

    begin();
    TEST_ASSERT_EQUAL(ASYMCRED_ERR_TRUNCATED, run());
}

static void test_file_that_is_not_a_certificate_is_rejected(void)
{
    static const uint8_t zeros[64] = { 0 };

    card.file     = zeros;
    card.file_len = sizeof zeros;

    begin();
    TEST_ASSERT_EQUAL(ASYMCRED_ERR_BAD_CERT, run());
}

static void test_auth_card_error_is_reported(void)
{
    card.auth_sw = 0x6985U;

    begin();
    TEST_ASSERT_EQUAL(ASYMCRED_ERR_CARD_STATUS, run());
    TEST_ASSERT_EQUAL_HEX16(0x6985U, asymcred_leaf_card_sw(&leaf));
}

static void test_auth_response_without_signature_is_rejected(void)
{
    uint8_t body[2U + 2U + 16U];

    body[0] = 0x7CU;
    body[1] = 0x12U;
    body[2] = 0x81U;
    body[3] = 0x10U;
    (void)memcpy(&body[4], LEAF_RND_B, sizeof LEAF_RND_B);
    card.auth_body     = body;
    card.auth_body_len = sizeof body;

    begin();
    TEST_ASSERT_EQUAL(ASYMCRED_ERR_MISSING_TLV, run());
}

static void test_padded_signature_is_rejected(void)
{
    /* 82 44: the four-byte-padded form some stacks are said to return.
     * Strict until a real card is seen to need it. */
    uint8_t body[2U + 2U + 16U + 2U + 68U];
    size_t  pos = 0U;

    body[pos++] = 0x7CU;
    body[pos++] = (uint8_t)(sizeof body - 2U);
    body[pos++] = 0x81U;
    body[pos++] = 0x10U;
    (void)memcpy(&body[pos], LEAF_RND_B, sizeof LEAF_RND_B);
    pos += sizeof LEAF_RND_B;
    body[pos++] = 0x82U;
    body[pos++] = 0x44U;
    (void)memset(&body[pos], 0x00U, 4U);
    (void)memcpy(&body[pos + 4U], LEAF_CARD_SIG, sizeof LEAF_CARD_SIG);
    card.auth_body     = body;
    card.auth_body_len = sizeof body;

    begin();
    TEST_ASSERT_EQUAL(ASYMCRED_ERR_BAD_LENGTH, run());
}

static void test_short_card_random_is_rejected(void)
{
    uint8_t body[2U + 2U + 8U + 2U + 64U];
    size_t  pos = 0U;

    body[pos++] = 0x7CU;
    body[pos++] = (uint8_t)(sizeof body - 2U);
    body[pos++] = 0x81U;
    body[pos++] = 0x08U;
    (void)memcpy(&body[pos], LEAF_RND_B, 8U);
    pos += 8U;
    body[pos++] = 0x82U;
    body[pos++] = 0x40U;
    (void)memcpy(&body[pos], LEAF_CARD_SIG, sizeof LEAF_CARD_SIG);
    card.auth_body     = body;
    card.auth_body_len = sizeof body;

    begin();
    TEST_ASSERT_EQUAL(ASYMCRED_ERR_BAD_LENGTH, run());
}

/* ---- Lifecycle ----------------------------------------------------------- */

static void test_begin_draws_a_random_challenge(void)
{
    uint8_t buf[ASYMCRED_LEAF_MAX_CAPDU];
    size_t  written = 0U;

    crypto_state.rand_fill = 0x5AU;

    TEST_ASSERT_EQUAL(ASYMCRED_OK, asymcred_leaf_begin(&leaf, &cfg, &crypto));
    TEST_ASSERT_TRUE(crypto_state.rand_called);

    while (asymcred_leaf_state(&leaf) != ASYMCRED_LEAF_STATE_AUTH) {
        TEST_ASSERT_EQUAL(ASYMCRED_OK, step());
    }
    TEST_ASSERT_EQUAL(ASYMCRED_OK,
        asymcred_leaf_next_apdu(&leaf, buf, sizeof buf, &written));
    /* RndA follows the 5-byte header and 80 00 7C 12 81 10. */
    for (size_t i = 0U; i < ASYMCRED_LEAF_CHALLENGE_LEN; i++) {
        TEST_ASSERT_EQUAL_HEX8(0x5AU, buf[11U + i]);
    }
}

static void test_begin_requires_every_primitive(void)
{
    crypto.sha256 = NULL;
    TEST_ASSERT_EQUAL(ASYMCRED_ERR_NOT_SUPPORTED,
        asymcred_leaf_begin_with_challenge(&leaf, &cfg, &crypto, LEAF_RND_A));

    test_crypto_init(&crypto, &crypto_state);
    crypto.ecdsa_p256_verify = NULL;
    TEST_ASSERT_EQUAL(ASYMCRED_ERR_NOT_SUPPORTED,
        asymcred_leaf_begin_with_challenge(&leaf, &cfg, &crypto, LEAF_RND_A));

    test_crypto_init(&crypto, &crypto_state);
    crypto.rand_bytes = NULL;
    TEST_ASSERT_EQUAL(ASYMCRED_ERR_NOT_SUPPORTED,
        asymcred_leaf_begin(&leaf, &cfg, &crypto));
}

static void test_begin_rejects_unusable_config(void)
{
    asymcred_leaf_config_t bad = cfg;

    bad.trust_anchor_count = 0U;
    TEST_ASSERT_EQUAL(ASYMCRED_ERR_INVALID_ARG,
        asymcred_leaf_begin_with_challenge(&leaf, &bad, &crypto, LEAF_RND_A));

    bad = cfg;
    bad.trust_anchors = NULL;
    TEST_ASSERT_EQUAL(ASYMCRED_ERR_INVALID_ARG,
        asymcred_leaf_begin_with_challenge(&leaf, &bad, &crypto, LEAF_RND_A));

    bad = cfg;
    bad.cert_cap = ASYMCRED_LEAF_HEADER_READ - 1U;
    TEST_ASSERT_EQUAL(ASYMCRED_ERR_INVALID_ARG,
        asymcred_leaf_begin_with_challenge(&leaf, &bad, &crypto, LEAF_RND_A));
}

static void test_nothing_after_completion(void)
{
    static const uint8_t ok[] = { 0x90U, 0x00U };
    uint8_t              buf[ASYMCRED_LEAF_MAX_CAPDU];
    size_t               written = 0U;

    begin();
    TEST_ASSERT_EQUAL(ASYMCRED_OK, run());
    TEST_ASSERT_FALSE(asymcred_leaf_pending(&leaf));
    TEST_ASSERT_EQUAL(ASYMCRED_ERR_INVALID_STATE,
        asymcred_leaf_next_apdu(&leaf, buf, sizeof buf, &written));
    TEST_ASSERT_EQUAL(ASYMCRED_ERR_INVALID_STATE,
        asymcred_leaf_feed(&leaf, ok, sizeof ok));
}

static void test_production_anchor_is_the_e200_key(void)
{
    /* First and last bytes of NXP LEAF RootCAvE200's key, as published
     * in the onboarding guide and in the NXP-issued E200 certificate. */
    TEST_ASSERT_EQUAL_HEX8(0x04U, asymcred_leaf_anchor_nxp_e200[0]);
    TEST_ASSERT_EQUAL_HEX8(0x2DU, asymcred_leaf_anchor_nxp_e200[1]);
    TEST_ASSERT_EQUAL_HEX8(0x3CU, asymcred_leaf_anchor_nxp_e200[64]);
}

int main(void)
{
    UNITY_BEGIN();

    RUN_TEST(test_select_apdu_matches_guide);
    RUN_TEST(test_first_read_asks_for_the_header);
    RUN_TEST(test_additional_frame_apdu_matches_guide);
    RUN_TEST(test_authenticate_apdu_matches_guide);
    RUN_TEST(test_next_apdu_does_not_advance);
    RUN_TEST(test_next_apdu_rejects_small_buffer);

    RUN_TEST(test_full_transaction_completes);
    RUN_TEST(test_certificate_is_verified_over_tbs_with_the_anchor);
    RUN_TEST(test_card_is_verified_over_both_randoms_with_its_key);
    RUN_TEST(test_reads_follow_the_der_length_in_chunks);
    RUN_TEST(test_card_that_never_frames_needs_no_additional_frame);
    RUN_TEST(test_iso_success_status_is_accepted_too);
    RUN_TEST(test_run_drives_the_whole_exchange);

    RUN_TEST(test_untrusted_certificate_fails_before_authenticate);
    RUN_TEST(test_later_anchor_is_tried_and_reported);
    RUN_TEST(test_verifier_fault_is_not_mistaken_for_wrong_anchor);
    RUN_TEST(test_bad_card_signature_fails_and_withholds_result);

    RUN_TEST(test_select_refused_reports_no_applet);
    RUN_TEST(test_read_error_reports_card_status);
    RUN_TEST(test_certificate_larger_than_buffer_is_refused);
    RUN_TEST(test_card_sending_more_than_asked_is_rejected);
    RUN_TEST(test_short_read_is_rejected);
    RUN_TEST(test_file_that_is_not_a_certificate_is_rejected);
    RUN_TEST(test_auth_card_error_is_reported);
    RUN_TEST(test_auth_response_without_signature_is_rejected);
    RUN_TEST(test_padded_signature_is_rejected);
    RUN_TEST(test_short_card_random_is_rejected);

    RUN_TEST(test_begin_draws_a_random_challenge);
    RUN_TEST(test_begin_requires_every_primitive);
    RUN_TEST(test_begin_rejects_unusable_config);
    RUN_TEST(test_nothing_after_completion);
    RUN_TEST(test_production_anchor_is_the_e200_key);

    return UNITY_END();
}
