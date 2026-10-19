// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Z-bit Systems, LLC

#include "asymcred/asymcred_leaf.h"

#include "asymcred/asymcred_apdu.h"
#include "asymcred/asymcred_der.h"
#include "asymcred/asymcred_tlv.h"
#include "leaf_cert.h"

#include <string.h>

/* AID 0xF51CD6, least significant byte first, as the DESFire native
 * SelectApplication carries it: the guide's "D6 1C F5". */
const uint8_t asymcred_leaf_open_aid[ASYMCRED_LEAF_AID_LEN] = {
    0xD6U, 0x1CU, 0xF5U
};

/* NXP LEAF RootCAvE200 - see the header for provenance. */
const uint8_t asymcred_leaf_anchor_nxp_e200[ASYMCRED_P256_PUBKEY_LEN] = {
    0x04U,
    0x2DU, 0x27U, 0x81U, 0xBEU, 0x41U, 0xC2U, 0x27U, 0x58U,
    0xA6U, 0x13U, 0x81U, 0x0FU, 0x67U, 0xECU, 0x78U, 0xDFU,
    0x11U, 0x76U, 0xC4U, 0x76U, 0x5BU, 0x21U, 0x2BU, 0x49U,
    0x21U, 0x8CU, 0x6CU, 0x58U, 0x40U, 0x8AU, 0x5AU, 0xDAU,
    0x3DU, 0x99U, 0x73U, 0x20U, 0x9DU, 0x82U, 0x28U, 0x91U,
    0x3AU, 0x88U, 0x16U, 0x97U, 0x3CU, 0xFEU, 0x5CU, 0x9EU,
    0xBFU, 0xD8U, 0xC6U, 0x69U, 0x75U, 0x32U, 0xCDU, 0xD5U,
    0xB5U, 0x3EU, 0xE1U, 0x34U, 0xD2U, 0xF1U, 0x1BU, 0x3CU
};

/* ReadData command data: FileNo, Offset(3), Length(3), LSB first. */
#define LEAF_READ_DATA_LEN 7U

/* Internal Authenticate command data:
 *   80 00                OptsA, empty
 *   7C 12 81 10 <RndA>   dynamic authentication data: the challenge */
#define LEAF_AUTH_DATA_LEN (2U + 2U + 2U + ASYMCRED_LEAF_CHALLENGE_LEN)

/* The card signs F0 F0 || OptsA TLV || RndB || RndA (36 bytes). The OptsA
 * TLV is the one the reader sent - empty - so the bytes are fixed. */
static const uint8_t AUTH_MSG_PREFIX[] = { 0xF0U, 0xF0U, 0x80U, 0x00U };

#define LEAF_AUTH_MSG_LEN \
    (sizeof AUTH_MSG_PREFIX + 2U * ASYMCRED_LEAF_CHALLENGE_LEN)

/* Record why the transaction died and stop it. Every failure path funnels
 * through here so `state` and `error` can never disagree. */
static asymcred_status_t fail(asymcred_leaf_t *leaf, asymcred_status_t err)
{
    leaf->state = ASYMCRED_LEAF_STATE_FAILED;
    leaf->error = err;
    return err;
}

static bool sw_success(uint16_t sw)
{
    return sw == ASYMCRED_SW_SUCCESS || sw == ASYMCRED_LEAF_SW_DESFIRE_OK;
}

static asymcred_status_t begin_common(asymcred_leaf_t *leaf,
                                      const asymcred_leaf_config_t *config,
                                      const asymcred_crypto_t *crypto)
{
    if (leaf == NULL || config == NULL || crypto == NULL) {
        return ASYMCRED_ERR_INVALID_ARG;
    }

    /* No anchors would make every card untrusted; that is a
     * configuration mistake to report now, not a card fault later. */
    if (config->trust_anchors == NULL || config->trust_anchor_count == 0U) {
        return ASYMCRED_ERR_INVALID_ARG;
    }

    /* The buffer must at least hold the header read. */
    if (config->cert_buf == NULL ||
        config->cert_cap < ASYMCRED_LEAF_HEADER_READ) {
        return ASYMCRED_ERR_INVALID_ARG;
    }

    /* Both signatures are always checked; there is no unverified mode to
     * fall back to when the primitives are missing. */
    if (crypto->sha256 == NULL || crypto->ecdsa_p256_verify == NULL) {
        return ASYMCRED_ERR_NOT_SUPPORTED;
    }

    (void)memset(leaf, 0, sizeof(*leaf));

    leaf->config = *config;
    leaf->crypto = *crypto;
    leaf->state  = ASYMCRED_LEAF_STATE_SELECT;
    leaf->error  = ASYMCRED_OK;

    return ASYMCRED_OK;
}

asymcred_status_t asymcred_leaf_begin(asymcred_leaf_t *leaf,
                                      const asymcred_leaf_config_t *config,
                                      const asymcred_crypto_t *crypto)
{
    asymcred_status_t st;

    if (crypto == NULL) {
        return ASYMCRED_ERR_INVALID_ARG;
    }
    if (crypto->rand_bytes == NULL) {
        return ASYMCRED_ERR_NOT_SUPPORTED;
    }

    st = begin_common(leaf, config, crypto);
    if (st != ASYMCRED_OK) {
        return st;
    }

    st = leaf->crypto.rand_bytes(leaf->crypto.user, leaf->rnd_a,
                                 ASYMCRED_LEAF_CHALLENGE_LEN);
    if (st != ASYMCRED_OK) {
        /* No challenge means no freshness: nothing to degrade to. */
        return fail(leaf, st);
    }

    return ASYMCRED_OK;
}

asymcred_status_t asymcred_leaf_begin_with_challenge(
    asymcred_leaf_t *leaf,
    const asymcred_leaf_config_t *config,
    const asymcred_crypto_t *crypto,
    const uint8_t rnd_a[ASYMCRED_LEAF_CHALLENGE_LEN])
{
    asymcred_status_t st;

    if (rnd_a == NULL) {
        return ASYMCRED_ERR_INVALID_ARG;
    }

    st = begin_common(leaf, config, crypto);
    if (st != ASYMCRED_OK) {
        return st;
    }

    (void)memcpy(leaf->rnd_a, rnd_a, ASYMCRED_LEAF_CHALLENGE_LEN);

    return ASYMCRED_OK;
}

bool asymcred_leaf_pending(const asymcred_leaf_t *leaf)
{
    if (leaf == NULL) {
        return false;
    }

    return leaf->state == ASYMCRED_LEAF_STATE_SELECT ||
           leaf->state == ASYMCRED_LEAF_STATE_READ ||
           leaf->state == ASYMCRED_LEAF_STATE_READ_MORE ||
           leaf->state == ASYMCRED_LEAF_STATE_AUTH;
}

asymcred_leaf_state_t asymcred_leaf_state(const asymcred_leaf_t *leaf)
{
    return (leaf == NULL) ? ASYMCRED_LEAF_STATE_FAILED : leaf->state;
}

asymcred_status_t asymcred_leaf_error(const asymcred_leaf_t *leaf)
{
    return (leaf == NULL) ? ASYMCRED_ERR_INVALID_ARG : leaf->error;
}

uint16_t asymcred_leaf_card_sw(const asymcred_leaf_t *leaf)
{
    return (leaf == NULL) ? 0U : leaf->card_sw;
}

/* ---- Command construction ---------------------------------------------- */

static asymcred_status_t build_select(uint8_t *buf, size_t cap,
                                      size_t *written)
{
    return asymcred_apdu_build(ASYMCRED_LEAF_CLA_NATIVE,
                               ASYMCRED_LEAF_INS_SELECT_APP, 0x00U, 0x00U,
                               asymcred_leaf_open_aid, ASYMCRED_LEAF_AID_LEN,
                               0x00U, buf, cap, written);
}

/* The outstanding request is decided when the previous response is
 * handled; this only encodes it. */
static asymcred_status_t build_read(const asymcred_leaf_t *leaf,
                                    uint8_t *buf, size_t cap,
                                    size_t *written)
{
    uint8_t data[LEAF_READ_DATA_LEN];

    data[0] = ASYMCRED_LEAF_CERT_FILE;
    data[1] = (uint8_t)(leaf->req_offset & 0xFFU);
    data[2] = (uint8_t)((leaf->req_offset >> 8) & 0xFFU);
    data[3] = (uint8_t)((leaf->req_offset >> 16) & 0xFFU);
    data[4] = (uint8_t)(leaf->req_len & 0xFFU);
    data[5] = (uint8_t)((leaf->req_len >> 8) & 0xFFU);
    data[6] = (uint8_t)((leaf->req_len >> 16) & 0xFFU);

    return asymcred_apdu_build(ASYMCRED_LEAF_CLA_NATIVE,
                               ASYMCRED_LEAF_INS_READ_DATA, 0x00U, 0x00U,
                               data, sizeof data, 0x00U, buf, cap, written);
}

static asymcred_status_t build_additional_frame(uint8_t *buf, size_t cap,
                                                size_t *written)
{
    return asymcred_apdu_build_case2(ASYMCRED_LEAF_CLA_NATIVE,
                                     ASYMCRED_LEAF_INS_ADDITIONAL,
                                     0x00U, 0x00U, 0x00U,
                                     buf, cap, written);
}

static asymcred_status_t build_authenticate(const asymcred_leaf_t *leaf,
                                            uint8_t *buf, size_t cap,
                                            size_t *written)
{
    uint8_t data[LEAF_AUTH_DATA_LEN];

    data[0] = ASYMCRED_LEAF_TAG_OPTS_A;
    data[1] = 0x00U;
    data[2] = ASYMCRED_LEAF_TAG_AUTH_DATA;
    data[3] = (uint8_t)(2U + ASYMCRED_LEAF_CHALLENGE_LEN);
    data[4] = ASYMCRED_LEAF_TAG_RND;
    data[5] = (uint8_t)ASYMCRED_LEAF_CHALLENGE_LEN;
    (void)memcpy(&data[6], leaf->rnd_a, ASYMCRED_LEAF_CHALLENGE_LEN);

    return asymcred_apdu_build(ASYMCRED_LEAF_CLA_ISO,
                               ASYMCRED_LEAF_INS_INTERNAL_AUTH,
                               0x00U, ASYMCRED_LEAF_KEY_NO,
                               data, sizeof data, 0x00U, buf, cap, written);
}

asymcred_status_t asymcred_leaf_next_apdu(asymcred_leaf_t *leaf,
                                          uint8_t *buf, size_t cap,
                                          size_t *written)
{
    if (leaf == NULL || buf == NULL || written == NULL) {
        return ASYMCRED_ERR_INVALID_ARG;
    }

    switch (leaf->state) {
    case ASYMCRED_LEAF_STATE_SELECT:
        return build_select(buf, cap, written);

    case ASYMCRED_LEAF_STATE_READ:
        return build_read(leaf, buf, cap, written);

    case ASYMCRED_LEAF_STATE_READ_MORE:
        return build_additional_frame(buf, cap, written);

    case ASYMCRED_LEAF_STATE_AUTH:
        return build_authenticate(leaf, buf, cap, written);

    case ASYMCRED_LEAF_STATE_COMPLETE:
    case ASYMCRED_LEAF_STATE_FAILED:
    default:
        return ASYMCRED_ERR_INVALID_STATE;
    }
}

/* ---- Certificate ------------------------------------------------------- */

/* Check the certificate against the trust anchors, then keep what the
 * rest of the transaction needs from it.
 *
 * Runs before Internal Authenticate on purpose: a card nobody trusts is
 * turned away without being asked to sign anything. */
static asymcred_status_t accept_certificate(asymcred_leaf_t *leaf)
{
    asymcred_leaf_cert_t cert;
    uint8_t              digest[ASYMCRED_SHA256_LEN];
    asymcred_status_t    st;

    st = asymcred_leaf_cert_parse(leaf->config.cert_buf, leaf->cert_len,
                                  &cert);
    if (st != ASYMCRED_OK) {
        return st;
    }

    st = leaf->crypto.sha256(leaf->crypto.user, cert.tbs, cert.tbs_len,
                             digest);
    if (st != ASYMCRED_OK) {
        return st;
    }

    for (size_t i = 0U; i < leaf->config.trust_anchor_count; i++) {
        st = leaf->crypto.ecdsa_p256_verify(leaf->crypto.user,
                                            leaf->config.trust_anchors[i],
                                            digest, cert.signature);
        if (st == ASYMCRED_OK) {
            leaf->anchor_index = i;
            leaf->open_id      = cert.open_id;
            (void)memcpy(leaf->public_key, cert.public_key,
                         ASYMCRED_P256_PUBKEY_LEN);
            return ASYMCRED_OK;
        }
        /* Not this anchor - try the next. Anything other than a clean
         * "wrong signature" is a fault, not an answer. */
        if (st != ASYMCRED_ERR_BAD_SIGNATURE) {
            return st;
        }
    }

    return ASYMCRED_ERR_UNTRUSTED;
}

/* ---- Response handling -------------------------------------------------- */

static asymcred_status_t handle_select_response(asymcred_leaf_t *leaf)
{
    /* A successful SelectApplication carries no data worth reading. */
    leaf->req_offset = 0U;
    leaf->req_len    = ASYMCRED_LEAF_HEADER_READ;
    leaf->state      = ASYMCRED_LEAF_STATE_READ;

    return ASYMCRED_OK;
}

/* One frame of ReadData output: append it, then decide what comes next.
 * `last` is false when the card answered 91 AF and owes more frames. */
static asymcred_status_t handle_read_frame(asymcred_leaf_t *leaf,
                                           const uint8_t *body,
                                           size_t body_len, bool last)
{
    size_t got = leaf->cert_have - leaf->req_offset;

    /* Never more than was asked for, and never past the buffer. */
    if (body_len > leaf->req_len - got) {
        return fail(leaf, ASYMCRED_ERR_BAD_LENGTH);
    }
    if (body_len > leaf->config.cert_cap - leaf->cert_have) {
        return fail(leaf, ASYMCRED_ERR_BUFFER_TOO_SMALL);
    }

    if (body_len != 0U) {
        (void)memcpy(&leaf->config.cert_buf[leaf->cert_have], body, body_len);
        leaf->cert_have += body_len;
    }

    if (!last) {
        leaf->state = ASYMCRED_LEAF_STATE_READ_MORE;
        return ASYMCRED_OK;
    }

    /* The request is finished: it must have delivered exactly what it
     * asked for. A short read is a card that does not hold the file the
     * header promised. */
    if (leaf->cert_have - leaf->req_offset != leaf->req_len) {
        return fail(leaf, ASYMCRED_ERR_TRUNCATED);
    }

    if (leaf->cert_len == 0U) {
        size_t            total = 0U;
        asymcred_status_t st;

        st = asymcred_der_total_len(leaf->config.cert_buf, leaf->cert_have,
                                    &total);
        if (st != ASYMCRED_OK) {
            return fail(leaf, (st == ASYMCRED_ERR_TRUNCATED)
                                  ? ASYMCRED_ERR_BAD_CERT : st);
        }
        /* The header read must not already have run past the end - no
         * certificate is that short. */
        if (total < ASYMCRED_LEAF_HEADER_READ) {
            return fail(leaf, ASYMCRED_ERR_BAD_CERT);
        }
        if (total > leaf->config.cert_cap) {
            return fail(leaf, ASYMCRED_ERR_BUFFER_TOO_SMALL);
        }
        leaf->cert_len = total;
    }

    if (leaf->cert_have < leaf->cert_len) {
        size_t remaining = leaf->cert_len - leaf->cert_have;

        leaf->req_offset = leaf->cert_have;
        leaf->req_len    = (remaining < ASYMCRED_LEAF_READ_CHUNK)
                               ? remaining : ASYMCRED_LEAF_READ_CHUNK;
        leaf->state      = ASYMCRED_LEAF_STATE_READ;
        return ASYMCRED_OK;
    }

    {
        asymcred_status_t st = accept_certificate(leaf);

        if (st != ASYMCRED_OK) {
            return fail(leaf, st);
        }
    }

    leaf->state = ASYMCRED_LEAF_STATE_AUTH;

    return ASYMCRED_OK;
}

/* Verify the card's signature over F0 F0 || 80 00 || RndB || RndA with the
 * key its (already trusted) certificate names. */
static asymcred_status_t verify_card(asymcred_leaf_t *leaf,
                                     const uint8_t rnd_b[ASYMCRED_LEAF_CHALLENGE_LEN],
                                     const uint8_t sig[ASYMCRED_P256_SIG_LEN])
{
    uint8_t           msg[LEAF_AUTH_MSG_LEN];
    uint8_t           digest[ASYMCRED_SHA256_LEN];
    asymcred_status_t st;

    (void)memcpy(msg, AUTH_MSG_PREFIX, sizeof AUTH_MSG_PREFIX);
    (void)memcpy(&msg[sizeof AUTH_MSG_PREFIX], rnd_b,
                 ASYMCRED_LEAF_CHALLENGE_LEN);
    (void)memcpy(&msg[sizeof AUTH_MSG_PREFIX + ASYMCRED_LEAF_CHALLENGE_LEN],
                 leaf->rnd_a, ASYMCRED_LEAF_CHALLENGE_LEN);

    st = leaf->crypto.sha256(leaf->crypto.user, msg, sizeof msg, digest);
    if (st != ASYMCRED_OK) {
        return st;
    }

    return leaf->crypto.ecdsa_p256_verify(leaf->crypto.user,
                                          leaf->public_key, digest, sig);
}

static asymcred_status_t handle_auth_response(asymcred_leaf_t *leaf,
                                              const uint8_t *body,
                                              size_t body_len)
{
    asymcred_tlv_t    outer;
    asymcred_tlv_t    rnd_b;
    asymcred_tlv_t    sig;
    asymcred_status_t st;

    st = asymcred_tlv_find(body, body_len, ASYMCRED_LEAF_TAG_AUTH_DATA,
                           &outer);
    if (st != ASYMCRED_OK) {
        return fail(leaf, st);
    }

    st = asymcred_tlv_find(outer.value, outer.len, ASYMCRED_LEAF_TAG_RND,
                           &rnd_b);
    if (st != ASYMCRED_OK) {
        return fail(leaf, st);
    }
    if (rnd_b.len != ASYMCRED_LEAF_CHALLENGE_LEN) {
        return fail(leaf, ASYMCRED_ERR_BAD_LENGTH);
    }

    st = asymcred_tlv_find(outer.value, outer.len,
                           ASYMCRED_LEAF_TAG_SIGNATURE, &sig);
    if (st != ASYMCRED_OK) {
        return fail(leaf, st);
    }
    if (sig.len != ASYMCRED_P256_SIG_LEN) {
        return fail(leaf, ASYMCRED_ERR_BAD_LENGTH);
    }

    st = verify_card(leaf, rnd_b.value, sig.value);
    if (st != ASYMCRED_OK) {
        return fail(leaf, st);
    }

    leaf->state = ASYMCRED_LEAF_STATE_COMPLETE;

    return ASYMCRED_OK;
}

asymcred_status_t asymcred_leaf_feed(asymcred_leaf_t *leaf,
                                     const uint8_t *rapdu, size_t len)
{
    const uint8_t    *body;
    size_t            body_len;
    uint16_t          sw;
    asymcred_status_t st;

    if (leaf == NULL || rapdu == NULL) {
        return ASYMCRED_ERR_INVALID_ARG;
    }

    if (!asymcred_leaf_pending(leaf)) {
        return ASYMCRED_ERR_INVALID_STATE;
    }

    st = asymcred_apdu_split(rapdu, len, &body, &body_len, &sw);
    if (st != ASYMCRED_OK) {
        return fail(leaf, st);
    }

    leaf->card_sw = sw;

    switch (leaf->state) {
    case ASYMCRED_LEAF_STATE_SELECT:
        /* Refusal is the ordinary "not a LEAF Verified card" answer, kept
         * distinct so a reader polling mixed credentials can move on. */
        if (!sw_success(sw)) {
            return fail(leaf, ASYMCRED_ERR_NO_APPLET);
        }
        return handle_select_response(leaf);

    case ASYMCRED_LEAF_STATE_READ:
    case ASYMCRED_LEAF_STATE_READ_MORE:
        if (sw == ASYMCRED_LEAF_SW_MORE_FRAMES) {
            return handle_read_frame(leaf, body, body_len, false);
        }
        if (!sw_success(sw)) {
            return fail(leaf, ASYMCRED_ERR_CARD_STATUS);
        }
        return handle_read_frame(leaf, body, body_len, true);

    case ASYMCRED_LEAF_STATE_AUTH:
    default:
        if (!sw_success(sw)) {
            return fail(leaf, ASYMCRED_ERR_CARD_STATUS);
        }
        if (body_len == 0U) {
            return fail(leaf, ASYMCRED_ERR_TRUNCATED);
        }
        return handle_auth_response(leaf, body, body_len);
    }
}

asymcred_status_t asymcred_leaf_result(const asymcred_leaf_t *leaf,
                                       asymcred_leaf_result_t *out)
{
    if (leaf == NULL || out == NULL) {
        return ASYMCRED_ERR_INVALID_ARG;
    }

    /* _COMPLETE is reachable only through both verifications; every
     * failure moved the machine to _FAILED, with no way back. */
    if (leaf->state != ASYMCRED_LEAF_STATE_COMPLETE) {
        return ASYMCRED_ERR_INVALID_STATE;
    }

    out->open_id = leaf->open_id;
    (void)memcpy(out->public_key, leaf->public_key, ASYMCRED_P256_PUBKEY_LEN);
    out->anchor_index    = leaf->anchor_index;
    out->certificate     = leaf->config.cert_buf;
    out->certificate_len = leaf->cert_len;

    return ASYMCRED_OK;
}

asymcred_status_t asymcred_leaf_run(asymcred_leaf_t *leaf,
                                    asymcred_leaf_transceive_fn transceive,
                                    void *user,
                                    asymcred_leaf_result_t *out)
{
    uint8_t cmd[ASYMCRED_LEAF_MAX_CAPDU];
    uint8_t rsp[ASYMCRED_LEAF_MAX_RAPDU];

    if (leaf == NULL || transceive == NULL || out == NULL) {
        return ASYMCRED_ERR_INVALID_ARG;
    }

    while (asymcred_leaf_pending(leaf)) {
        size_t            cmd_len = 0U;
        size_t            rsp_len = 0U;
        asymcred_status_t st;

        st = asymcred_leaf_next_apdu(leaf, cmd, sizeof cmd, &cmd_len);
        if (st != ASYMCRED_OK) {
            return fail(leaf, st);
        }

        st = transceive(user, cmd, cmd_len, rsp, sizeof rsp, &rsp_len);
        if (st != ASYMCRED_OK) {
            return fail(leaf, st);
        }

        st = asymcred_leaf_feed(leaf, rsp, rsp_len);
        if (st != ASYMCRED_OK) {
            return st; /* feed already recorded the failure */
        }
    }

    return asymcred_leaf_result(leaf, out);
}
