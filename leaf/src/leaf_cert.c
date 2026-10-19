// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Z-bit Systems, LLC

#include "leaf_cert.h"

#include "asymcred/asymcred_der.h"
#include "asymcred/asymcred_leaf.h"

#include <string.h>

/* [0] EXPLICIT Version, the optional first field of tbsCertificate. */
#define DER_CONTEXT_0 0xA0U

/* AlgorithmIdentifier contents for ecdsa-with-SHA256
 * (1.2.840.10045.4.3.2), which RFC 5758 says carries no parameters. */
static const uint8_t ALG_ECDSA_SHA256[] = {
    0x06U, 0x08U, 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x04U, 0x03U, 0x02U
};

/* AlgorithmIdentifier contents for an EC key on P-256: id-ecPublicKey
 * (1.2.840.10045.2.1) with namedCurve prime256v1 (1.2.840.10045.3.1.7). */
static const uint8_t ALG_EC_P256[] = {
    0x06U, 0x07U, 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x02U, 0x01U,
    0x06U, 0x08U, 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x03U, 0x01U, 0x07U
};

/* id-at-serialNumber (2.5.4.5), the attribute carrying the Open ID. */
static const uint8_t OID_SERIAL_NUMBER[] = { 0x55U, 0x04U, 0x05U };

/* Twelve decimal digits is the Open ID's documented width, and also the
 * most digits a value below 2^38 (274877906943) can have. */
#define OPEN_ID_MAX_DIGITS 12U

static bool element_is(const asymcred_der_t *e, uint8_t tag,
                       const uint8_t *value, size_t len)
{
    return e->tag == tag && e->len == len &&
           memcmp(e->value, value, len) == 0;
}

/* Read the next child of a constructed element and require its tag. A
 * missing child is a profile violation, a broken one a DER error. */
static asymcred_status_t expect(const uint8_t *buf, size_t len, size_t *pos,
                                uint8_t tag, asymcred_der_t *out)
{
    asymcred_status_t st = asymcred_der_next(buf, len, pos, out);

    if (st == ASYMCRED_ERR_TRUNCATED) {
        return ASYMCRED_ERR_BAD_CERT;
    }
    if (st != ASYMCRED_OK) {
        return st;
    }

    return (out->tag == tag) ? ASYMCRED_OK : ASYMCRED_ERR_BAD_CERT;
}

static asymcred_status_t parse_open_id(const asymcred_der_t *value,
                                       uint64_t *out)
{
    uint64_t id = 0U;

    if (value->tag != ASYMCRED_DER_PRINTABLE_STRING &&
        value->tag != ASYMCRED_DER_UTF8_STRING) {
        return ASYMCRED_ERR_BAD_CERT;
    }
    if (value->len == 0U || value->len > OPEN_ID_MAX_DIGITS) {
        return ASYMCRED_ERR_BAD_CERT;
    }

    for (size_t i = 0U; i < value->len; i++) {
        uint8_t c = value->value[i];

        if (c < (uint8_t)'0' || c > (uint8_t)'9') {
            return ASYMCRED_ERR_BAD_CERT;
        }
        /* Twelve digits stay below 10^12 < 2^40: no overflow possible. */
        id = id * 10U + (uint64_t)(c - (uint8_t)'0');
    }

    if (id > ASYMCRED_LEAF_OPEN_ID_MAX) {
        return ASYMCRED_ERR_BAD_CERT;
    }

    *out = id;

    return ASYMCRED_OK;
}

/* Walk a Name - SEQUENCE OF SET OF SEQUENCE { OID, value } - for the one
 * serialNumber. A second one is refused: two parsers that each picked a
 * different "first" would disagree about whose credential this is. */
static asymcred_status_t find_open_id(const asymcred_der_t *name,
                                      uint64_t *out)
{
    size_t            rdn_pos = 0U;
    bool              found   = false;
    asymcred_der_t    rdn;
    asymcred_status_t st;

    for (;;) {
        size_t atv_pos = 0U;

        st = asymcred_der_next(name->value, name->len, &rdn_pos, &rdn);
        if (st == ASYMCRED_ERR_TRUNCATED) {
            break;
        }
        if (st != ASYMCRED_OK) {
            return st;
        }
        if (rdn.tag != ASYMCRED_DER_SET) {
            return ASYMCRED_ERR_BAD_CERT;
        }

        for (;;) {
            asymcred_der_t atv;
            asymcred_der_t type;
            asymcred_der_t value;
            size_t         in = 0U;

            st = asymcred_der_next(rdn.value, rdn.len, &atv_pos, &atv);
            if (st == ASYMCRED_ERR_TRUNCATED) {
                break;
            }
            if (st != ASYMCRED_OK) {
                return st;
            }
            if (atv.tag != ASYMCRED_DER_SEQUENCE) {
                return ASYMCRED_ERR_BAD_CERT;
            }

            st = expect(atv.value, atv.len, &in, ASYMCRED_DER_OID, &type);
            if (st != ASYMCRED_OK) {
                return st;
            }
            st = asymcred_der_next(atv.value, atv.len, &in, &value);
            if (st != ASYMCRED_OK) {
                return (st == ASYMCRED_ERR_TRUNCATED) ? ASYMCRED_ERR_BAD_CERT
                                                      : st;
            }

            if (!element_is(&type, ASYMCRED_DER_OID, OID_SERIAL_NUMBER,
                            sizeof OID_SERIAL_NUMBER)) {
                continue;
            }
            if (found) {
                return ASYMCRED_ERR_BAD_CERT;
            }

            st = parse_open_id(&value, out);
            if (st != ASYMCRED_OK) {
                return st;
            }
            found = true;
        }
    }

    return found ? ASYMCRED_OK : ASYMCRED_ERR_BAD_CERT;
}

static asymcred_status_t parse_public_key(const asymcred_der_t *spki,
                                          uint8_t out[ASYMCRED_P256_PUBKEY_LEN])
{
    asymcred_der_t    alg;
    asymcred_der_t    key;
    size_t            pos = 0U;
    asymcred_status_t st;

    st = expect(spki->value, spki->len, &pos, ASYMCRED_DER_SEQUENCE, &alg);
    if (st != ASYMCRED_OK) {
        return st;
    }
    if (!element_is(&alg, ASYMCRED_DER_SEQUENCE, ALG_EC_P256,
                    sizeof ALG_EC_P256)) {
        return ASYMCRED_ERR_BAD_CERT;
    }

    st = expect(spki->value, spki->len, &pos, ASYMCRED_DER_BIT_STRING, &key);
    if (st != ASYMCRED_OK) {
        return st;
    }

    /* BIT STRING: zero unused bits, then the SEC 1 uncompressed point.
     * A compressed point would need decompression the HAL does not
     * provide. */
    if (key.len != 1U + ASYMCRED_P256_PUBKEY_LEN || key.value[0] != 0x00U ||
        key.value[1] != 0x04U) {
        return ASYMCRED_ERR_BAD_CERT;
    }

    (void)memcpy(out, &key.value[1], ASYMCRED_P256_PUBKEY_LEN);

    return ASYMCRED_OK;
}

static asymcred_status_t parse_tbs(const asymcred_der_t *tbs,
                                   asymcred_leaf_cert_t *out)
{
    asymcred_der_t    e;
    size_t            pos = 0U;
    asymcred_status_t st;

    /* version is optional (absent means v1); serialNumber is not. */
    st = asymcred_der_next(tbs->value, tbs->len, &pos, &e);
    if (st != ASYMCRED_OK) {
        return (st == ASYMCRED_ERR_TRUNCATED) ? ASYMCRED_ERR_BAD_CERT : st;
    }
    if (e.tag == DER_CONTEXT_0) {
        st = expect(tbs->value, tbs->len, &pos, ASYMCRED_DER_INTEGER, &e);
        if (st != ASYMCRED_OK) {
            return st;
        }
    } else if (e.tag != ASYMCRED_DER_INTEGER) {
        return ASYMCRED_ERR_BAD_CERT;
    }

    /* signature - must name the algorithm the outer field does, which
     * the caller has already pinned to ecdsa-with-SHA256. */
    st = expect(tbs->value, tbs->len, &pos, ASYMCRED_DER_SEQUENCE, &e);
    if (st != ASYMCRED_OK) {
        return st;
    }
    if (!element_is(&e, ASYMCRED_DER_SEQUENCE, ALG_ECDSA_SHA256,
                    sizeof ALG_ECDSA_SHA256)) {
        return ASYMCRED_ERR_BAD_CERT;
    }

    /* issuer, validity: present but not examined. */
    st = expect(tbs->value, tbs->len, &pos, ASYMCRED_DER_SEQUENCE, &e);
    if (st != ASYMCRED_OK) {
        return st;
    }
    st = expect(tbs->value, tbs->len, &pos, ASYMCRED_DER_SEQUENCE, &e);
    if (st != ASYMCRED_OK) {
        return st;
    }

    /* subject */
    st = expect(tbs->value, tbs->len, &pos, ASYMCRED_DER_SEQUENCE, &e);
    if (st != ASYMCRED_OK) {
        return st;
    }
    st = find_open_id(&e, &out->open_id);
    if (st != ASYMCRED_OK) {
        return st;
    }

    /* subjectPublicKeyInfo */
    st = expect(tbs->value, tbs->len, &pos, ASYMCRED_DER_SEQUENCE, &e);
    if (st != ASYMCRED_OK) {
        return st;
    }
    st = parse_public_key(&e, out->public_key);
    if (st != ASYMCRED_OK) {
        return st;
    }

    /* Whatever follows (unique IDs, extensions) is skipped, but it must
     * still be well-formed DER - the signature covers it, and a parser
     * that skips over garbage is a parser that can be confused by it. */
    for (;;) {
        st = asymcred_der_next(tbs->value, tbs->len, &pos, &e);
        if (st == ASYMCRED_ERR_TRUNCATED) {
            return ASYMCRED_OK;
        }
        if (st != ASYMCRED_OK) {
            return st;
        }
    }
}

asymcred_status_t asymcred_leaf_cert_parse(const uint8_t *cert, size_t len,
                                           asymcred_leaf_cert_t *out)
{
    asymcred_der_t    outer;
    asymcred_der_t    tbs;
    asymcred_der_t    alg;
    asymcred_der_t    sig;
    asymcred_der_t    extra;
    size_t            pos = 0U;
    size_t            in  = 0U;
    asymcred_status_t st;

    if (cert == NULL || out == NULL) {
        return ASYMCRED_ERR_INVALID_ARG;
    }

    st = asymcred_der_next(cert, len, &pos, &outer);
    if (st != ASYMCRED_OK) {
        return (st == ASYMCRED_ERR_TRUNCATED) ? ASYMCRED_ERR_BAD_TLV : st;
    }
    if (outer.tag != ASYMCRED_DER_SEQUENCE) {
        return ASYMCRED_ERR_BAD_CERT;
    }
    if (pos != len) {
        return ASYMCRED_ERR_BAD_TLV;
    }

    st = expect(outer.value, outer.len, &in, ASYMCRED_DER_SEQUENCE, &tbs);
    if (st != ASYMCRED_OK) {
        return st;
    }
    st = expect(outer.value, outer.len, &in, ASYMCRED_DER_SEQUENCE, &alg);
    if (st != ASYMCRED_OK) {
        return st;
    }
    st = expect(outer.value, outer.len, &in, ASYMCRED_DER_BIT_STRING, &sig);
    if (st != ASYMCRED_OK) {
        return st;
    }
    if (asymcred_der_next(outer.value, outer.len, &in, &extra) !=
        ASYMCRED_ERR_TRUNCATED) {
        return ASYMCRED_ERR_BAD_CERT;
    }

    if (!element_is(&alg, ASYMCRED_DER_SEQUENCE, ALG_ECDSA_SHA256,
                    sizeof ALG_ECDSA_SHA256)) {
        return ASYMCRED_ERR_BAD_CERT;
    }

    /* signatureValue BIT STRING: zero unused bits, then the DER
     * ECDSA-Sig-Value. */
    if (sig.len < 2U || sig.value[0] != 0x00U) {
        return ASYMCRED_ERR_BAD_CERT;
    }
    st = asymcred_der_ecdsa_sig_to_raw(&sig.value[1], sig.len - 1U,
                                       out->signature);
    if (st != ASYMCRED_OK) {
        return ASYMCRED_ERR_BAD_CERT;
    }

    st = parse_tbs(&tbs, out);
    if (st != ASYMCRED_OK) {
        return st;
    }

    out->tbs     = tbs.raw;
    out->tbs_len = tbs.raw_len;

    return ASYMCRED_OK;
}
