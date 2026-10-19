// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Z-bit Systems, LLC

#include "asymcred/asymcred_der.h"

#include <string.h>

#define DER_TAG_NUMBER_MASK 0x1FU /* all set = high-tag-number form */
#define DER_LEN_LONG_1      0x81U /* one length octet follows       */
#define DER_LEN_LONG_2      0x82U /* two length octets follow       */

#define P256_SCALAR_LEN (ASYMCRED_P256_SIG_LEN / 2U)

/* Decode the tag and length octets of the element at buf[pos].
 *
 * Returns ASYMCRED_ERR_TRUNCATED when the buffer ends inside the header
 * and ASYMCRED_ERR_BAD_TLV when the header breaks a DER rule. Does not
 * check that the value fits - callers differ on whether a short buffer
 * is corruption or simply a prefix. Requires pos <= len. */
static asymcred_status_t read_header(const uint8_t *buf, size_t len,
                                     size_t pos, uint8_t *tag,
                                     size_t *hdr_len, size_t *val_len)
{
    size_t  avail = len - pos;
    uint8_t first;

    if (avail < 2U) {
        return ASYMCRED_ERR_TRUNCATED;
    }

    if ((buf[pos] & DER_TAG_NUMBER_MASK) == DER_TAG_NUMBER_MASK) {
        return ASYMCRED_ERR_BAD_TLV;
    }

    first = buf[pos + 1U];

    if (first < 0x80U) {
        *hdr_len = 2U;
        *val_len = first;
    } else if (first == DER_LEN_LONG_1) {
        if (avail < 3U) {
            return ASYMCRED_ERR_TRUNCATED;
        }
        /* Below 0x80 the short form would have done. */
        if (buf[pos + 2U] < 0x80U) {
            return ASYMCRED_ERR_BAD_TLV;
        }
        *hdr_len = 3U;
        *val_len = buf[pos + 2U];
    } else if (first == DER_LEN_LONG_2) {
        size_t v;

        if (avail < 4U) {
            return ASYMCRED_ERR_TRUNCATED;
        }
        v = ((size_t)buf[pos + 2U] << 8) | (size_t)buf[pos + 3U];
        /* Below 0x100 one length octet would have done. */
        if (v < 0x100U) {
            return ASYMCRED_ERR_BAD_TLV;
        }
        *hdr_len = 4U;
        *val_len = v;
    } else {
        /* 0x80 is the BER indefinite form; 0x83 and up are lengths no
         * credential certificate comes near. */
        return ASYMCRED_ERR_BAD_TLV;
    }

    *tag = buf[pos];

    return ASYMCRED_OK;
}

asymcred_status_t asymcred_der_next(const uint8_t *buf, size_t len,
                                    size_t *pos, asymcred_der_t *out)
{
    uint8_t           tag     = 0U;
    size_t            hdr_len = 0U;
    size_t            val_len = 0U;
    asymcred_status_t st;

    if ((buf == NULL && len != 0U) || pos == NULL || out == NULL ||
        *pos > len) {
        return ASYMCRED_ERR_INVALID_ARG;
    }

    if (*pos == len) {
        return ASYMCRED_ERR_TRUNCATED; /* clean end of the sequence */
    }

    st = read_header(buf, len, *pos, &tag, &hdr_len, &val_len);
    if (st == ASYMCRED_ERR_TRUNCATED) {
        /* Bytes remain but cannot even hold a header: that is a broken
         * element, not the end of the sequence. */
        return ASYMCRED_ERR_BAD_TLV;
    }
    if (st != ASYMCRED_OK) {
        return st;
    }

    if (val_len > len - *pos - hdr_len) {
        return ASYMCRED_ERR_BAD_TLV;
    }

    out->tag     = tag;
    out->len     = val_len;
    out->value   = (val_len == 0U) ? NULL : &buf[*pos + hdr_len];
    out->raw     = &buf[*pos];
    out->raw_len = hdr_len + val_len;

    *pos += hdr_len + val_len;

    return ASYMCRED_OK;
}

asymcred_status_t asymcred_der_total_len(const uint8_t *buf, size_t len,
                                         size_t *total)
{
    uint8_t           tag     = 0U;
    size_t            hdr_len = 0U;
    size_t            val_len = 0U;
    asymcred_status_t st;

    if ((buf == NULL && len != 0U) || total == NULL) {
        return ASYMCRED_ERR_INVALID_ARG;
    }

    st = read_header(buf, len, 0U, &tag, &hdr_len, &val_len);
    if (st != ASYMCRED_OK) {
        return st;
    }

    *total = hdr_len + val_len;

    return ASYMCRED_OK;
}

/* One ECDSA-Sig-Value INTEGER into a fixed 32-byte big-endian field. */
static asymcred_status_t read_scalar(const asymcred_der_t *e,
                                     uint8_t out[P256_SCALAR_LEN])
{
    const uint8_t *v;
    size_t         n;

    if (e->tag != ASYMCRED_DER_INTEGER || e->len == 0U) {
        return ASYMCRED_ERR_BAD_TLV;
    }

    v = e->value;
    n = e->len;

    /* r and s are positive, so a set top bit is a negative number. */
    if ((v[0] & 0x80U) != 0U) {
        return ASYMCRED_ERR_BAD_TLV;
    }

    /* DER pads with exactly one zero, and only to clear a top bit that
     * would otherwise read as a sign. Any other leading zero is a
     * non-minimal encoding. */
    if (v[0] == 0x00U && n > 1U) {
        if ((v[1] & 0x80U) == 0U) {
            return ASYMCRED_ERR_BAD_TLV;
        }
        v++;
        n--;
    }

    if (n > P256_SCALAR_LEN) {
        return ASYMCRED_ERR_BAD_TLV;
    }

    (void)memset(out, 0, P256_SCALAR_LEN - n);
    (void)memcpy(&out[P256_SCALAR_LEN - n], v, n);

    return ASYMCRED_OK;
}

asymcred_status_t asymcred_der_ecdsa_sig_to_raw(
    const uint8_t *der, size_t len,
    uint8_t out[ASYMCRED_P256_SIG_LEN])
{
    asymcred_der_t    seq;
    asymcred_der_t    r;
    asymcred_der_t    s;
    asymcred_der_t    extra;
    size_t            pos = 0U;
    size_t            in  = 0U;
    asymcred_status_t st;

    if (der == NULL || out == NULL) {
        return ASYMCRED_ERR_INVALID_ARG;
    }

    st = asymcred_der_next(der, len, &pos, &seq);
    if (st != ASYMCRED_OK) {
        return (st == ASYMCRED_ERR_TRUNCATED) ? ASYMCRED_ERR_BAD_TLV : st;
    }
    if (seq.tag != ASYMCRED_DER_SEQUENCE || pos != len) {
        return ASYMCRED_ERR_BAD_TLV;
    }

    if (asymcred_der_next(seq.value, seq.len, &in, &r) != ASYMCRED_OK ||
        asymcred_der_next(seq.value, seq.len, &in, &s) != ASYMCRED_OK) {
        return ASYMCRED_ERR_BAD_TLV;
    }

    /* Exactly two integers. */
    if (asymcred_der_next(seq.value, seq.len, &in, &extra) !=
        ASYMCRED_ERR_TRUNCATED) {
        return ASYMCRED_ERR_BAD_TLV;
    }

    st = read_scalar(&r, out);
    if (st != ASYMCRED_OK) {
        return st;
    }

    return read_scalar(&s, &out[P256_SCALAR_LEN]);
}
