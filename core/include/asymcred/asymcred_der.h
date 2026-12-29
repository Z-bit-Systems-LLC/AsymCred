// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Z-bit Systems, LLC

#ifndef ASYMCRED_DER_H
#define ASYMCRED_DER_H

#include "asymcred/asymcred_crypto.h"
#include "asymcred/asymcred_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Minimal, strict ASN.1 DER reader for the certificate-based standards.
 *
 * This is a reader of untrusted input - a card hands it a certificate -
 * so it is strict where BER would be lenient, and every rule below is a
 * rejection rather than a tolerance:
 *
 *   - single-byte tags only; the high-tag-number form (low five bits all
 *     set) is refused, since no X.509 field the library reads uses it;
 *   - definite lengths only; the indefinite form (0x80) is BER, not DER;
 *   - lengths in minimal form: a long form that would fit a shorter one
 *     (81 05, 82 00 FF) is refused, which is what makes an encoding
 *     unique and stops two parsers disagreeing about the same bytes;
 *   - at most two length octets. 64 KiB is far beyond any credential
 *     certificate, and the bound keeps arithmetic far from overflow.
 *
 * Nothing is copied. Every pointer returned points into the caller's
 * buffer, which must outlive its use.
 *
 * It is not a general ASN.1 library and does not try to be one: no
 * schema, no string decoding, no time parsing. A standard's certificate
 * profile walks the structure it expects with asymcred_der_next() and
 * rejects anything else. */

/* Universal tags the certificate profiles walk. */
#define ASYMCRED_DER_INTEGER          0x02U
#define ASYMCRED_DER_BIT_STRING       0x03U
#define ASYMCRED_DER_OID              0x06U
#define ASYMCRED_DER_UTF8_STRING      0x0CU
#define ASYMCRED_DER_PRINTABLE_STRING 0x13U
#define ASYMCRED_DER_SEQUENCE         0x30U
#define ASYMCRED_DER_SET              0x31U

/* Largest encoding the reader accepts: two length octets. */
#define ASYMCRED_DER_MAX_LEN 0xFFFFU

/* One element. `raw` .. `raw + raw_len` is its whole encoding, header
 * included - which is what a signature covers when the element is a
 * certificate's tbsCertificate. */
typedef struct asymcred_der {
    uint8_t        tag;
    const uint8_t *value;   /* NULL when len == 0 */
    size_t         len;
    const uint8_t *raw;     /* the tag byte */
    size_t         raw_len; /* tag + length octets + value */
} asymcred_der_t;

/* Read the element starting at buf[*pos] and advance `*pos` past it.
 *
 * Returns ASYMCRED_ERR_TRUNCATED when `*pos == len` - the sequence ended
 * cleanly - and ASYMCRED_ERR_BAD_TLV for anything malformed, including an
 * element whose length runs past `len`. To walk the children of a
 * constructed element, call this over its `value` and `len`. */
asymcred_status_t asymcred_der_next(const uint8_t *buf, size_t len,
                                    size_t *pos, asymcred_der_t *out);

/* Total encoded size (header + value) of the element that `buf` begins
 * with, given only a prefix of it.
 *
 * This is how a reader learns how many bytes of a certificate to fetch
 * after reading the first few. Returns ASYMCRED_ERR_TRUNCATED when the
 * prefix is too short to contain the length octets, and
 * ASYMCRED_ERR_BAD_TLV when the header breaks a rule above. */
asymcred_status_t asymcred_der_total_len(const uint8_t *buf, size_t len,
                                         size_t *total);

/* Convert a DER ECDSA-Sig-Value - SEQUENCE { INTEGER r, INTEGER s } - into
 * the raw 64-byte R||S form the crypto HAL verifies.
 *
 * X.509 carries signatures in the DER form; cards and the HAL use raw.
 * Each integer must be positive, minimally encoded, and fit 32 bytes once
 * its sign-padding zero is removed; shorter values are left-padded. The
 * SEQUENCE must account for every input byte. Anything else is
 * ASYMCRED_ERR_BAD_TLV. */
asymcred_status_t asymcred_der_ecdsa_sig_to_raw(
    const uint8_t *der, size_t len,
    uint8_t out[ASYMCRED_P256_SIG_LEN]);

#ifdef __cplusplus
}
#endif

#endif /* ASYMCRED_DER_H */
