// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Z-bit Systems, LLC

#ifndef ASYMCRED_LEAF_CERT_H
#define ASYMCRED_LEAF_CERT_H

#include "asymcred/asymcred_crypto.h"
#include "asymcred/asymcred_types.h"

/* LEAF Verified card-certificate profile. Internal to the leaf module.
 *
 * Deliberately not public API: parsing a certificate yields an Open ID
 * without proving anything, and a LEAF certificate is public data anyone
 * can copy. The only supported way to obtain an Open ID is a completed
 * transaction, which has verified both signatures. Tests include this
 * header directly. */

typedef struct asymcred_leaf_cert {
    /* The signed bytes: tbsCertificate, header included. */
    const uint8_t *tbs;
    size_t         tbs_len;

    /* The CA's signature over `tbs`, converted to raw R||S. */
    uint8_t        signature[ASYMCRED_P256_SIG_LEN];

    /* The card's key, 0x04 || X || Y. */
    uint8_t        public_key[ASYMCRED_P256_PUBKEY_LEN];

    /* Subject serialNumber, as a number. */
    uint64_t       open_id;
} asymcred_leaf_cert_t;

/* Parse `cert`, which must be exactly one DER Certificate - no trailing
 * bytes - and hold it to the profile:
 *
 *   - signature algorithm ecdsa-with-SHA256, the same inside and outside
 *     tbsCertificate (RFC 5280 4.1.1.2);
 *   - subject key id-ecPublicKey on prime256v1, uncompressed;
 *   - exactly one subject serialNumber, 1..12 ASCII digits as a
 *     PrintableString or UTF8String, at most ASYMCRED_LEAF_OPEN_ID_MAX.
 *
 * Validity dates and extensions are not examined: a reader has no clock
 * it can trust, and the guide treats certificates as long-lived.
 *
 * ASYMCRED_ERR_BAD_TLV for malformed DER, ASYMCRED_ERR_BAD_CERT for
 * well-formed DER outside the profile. Pointers in `out` point into
 * `cert`. */
asymcred_status_t asymcred_leaf_cert_parse(const uint8_t *cert, size_t len,
                                           asymcred_leaf_cert_t *out);

#endif /* ASYMCRED_LEAF_CERT_H */
