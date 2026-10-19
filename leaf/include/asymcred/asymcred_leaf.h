// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Z-bit Systems, LLC

#ifndef ASYMCRED_LEAF_H
#define ASYMCRED_LEAF_H

#include "asymcred/asymcred_crypto.h"
#include "asymcred/asymcred_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* LEAF Verified reader-side transaction: the Open Application on a
 * MIFARE DUOX card, per the LEAF Community "LEAF Verified Device
 * Onboarding Guide" (github.com/LEAF-Community/
 * leaf-verified-device-onboarding-guide).
 *
 * This is LEAF Verified - asymmetric, ECC P-256, certificate-based - and
 * NOT LEAF Universal, the older symmetric DESFire/AES scheme.
 *
 * The exchange:
 *
 *   1. SelectApplication  90 5A 00 00 03 D6 1C F5 00     -> 91 00
 *   2. ReadData file 2    90 AD 00 00 07 02 off3 len3 00 -> cert, 91 AF / 91 00
 *      GetAdditionalFrame 90 AF 00 00 00                 (while 91 AF)
 *   3. The reader verifies the certificate against a trust anchor.
 *   4. ISOInternalAuthenticate
 *                         00 88 00 00 16 80 00 7C 12 81 10 RndA 00
 *                                                        -> 7C 54 81 10 RndB 82 40 R||S 90 00
 *      (Lc is 0x16, the 22 data bytes shown. The guide's prose says 0x14,
 *      but its own reference code sends len(data) = 0x16, as does
 *      Proxmark3; the prose is the error.)
 *   5. The reader verifies R||S over F0 F0 || 80 00 || RndB || RndA with
 *      the public key from the certificate.
 *
 * The credential is the certificate subject's serialNumber - the "Open
 * ID", a decimal number below 2^38 - reported to the panel as W40-2.
 *
 * Two signatures stand between a card and a credential, and both must
 * verify: the CA's over the certificate (the card was issued by someone
 * the reader trusts) and the card's over the reader's fresh challenge
 * (this is that card, live, not a recording). asymcred_leaf_result()
 * withholds the Open ID unless both did - there is no identification-only
 * mode, because a LEAF certificate is public and anyone can copy one.
 *
 * Like the PKOC module this performs no I/O: ask for the next C-APDU,
 * transceive it, feed the R-APDU back. The ReadData continuation (SW
 * 91 AF) is part of the card application's protocol, so the state
 * machine drives it; ISO-DEP reassembly still belongs to the PCD. */

/* ---- Wire constants ---------------------------------------------------- */

/* The Open Application's DESFire AID, 0xF51CD6, in wire order (DESFire
 * sends multi-byte values least significant byte first). */
#define ASYMCRED_LEAF_AID_LEN 3U
extern const uint8_t asymcred_leaf_open_aid[ASYMCRED_LEAF_AID_LEN];

/* DESFire native commands, ISO 7816-4 wrapped (CLA 0x90). */
#define ASYMCRED_LEAF_CLA_NATIVE       0x90U
#define ASYMCRED_LEAF_INS_SELECT_APP   0x5AU
#define ASYMCRED_LEAF_INS_READ_DATA    0xADU
#define ASYMCRED_LEAF_INS_ADDITIONAL   0xAFU

/* ISOInternalAuthenticate. P2 is the card's private key number. */
#define ASYMCRED_LEAF_CLA_ISO          0x00U
#define ASYMCRED_LEAF_INS_INTERNAL_AUTH 0x88U

/* TLV tags in the Internal Authenticate exchange. */
#define ASYMCRED_LEAF_TAG_OPTS_A       0x80U
#define ASYMCRED_LEAF_TAG_AUTH_DATA    0x7CU
#define ASYMCRED_LEAF_TAG_RND          0x81U
#define ASYMCRED_LEAF_TAG_SIGNATURE    0x82U

/* The card's certificate lives in file 2; key 0 signs. */
#define ASYMCRED_LEAF_CERT_FILE        0x02U
#define ASYMCRED_LEAF_KEY_NO           0x00U

/* Status words. The DESFire-wrapped commands answer 91xx; the ISO
 * command answers 9000. Either success form is accepted for any step,
 * as the reference reader does. */
#define ASYMCRED_LEAF_SW_DESFIRE_OK    0x9100U
#define ASYMCRED_LEAF_SW_MORE_FRAMES   0x91AFU

/* RndA, RndB. */
#define ASYMCRED_LEAF_CHALLENGE_LEN    16U

/* Bytes requested by the first ReadData: enough for any DER header, so
 * the certificate's length is known before the rest is fetched. */
#define ASYMCRED_LEAF_HEADER_READ      8U

/* Largest ReadData request after the header, as the reference reader. */
#define ASYMCRED_LEAF_READ_CHUNK       255U

/* Largest C-APDU this module emits: Internal Authenticate, 5 + 22 + 1. */
#define ASYMCRED_LEAF_MAX_CAPDU        28U

/* R-APDU buffer that holds any response: a full read chunk plus SW. */
#define ASYMCRED_LEAF_MAX_RAPDU        (ASYMCRED_LEAF_READ_CHUNK + 2U)

/* A comfortable certificate buffer. Production LEAF certificates are a
 * few hundred bytes; the transaction fails ASYMCRED_ERR_BUFFER_TOO_SMALL
 * cleanly on one that does not fit whatever the caller provides. */
#define ASYMCRED_LEAF_CERT_BUF_LEN     1024U

/* ---- Trust anchors ----------------------------------------------------- */

/* Public key of "NXP LEAF RootCAvE200" (O=NXP, serialNumber
 * 63709320131000), the P-256 CA that signs production LEAF Verified card
 * certificates. The guide's reference reader calls this the "LEAF Root
 * CA". It is in fact an intermediate under the P-521 "NXP LEAF
 * RootCAvE500" root (pathLen 0); anchoring on it is what lets a reader
 * verify with P-256 alone.
 *
 * Two independent public sources agree on the value - the onboarding
 * guide and the Proxmark3 trust store's NXP-issued E200 certificate,
 * whose signature chains to E500 - but confirm it with LEAF before an
 * access decision rests on it. */
extern const uint8_t asymcred_leaf_anchor_nxp_e200[ASYMCRED_P256_PUBKEY_LEN];

/* ---- Configuration ----------------------------------------------------- */

typedef struct asymcred_leaf_config {
    /* CA public keys a card certificate may be signed by, each a 65-byte
     * uncompressed point. A certificate is accepted when its signature
     * verifies under any one of them; asymcred_leaf_result_t reports
     * which. Put asymcred_leaf_anchor_nxp_e200 here for production cards
     * and your own test CA's key for cards you issued.
     *
     * Caller-owned storage that must outlive the transaction. */
    const uint8_t (*trust_anchors)[ASYMCRED_P256_PUBKEY_LEN];
    size_t          trust_anchor_count;

    /* Where the card's certificate is assembled. Caller-owned, must
     * outlive the transaction, and holds the certificate afterwards -
     * the result points into it. ASYMCRED_LEAF_CERT_BUF_LEN is ample. */
    uint8_t *cert_buf;
    size_t   cert_cap;
} asymcred_leaf_config_t;

/* ---- Transaction state ------------------------------------------------- */

typedef enum asymcred_leaf_state {
    ASYMCRED_LEAF_STATE_SELECT,    /* next APDU is SelectApplication       */
    ASYMCRED_LEAF_STATE_READ,      /* next APDU is ReadData                */
    ASYMCRED_LEAF_STATE_READ_MORE, /* next APDU is GetAdditionalFrame      */
    ASYMCRED_LEAF_STATE_AUTH,      /* next APDU is ISOInternalAuthenticate */
    ASYMCRED_LEAF_STATE_COMPLETE,  /* result is available                  */
    ASYMCRED_LEAF_STATE_FAILED     /* aborted; see asymcred_leaf_error     */
} asymcred_leaf_state_t;

/* Treat as opaque - the layout is exposed only so the caller can place
 * the instance in its own storage. No dynamic allocation anywhere. */
typedef struct asymcred_leaf {
    asymcred_leaf_config_t config;
    asymcred_crypto_t      crypto;

    asymcred_leaf_state_t  state;
    asymcred_status_t      error;     /* why we entered _FAILED          */
    uint16_t               card_sw;   /* last status word from the card  */

    uint8_t                rnd_a[ASYMCRED_LEAF_CHALLENGE_LEN];

    size_t                 cert_len;  /* DER length; 0 until known       */
    size_t                 cert_have; /* bytes received so far           */
    size_t                 req_offset;/* the outstanding ReadData...     */
    size_t                 req_len;   /* ...and how much it asked for    */

    uint8_t                public_key[ASYMCRED_P256_PUBKEY_LEN];
    uint64_t               open_id;
    size_t                 anchor_index;
} asymcred_leaf_t;

typedef struct asymcred_leaf_result {
    /* The credential: 0 .. ASYMCRED_LEAF_OPEN_ID_MAX. */
    uint64_t       open_id;

    /* The card's key, from its certificate. */
    uint8_t        public_key[ASYMCRED_P256_PUBKEY_LEN];

    /* Index into config.trust_anchors of the CA that signed the card. */
    size_t         anchor_index;

    /* The certificate, in the caller's config.cert_buf. */
    const uint8_t *certificate;
    size_t         certificate_len;
} asymcred_leaf_result_t;

/* ---- Transaction driving ----------------------------------------------- */

/* Start a transaction, drawing RndA from crypto->rand_bytes. `config` and
 * `crypto` are copied in (the anchor list and certificate buffer by
 * pointer - see the config comments). All three crypto callbacks are
 * required: there is no mode in which verification is skipped. */
asymcred_status_t asymcred_leaf_begin(asymcred_leaf_t *leaf,
                                      const asymcred_leaf_config_t *config,
                                      const asymcred_crypto_t *crypto);

/* As above with a caller-supplied RndA, for replaying test vectors. In
 * production RndA MUST be unpredictable and never reused - it is the
 * only thing that makes the card's signature fresh. `crypto->rand_bytes`
 * is not called and may be NULL. */
asymcred_status_t asymcred_leaf_begin_with_challenge(
    asymcred_leaf_t *leaf,
    const asymcred_leaf_config_t *config,
    const asymcred_crypto_t *crypto,
    const uint8_t rnd_a[ASYMCRED_LEAF_CHALLENGE_LEN]);

/* True while the transaction still has an APDU to exchange. */
bool asymcred_leaf_pending(const asymcred_leaf_t *leaf);

asymcred_leaf_state_t asymcred_leaf_state(const asymcred_leaf_t *leaf);

/* Reason the transaction entered _FAILED, or ASYMCRED_OK if it has not.
 *
 *   ASYMCRED_ERR_NO_APPLET      not a LEAF Verified card
 *   ASYMCRED_ERR_UNTRUSTED      certificate from no configured CA
 *   ASYMCRED_ERR_BAD_SIGNATURE  certificate fine, card failed to prove
 *                               it holds the certified key
 *   ASYMCRED_ERR_BAD_CERT       certificate outside the LEAF profile
 *   ASYMCRED_ERR_CARD_STATUS    card refused a command mid-transaction */
asymcred_status_t asymcred_leaf_error(const asymcred_leaf_t *leaf);

/* Status word from the card's most recent response. */
uint16_t asymcred_leaf_card_sw(const asymcred_leaf_t *leaf);

/* Write the next C-APDU into `buf`. Does not change state, so a caller
 * whose transceive failed can ask again and retry. */
asymcred_status_t asymcred_leaf_next_apdu(asymcred_leaf_t *leaf,
                                          uint8_t *buf, size_t cap,
                                          size_t *written);

/* Feed the card's R-APDU (body AND the two status-word bytes).
 *
 * Returns ASYMCRED_OK when the response was accepted and the machine
 * advanced. Any other return also moves the machine to _FAILED and is
 * recorded in asymcred_leaf_error(). The certificate is verified as soon
 * as its last byte arrives, so a card from an untrusted CA fails before
 * any authentication is attempted. */
asymcred_status_t asymcred_leaf_feed(asymcred_leaf_t *leaf,
                                     const uint8_t *rapdu, size_t len);

/* Copy out the completed transaction. ASYMCRED_ERR_INVALID_STATE unless
 * the state is _COMPLETE - which is reached only when both signatures
 * verified. */
asymcred_status_t asymcred_leaf_result(const asymcred_leaf_t *leaf,
                                       asymcred_leaf_result_t *out);

/* Drive the whole exchange through a blocking transceive callback. The
 * callback contract is the PKOC module's: put the full R-APDU, status
 * word included, in `rsp`. */
typedef asymcred_status_t (*asymcred_leaf_transceive_fn)(
    void          *user,
    const uint8_t *cmd, size_t cmd_len,
    uint8_t       *rsp, size_t rsp_cap, size_t *rsp_len);

asymcred_status_t asymcred_leaf_run(asymcred_leaf_t *leaf,
                                    asymcred_leaf_transceive_fn transceive,
                                    void *user,
                                    asymcred_leaf_result_t *out);

/* ---- Credential: W40-2 ------------------------------------------------- */

/* The Open ID is 38 bits wide. */
#define ASYMCRED_LEAF_OPEN_ID_BITS 38U
#define ASYMCRED_LEAF_OPEN_ID_MAX  ((UINT64_C(1) << ASYMCRED_LEAF_OPEN_ID_BITS) - 1U)

#define ASYMCRED_LEAF_W40_BITS     40U
#define ASYMCRED_LEAF_W40_LEN      5U

/* Encode an Open ID in W40-2, the format the guide specifies for reader
 * output, ready for an OSDP osdp_RAW payload (40 bits, 5 bytes).
 *
 * Bit 0 is the most significant bit of out[0]:
 *
 *   bit 0       even parity over bits 1..19
 *   bits 1..38  the Open ID, big-endian
 *   bit 39      odd parity over bits 0..38
 *
 * ASYMCRED_ERR_BAD_LENGTH if `open_id` exceeds ASYMCRED_LEAF_OPEN_ID_MAX.
 * `bit_len` may be NULL. */
asymcred_status_t asymcred_leaf_w40(uint64_t open_id,
                                    uint8_t *out, size_t cap,
                                    size_t *written, size_t *bit_len);

#ifdef __cplusplus
}
#endif

#endif /* ASYMCRED_LEAF_H */
