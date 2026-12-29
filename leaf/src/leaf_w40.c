// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Z-bit Systems, LLC

#include "asymcred/asymcred_leaf.h"

/* Bits 1..19 of the frame are the Open ID's top 19 bits. */
#define W40_EVEN_SPAN 19U

static unsigned popcount64(uint64_t v)
{
    unsigned n = 0U;

    while (v != 0U) {
        v &= v - 1U;
        n++;
    }

    return n;
}

asymcred_status_t asymcred_leaf_w40(uint64_t open_id,
                                    uint8_t *out, size_t cap,
                                    size_t *written, size_t *bit_len)
{
    uint64_t frame;
    unsigned even;
    unsigned odd;

    if (out == NULL || written == NULL) {
        return ASYMCRED_ERR_INVALID_ARG;
    }
    if (open_id > ASYMCRED_LEAF_OPEN_ID_MAX) {
        return ASYMCRED_ERR_BAD_LENGTH;
    }
    if (cap < ASYMCRED_LEAF_W40_LEN) {
        return ASYMCRED_ERR_BUFFER_TOO_SMALL;
    }

    /* Bit 0 makes bits 0..19 even. */
    even = popcount64(open_id >> (ASYMCRED_LEAF_OPEN_ID_BITS - W40_EVEN_SPAN))
           & 1U;

    /* Bit 39 makes bits 0..39 odd - so it is set when bits 0..38 are
     * even. Note it covers the even-parity bit and the whole Open ID,
     * not just the trailing half as 26-bit formats do; that is what the
     * guide specifies and what its test vectors confirm. */
    odd = ((even + popcount64(open_id)) & 1U) ^ 1U;

    frame = ((uint64_t)even << (ASYMCRED_LEAF_W40_BITS - 1U)) |
            (open_id << 1) |
            (uint64_t)odd;

    for (size_t i = 0U; i < ASYMCRED_LEAF_W40_LEN; i++) {
        out[i] = (uint8_t)(frame >> (8U * (ASYMCRED_LEAF_W40_LEN - 1U - i)));
    }

    *written = ASYMCRED_LEAF_W40_LEN;
    if (bit_len != NULL) {
        *bit_len = ASYMCRED_LEAF_W40_BITS;
    }

    return ASYMCRED_OK;
}
