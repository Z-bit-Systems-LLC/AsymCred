/*
 * A LEAF transaction that did not produce a credential, and why. The
 * reasons mirror the C library's status codes.
 *
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) Z-bit Systems, LLC
 */
package com.zbitsystems.leaf.tool;

public final class LeafException extends Exception {

    private static final long serialVersionUID = 1L;

    public enum Reason {
        /** SelectApplication refused: no LEAF Open Application. */
        NO_APPLET,
        /** The card answered a command with an error status word. */
        CARD_STATUS,
        /** A response had the wrong shape or length. */
        BAD_RESPONSE,
        /** Well-formed certificate that breaks the LEAF profile, or not DER at all. */
        BAD_CERT,
        /** The certificate verifies under none of the trust anchors. */
        UNTRUSTED,
        /** The card's challenge signature does not verify. */
        BAD_SIGNATURE
    }

    private final Reason reason;
    private final int sw;

    public LeafException(Reason reason, String message) {
        this(reason, message, -1);
    }

    public LeafException(Reason reason, String message, int sw) {
        super(reason + ": " + message + (sw >= 0 ? String.format(" (SW %04X)", sw) : ""));
        this.reason = reason;
        this.sw = sw;
    }

    public Reason reason() {
        return reason;
    }

    /** The offending status word, or -1. */
    public int sw() {
        return sw;
    }
}
