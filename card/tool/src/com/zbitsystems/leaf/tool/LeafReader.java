/*
 * The reader half of LEAF Verified, as the onboarding guide describes it
 * and as the C library implements it (leaf/src/leaf.c):
 *
 *   1. SelectApplication  90 5A 00 00 03 D6 1C F5 00
 *   2. ReadData file 2    8-byte header, then the rest in chunks of 255,
 *                         following 91 AF with 90 AF 00 00 00
 *   3. verify the certificate against the trust anchors
 *   4. ISOInternalAuthenticate with a fresh 16-byte RndA, and verify the
 *      card's signature over F0 F0 80 00 || RndB || RndA with the
 *      certificate's key
 *
 * Works against the emulation applet and, with the NXP anchor, against
 * production MIFARE DUOX cards.
 *
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) Z-bit Systems, LLC
 */
package com.zbitsystems.leaf.tool;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

public final class LeafReader {

    /** NXP LEAF RootCAvE200, as published in the onboarding guide. */
    public static final byte[] NXP_E200 = Hex.decode(
        "042D2781BE41C22758A613810F67EC78DF1176C4765B212B49218C6C58408A5ADA"
        + "3D9973209D8228913A8816973CFE5C9EBFD8C6697532CDD5B53EE134D2F11B3C");

    private static final byte[] SELECT_APPLICATION = Hex.decode("905A000003D61CF500");
    private static final byte[] ADDITIONAL_FRAME = Hex.decode("90AF000000");
    private static final byte CERT_FILE = 0x02;
    private static final int HEADER_READ = 8;
    private static final int READ_CHUNK = 255;
    private static final int MAX_CERT = 1024;
    private static final int RND_LEN = 16;

    private static final int SW_OK = 0x9000;
    private static final int SW_DF_OK = 0x9100;
    private static final int SW_MORE = 0x91AF;

    /** A named trust anchor. */
    public static final class Anchor {
        public final String name;
        public final PublicKey key;

        public Anchor(String name, PublicKey key) {
            this.name = name;
            this.key = key;
        }

        public static Anchor nxpE200() {
            try {
                return new Anchor("NXP LEAF RootCAvE200", Ec.publicKey(NXP_E200));
            } catch (GeneralSecurityException e) {
                throw new IllegalStateException(e);
            }
        }
    }

    /** A credential: only ever produced after both signatures verified. */
    public static final class Result {
        public final LeafCertificate certificate;
        public final Anchor anchor;

        Result(LeafCertificate certificate, Anchor anchor) {
            this.certificate = certificate;
            this.anchor = anchor;
        }

        public long openId() {
            return certificate.openId();
        }
    }

    private final Transport card;
    private final List<Anchor> anchors;
    private final SecureRandom rng;
    private byte[] lastCertificate;

    public LeafReader(Transport card, List<Anchor> anchors, SecureRandom rng) {
        if (anchors.isEmpty()) {
            throw new IllegalArgumentException("at least one trust anchor is required");
        }
        this.card = card;
        this.anchors = Collections.unmodifiableList(new ArrayList<Anchor>(anchors));
        this.rng = rng;
    }

    /**
     * The certificate bytes read during the last attempt, verified or not -
     * for inspecting a card the reader refused. Never a credential.
     */
    public byte[] lastCertificate() {
        return lastCertificate == null ? null : lastCertificate.clone();
    }

    public Result read() throws IOException, LeafException, GeneralSecurityException {
        lastCertificate = null;

        byte[] rsp = card.transmit(SELECT_APPLICATION);
        int sw = Transport.sw(rsp);
        if (rsp.length != 2 || (sw != SW_DF_OK && sw != SW_OK)) {
            throw new LeafException(LeafException.Reason.NO_APPLET, "SelectApplication refused", sw);
        }

        byte[] header = readData(0, HEADER_READ);
        int total;
        try {
            total = Der.totalLength(header);
        } catch (IllegalArgumentException e) {
            throw new LeafException(LeafException.Reason.BAD_CERT, "file 2 does not start with DER: " + Hex.encode(header));
        }
        if (total < HEADER_READ || total > MAX_CERT) {
            throw new LeafException(LeafException.Reason.BAD_CERT, "implausible certificate length " + total);
        }

        ByteArrayOutputStream cert = new ByteArrayOutputStream();
        cert.write(header, 0, header.length);
        while (cert.size() < total) {
            byte[] chunk = readData(cert.size(), Math.min(total - cert.size(), READ_CHUNK));
            cert.write(chunk, 0, chunk.length);
        }
        lastCertificate = cert.toByteArray();

        LeafCertificate leaf = LeafCertificate.parse(lastCertificate);
        Anchor trusted = null;
        for (Anchor a : anchors) {
            if (leaf.signedBy(a.key)) {
                trusted = a;
                break;
            }
        }
        if (trusted == null) {
            throw new LeafException(LeafException.Reason.UNTRUSTED,
                "certificate issued by " + leaf.issuer() + " verifies under no trust anchor");
        }

        authenticate(leaf);
        return new Result(leaf, trusted);
    }

    private void authenticate(LeafCertificate leaf) throws IOException, LeafException, GeneralSecurityException {
        byte[] rndA = new byte[RND_LEN];
        rng.nextBytes(rndA);

        // 00 88 00 00 16  80 00  7C 12 81 10 RndA  00
        byte[] cmd = new byte[5 + 22 + 1];
        System.arraycopy(Hex.decode("0088000016" + "8000" + "7C128110"), 0, cmd, 0, 11);
        System.arraycopy(rndA, 0, cmd, 11, RND_LEN);

        byte[] rsp = card.transmit(cmd);
        int sw = Transport.sw(rsp);
        if (sw != SW_OK && sw != SW_DF_OK) {
            throw new LeafException(LeafException.Reason.CARD_STATUS, "ISOInternalAuthenticate refused", sw);
        }

        // 7C 54  81 10 RndB  82 40 R||S
        if (rsp.length != 2 + 0x54 + 2
                || rsp[0] != 0x7C || rsp[1] != 0x54
                || rsp[2] != (byte) 0x81 || rsp[3] != 0x10
                || rsp[20] != (byte) 0x82 || rsp[21] != 0x40) {
            throw new LeafException(LeafException.Reason.BAD_RESPONSE,
                "unexpected authenticate response " + Hex.encode(rsp));
        }
        byte[] rndB = Arrays.copyOfRange(rsp, 4, 4 + RND_LEN);
        byte[] sig = Arrays.copyOfRange(rsp, 22, 22 + Ec.RAW_SIG_LEN);

        ByteArrayOutputStream msg = new ByteArrayOutputStream();
        msg.write(Hex.decode("F0F08000"));
        msg.write(rndB);
        msg.write(rndA);

        if (!Ec.verifyRaw(Ec.publicKey(leaf.publicKey()), msg.toByteArray(), sig)) {
            throw new LeafException(LeafException.Reason.BAD_SIGNATURE,
                "card signature does not verify with the certified key");
        }
    }

    /** ReadData of exactly `len` bytes, following 91 AF continuation frames. */
    private byte[] readData(int offset, int len) throws IOException, LeafException {
        byte[] cmd = {
            (byte) 0x90, (byte) 0xAD, 0x00, 0x00, 0x07, CERT_FILE,
            (byte) offset, (byte) (offset >> 8), (byte) (offset >> 16),
            (byte) len, (byte) (len >> 8), (byte) (len >> 16),
            0x00
        };
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        while (true) {
            byte[] rsp = card.transmit(cmd);
            int sw = Transport.sw(rsp);
            if (sw != SW_MORE && sw != SW_DF_OK && sw != SW_OK) {
                throw new LeafException(LeafException.Reason.CARD_STATUS,
                    "ReadData at offset " + offset + " refused", sw);
            }
            out.write(rsp, 0, rsp.length - 2);
            if (out.size() > len) {
                throw new LeafException(LeafException.Reason.BAD_RESPONSE,
                    "card returned more than the " + len + " bytes asked for");
            }
            if (sw != SW_MORE) {
                break;
            }
            cmd = ADDITIONAL_FRAME;
        }
        if (out.size() != len) {
            throw new LeafException(LeafException.Reason.BAD_RESPONSE,
                "card returned " + out.size() + " of " + len + " bytes");
        }
        return out.toByteArray();
    }

    /**
     * Wiegand W40-2: even parity over bits 1-19, the 38-bit Open ID, odd
     * parity over bits 0-38. Five bytes, most significant first.
     */
    public static byte[] w40(long openId) {
        if (openId < 0 || openId > TestCa.OPEN_ID_MAX) {
            throw new IllegalArgumentException("Open ID does not fit 38 bits");
        }
        long even = Long.bitCount(openId >>> 19) & 1;
        long odd = ((even + Long.bitCount(openId)) & 1) ^ 1;
        long frame = (even << 39) | (openId << 1) | odd;
        byte[] out = new byte[5];
        for (int i = 0; i < 5; i++) {
            out[i] = (byte) (frame >>> (8 * (4 - i)));
        }
        return out;
    }
}
