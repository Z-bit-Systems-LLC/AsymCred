/*
 * Personalises a LeafOpenApplet card: reads the key the card generated,
 * has the test root certify it, writes the certificate and locks the card.
 * Only the emulation applet speaks these commands; a MIFARE DUOX is
 * personalised by its issuer (Wavelynx) through NXP's protocol instead.
 *
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) Z-bit Systems, LLC
 */
package com.zbitsystems.leaf.tool;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;

public final class LeafProvisioner {

    /** The applet's own AID: package F05A424C454146 ("ZBLEAF"), instance 01. */
    public static final byte[] APPLET_AID = Hex.decode("F05A424C45414601");

    private static final byte CLA_PERSO = (byte) 0x80;
    private static final byte INS_GET_PUBLIC_KEY = 0x10;
    private static final byte INS_PUT_CERTIFICATE = 0x12;
    private static final byte INS_LOCK = 0x14;
    private static final int CHUNK = 128;
    private static final int SW_OK = 0x9000;

    private final Transport card;

    public LeafProvisioner(Transport card) {
        this.card = card;
    }

    /** Issue and install a certificate for `openId`; returns the certificate. */
    public byte[] provision(TestCa ca, long openId, SecureRandom rng)
            throws IOException, GeneralSecurityException {
        selectApplet();
        byte[] cert = ca.issueCardCertificate(readPublicKey(), openId, rng);
        writeCertificate(cert);
        lock(cert.length);
        return cert;
    }

    /** ISO SELECT by AID, so personalisation works whether or not the applet is the default. */
    public void selectApplet() throws IOException {
        byte[] cmd = new byte[5 + APPLET_AID.length + 1];
        cmd[1] = (byte) 0xA4;
        cmd[2] = 0x04;
        cmd[4] = (byte) APPLET_AID.length;
        System.arraycopy(APPLET_AID, 0, cmd, 5, APPLET_AID.length);
        expectOk(card.transmit(cmd), "SELECT LeafOpenApplet");
    }

    public byte[] readPublicKey() throws IOException {
        byte[] rsp = card.transmit(new byte[] { CLA_PERSO, INS_GET_PUBLIC_KEY, 0, 0, 0 });
        expectOk(rsp, "GET PUBLIC KEY (already locked?)");
        if (rsp.length != Ec.POINT_LEN + 2) {
            throw new IOException("GET PUBLIC KEY returned " + (rsp.length - 2) + " bytes");
        }
        return Arrays.copyOf(rsp, Ec.POINT_LEN);
    }

    public void writeCertificate(byte[] cert) throws IOException {
        for (int off = 0; off < cert.length; off += CHUNK) {
            int n = Math.min(CHUNK, cert.length - off);
            byte[] cmd = new byte[5 + n];
            cmd[0] = CLA_PERSO;
            cmd[1] = INS_PUT_CERTIFICATE;
            cmd[2] = (byte) (off >> 8);
            cmd[3] = (byte) off;
            cmd[4] = (byte) n;
            System.arraycopy(cert, off, cmd, 5, n);
            expectOk(card.transmit(cmd), "PUT CERTIFICATE at " + off);
        }
    }

    public void lock(int certLength) throws IOException {
        byte[] cmd = { CLA_PERSO, INS_LOCK, 0, 0, 2, (byte) (certLength >> 8), (byte) certLength };
        expectOk(card.transmit(cmd), "LOCK");
    }

    private static void expectOk(byte[] rsp, String what) throws IOException {
        int sw = Transport.sw(rsp);
        if (sw != SW_OK) {
            throw new IOException(String.format("%s failed: SW %04X", what, sw));
        }
    }
}
