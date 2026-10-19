/*
 * LeafOpenApplet at the APDU level: personalisation and its lock, the
 * DESFire-style SelectApplication / ReadData / GetAdditionalFrame framing,
 * and ISOInternalAuthenticate, whose signature is checked with the JDK.
 *
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) Z-bit Systems, LLC
 */
package com.zbitsystems.leaf;

import com.zbitsystems.leaf.tool.Ec;
import com.zbitsystems.leaf.tool.Hex;
import com.zbitsystems.leaf.tool.LeafCertificate;
import com.zbitsystems.leaf.tool.LeafProvisioner;
import com.zbitsystems.leaf.tool.TestCa;
import com.zbitsystems.leaf.tool.Transport;

import java.io.ByteArrayOutputStream;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.util.Arrays;

import org.junit.Before;
import org.junit.Test;

import static org.junit.Assert.*;

public class LeafOpenAppletTest {

    private static final byte[] SELECT_LEAF = Hex.decode("905A000003D61CF500");
    private static final byte[] ADDITIONAL_FRAME = Hex.decode("90AF000000");
    private static final long OPEN_ID = 160000000000L;

    private SimulatorTransport card;
    private LeafProvisioner perso;
    private TestCa ca;
    private final SecureRandom rng = new SecureRandom();

    @Before
    public void setUp() throws Exception {
        card = new SimulatorTransport();
        perso = new LeafProvisioner(card);
        ca = TestCa.create("Applet Test CA", rng);
    }

    private PublicKey cardKey;

    private byte[] provision() throws Exception {
        byte[] cert = perso.provision(ca, OPEN_ID, rng);
        cardKey = Ec.publicKey(LeafCertificate.parse(cert).publicKey());
        return cert;
    }

    private static byte[] readCommand(int file, int offset, int length) {
        return new byte[] {
            (byte) 0x90, (byte) 0xAD, 0, 0, 7, (byte) file,
            (byte) offset, (byte) (offset >> 8), (byte) (offset >> 16),
            (byte) length, (byte) (length >> 8), (byte) (length >> 16), 0
        };
    }

    private static byte[] authCommand(byte[] rndA) {
        byte[] cmd = new byte[28];
        System.arraycopy(Hex.decode("00880000168000" + "7C128110"), 0, cmd, 0, 11);
        System.arraycopy(rndA, 0, cmd, 11, 16);
        return cmd;
    }

    private static byte[] data(byte[] rsp) {
        return Arrays.copyOf(rsp, rsp.length - 2);
    }

    // ---- Before LOCK -----------------------------------------------------

    @Test
    public void openApplicationIsAbsentUntilLocked() {
        assertEquals(0x91A0, Transport.sw(card.transmit(SELECT_LEAF)));
    }

    @Test
    public void publicKeyIsAValidPoint() throws Exception {
        perso.selectApplet();
        byte[] point = perso.readPublicKey();
        assertEquals(65, point.length);
        Ec.publicKey(point); // throws if not on P-256
    }

    @Test
    public void lockRefusesCertificateForAnotherKey() throws Exception {
        perso.selectApplet();
        byte[] otherKey = Ec.point(Ec.generate(rng).getPublic());
        byte[] cert = ca.issueCardCertificate(otherKey, OPEN_ID, rng);
        perso.writeCertificate(cert);

        byte[] lock = { (byte) 0x80, 0x14, 0, 0, 2, (byte) (cert.length >> 8), (byte) cert.length };
        assertEquals(0x6984, Transport.sw(card.transmit(lock)));
        assertEquals(0x91A0, Transport.sw(card.transmit(SELECT_LEAF)));
    }

    @Test
    public void lockRefusesWrongLength() throws Exception {
        perso.selectApplet();
        byte[] cert = ca.issueCardCertificate(perso.readPublicKey(), OPEN_ID, rng);
        perso.writeCertificate(cert);

        int wrong = cert.length - 1;
        byte[] lock = { (byte) 0x80, 0x14, 0, 0, 2, (byte) (wrong >> 8), (byte) wrong };
        assertEquals(0x6984, Transport.sw(card.transmit(lock)));
    }

    // ---- After LOCK ------------------------------------------------------

    @Test
    public void personalisationIsClosedAfterLock() throws Exception {
        provision();
        assertEquals(0x6985, Transport.sw(card.transmit(Hex.decode("8010000000"))));
        assertEquals(0x6985, Transport.sw(card.transmit(Hex.decode("80120000020000"))));
    }

    @Test
    public void selectApplicationAnswersDesfireOk() throws Exception {
        provision();
        assertArrayEquals(Hex.decode("9100"), card.transmit(SELECT_LEAF));
    }

    @Test
    public void otherApplicationIsNotFound() throws Exception {
        provision();
        assertEquals(0x91A0, Transport.sw(card.transmit(Hex.decode("905A000003010203" + "00"))));
    }

    @Test
    public void readDataFramesAt59BytesWithAdditionalFrame() throws Exception {
        byte[] cert = provision();
        card.transmit(SELECT_LEAF);

        ByteArrayOutputStream got = new ByteArrayOutputStream();
        byte[] rsp = card.transmit(readCommand(2, 0, 200));
        int frames = 1;
        while (Transport.sw(rsp) == 0x91AF) {
            assertEquals(59, rsp.length - 2);
            got.write(data(rsp));
            rsp = card.transmit(ADDITIONAL_FRAME);
            frames++;
        }
        assertEquals(0x9100, Transport.sw(rsp));
        got.write(data(rsp));

        assertEquals(4, frames); // 59 + 59 + 59 + 23
        assertArrayEquals(Arrays.copyOf(cert, 200), got.toByteArray());
    }

    @Test
    public void readDataWithinOneFrameNeedsNoContinuation() throws Exception {
        byte[] cert = provision();
        card.transmit(SELECT_LEAF);

        byte[] rsp = card.transmit(readCommand(2, 0, 8));
        assertEquals(0x9100, Transport.sw(rsp));
        assertArrayEquals(Arrays.copyOf(cert, 8), data(rsp));
    }

    @Test
    public void readPastEndIsBoundaryError() throws Exception {
        byte[] cert = provision();
        card.transmit(SELECT_LEAF);
        assertEquals(0x91BE, Transport.sw(card.transmit(readCommand(2, cert.length - 4, 5))));
    }

    @Test
    public void readOfOtherFileIsNotFound() throws Exception {
        provision();
        card.transmit(SELECT_LEAF);
        assertEquals(0x91F0, Transport.sw(card.transmit(readCommand(1, 0, 8))));
    }

    @Test
    public void readBeforeSelectApplicationIsNotFound() throws Exception {
        provision();
        assertEquals(0x91F0, Transport.sw(card.transmit(readCommand(2, 0, 8))));
    }

    @Test
    public void additionalFrameWithoutAReadIsAborted() throws Exception {
        provision();
        card.transmit(SELECT_LEAF);
        assertEquals(0x91CA, Transport.sw(card.transmit(ADDITIONAL_FRAME)));
    }

    @Test
    public void internalAuthenticateSignsBothRandoms() throws Exception {
        provision();
        card.transmit(SELECT_LEAF);

        byte[] rndA = new byte[16];
        rng.nextBytes(rndA);
        byte[] rsp = card.transmit(authCommand(rndA));

        assertEquals(0x9000, Transport.sw(rsp));
        assertEquals(2 + 0x54 + 2, rsp.length);
        assertArrayEquals(Hex.decode("7C548110"), Arrays.copyOf(rsp, 4));
        assertArrayEquals(Hex.decode("8240"), Arrays.copyOfRange(rsp, 20, 22));

        byte[] rndB = Arrays.copyOfRange(rsp, 4, 20);
        byte[] sig = Arrays.copyOfRange(rsp, 22, 86);

        ByteArrayOutputStream msg = new ByteArrayOutputStream();
        msg.write(Hex.decode("F0F08000"));
        msg.write(rndB);
        msg.write(rndA);

        assertTrue(Ec.verifyRaw(cardKey, msg.toByteArray(), sig));

        // ...and the signature binds RndA: flip one bit and it fails.
        byte[] wrong = msg.toByteArray();
        wrong[wrong.length - 1] ^= 1;
        assertFalse(Ec.verifyRaw(cardKey, wrong, sig));
    }

    @Test
    public void freshCardRandomEveryTime() throws Exception {
        provision();
        card.transmit(SELECT_LEAF);
        byte[] rndA = new byte[16];
        byte[] a = card.transmit(authCommand(rndA));
        byte[] b = card.transmit(authCommand(rndA));
        assertFalse(Arrays.equals(Arrays.copyOfRange(a, 4, 20), Arrays.copyOfRange(b, 4, 20)));
    }

    @Test
    public void authenticateBeforeSelectApplicationIsRefused() throws Exception {
        provision();
        assertEquals(0x6985, Transport.sw(card.transmit(authCommand(new byte[16]))));
    }

    @Test
    public void authenticateWithOtherKeyNumberIsRefused() throws Exception {
        provision();
        card.transmit(SELECT_LEAF);
        byte[] cmd = authCommand(new byte[16]);
        cmd[3] = 0x01;
        assertEquals(0x6A83, Transport.sw(card.transmit(cmd)));
    }

    @Test
    public void authenticateWithMalformedChallengeIsRefused() throws Exception {
        provision();
        card.transmit(SELECT_LEAF);
        byte[] cmd = authCommand(new byte[16]);
        cmd[10] = 0x08; // 81 08: an 8-byte RndA
        assertEquals(0x6984, Transport.sw(card.transmit(cmd)));
    }
}
