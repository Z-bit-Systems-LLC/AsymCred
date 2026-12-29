/*
 * The provisioning tool and Java reader end to end on jCardSim: create a
 * test root, provision a card under it, read it back as a LEAF reader
 * would - and refuse it when the root, the certificate or the signature
 * is wrong.
 *
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) Z-bit Systems, LLC
 */
package com.zbitsystems.leaf;

import com.zbitsystems.leaf.tool.Ec;
import com.zbitsystems.leaf.tool.Hex;
import com.zbitsystems.leaf.tool.LeafCertificate;
import com.zbitsystems.leaf.tool.LeafException;
import com.zbitsystems.leaf.tool.LeafProvisioner;
import com.zbitsystems.leaf.tool.LeafReader;
import com.zbitsystems.leaf.tool.TestCa;
import com.zbitsystems.leaf.tool.Transport;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import org.junit.Before;
import org.junit.Test;

import static org.junit.Assert.*;

public class LeafToolTest {

    private static final long OPEN_ID = 160000000000L;

    private final SecureRandom rng = new SecureRandom();
    private SimulatorTransport card;
    private TestCa ca;
    private byte[] cert;

    @Before
    public void setUp() throws Exception {
        card = new SimulatorTransport();
        ca = TestCa.create(TestCa.DEFAULT_NAME, rng);
        cert = new LeafProvisioner(card).provision(ca, OPEN_ID, rng);
        card.reset(); // a reader meets the card fresh
    }

    private List<LeafReader.Anchor> trustTestRoot() {
        return Collections.singletonList(new LeafReader.Anchor("test root", ca.certificate().getPublicKey()));
    }

    private LeafReader.Result read(Transport t, List<LeafReader.Anchor> anchors) throws Exception {
        return new LeafReader(t, anchors, rng).read();
    }

    private static LeafException.Reason refusal(LeafReader reader) throws Exception {
        try {
            reader.read();
        } catch (LeafException e) {
            return e.reason();
        }
        fail("the reader accepted the card");
        return null;
    }

    // ---- The happy path --------------------------------------------------

    @Test
    public void provisionedCardReadsBackVerified() throws Exception {
        LeafReader.Result r = read(card, trustTestRoot());

        assertEquals(OPEN_ID, r.openId());
        assertEquals("test root", r.anchor.name);
        assertArrayEquals(cert, r.certificate.encoded());
        assertArrayEquals(Hex.decode("4A817C8000"), LeafReader.w40(r.openId()));
    }

    @Test
    public void issuedCertificateIsValidX509() throws Exception {
        X509Certificate x = (X509Certificate) CertificateFactory.getInstance("X.509")
            .generateCertificate(new ByteArrayInputStream(cert));

        x.verify(ca.certificate().getPublicKey()); // the JDK's own parser and verifier
        assertEquals("SHA256withECDSA", x.getSigAlgName());
        assertEquals(ca.certificate().getSubjectX500Principal(), x.getIssuerX500Principal());
        assertTrue(x.getSubjectX500Principal().getName(javax.security.auth.x500.X500Principal.RFC1779,
            Collections.singletonMap("2.5.4.5", "SERIALNUMBER")).contains("SERIALNUMBER=160000000000"));
        assertEquals(-1, x.getBasicConstraints()); // not a CA
        assertTrue(x.getKeyUsage()[0]);            // digitalSignature
    }

    @Test
    public void testRootIsSelfSignedCaWithPathLengthZero() throws Exception {
        X509Certificate root = ca.certificate();
        root.verify(root.getPublicKey());
        assertEquals(0, root.getBasicConstraints());
        assertTrue(root.getKeyUsage()[5]); // keyCertSign
    }

    @Test
    public void openIdKeepsTwelveDigitsWithLeadingZeros() throws Exception {
        SimulatorTransport other = new SimulatorTransport();
        byte[] c = new LeafProvisioner(other).provision(ca, 42L, rng);
        assertEquals(42L, LeafCertificate.parse(c).openId());
        assertTrue(new String(c, "US-ASCII").contains("000000000042"));
    }

    @Test
    public void laterAnchorIsTried() throws Exception {
        TestCa stranger = TestCa.create("Stranger", rng);
        List<LeafReader.Anchor> anchors = Arrays.asList(
            new LeafReader.Anchor("stranger", stranger.certificate().getPublicKey()),
            new LeafReader.Anchor("test root", ca.certificate().getPublicKey()));

        assertEquals("test root", read(card, anchors).anchor.name);
    }

    // ---- Refusals ---------------------------------------------------------

    @Test
    public void foreignRootIsUntrusted() throws Exception {
        TestCa stranger = TestCa.create("Stranger", rng);
        LeafReader reader = new LeafReader(card,
            Collections.singletonList(new LeafReader.Anchor("stranger", stranger.certificate().getPublicKey())), rng);

        assertEquals(LeafException.Reason.UNTRUSTED, refusal(reader));
        assertArrayEquals(cert, reader.lastCertificate()); // kept for inspection
    }

    @Test
    public void testCardIsNotTrustedUnderTheNxpRoot() throws Exception {
        LeafReader reader = new LeafReader(card, Collections.singletonList(LeafReader.Anchor.nxpE200()), rng);
        assertEquals(LeafException.Reason.UNTRUSTED, refusal(reader));
    }

    @Test
    public void certificateAlteredInTransitIsRefused() throws Exception {
        // Flip a bit inside the Open ID digits as they cross the air.
        // ReadData sets the file position; each frame, first or 91 AF
        // continuation, advances it.
        final int digit = indexOf(cert, "160000000000".getBytes("US-ASCII"));
        final int[] pos = { 0 };
        Transport tamper = command -> {
            byte[] rsp = card.transmit(command);
            if (command[1] == (byte) 0xAD) {
                pos[0] = (command[6] & 0xFF) | ((command[7] & 0xFF) << 8);
            }
            if (command[1] == (byte) 0xAD || command[1] == (byte) 0xAF) {
                int n = rsp.length - 2;
                if (digit >= pos[0] && digit < pos[0] + n) {
                    rsp[digit - pos[0]] ^= 0x01; // '1' -> '0'
                }
                pos[0] += n;
            }
            return rsp;
        };
        assertTrue(digit > 0);

        assertEquals(LeafException.Reason.UNTRUSTED,
            refusal(new LeafReader(tamper, trustTestRoot(), rng)));
    }

    @Test
    public void forgedCardSignatureIsRefused() throws Exception {
        Transport tamper = command -> {
            byte[] rsp = card.transmit(command);
            if (command[1] == (byte) 0x88) {
                rsp[40] ^= 0x01; // inside R
            }
            return rsp;
        };
        assertEquals(LeafException.Reason.BAD_SIGNATURE,
            refusal(new LeafReader(tamper, trustTestRoot(), rng)));
    }

    @Test
    public void replayedAuthenticationIsRefused() throws Exception {
        // Record one genuine response, then answer every later challenge with it.
        final byte[][] recorded = new byte[1][];
        Transport recorder = command -> {
            byte[] rsp = card.transmit(command);
            if (command[1] == (byte) 0x88) {
                recorded[0] = rsp;
            }
            return rsp;
        };
        read(recorder, trustTestRoot());
        card.reset();

        Transport replay = command -> command[1] == (byte) 0x88 ? recorded[0].clone() : card.transmit(command);
        assertEquals(LeafException.Reason.BAD_SIGNATURE,
            refusal(new LeafReader(replay, trustTestRoot(), rng)));
    }

    @Test
    public void unprovisionedCardHasNoLeafApplication() throws Exception {
        LeafReader reader = new LeafReader(new SimulatorTransport(), trustTestRoot(), rng);
        assertEquals(LeafException.Reason.NO_APPLET, refusal(reader));
    }

    @Test
    public void openIdAbove38BitsCannotBeIssued() throws Exception {
        byte[] point = Ec.point(Ec.generate(rng).getPublic());
        try {
            ca.issueCardCertificate(point, TestCa.OPEN_ID_MAX + 1, rng);
            fail("issued an Open ID that does not fit W40");
        } catch (IllegalArgumentException expected) {
            // refused
        }
    }

    // ---- Files and wire formats ---------------------------------------------

    @Test
    public void caSurvivesSaveAndLoadAndIsNotOverwritten() throws Exception {
        Path dir = Files.createTempDirectory("leaf-ca");
        try {
            ca.save(dir);
            TestCa loaded = TestCa.load(dir);
            assertArrayEquals(ca.publicKeyPoint(), loaded.publicKeyPoint());

            // The loaded key still issues certificates the original root vouches for.
            byte[] c = loaded.issueCardCertificate(Ec.point(Ec.generate(rng).getPublic()), 1L, rng);
            assertTrue(LeafCertificate.parse(c).signedBy(ca.certificate().getPublicKey()));

            try {
                ca.save(dir);
                fail("overwrote an existing CA");
            } catch (IOException expected) {
                // refused
            }
        } finally {
            Files.deleteIfExists(dir.resolve(TestCa.KEY_FILE));
            Files.deleteIfExists(dir.resolve(TestCa.CERT_FILE));
            Files.deleteIfExists(dir);
        }
    }

    @Test
    public void w40MatchesTheGuideVectors() {
        assertArrayEquals(Hex.decode("4A817C8000"), LeafReader.w40(160000000000L));
        assertArrayEquals(Hex.decode("0000000002"), LeafReader.w40(1L));
        assertArrayEquals(Hex.decode("FFFFFFFFFE"), LeafReader.w40(TestCa.OPEN_ID_MAX));
    }

    @Test
    public void nxpAnchorIsOnTheCurve() {
        assertNotNull(LeafReader.Anchor.nxpE200().key); // Ec.publicKey checks the curve equation
    }

    private static int indexOf(byte[] hay, byte[] needle) {
        outer:
        for (int i = 0; i + needle.length <= hay.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (hay[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }
}
