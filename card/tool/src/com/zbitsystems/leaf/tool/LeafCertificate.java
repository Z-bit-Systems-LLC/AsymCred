/*
 * A LEAF Verified card certificate, checked against the same profile the
 * C library enforces (leaf/src/leaf_cert.c):
 *   - ecdsa-with-SHA256, identical inside and outside tbsCertificate
 *   - SubjectPublicKeyInfo: id-ecPublicKey, prime256v1, uncompressed point
 *   - exactly one subject serialNumber: 1-12 decimal digits, below 2^38
 *
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) Z-bit Systems, LLC
 */
package com.zbitsystems.leaf.tool;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.List;
import javax.security.auth.x500.X500Principal;

public final class LeafCertificate {

    private static final byte[] ALG_ECDSA_SHA256 = Der.seq(Der.oid(Ec.OID_ECDSA_SHA256));
    private static final byte[] ALG_EC_P256 = Der.seq(Der.oid(Ec.OID_EC_PUBLIC_KEY), Der.oid(Ec.OID_P256));
    private static final byte[] OID_SERIAL_NUMBER = Der.oid("2.5.4.5");

    private final byte[] encoded;
    private final byte[] tbs;
    private final byte[] signature;
    private final byte[] publicKey;
    private final long openId;
    private final String issuer;

    private LeafCertificate(byte[] encoded, byte[] tbs, byte[] signature, byte[] publicKey,
                            long openId, String issuer) {
        this.encoded = encoded;
        this.tbs = tbs;
        this.signature = signature;
        this.publicKey = publicKey;
        this.openId = openId;
        this.issuer = issuer;
    }

    public byte[] encoded() {
        return encoded.clone();
    }

    /** The card's key: 04 || X || Y. */
    public byte[] publicKey() {
        return publicKey.clone();
    }

    public long openId() {
        return openId;
    }

    public String issuer() {
        return issuer;
    }

    /** True if `anchor` signed this certificate. */
    public boolean signedBy(PublicKey anchor) throws GeneralSecurityException {
        return Ec.verifyDer(anchor, tbs, signature);
    }

    public static LeafCertificate parse(byte[] der) throws LeafException {
        try {
            return parseOrThrow(der);
        } catch (IllegalArgumentException | IndexOutOfBoundsException e) {
            throw new LeafException(LeafException.Reason.BAD_CERT, "not a certificate: " + e.getMessage());
        }
    }

    private static LeafCertificate parseOrThrow(byte[] der) throws LeafException {
        Der.Tlv cert = Der.parse(der);
        List<Der.Tlv> top = cert.children();
        if (cert.tag != Der.SEQUENCE || top.size() != 3) {
            throw bad("expected tbsCertificate, signatureAlgorithm, signatureValue");
        }
        Der.Tlv tbs = top.get(0);
        if (tbs.tag != Der.SEQUENCE || !Arrays.equals(top.get(1).encoded(), ALG_ECDSA_SHA256)) {
            throw bad("signature algorithm is not ecdsa-with-SHA256");
        }
        Der.Tlv sigBits = top.get(2);
        byte[] sigValue = sigBits.value();
        if (sigBits.tag != Der.BIT_STRING || sigValue.length < 1 || sigValue[0] != 0) {
            throw bad("malformed signatureValue");
        }

        List<Der.Tlv> f = tbs.children();
        int i = 0;
        if (!f.isEmpty() && f.get(0).tag == 0xA0) {
            i++; // [0] version
        }
        if (f.size() < i + 6) {
            throw bad("tbsCertificate is missing fields");
        }
        Der.Tlv serial = f.get(i);
        Der.Tlv innerAlg = f.get(i + 1);
        Der.Tlv issuer = f.get(i + 2);
        Der.Tlv subject = f.get(i + 4);
        Der.Tlv spki = f.get(i + 5);

        if (serial.tag != Der.INTEGER || !Arrays.equals(innerAlg.encoded(), ALG_ECDSA_SHA256)) {
            throw bad("inner signature algorithm does not match");
        }

        List<Der.Tlv> key = spki.children();
        if (spki.tag != Der.SEQUENCE || key.size() != 2 || !Arrays.equals(key.get(0).encoded(), ALG_EC_P256)) {
            throw bad("public key is not P-256");
        }
        byte[] keyBits = key.get(1).value();
        if (key.get(1).tag != Der.BIT_STRING || keyBits.length != 1 + Ec.POINT_LEN
                || keyBits[0] != 0 || keyBits[1] != 0x04) {
            throw bad("public key is not an uncompressed point");
        }

        return new LeafCertificate(
            der.clone(),
            tbs.encoded(),
            Arrays.copyOfRange(sigValue, 1, sigValue.length),
            Arrays.copyOfRange(keyBits, 1, keyBits.length),
            openId(subject),
            new X500Principal(issuer.encoded()).getName(X500Principal.RFC2253));
    }

    private static long openId(Der.Tlv name) throws LeafException {
        Long found = null;
        for (Der.Tlv rdn : name.children()) {
            for (Der.Tlv atv : rdn.children()) {
                List<Der.Tlv> pair = atv.children();
                if (pair.size() != 2 || !Arrays.equals(pair.get(0).encoded(), OID_SERIAL_NUMBER)) {
                    continue;
                }
                if (found != null) {
                    throw bad("more than one subject serialNumber");
                }
                Der.Tlv v = pair.get(1);
                String digits = new String(v.value(), StandardCharsets.US_ASCII);
                if ((v.tag != Der.PRINTABLE_STRING && v.tag != Der.UTF8_STRING)
                        || !digits.matches("[0-9]{1,12}")) {
                    throw bad("Open ID is not 1-12 decimal digits: " + digits);
                }
                long id = Long.parseLong(digits);
                if (id > TestCa.OPEN_ID_MAX) {
                    throw bad("Open ID does not fit 38 bits: " + digits);
                }
                found = id;
            }
        }
        if (found == null) {
            throw bad("no subject serialNumber (Open ID)");
        }
        return found;
    }

    private static LeafException bad(String why) {
        return new LeafException(LeafException.Reason.BAD_CERT, why);
    }
}
