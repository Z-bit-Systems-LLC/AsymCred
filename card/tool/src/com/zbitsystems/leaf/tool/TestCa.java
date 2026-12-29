/*
 * A LEAF test root: a P-256 key and self-signed certificate that stand in
 * for the LEAF CA, and the issuance of card certificates under it.
 *
 * The card certificate follows the profile a LEAF Verified reader expects:
 *   - ecdsa-with-SHA256, signed directly by this root
 *   - subject serialNumber (2.5.4.5) = the Open ID, twelve decimal digits
 *   - SubjectPublicKeyInfo = the card's own P-256 key, namedCurve form
 *
 * The private key is written unencrypted. It is a test root: never let
 * a production reader trust it.
 *
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) Z-bit Systems, LLC
 */
package com.zbitsystems.leaf.tool;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;
import java.util.Calendar;
import java.util.Date;
import java.util.TimeZone;

public final class TestCa {

    public static final String KEY_FILE = "ca.key";
    public static final String CERT_FILE = "ca.crt";
    public static final String DEFAULT_NAME = "AsymCred LEAF Test CA";

    private static final String OID_CN = "2.5.4.3";
    private static final String OID_SERIAL_NUMBER = "2.5.4.5";
    private static final String OID_O = "2.5.4.10";
    private static final String OID_BASIC_CONSTRAINTS = "2.5.29.19";
    private static final String OID_KEY_USAGE = "2.5.29.15";
    private static final String OID_SUBJECT_KEY_ID = "2.5.29.14";
    private static final String OID_AUTHORITY_KEY_ID = "2.5.29.35";

    public static final long OPEN_ID_MAX = (1L << 38) - 1;

    private final PrivateKey privateKey;
    private final X509Certificate certificate;
    private final byte[] point;

    private TestCa(PrivateKey privateKey, X509Certificate certificate) {
        this.privateKey = privateKey;
        this.certificate = certificate;
        this.point = Ec.point(certificate.getPublicKey());
    }

    public X509Certificate certificate() {
        return certificate;
    }

    /** The root's public key as a raw point - what a reader is configured with. */
    public byte[] publicKeyPoint() {
        return point.clone();
    }

    public static TestCa create(String commonName, SecureRandom rng) throws GeneralSecurityException {
        KeyPair kp = Ec.generate(rng);
        byte[] caPoint = Ec.point(kp.getPublic());
        byte[] name = Der.seq(
            Der.set(Der.seq(Der.oid(OID_O), Der.utf8("Z-bit Systems"))),
            Der.set(Der.seq(Der.oid(OID_CN), Der.utf8(commonName))));

        byte[] tbs = Der.seq(
            Der.explicit(0, Der.integer(2)),
            Der.integer(serial(rng)),
            signatureAlgorithm(),
            name,
            Der.seq(Der.time(daysFromNow(-1)), Der.time(yearsFromNow(25))),
            name,
            Ec.subjectPublicKeyInfo(caPoint),
            Der.explicit(3, Der.seq(
                extension(OID_BASIC_CONSTRAINTS, true, Der.seq(Der.bool(true), Der.integer(0))),
                extension(OID_KEY_USAGE, true, Der.bitString(1, new byte[] { 0x06 })), // keyCertSign, cRLSign
                extension(OID_SUBJECT_KEY_ID, false, Der.octetString(keyId(caPoint))))));

        return new TestCa(kp.getPrivate(), toCertificate(sign(kp.getPrivate(), tbs)));
    }

    /**
     * Issue the certificate a LEAF card carries in file 2: the card's own
     * key, bound to its Open ID, signed by this root.
     */
    public byte[] issueCardCertificate(byte[] cardPoint, long openId, SecureRandom rng)
            throws GeneralSecurityException {
        if (openId < 0 || openId > OPEN_ID_MAX) {
            throw new IllegalArgumentException("Open ID must be 0.." + OPEN_ID_MAX);
        }
        Ec.publicKey(cardPoint); // refuse a point that is not on the curve

        byte[] subject = Der.seq(
            Der.set(Der.seq(Der.oid(OID_SERIAL_NUMBER), Der.printable(String.format("%012d", openId)))));

        byte[] tbs = Der.seq(
            Der.explicit(0, Der.integer(2)),
            Der.integer(serial(rng)),
            signatureAlgorithm(),
            certificate.getSubjectX500Principal().getEncoded(),
            Der.seq(Der.time(daysFromNow(-1)), Der.noExpiry()),
            subject,
            Ec.subjectPublicKeyInfo(cardPoint),
            Der.explicit(3, Der.seq(
                extension(OID_BASIC_CONSTRAINTS, true, Der.seq()),
                extension(OID_KEY_USAGE, true, Der.bitString(7, new byte[] { (byte) 0x80 })), // digitalSignature
                extension(OID_AUTHORITY_KEY_ID, false, Der.seq(Der.tlv(0x80, keyId(point)))))));

        return sign(privateKey, tbs);
    }

    // ---- Files -----------------------------------------------------------

    public void save(Path dir) throws IOException {
        Path key = dir.resolve(KEY_FILE);
        Path cert = dir.resolve(CERT_FILE);
        if (Files.exists(key) || Files.exists(cert)) {
            throw new IOException("refusing to overwrite an existing CA in " + dir);
        }
        Files.createDirectories(dir);
        try {
            Files.write(key, pem("PRIVATE KEY", privateKey.getEncoded()));
            Files.write(cert, pem("CERTIFICATE", certificate.getEncoded()));
        } catch (GeneralSecurityException e) {
            throw new IOException(e);
        }
    }

    public static TestCa load(Path dir) throws IOException, GeneralSecurityException {
        byte[] key = unpem(Files.readAllBytes(dir.resolve(KEY_FILE)), "PRIVATE KEY");
        PrivateKey pk = KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(key));
        return new TestCa(pk, readCertificate(dir.resolve(CERT_FILE)));
    }

    public static X509Certificate readCertificate(Path file) throws IOException, GeneralSecurityException {
        return toCertificate(unpem(Files.readAllBytes(file), "CERTIFICATE"));
    }

    public static byte[] pem(String type, byte[] der) {
        String body = Base64.getMimeEncoder(64, new byte[] { '\n' }).encodeToString(der);
        return ("-----BEGIN " + type + "-----\n" + body + "\n-----END " + type + "-----\n")
            .getBytes(StandardCharsets.US_ASCII);
    }

    /** PEM to DER; a file that is already DER passes through. */
    public static byte[] unpem(byte[] file, String type) throws IOException {
        String text = new String(file, StandardCharsets.US_ASCII);
        String begin = "-----BEGIN " + type + "-----";
        String end = "-----END " + type + "-----";
        int b = text.indexOf(begin);
        if (b < 0) {
            return file;
        }
        int e = text.indexOf(end, b);
        if (e < 0) {
            throw new IOException("unterminated PEM " + type);
        }
        return Base64.getMimeDecoder().decode(text.substring(b + begin.length(), e));
    }

    // ---- Internals -------------------------------------------------------

    private static byte[] signatureAlgorithm() {
        return Der.seq(Der.oid(Ec.OID_ECDSA_SHA256));
    }

    private static byte[] extension(String oid, boolean critical, byte[] value) {
        return critical
            ? Der.seq(Der.oid(oid), Der.bool(true), Der.octetString(value))
            : Der.seq(Der.oid(oid), Der.octetString(value));
    }

    private static byte[] sign(PrivateKey key, byte[] tbs) throws GeneralSecurityException {
        return Der.seq(tbs, signatureAlgorithm(), Der.bitString(Ec.signDer(key, tbs)));
    }

    /** RFC 5280 4.2.1.2 method 1: SHA-1 of the public key bits. */
    private static byte[] keyId(byte[] point) throws GeneralSecurityException {
        return MessageDigest.getInstance("SHA-1").digest(point);
    }

    /** Positive, at most 20 octets (RFC 5280 4.1.2.2). */
    private static BigInteger serial(SecureRandom rng) {
        return new BigInteger(127, rng).setBit(126);
    }

    private static X509Certificate toCertificate(byte[] der) throws GeneralSecurityException {
        return (X509Certificate) CertificateFactory.getInstance("X.509")
            .generateCertificate(new ByteArrayInputStream(der));
    }

    private static Date daysFromNow(int days) {
        Calendar c = Calendar.getInstance(TimeZone.getTimeZone("UTC"));
        c.add(Calendar.DAY_OF_MONTH, days);
        return c.getTime();
    }

    private static Date yearsFromNow(int years) {
        Calendar c = Calendar.getInstance(TimeZone.getTimeZone("UTC"));
        c.add(Calendar.YEAR, years);
        return c.getTime();
    }
}
