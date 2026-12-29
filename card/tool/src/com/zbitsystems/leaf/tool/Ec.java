/*
 * P-256 helpers: raw points and raw R||S signatures, as LEAF puts them on
 * the wire, to and from JCA keys and DER signatures.
 *
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) Z-bit Systems, LLC
 */
package com.zbitsystems.leaf.tool;

import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.EllipticCurve;
import java.security.spec.ECFieldFp;
import java.util.Arrays;

public final class Ec {

    public static final int POINT_LEN = 65;
    public static final int RAW_SIG_LEN = 64;
    private static final int SCALAR_LEN = 32;

    public static final String OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1";
    public static final String OID_P256 = "1.2.840.10045.3.1.7";
    public static final String OID_ECDSA_SHA256 = "1.2.840.10045.4.3.2";

    public static final ECParameterSpec P256;

    static {
        try {
            AlgorithmParameters p = AlgorithmParameters.getInstance("EC");
            p.init(new ECGenParameterSpec("secp256r1"));
            P256 = p.getParameterSpec(ECParameterSpec.class);
        } catch (GeneralSecurityException e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    private Ec() {
    }

    public static KeyPair generate(SecureRandom rng) throws GeneralSecurityException {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"), rng);
        return g.generateKeyPair();
    }

    /** 04 || X || Y to a public key, refusing anything not on P-256. */
    public static ECPublicKey publicKey(byte[] point) throws GeneralSecurityException {
        if (point.length != POINT_LEN || point[0] != 0x04) {
            throw new GeneralSecurityException("not an uncompressed P-256 point");
        }
        BigInteger x = new BigInteger(1, Arrays.copyOfRange(point, 1, 1 + SCALAR_LEN));
        BigInteger y = new BigInteger(1, Arrays.copyOfRange(point, 1 + SCALAR_LEN, POINT_LEN));

        EllipticCurve curve = P256.getCurve();
        BigInteger p = ((ECFieldFp) curve.getField()).getP();
        BigInteger lhs = y.modPow(BigInteger.valueOf(2), p);
        BigInteger rhs = x.pow(3).add(curve.getA().multiply(x)).add(curve.getB()).mod(p);
        if (x.compareTo(p) >= 0 || y.compareTo(p) >= 0 || !lhs.equals(rhs)) {
            throw new GeneralSecurityException("point is not on P-256");
        }

        return (ECPublicKey) KeyFactory.getInstance("EC")
            .generatePublic(new ECPublicKeySpec(new ECPoint(x, y), P256));
    }

    public static byte[] point(PublicKey key) {
        ECPoint w = ((ECPublicKey) key).getW();
        byte[] out = new byte[POINT_LEN];
        out[0] = 0x04;
        putScalar(w.getAffineX(), out, 1);
        putScalar(w.getAffineY(), out, 1 + SCALAR_LEN);
        return out;
    }

    /** SubjectPublicKeyInfo for a P-256 point, namedCurve form. */
    public static byte[] subjectPublicKeyInfo(byte[] point) {
        return Der.seq(
            Der.seq(Der.oid(OID_EC_PUBLIC_KEY), Der.oid(OID_P256)),
            Der.bitString(point));
    }

    public static byte[] signDer(PrivateKey key, byte[] message) throws GeneralSecurityException {
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(key);
        s.update(message);
        return s.sign();
    }

    public static boolean verifyDer(PublicKey key, byte[] message, byte[] derSig) throws GeneralSecurityException {
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initVerify(key);
        s.update(message);
        try {
            return s.verify(derSig);
        } catch (java.security.SignatureException malformed) {
            return false;
        }
    }

    public static boolean verifyRaw(PublicKey key, byte[] message, byte[] rawSig) throws GeneralSecurityException {
        if (rawSig.length != RAW_SIG_LEN) {
            return false;
        }
        return verifyDer(key, message, rawToDer(rawSig));
    }

    public static byte[] rawToDer(byte[] raw) {
        BigInteger r = new BigInteger(1, Arrays.copyOfRange(raw, 0, SCALAR_LEN));
        BigInteger s = new BigInteger(1, Arrays.copyOfRange(raw, SCALAR_LEN, RAW_SIG_LEN));
        return Der.seq(Der.integer(r), Der.integer(s));
    }

    private static void putScalar(BigInteger v, byte[] out, int off) {
        byte[] b = v.toByteArray();
        int skip = b.length > SCALAR_LEN ? b.length - SCALAR_LEN : 0; // sign byte
        int len = b.length - skip;
        System.arraycopy(b, skip, out, off + SCALAR_LEN - len, len);
    }
}
