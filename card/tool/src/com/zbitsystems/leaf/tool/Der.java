/*
 * Minimal DER writer and reader - just enough X.509 to issue and read a
 * LEAF test certificate.
 *
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) Z-bit Systems, LLC
 */
package com.zbitsystems.leaf.tool;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Calendar;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.TimeZone;

public final class Der {

    public static final int INTEGER = 0x02;
    public static final int BIT_STRING = 0x03;
    public static final int OCTET_STRING = 0x04;
    public static final int OID = 0x06;
    public static final int UTF8_STRING = 0x0C;
    public static final int PRINTABLE_STRING = 0x13;
    public static final int UTC_TIME = 0x17;
    public static final int GENERALIZED_TIME = 0x18;
    public static final int SEQUENCE = 0x30;
    public static final int SET = 0x31;

    private Der() {
    }

    // ---- Writing ---------------------------------------------------------

    public static byte[] tlv(int tag, byte[]... parts) {
        ByteArrayOutputStream value = new ByteArrayOutputStream();
        for (byte[] part : parts) {
            value.write(part, 0, part.length);
        }
        int len = value.size();

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(tag);
        if (len < 0x80) {
            out.write(len);
        } else if (len <= 0xFF) {
            out.write(0x81);
            out.write(len);
        } else if (len <= 0xFFFF) {
            out.write(0x82);
            out.write(len >> 8);
            out.write(len);
        } else {
            throw new IllegalArgumentException("DER element too long: " + len);
        }
        byte[] v = value.toByteArray();
        out.write(v, 0, v.length);
        return out.toByteArray();
    }

    public static byte[] seq(byte[]... parts) {
        return tlv(SEQUENCE, parts);
    }

    public static byte[] set(byte[]... parts) {
        return tlv(SET, parts);
    }

    /** Context-specific constructed [n]. */
    public static byte[] explicit(int n, byte[]... parts) {
        return tlv(0xA0 | n, parts);
    }

    public static byte[] integer(BigInteger v) {
        return tlv(INTEGER, v.toByteArray()); // minimal two's complement
    }

    public static byte[] integer(long v) {
        return integer(BigInteger.valueOf(v));
    }

    public static byte[] bool(boolean v) {
        return tlv(0x01, new byte[] { v ? (byte) 0xFF : 0x00 });
    }

    public static byte[] octetString(byte[] v) {
        return tlv(OCTET_STRING, v);
    }

    public static byte[] bitString(byte[] v) {
        return bitString(0, v);
    }

    public static byte[] bitString(int unusedBits, byte[] v) {
        return tlv(BIT_STRING, new byte[] { (byte) unusedBits }, v);
    }

    public static byte[] printable(String s) {
        return tlv(PRINTABLE_STRING, s.getBytes(StandardCharsets.US_ASCII));
    }

    public static byte[] utf8(String s) {
        return tlv(UTF8_STRING, s.getBytes(StandardCharsets.UTF_8));
    }

    public static byte[] oid(String dotted) {
        String[] arcs = dotted.split("\\.");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeArc(out, Long.parseLong(arcs[0]) * 40 + Long.parseLong(arcs[1]));
        for (int i = 2; i < arcs.length; i++) {
            writeArc(out, Long.parseLong(arcs[i]));
        }
        return tlv(OID, out.toByteArray());
    }

    private static void writeArc(ByteArrayOutputStream out, long arc) {
        int shift = 0;
        while ((arc >>> (shift + 7)) != 0) {
            shift += 7;
        }
        for (; shift > 0; shift -= 7) {
            out.write((int) (0x80 | ((arc >>> shift) & 0x7F)));
        }
        out.write((int) (arc & 0x7F));
    }

    /** RFC 5280 4.1.2.5: UTCTime through 2049, GeneralizedTime from 2050. */
    public static byte[] time(Date when) {
        Calendar c = Calendar.getInstance(TimeZone.getTimeZone("UTC"), Locale.ROOT);
        c.setTime(when);
        boolean utc = c.get(Calendar.YEAR) < 2050;
        SimpleDateFormat f = new SimpleDateFormat(utc ? "yyMMddHHmmss'Z'" : "yyyyMMddHHmmss'Z'", Locale.ROOT);
        f.setTimeZone(TimeZone.getTimeZone("UTC"));
        return tlv(utc ? UTC_TIME : GENERALIZED_TIME, f.format(when).getBytes(StandardCharsets.US_ASCII));
    }

    /** RFC 5280's "no well-defined expiration date": 99991231235959Z. */
    public static byte[] noExpiry() {
        return tlv(GENERALIZED_TIME, "99991231235959Z".getBytes(StandardCharsets.US_ASCII));
    }

    // ---- Reading ---------------------------------------------------------

    /** One parsed element: a view into the buffer it was read from. */
    public static final class Tlv {
        public final int tag;
        private final byte[] buf;
        private final int start;
        private final int valueStart;
        private final int end;

        Tlv(int tag, byte[] buf, int start, int valueStart, int end) {
            this.tag = tag;
            this.buf = buf;
            this.start = start;
            this.valueStart = valueStart;
            this.end = end;
        }

        public int length() {
            return end - valueStart;
        }

        public byte[] value() {
            return Arrays.copyOfRange(buf, valueStart, end);
        }

        /** The whole encoding, header included. */
        public byte[] encoded() {
            return Arrays.copyOfRange(buf, start, end);
        }

        public List<Tlv> children() {
            List<Tlv> out = new ArrayList<Tlv>();
            int pos = valueStart;
            while (pos < end) {
                Tlv child = read(buf, pos, end);
                out.add(child);
                pos = child.end;
            }
            return out;
        }
    }

    /** Read the element at buf[off], which must end by limit. */
    public static Tlv read(byte[] buf, int off, int limit) {
        int[] header = header(buf, off, limit);
        int valueStart = off + header[0];
        int end = valueStart + header[1];
        if (end > limit) {
            throw new IllegalArgumentException("DER element overruns its container at offset " + off);
        }
        return new Tlv(buf[off] & 0xFF, buf, off, valueStart, end);
    }

    /** Parse a buffer holding exactly one element. */
    public static Tlv parse(byte[] der) {
        Tlv t = read(der, 0, der.length);
        if (t.end != der.length) {
            throw new IllegalArgumentException("trailing bytes after DER element");
        }
        return t;
    }

    /** Total encoded length of the element whose header starts `prefix`. */
    public static int totalLength(byte[] prefix) {
        int[] header = header(prefix, 0, prefix.length);
        return header[0] + header[1];
    }

    /** {header length, value length}: single-byte tags, definite lengths of at most two octets. */
    private static int[] header(byte[] buf, int off, int limit) {
        if (limit - off < 2) {
            throw new IllegalArgumentException("truncated DER header at offset " + off);
        }
        if ((buf[off] & 0x1F) == 0x1F) {
            throw new IllegalArgumentException("multi-byte DER tag at offset " + off);
        }
        int first = buf[off + 1] & 0xFF;
        if (first < 0x80) {
            return new int[] { 2, first };
        }
        int n = first & 0x7F;
        if (n == 0 || n > 2 || limit - off < 2 + n) {
            throw new IllegalArgumentException("unsupported DER length at offset " + off);
        }
        int len = 0;
        for (int i = 0; i < n; i++) {
            len = (len << 8) | (buf[off + 2 + i] & 0xFF);
        }
        return new int[] { 2 + n, len };
    }
}
