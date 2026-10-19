/*
 * leaf-tool: create a LEAF test root, provision emulated LEAF Verified
 * cards under it, and read LEAF cards - emulated or production - with a
 * full APDU trace.
 *
 *   java -jar leaf-tool.jar init-ca   --out <dir> [--cn <name>]
 *   java -jar leaf-tool.jar provision --ca <dir> --open-id <n> [--reader <name>] [--trace]
 *   java -jar leaf-tool.jar read      [--anchor <cert>]... [--nxp] [--reader <name>]
 *                                     [--trace] [--save-cert <file>]
 *   java -jar leaf-tool.jar readers
 *
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) Z-bit Systems, LLC
 */
package com.zbitsystems.leaf.tool;

import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import javax.smartcardio.CardException;
import javax.smartcardio.CardTerminal;

public final class LeafTool {

    private LeafTool() {
    }

    public static void main(String[] args) {
        try {
            System.exit(run(args, System.out));
        } catch (Exception e) {
            System.err.println("error: " + e.getMessage());
            System.exit(1);
        }
    }

    static int run(String[] args, PrintStream out) throws Exception {
        if (args.length == 0) {
            usage(out);
            return 2;
        }
        Map<String, List<String>> opts = options(args);
        switch (args[0]) {
            case "init-ca":
                return initCa(opts, out);
            case "provision":
                return provision(opts, out);
            case "read":
                return read(opts, out);
            case "readers":
                return readers(out);
            default:
                usage(out);
                return 2;
        }
    }

    private static int initCa(Map<String, List<String>> opts, PrintStream out) throws Exception {
        Path dir = Paths.get(required(opts, "--out"));
        TestCa ca = TestCa.create(single(opts, "--cn", TestCa.DEFAULT_NAME), new SecureRandom());
        ca.save(dir);
        out.println("test root written to " + dir.toAbsolutePath());
        out.println("  " + TestCa.CERT_FILE + "  " + ca.certificate().getSubjectX500Principal());
        out.println("  public key (reader trust anchor):");
        out.println("  " + Hex.encode(ca.publicKeyPoint()));
        out.println("  " + TestCa.KEY_FILE + " is an UNENCRYPTED private key - test use only.");
        return 0;
    }

    private static int provision(Map<String, List<String>> opts, PrintStream out) throws Exception {
        TestCa ca = TestCa.load(Paths.get(required(opts, "--ca")));
        long openId = Long.parseLong(required(opts, "--open-id"));
        SecureRandom rng = new SecureRandom();

        try (PcscTransport pcsc = PcscTransport.connect(single(opts, "--reader", null))) {
            Transport card = opts.containsKey("--trace") ? Transport.tracing(pcsc, out) : pcsc;

            byte[] cert = new LeafProvisioner(card).provision(ca, openId, rng);
            out.println("card provisioned: Open ID " + String.format("%012d", openId)
                + ", certificate " + cert.length + " bytes, locked");

            // Prove it: read it back the way a LEAF reader would.
            LeafReader.Result r = new LeafReader(card,
                Collections.singletonList(new LeafReader.Anchor("test root", ca.certificate().getPublicKey())),
                rng).read();
            report(r, out);
        }
        return 0;
    }

    private static int read(Map<String, List<String>> opts, PrintStream out) throws Exception {
        List<LeafReader.Anchor> anchors = new ArrayList<LeafReader.Anchor>();
        for (String file : opts.getOrDefault("--anchor", Collections.<String>emptyList())) {
            anchors.add(new LeafReader.Anchor(file,
                TestCa.readCertificate(Paths.get(file)).getPublicKey()));
        }
        if (anchors.isEmpty() || opts.containsKey("--nxp")) {
            anchors.add(LeafReader.Anchor.nxpE200());
        }

        try (PcscTransport pcsc = PcscTransport.connect(single(opts, "--reader", null))) {
            Transport card = opts.containsKey("--trace") ? Transport.tracing(pcsc, out) : pcsc;
            LeafReader reader = new LeafReader(card, anchors, new SecureRandom());
            try {
                report(reader.read(), out);
                return 0;
            } catch (LeafException e) {
                out.println("REFUSED  " + e.getMessage());
                return 1;
            } finally {
                String save = single(opts, "--save-cert", null);
                if (save != null && reader.lastCertificate() != null) {
                    Files.write(Paths.get(save), TestCa.pem("CERTIFICATE", reader.lastCertificate()));
                    out.println("certificate as read saved to " + save);
                }
            }
        }
    }

    private static int readers(PrintStream out) throws CardException {
        for (CardTerminal t : PcscTransport.terminals()) {
            out.println((t.isCardPresent() ? "[card] " : "       ") + t.getName());
        }
        return 0;
    }

    private static void report(LeafReader.Result r, PrintStream out) {
        out.println("VERIFIED");
        out.println("  Open ID     " + String.format("%012d", r.openId()));
        out.println("  W40-2       " + Hex.encode(LeafReader.w40(r.openId())));
        out.println("  issuer      " + r.certificate.issuer());
        out.println("  anchor      " + r.anchor.name);
        out.println("  card key    " + Hex.encode(r.certificate.publicKey()));
    }

    // ---- Arguments -------------------------------------------------------

    private static final List<String> FLAGS = java.util.Arrays.asList("--trace", "--nxp");

    private static Map<String, List<String>> options(String[] args) {
        Map<String, List<String>> opts = new HashMap<String, List<String>>();
        for (int i = 1; i < args.length; i++) {
            String key = args[i];
            if (!key.startsWith("--")) {
                throw new IllegalArgumentException("unexpected argument " + key);
            }
            List<String> values = opts.computeIfAbsent(key, k -> new ArrayList<String>());
            if (!FLAGS.contains(key)) {
                if (i + 1 >= args.length) {
                    throw new IllegalArgumentException(key + " needs a value");
                }
                values.add(args[++i]);
            }
        }
        return opts;
    }

    private static String required(Map<String, List<String>> opts, String key) {
        String v = single(opts, key, null);
        if (v == null) {
            throw new IllegalArgumentException(key + " is required");
        }
        return v;
    }

    private static String single(Map<String, List<String>> opts, String key, String dflt) {
        List<String> v = opts.get(key);
        return (v == null || v.isEmpty()) ? dflt : v.get(v.size() - 1);
    }

    private static void usage(PrintStream out) {
        out.println("usage:");
        out.println("  init-ca   --out <dir> [--cn <name>]");
        out.println("  provision --ca <dir> --open-id <n> [--reader <name>] [--trace]");
        out.println("  read      [--anchor <ca.crt>]... [--nxp] [--reader <name>] [--trace] [--save-cert <file>]");
        out.println("            (no --anchor: trusts the NXP LEAF RootCAvE200 key)");
        out.println("  readers");
    }
}
