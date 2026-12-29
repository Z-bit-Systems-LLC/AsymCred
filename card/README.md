# JavaCard Applets

The **card half** of the repository, Apache-2.0:

- **[PKOC](#pkoc-applet)** — `com.zbitsystems.pkoc.PkocApplet`, the PSIA
  PKOC NFC Card 1.1 credential.
- **[LEAF Verified emulation](#leaf-verified-emulation)** —
  `com.zbitsystems.leaf.LeafOpenApplet`, a JavaCard stand-in for a
  MIFARE DUOX carrying the LEAF Open Application, plus `tool/`, which
  creates a test root, provisions cards under it and reads LEAF cards
  back.

## PKOC applet

JavaCard applet implementing the PSIA PKOC NFC
Card 1.1 specification: it generates a P-256 key pair on-card at install
(the private key never leaves the card) and answers the SELECT /
AUTHENTICATE flow.

The reader half lives in [`../pkoc/`](../pkoc/) — same repository, same
specification, opposite ends of the exchange. Between them they close the
loop: `card/` signs a transaction identifier, `pkoc/` verifies that
signature and derives the credential.

```
../pkoc/  (reader, C11)  ──── SELECT ──────────▶  card/  (JavaCard)
                         ◀─── 5C version ──────
                         ──── AUTHENTICATE ────▶
                         ◀─── 5A key, 9E sig ──
```

### Features

- **SELECT** (AID `A000000898000001`): returns a protocol version TLV.
- **AUTHENTICATE** (CLA=80, INS=80): signs the 16-byte transaction ID with
  ECDSA-SHA256, returns the 65-byte uncompressed public key plus the
  64-byte raw R‖S signature.
- On-card P-256 key generation at install time.
- Forward-compatible TLV parsing — unknown tags silently ignored, as the
  spec requires.

### Protocol version: this applet reports 1.1

The applet answers SELECT with `5C 02 01 01` (v1.1), while the PKOC 1.1
specification's own Variables table and worked example both use `01 00`
(v1.0). Both are handled — the reader library negotiates against whatever
list the card advertises and echoes the agreed value back, and never
hardcodes either — but the divergence is deliberate to record rather than
quietly "fix". See the same note in [`../CLAUDE.md`](../CLAUDE.md).

## LEAF Verified emulation

Production LEAF Verified cards are NXP MIFARE DUOX, personalised by the
issuer (for us, Wavelynx) through NXP's protocol, which is under NDA.
`LeafOpenApplet` is a JavaCard card that answers a LEAF reader the same
way, byte for byte, so readers can be developed and tested against cards
issued under **your own test root** — without DUOX stock and without
access to the LEAF CA.

```
../leaf/ (reader, C11)  ── 90 5A  SelectApplication D6 1C F5 ──▶  LeafOpenApplet
                        ◀─ 91 00 ─────────────────────────────────
                        ── 90 AD  ReadData file 2 ───────────────▶
                        ◀─ certificate, 59-byte frames, 91 AF ────
                        ── 90 AF  GetAdditionalFrame ────────────▶
                        ◀─ ... 91 00 ─────────────────────────────
                        ── 00 88  ISOInternalAuthenticate RndA ──▶
                        ◀─ 7C 54 81 10 RndB 82 40 R‖S  90 00 ─────
```

### What it implements

| Command | Behaviour |
|---|---|
| `90 5A` SelectApplication | `D6 1C F5` (AID `F51CD6`) → `91 00` once locked; `000000` → `91 00`; anything else `91 A0` |
| `90 AD` ReadData | File 2 only (`91 F0` otherwise). Out of range `91 BE`. Answers in 59-byte frames with `91 AF` |
| `90 AF` GetAdditionalFrame | Next frame; `91 CA` with no read in progress |
| `00 88` ISOInternalAuthenticate | Key 0 only (`6A 83` otherwise). Signs `F0 F0 ‖ 80 00 ‖ RndB ‖ RndA` with ECDSA-SHA256 and a fresh 16-byte RndB from the secure RNG |

The key pair is generated on the card at install, and the private key
never leaves it. The certificate a reader receives is the one the tool
installed: the card's own key, its Open ID as the subject serialNumber,
signed by the test root.

### Personalisation (before lock only)

| Command | Purpose |
|---|---|
| `00 A4 04 00 08 F05A424C45414601` | ISO SELECT the applet. Works whether or not it is the default |
| `80 10 00 00 00` | GET PUBLIC KEY → `04 ‖ X ‖ Y` |
| `80 12 <offset> <Lc> <data>` | PUT CERTIFICATE chunk; P1P2 is the byte offset |
| `80 14 00 00 02 <length>` | LOCK. Refuses (`6984`) a certificate whose DER length disagrees or that does not contain this card's key |

After LOCK, all three personalisation commands answer `6985`, and the
Open Application appears. Before LOCK, `90 5A D6 1C F5` answers `91 A0`, so
an unfinished card reads as "not LEAF" rather than as a broken one.

### It must be the default applet

LEAF readers never send an ISO SELECT: they start with `90 5A`. The applet
must therefore be **implicitly selected** on the contactless interface:

```bash
gp --install build/leaf.cap --default
gp --list        # LeafOpenApplet should show the Default Selected privilege
```

On a GlobalPlatform 2.2+ card, implicit selection on the contactless
interface can be configured separately from the contact one. If `read`
below fails with `NO_APPLET`, check that before suspecting the applet.

### Provisioning a test card

`tool/` builds to a stand-alone jar using a JDK only, with no JavaCard
SDK and no `lib/`:

```bash
ant tool                                    # -> build/leaf-tool.jar

java -jar build/leaf-tool.jar init-ca --out my-ca
#   my-ca/ca.crt  self-signed P-256 root, pathlen 0
#   my-ca/ca.key  UNENCRYPTED PKCS#8 key - test use only

java -jar build/leaf-tool.jar provision --ca my-ca --open-id 160000000000
#   reads the card's key, issues and writes its certificate, locks it,
#   then reads the card back as a reader would and prints the result
```

Give the reader the root's public key as a trust anchor; `init-ca` prints
it as the 65-byte hex point that `asymcred_leaf_config_t.trust_anchors`
takes. **Never put a test root in a production reader's anchor list.**

### Reading any LEAF card

The same tool reads production cards too, which is how a Wavelynx card's
actual behaviour can be compared with what the library expects:

```bash
java -jar build/leaf-tool.jar read --trace --save-cert card.crt
#   no --anchor: trusts NXP LEAF RootCAvE200
java -jar build/leaf-tool.jar read --anchor my-ca/ca.crt --nxp
java -jar build/leaf-tool.jar readers
```

`--trace` prints every APDU. `--save-cert` keeps the certificate as read,
even when it was refused, for `openssl x509 -text`.

### What it is not

A test credential, not a DUOX. There is no DESFire file system, no AES
secure messaging, no NXP originality certificate, and `GetVersion`
(`90 60`) answers `91 1C`. A commercial LEAF reader that identifies the
chip by ATS, SAK or `GetVersion` before selecting will tell the
difference and may refuse the card. Against AsymCred, and against any
reader that follows the onboarding guide's flow, it is indistinguishable.

`build/leaf.cap` is not committed; unlike `pkoc.cap`, nothing embeds it.

## Prerequisites

| Tool | Version | Location |
|---|---|---|
| JDK 8 | Temurin 8.0.482+ | `C:\Program Files\Eclipse Adoptium\jdk-8.0.482.8-hotspot` |
| Apache Ant | 1.10.15 | `C:\tools\apache-ant-1.10.15` |
| JavaCard SDK | 3.0.4 | `card/sdks/jc304_kit` (git-ignored) |
| ant-javacard | v26.02.22 | `card/lib/ant-javacard.jar` (git-ignored) |
| jCardSim | 3.0.5-SNAPSHOT | `card/lib/jcardsim-3.0.5-SNAPSHOT.jar` (git-ignored) |

JDK 8 is not optional — the JavaCard SDK requires it.

### First-time setup

`sdks/` and `lib/*.jar` are git-ignored (the SDK clone alone is ~100 MB),
so a fresh checkout needs them fetched. From `card/`:

```bash
# JavaCard SDKs
git clone --depth 1 https://github.com/martinpaljak/oracle_javacard_sdks.git sdks

# ant-javacard
mkdir -p lib
curl -sL -o lib/ant-javacard.jar \
  "https://github.com/martinpaljak/ant-javacard/releases/download/v26.02.22/ant-javacard.jar"

# JUnit 4.13.2 + hamcrest-core 1.3 into lib/ as well
```

jCardSim 3.0.5 must be built from [source](https://github.com/licel/jcardsim)
— the 2.2.2 build on Maven Central lacks ECDSA-SHA256, which is exactly
what this applet needs. Building it requires Maven and `JC_CLASSIC_HOME`
pointed at `sdks/jc305u3_kit`.

## Build

```bash
# Per shell session; does not modify system JAVA_HOME
export JAVA_HOME="/c/Program Files/Eclipse Adoptium/jdk-8.0.482.8-hotspot"
export PATH="/c/tools/apache-ant-1.10.15/bin:$JAVA_HOME/bin:$PATH"

ant build       # -> build/pkoc.cap
ant build-leaf  # -> build/leaf.cap
ant tool        # -> build/leaf-tool.jar (JDK only)
ant test        # jCardSim, no physical card needed
ant clean
```

`ant test` builds both CAPs first, so it rewrites the committed
`build/pkoc.cap` (see below). To avoid that, point the build elsewhere:
`ant -Dbuild.dir=/tmp/card-build test`.

If the SDK and jars live elsewhere, override the paths rather than copying
them in:

```bash
ant -Djckit.dir=/path/to/jc304_kit -Dlib.dir=/path/to/lib test
```

## Layout

```
card/
├── build.xml                                # Ant build: build, build-leaf, tool, test
├── src/com/zbitsystems/pkoc/PkocApplet.java
├── src/com/zbitsystems/leaf/LeafOpenApplet.java
├── tool/src/com/zbitsystems/leaf/tool/      # leaf-tool: test root, provision, read
├── test/com/zbitsystems/pkoc/PkocAppletTest.java
├── test/com/zbitsystems/leaf/               # applet, and tool end to end, on jCardSim
├── lib/                                     # jars (git-ignored)
├── sdks/                                    # JavaCard SDKs (git-ignored)
└── build/
    └── pkoc.cap                             # committed on purpose - see below
```

### Why `build/pkoc.cap` is committed

`build/` is ignored except for `pkoc.cap`, which is tracked deliberately:
Cred-Bench embeds that exact artifact as a resource
(`src/Core/Core.csproj` → `EmbeddedResource ... pkoc.cap`) to program
blank cards at runtime. CAP files embed build metadata, so a rebuild is
not byte-identical to the committed copy — replace it only intentionally,
not as a side effect of running `ant build`.

## Test coverage

41 tests, all passing on jCardSim.

**LEAF** — `LeafOpenAppletTest` (18) drives the applet APDU by APDU: the
lock and its refusals, 59-byte framing and `91 AF`, every DESFire error
path, and an ISOInternalAuthenticate signature checked with the JDK.
`LeafToolTest` (15) runs the tool end to end: it creates a root,
provisions a card and reads it back. It checks the issued certificate with
the JDK's own X.509 parser, and shows the reader refusing a foreign root,
a certificate altered in transit, a forged signature and a replayed
authentication.

**PKOC** — 8 tests:

| Test | Validates |
|---|---|
| testSelectReturnsProtocolVersion | SELECT response `5C 02 01 01` |
| testAuthenticateReturnsPublicKeyAndSignature | Response shape `5A 41 [65] 9E 40 [64]` |
| testSignatureIsVerifiable | Signature verifies against the transaction ID |
| testConsistentPublicKeyAcrossAuthentications | Same key every time |
| testDifferentSignaturesForDifferentTransactions | Unique signature per transaction |
| testUnsupportedInstructionReturnsError | SW `6D00` for unknown INS |
| testAuthenticateWithTruncatedDataReturnsError | Rejects short command data |
| testAuthenticateMissingTransactionIdReturnsError | Rejects a missing `0x4C` TLV |

## Loading onto a physical card

Use [GlobalPlatformPro](https://github.com/martinpaljak/GlobalPlatformPro):

```bash
gp --install build/pkoc.cap   # default GP keys (404142...)
gp --list                     # verify
```

For LEAF, install with `--default` and provision. See
[It must be the default applet](#it-must-be-the-default-applet).

Target hardware needs JavaCard 3.0.4+, ECC P-256, and NFC (ISO 14443-A).
NXP JCOP4 or Infineon SLE97 series work.

## License — Apache-2.0

This directory is **Apache-2.0**; full text in
[LICENSE-APACHE-2.0.txt](LICENSE-APACHE-2.0.txt). The rest of the
repository is GPL-3.0-or-later or commercial.

That split is deliberate. PKOC and LEAF Verified are open credential
standards, and card applets anyone can adopt — load onto cards, modify,
ship in a proprietary product — without a licensing conversation are the
point. No commercial license from Z-bit is needed for anything in
`card/`, including `tool/`.

The two licenses cannot conflict here because the two components never
combine into one work: the applet runs in the card's secure element, the
reader library runs on the reader's MCU, they are never linked, and they
talk only over the APDU wire protocol. See
[Why the split works](../LICENSE.md#why-the-split-works).

If you move code between `card/` and the rest of the tree, mind the
direction: Apache-2.0 may be absorbed into GPL-3.0, but not the reverse.
Update the SPDX header to match the new home.
