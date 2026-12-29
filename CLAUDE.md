# CLAUDE.md — guidance for working on AsymCred

This file captures the locked architectural decisions and coding rules for
this project so future Claude sessions can pick up cold without re-deriving
them. Read it before making suggestions or writing code.

## What this project is

An embedded-friendly implementation of **asymmetric credential standards**
for access control readers, designed to sit alongside
[OSDP-Embedded](../OSDP-Embedded) rather than inside it. OSDP-Embedded
carries the credential over the wire; AsymCred is what produces the
credential in the first place.

Owned by Z-bit Systems. Same author, same conventions, same dual license.

Two standards are implemented:

- **PKOC** — Public Key Open Credential, PSIA, ECC P-256, the card's
  public key *is* the credential.
- **LEAF Verified** — the LEAF Community's asymmetric credential on NXP
  MIFARE DUOX: P-256 key plus an X.509 certificate signed by the LEAF CA,
  whose subject serialNumber is the Open ID.

## Locked architectural decisions

Agreed with the user on 2026-09-01. Do not silently revise them; if a task
seems to need a change, raise it explicitly with the user first.

1. **Scope is PKOC 1.1 and LEAF Verified.** LEAF Verified was added at
   the user's request on 2026-10-19 (production cards are coming from
   Wavelynx), on branch `feature/leaf-verified`. Aliro, PIV/CAK, and the
   OSDP crypto-auth message family (`osdp_GENAUTH` / `osdp_CRAUTH` /
   transparent-mode `osdp_XWR` / `osdp_XRD`) were considered and
   deliberately deferred. Adding one is a scope decision for the user,
   not a refactor.

   The repository is intended as a **suite** of open *asymmetric*
   credential libraries — PKOC first, then LEAF Verified and Aliro. All
   three use ECC P-256, so `asymcred_crypto_t`, the TLV codec and the
   APDU layer are the shared foundation and should not acquire
   PKOC-specific assumptions.

   The trust models differ: PKOC needs no PKI (the raw public key *is*
   the credential), while LEAF Verified and Aliro are certificate-based.
   For LEAF this needed **no** HAL change. The library parses a tightly
   constrained X.509 profile itself (`core` DER reader, `leaf_cert.c`),
   and both signatures — CA over tbsCertificate, card over the challenge
   — reduce to the existing `sha256` + `ecdsa_p256_verify`. The
   certificate's DER signature is converted to raw R||S in the library.
   Aliro's longer chains may still warrant a HAL primitive. Decide that
   when Aliro is in scope, not before.

   **LEAF has two generations — do not confuse them.** LEAF Universal
   (LEAF 4.0) is symmetric: DESFire EV2/EV3 applications on AES-128, and
   that is what `../Cred-Bench/docs/LEAF.md` documents. **LEAF Verified**
   is the newer asymmetric one: ECC P-256 with a certificate signed by
   the LEAF CA at wafer provisioning, on NXP MIFARE DUOX. Only LEAF
   Verified belongs in this repository.
2. **Reader-side (PD) topology.** The library runs on the reader: it
   drives the card over ISO-DEP/APDU, verifies the signature locally, and
   hands the application a finished credential to report over OSDP
   (`osdp_RAW`). It is *not* a host-side/tunnelled design — nothing here
   tunnels APDUs to an ACU.
3. **Crypto is HAL-only.** The consumer supplies SHA-256, ECDSA P-256
   verify, and a CSPRNG through `asymcred_crypto_t`. The library vendors
   no crypto, mirroring OSDP-Embedded's `osdp_sc_crypto_t` rule.
4. **Language: C11**, freestanding-friendly. No malloc, no globals, no
   OS calls, no I/O. All buffers caller-owned. All functions reentrant.
5. **No I/O in the library.** The PKOC transaction is a step machine
   (`next_apdu` / `feed`), so it works from an interrupt-driven NFC stack
   as readily as a blocking PC/SC one. `asymcred_pkoc_run()` is a thin
   convenience wrapper over that, not a second implementation.
6. **Build system: CMake.** Test framework: **Unity** (vendored).
7. **Modularity by concern.** `core` holds what every credential standard
   needs (TLV, APDU); each standard gets its own target. A reader that
   only derives a credential from an already-read key must not link the
   state machine.

## Module layout

```
core/include/asymcred/
  asymcred_types.h     # status codes shared by everything
  asymcred_tlv.h       # PKOC-dialect TLV (1-byte tag, 1-byte length)
  asymcred_apdu.h      # ISO 7816-4 short APDU build (case 4, case 2)/split
  asymcred_der.h       # strict DER reader + ECDSA DER -> raw R||S
  asymcred_crypto.h    # crypto HAL (consumer-supplied)

core/src/shared/
  tlv.c
  apdu.c
  der.c

pkoc/include/asymcred/
  asymcred_pkoc.h      # transaction state machine + credential derivation

pkoc/src/
  pkoc.c               # SELECT -> AUTHENTICATE -> verify state machine
  pkoc_credential.c    # 256 / 75 / 64-bit derivation from the X component

leaf/include/asymcred/
  asymcred_leaf.h      # transaction state machine, trust anchors, W40-2

leaf/src/
  leaf.c               # SelectApplication -> ReadData -> verify cert -> ISOInternalAuthenticate
  leaf_cert.{c,h}      # LEAF X.509 profile (private header)
  leaf_w40.c           # Open ID -> W40-2

tests/
  support/test_crypto.{c,h}  # real SHA-256 + scriptable, call-logging ECDSA stub
  support/leaf_vectors.h     # openssl-generated LEAF cert + signatures
  vendor/unity/              # vendored Unity (MIT)
  test_tlv.c  test_apdu.c  test_der.c
  test_pkoc.c  test_pkoc_credential.c
  test_leaf.c  test_leaf_cert.c  test_leaf_w40.c

card/                    # the card half: JavaCard applets + LEAF tool, Ant,
                         # JDK 8. Separate toolchain; not in the CMake build.

ci/                      # Azure Pipelines: entry point + one template
                         # per job. See "CI and releases" below.
cmake/toolchains/        # aarch64-linux-gnu.cmake (cross gate)
scripts/                 # PowerShell release tooling
docs/RELEASING.md        # what CI checks; how to cut a release
docs/spec/               # gitignored; drop spec PDFs/text here
```

### CMake targets

| Target            | Contents                                | Linked by         |
| ----------------- | --------------------------------------- | ----------------- |
| `asymcred::core`  | TLV codec, APDU helpers                 | everything        |
| `asymcred::pkoc`  | PKOC state machine + credential derive  | PKOC readers      |
| `asymcred::leaf`  | LEAF state machine, cert profile, W40-2 | LEAF readers      |

## The card side — `card/`

The **PKOC JavaCard applet** (`com.zbitsystems.pkoc.PkocApplet`) lives in
`card/`, copied from `../Cred-Bench/src/Applet/` on 2026-09-01. It was
already written and working; this was a relocation, not new development.
It builds and its 8 jCardSim tests pass from the new location.

The **LEAF Verified emulation** (`com.zbitsystems.leaf.LeafOpenApplet`,
package AID `F05A424C454146`, applet `F05A424C45414601`) was written here
on 2026-10-19. Real DUOX personalisation is NDA-only, so the user chose
JavaCard emulation: the applet answers the LEAF reader APDUs byte for
byte, generates its key on-card, and is personalised once (GET PUBLIC KEY
/ PUT CERTIFICATE / LOCK, CLA 80) by `card/tool/` — a JDK-8 program that
also creates the test root and reads any LEAF card over PC/SC with an
APDU trace. It must be installed as the **default-selected** applet,
because LEAF readers never ISO SELECT. Readers that fingerprint DUOX
(ATS / `GetVersion`) will tell it apart. 33 of the card side's 41
jCardSim tests are LEAF. `build/leaf.cap` is not committed. Cred-Bench
has no copy of any of this.

`card/tool/` is Apache-2.0 because it is under `card/`, and it contains a
complete Java LEAF *reader* (certificate validation plus challenge
verification). That was flagged to the user, not decided by them; if
they want reader logic kept under GPL/commercial, the tool moves out of
`card/`.

Java, Ant, JDK 8 — a completely separate toolchain from the C library.
See `card/README.md`. Not wired into the CMake build and should not be.

Three things to know before touching it:

- **`card/build/pkoc.cap` is committed on purpose.** `card/.gitignore`
  ignores `build/` except that one file. Cred-Bench embeds that exact
  artifact as a resource (`src/Core/Core.csproj`) to program blank cards
  at runtime. CAP files embed build metadata, so a rebuild is not
  byte-identical — do not overwrite it as a side effect of `ant build`.
- **`sdks/` and `lib/*.jar` are git-ignored** and must be fetched on a
  fresh checkout (the SDK clone alone is ~100 MB). `card/README.md` has
  the commands. To build without copying them in, override the paths:
  `ant -Djckit.dir=... -Dlib.dir=... test`.
- **`card/` is Apache-2.0 and stays that way** (decided 2026-09-01). The
  rest of the repo is GPL-3.0-or-later / commercial. The mix is
  intentional: PKOC is an open standard and broad adoption of the card
  applet is the goal, while the value capture is in the reader library.
  The two never link — different devices, no shared binary, arm's-length
  APDU protocol — so no combined work is created and the licenses cannot
  conflict. Full reasoning in `LICENSE.md`. Do not normalise the headers.
  If code ever moves between the two halves, direction matters:
  Apache-2.0 can be absorbed into GPL-3.0, not the reverse.
- **`ant test` depends on `build`, so it rewrites `build/pkoc.cap`.**
  Run it with `-Dbuild.dir=<scratch>`, or `git checkout card/build/pkoc.cap`
  afterwards. `ant tool` needs only a JDK; ant-javacard is loaded solely
  by the CAP targets.

### Still in Cred-Bench

The applet was **copied, not deleted**. `Cred-Bench/src/Core/Core.csproj`
embeds `..\Applet\build\pkoc.cap`, so removing it there breaks that
build. Retiring the Cred-Bench copy needs a decision from the user about
how Cred-Bench should get the CAP afterwards (repoint the csproj across
repositories, vendor the artifact, or a build step). Until then the two
copies are byte-identical and can drift — if you change the applet here,
say so.

## Reference material

- **Spec**: `docs/spec/PSIA-PKOC-NFC-Card-1.1.txt`, converted with
  `pdftotext -layout` from
  `H:\Drive\Z-bit\Documents\Access Control\PKOC\PSIA-NFC-Card_1.1-Approved.pdf`.
  Gitignored (see `docs/spec/.gitignore`), ~298 lines. Grep it rather than
  guessing at any tag, length, APDU field, or flow step.
- **More PKOC documents** in the same folder, not yet converted and not
  yet in scope: `PKOC Credential Spec v 1.03.pdf`, `pkoc-osdp-acu*.pdf`
  (the OSDP-transport binding), `PSIA_PKOC-ECDHE-v2*` (the v2/ECDHE
  direction), `PSIA_PKOC-OBF*`. Convert into `docs/spec/` when a task
  reaches them.
- **Cred-Bench** (`../Cred-Bench`) — behavioral oracle. `PKOCDetector.cs`
  does the reader half in C#; `PkocApplet.java` is the card half;
  `docs/PKOC.md` documents both. Useful for cross-checking. Note it
  implements identification-only mode (zeroed reader identifier, no
  signature requirement), so it is not a model for an access decision.
- **OSDP-Embedded** (`../OSDP-Embedded`) — the conventions this repo
  copies, and the consumer of the credentials this library produces.

## Facts pinned down from the spec

Things that were ambiguous until checked, recorded so nobody re-derives
them:

- **The card signs the transaction identifier and nothing else.** Not
  `txid || reader_id`, not the AUTHENTICATE command data. Spec flow step
  6 says so in prose, and the spec's own worked example was verified
  independently with openssl: the example signature is a valid
  ECDSA-P256-SHA256 over the raw 16 transaction-ID bytes. That vector is
  in `tests/test_pkoc.c`, along with the openssl-computed digest.
- **The SELECT response carries a *list* of versions**, "sorted by
  largest (most recent) first", not a single one. The reader picks. The
  library negotiates: caller preference order first, else the card's
  first entry.
- **The spec's protocol version is `0x0100`** (its "Variables" table and
  its example). The Cred-Bench applet reports `0x0101`. Both are handled
  — the library echoes whatever was negotiated and never hardcodes one —
  but do not "fix" one to match the other without asking.
- **Transaction identifier is 16 bytes** in the AUTHENTICATE command
  (hence the spec's fixed `Lc = 0x38`), even though the TLV table
  separately allows 16..65. We send 16.
- **Signature is raw R||S, 64 bytes**, explicitly "not the ASN.1
  encoding" (flow step 6).

### LEAF Verified

Sources: the LEAF Community onboarding guide
(github.com/LEAF-Community/leaf-verified-device-onboarding-guide), NXP's
`nxmw` middleware, Proxmark3, and the DUOX short datasheet
(`docs/spec/MF3EHx3_SDS-Rev1.1.txt`). Agreement across them is noted.

- **AID `0xF51CD6` goes on the wire LSB first: `D6 1C F5`.**
  SelectApplication `90 5A 00 00 03 D6 1C F5 00` answers `91 00`. The
  library also accepts `90 00` everywhere a DESFire OK is expected.
- **ReadData** `90 AD 00 00 07 02 off(3, LE) len(3, LE) 00`, file 2,
  plain DER at offset 0. The reader reads an 8-byte header, takes the
  length from the DER, and fetches the rest in ≤255-byte requests.
  `91 AF` means more frames; continue with `90 AF 00 00 00` (case 2).
  That is DESFire application framing, not ISO-DEP chaining, so it
  is in scope despite the rule below.
- **ISOInternalAuthenticate `Lc` is `0x16`, not `0x14`.** The guide's
  prose says `0x14`, but its own reference code sends `len(data)`, which
  is 22, and so does Proxmark3. The prose is the error. Full command:
  `00 88 00 00 16 80 00 7C 12 81 10 RndA(16) 00`.
- **The card signs `F0 F0 ‖ 80 00 ‖ RndB ‖ RndA`** (36 bytes: the
  OptsA TLV exactly as sent) with ECDSA-P256-SHA256 and returns
  `7C 54 81 10 RndB 82 40 R‖S`. Verified against an openssl-generated
  signature in `tests/test_leaf.c`.
- **The signature TLV must be exactly 64 bytes.** The guide's reference
  Python tolerates `82 44` by trimming. We reject it (`BAD_LENGTH`)
  until a real card is seen to send it.
- **Open ID = subject serialNumber (2.5.4.5)**, PrintableString or
  UTF8String, 1–12 decimal digits, < 2^38. **W40-2**: bit 0 is even
  parity over bits 1–19, bits 1–38 the Open ID, bit 39 odd parity over
  bits 0–38. Guide vectors: 160000000000 → `4A817C8000`, 1 →
  `0000000002`, 2^38−1 → `FFFFFFFFFE`.
- **The guide's key is NXP LEAF RootCAvE200** (P-256, pathlen 0), issued
  by RootCAvE500 (P-521, ecdsa-with-SHA512, self-signed). Verified with
  openssl against Proxmark3's `client/resources/duox_trust/nxp/` PEMs.
  It is `asymcred_leaf_anchor_nxp_e200`.
- **Validity dates are not checked.** Readers have no trusted clock, and
  test certificates use RFC 5280's 99991231235959Z. Do not add a date
  check without a clock source in the API.

**Open until a Wavelynx card is read** (`leaf-tool read --trace
--save-cert` captures what's needed):

1. Is the card certificate signed directly by E200, or is there an
   intermediate? The library verifies the card certificate against the
   anchors directly, so an intermediate means `UNTRUSTED`. A community
   note reports the guide's key failing where the on-card certificate's
   key worked.
2. Is file 2 plain DER at offset 0, as assumed, or padded or
   length-prefixed?
3. Does any card send the 68-byte (`82 44`) signature form?

## Coding rules

- C11. Freestanding-only headers (`<stdint.h>`, `<stddef.h>`,
  `<string.h>`, `<stdbool.h>`). No `<stdio.h>`, `<stdlib.h>`, no malloc,
  no globals, no thread-local storage.
- All public symbols prefixed `asymcred_`. Internal helpers `static`.
- Return `asymcred_status_t` from anything that can fail; never
  errno-style global state.
- No undefined behavior on invalid input. Decoders defend against
  truncated, oversized, and malformed data; they report errors, they do
  not crash.
- **Every source file starts with an SPDX header**, and the identifier
  depends on which half of the repo it is in — the licensing is
  deliberately mixed (see `LICENSE.md`):

  ```
  // SPDX-License-Identifier: GPL-3.0-or-later     <- core/ pkoc/ tests/
  // Copyright (C) 2026 Z-bit Systems, LLC
  ```

  ```
  // SPDX-License-Identifier: Apache-2.0           <- card/
  // Copyright (c) Z-bit Systems, LLC
  ```

  `#` comments for CMake, `//` for C, `/* */` for Java. `LICENSE.md` is
  canonical; do not write alternative license text into source files.
  **Never "normalise" a `card/` header to GPL** — the Apache-2.0 there is
  intentional, not leftover.

## Security rules specific to this library

These are not style preferences — getting them wrong produces a reader
that opens doors it should not.

- **A public key is only a credential once its signature has verified.**
  `asymcred_pkoc_result()` returns `ASYMCRED_ERR_INVALID_STATE` unless
  the transaction reached `_COMPLETE`, and a verification failure moves
  it to `_FAILED` instead. Do not add a path that hands out
  `pkoc->public_key` around that gate.
- **`require_signature = false` is enrolment/diagnostics only.** It
  exists because reading a key off a card is a real workflow. It must
  never become the default, and the result it produces
  (`signature_verified == false`) must never gate access.
- **The transaction identifier must come from a CSPRNG.** It is the only
  thing that makes the card's signature fresh; a counter or timestamp
  makes a captured response replayable.
- **Verification failure is not a soft error.** Do not degrade it to a
  warning, a retry, or a "signature unavailable" result.

## Testing

- Unity is vendored under `tests/vendor/unity/`.
- The crypto HAL is bound in `tests/support/test_crypto.c`: SHA-256 is a
  real implementation (with known-answer tests, including the 56-byte
  padding boundary), ECDSA verify is a scriptable stub that records its
  arguments. That proves the state machine's contract — including the
  exact digest handed to verification — but proves no verification maths,
  because the library contains none.
- 122 tests across 8 suites. The spec's worked example is reproduced byte
  for byte: both C-APDUs, both R-APDUs, the derived credentials. The
  LEAF certificate and both signatures in `tests/support/leaf_vectors.h`
  were generated with openssl (commands in its header comment). The
  ECDSA stub logs each call, so tests assert which key, digest and
  signature each verification received.
- When adding a codec or message, add a round-trip test and at least one
  negative test (truncated, wrong length, malformed).

## CI and releases

Added 2026-09-02, modelled on OSDP-Embedded but deliberately smaller.
Full detail in `docs/RELEASING.md`; the decisions worth not re-deriving:

- **Azure Pipelines, self-hosted only.** `ci/azure-pipelines.yml` is the
  entry point; the steps live in `build-c.yml` / `sanitize.yml` /
  `cross-arm64.yml`. Every job runs on the **Default** pool's Linux
  agents (the ones OSDP-Embedded provisions) — no Microsoft-hosted
  agents, by the user's decision. That pool is shared with
  OSDP-Embedded's jobs, so pushes to both repos queue rather than fan
  out.
- **Three jobs: gcc Release + ctest, ASan/UBSan + ctest, aarch64 cross
  (build-only).** The sanitizer job is not redundant with the first: it
  is what makes the decoders' negative tests evidence rather than
  decoration, since a one-past-the-end read normally passes silently.
  The cross job asserts the output is a real aarch64 ELF so a toolchain
  file that failed to take effect can't produce a green x86 build.
- **No Windows/MSVC job**, because the pool is Linux. MSVC coverage is
  `scripts/Check-Code.ps1` on the workstation, which is where this
  library is authored anyway.
- **No `package` job, and releases publish no artifact.** AsymCred has
  no crate and no binaries; a release is a green `v*` tag plus a GitHub
  Release, and GitHub generates the source archives. This was the user's
  explicit choice — do not add a packaging step without asking.
- **`ASYMCRED_WERROR` (default OFF) is the CI-only warnings-as-errors
  gate.** The strict warning set itself is always on. Keep it that way:
  a consumer building AsymCred in their tree must never be broken by a
  diagnostic from a compiler version we have not seen.
- **The canonical version is `project(asymcred VERSION x.y.z)` in the
  top-level CMakeLists.txt** — the only place in the repo carrying it.
  `card/build.xml`'s `version="1.1"` is the applet's CAP package
  version, a property of the PKOC standard, and must never be bumped by
  release tooling.
- **No pre-release versions.** CMake's `project()` VERSION rejects
  `-rc.1` and there is no second manifest to hold it, so `Set-Version.ps1`
  refuses them outright rather than recording a version that disagrees
  with its tag. This is the one place the release flow is narrower than
  OSDP-Embedded's.
- **`card/` is not in CI.** Separate toolchain, ~100 MB gitignored SDK.
  `ant test` stays a manual gate; the committed `card/build/pkoc.cap` is
  never rebuilt as part of a release.
- **Release flow**: `New-Release.ps1` (bump, verify, commit, tag, push)
  → wait for the tag build → `Publish-GitHubRelease.ps1`. Nothing in it
  is irreversible, so there is no approval-gated Release pipeline as
  OSDP-Embedded has for crates.io. A failed tag build is fixed forward
  with a new patch version; the tag is never moved.
- The pipeline templates short-circuit the redundant `main` build of a
  "Bump version to ..." commit (the tag build of the identical tree is
  the one that gates the release). Same trick as OSDP-Embedded.

## Out of scope (do not introduce without explicit user approval)

- Dynamic memory allocation, OS/RTOS calls, or I/O anywhere in `core/`
  or `pkoc/`.
- A vendored crypto library. The consumer supplies the primitives.
  (Binding micro-ecc *for tests only*, gated like OSDP-Embedded's
  `vendor/tiny-aes/`, would be a reasonable proposal — it would let the
  suite verify the spec's signature end to end instead of stubbing. Ask
  first.)
- Any credential standard other than PKOC (see decision 1).
- Host-side / OSDP-tunnelled operation (see decision 2).
- Extended-length APDUs, command chaining, `GET RESPONSE` (`61xx`/`6Cxx`).
  ISO-DEP reassembly belongs in the consumer's PCD driver; this library
  is handed complete APDUs. (DESFire `91 AF` additional frames are
  different: they are application-level and LEAF needs them.)
- BLE or UWB transports. PKOC 1.1 as implemented here is the NFC card
  specification.

## Building

No CMake or compiler on `PATH` in this environment. Visual Studio 2022
Professional ships both:

```powershell
$cmake = "C:\Program Files\Microsoft Visual Studio\2022\Professional\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe"
& $cmake -S . -B build-main -G "Visual Studio 17 2022" -A x64
& $cmake --build build-main --config Debug
& "$(Split-Path $cmake)\ctest.exe" --test-dir build-main -C Debug --output-on-failure
```

MSBuild skips a rebuild when a restored file keeps an old timestamp —
touch it (`(Get-Item path).LastWriteTime = Get-Date`) if a change seems
not to take.

`scripts/Check-Code.ps1` wraps all of this: it locates the VS toolchain
with vswhere (so a plain PowerShell works — no Developer Prompt needed)
and runs the CI gates. On Windows the sanitizer and cross-compile gates
report `SKIP`, not `PASS`.

GCC is available through WSL (Ubuntu, GCC 13.3) but CMake is not, so
compile by hand to check the strict GCC warning set:

```bash
wsl.exe -e bash -c 'cd /mnt/c/Users/work-tower/Projects/Z-bit/AsymCred &&
  for f in core/src/shared/*.c pkoc/src/*.c leaf/src/*.c; do
    gcc -std=c11 -Wall -Wextra -Wpedantic -Wshadow -Wconversion \
        -Wsign-conversion -Wstrict-prototypes -Wmissing-prototypes \
        -Wpointer-arith -Wcast-align -Wcast-qual \
        -Icore/include -Ipkoc/include -Ileaf/include -c $f -o /dev/null
  done'
```

The card side (JDK 8 and Ant, as in `card/README.md`) without the
`sdks/` and `lib/` copies:

```bash
CB=C:/Users/work-tower/Projects/Z-bit/Cred-Bench/src/Applet
ant -Djckit.dir=$CB/sdks/jc304_kit -Dlib.dir=$CB/lib -Dbuild.dir=<scratch> test
```

## When in doubt

Ask the user. The user prefers iterative agreement on architecture over
silently broadening scope.
