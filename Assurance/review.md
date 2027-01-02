# SIAP implementation and evidence review

**QRCS Corporation · Public evaluation edition · Engineering review closed 30 December 2026**

The Secure Infrastructure Access Protocol checks a provisioned credential and a passphrase at a local verifier. Successful verification returns one token and advances a pair of records. The application must make that change durable before granting access. This review follows the records through the code, identifies the observations that support each decision and distinguishes a successful local check from an external authorization.

| Reader question | Where the review answers it |
|---|---|
| What changed between the original build and the accepted source? | [Revision history](#revision-history-and-impact) and [four corrected findings](#maintenance-observations) |
| How did the verifier behave? | [Group definitions](#functional-evidence) and [observed assertions](#pa-04-evidence-review) |
| How were the stored bytes and logger checked? | [Three completed jobs](#frozen-public-execution) with nine passing observations |
| What did the paper establish? | [Correspondence with the implementation](#formal-correspondence) and [limits on formal acceptance](#formal-records) |
| Why is full qualification still open? | [Evidence requirements](#other-qualification-gates), [CodeQL review](#codeql-processing-and-review) and [six disabled jobs](#staged-public-jobs) |
| Which dependency results apply? | [Source identity](#component-source-identity) and [configuration limits](#configuration-and-control-decisions) |

[Assurance summary](README.md) · [Source and assertion register](source.json) · [Requirement decisions](campaign.json)

## Revision history and impact

The historical comparison follows the December changes through the measured source. The maintenance review then compares the revised files with that baseline. The [inventory](source.json) records the Git blob and SHA-256 of all 32 baseline files. The review covers all four implementation units, six headers, the C and Python test drivers, build definitions, workflows and accompanying public documentation.

| Revision | Observed change | Evidence consequence |
|---|---|---|
| [5a88232](https://github.com/QRCS-CORP/SIAP/commit/5a88232e061494d559521dd579b3d37203282bb9) | August reference tree. The earlier native interface had 23 function declarations. | Historical comparison only. |
| [8de8ef9](https://github.com/QRCS-CORP/SIAP/commit/8de8ef9b75a332637a44922bff6c8d12d76d642e) | Added the flat library tree and native regression. The nested source still had the August file identities. | The build entry point matters for this revision. |
| [72b4214](https://github.com/QRCS-CORP/SIAP/commit/72b42144090dd2c698924b992a744ba73b7fa5d9) | Updated CMake and workflows. The two source copies still differed. | Exclude these intermediate trees from current execution counts. |
| [9699f2d](https://github.com/QRCS-CORP/SIAP/commit/9699f2dbfc2f97dbedd6ad9ef0dbdcb429456c1e) | Synchronized all eight C and header files across the two library directories. | This is the comparison point for the earlier engineering review. |
| [9b64d59](https://github.com/QRCS-CORP/SIAP/commit/9b64d5991cc57858f2dc9264d666ba668f1d7d4c) | Removed the duplicate library and project, consolidated builds, revised the demonstration and added its POSIX regression. | The retained eight library files and native test have identical Git blobs to the previous revision. The Server and build changes require their own evidence. |
| [7fd32a2](https://github.com/QRCS-CORP/SIAP/commit/7fd32a20cd69a60abfa608c43edf68ef3119e4e7) | Updated only the project README. | The complete hosted matrix at this revision covers the consolidated code and build inputs. |
| [PA-02 `4c10dac`](https://github.com/QRCS-CORP/SIAP/tree/4c10dacb91262f3f6e25d810a8532cb102c86c8a) | Updated the demonstration diagnostics and title, two display strings and the record comments. | The source delta in [source.json](source.json) preserves the original file identities and records both replacement hashes. The application and shared header changed. |

The December library changes relative to August expose checked sealing, passphrase generation and hash derivation while retaining the legacy void adapters. Authentication now works on a private candidate. The logger has a separate existence helper for operations already under the mutex. The record codecs retain field-by-field encoding. The later consolidation preserved this library implementation byte for byte.

## Contract review

The technical reference was QRCS-SIAP-TS revision 1.3, sections 4–11 and Annexes A and B. All 26 declarations in [siap.h](../Source/SIAP/siap.h) and [server.h](../Source/SIAP/server.h) agree with Annex A after removing whitespace and the export annotation. At the measured revision `7fd32a2`, Annex B matches the Git bytes of `siap.c`, `siap.h` and `server.c`. For `server.h`, the SHA-256 of the Git file begins `e5fec45b`. Converting only LF to CRLF produces the full Annex B digest `0909e1cbc4184a320cc846e0b3eaf2cf0c5448e4d07410fb6669f1539eb453b3`. The current `server.h` retains those Git bytes. The separate edits to `siap.h` intentionally change its digest while preserving all declarations.

| Profile | Configuration string | Leaf | Sealed device record | Verifier tag | Server record |
|---|---|---:|---:|---:|---:|
| RCS-256 | `r02-siap-rcs256-keccak256` | 32 | 32,828 | 84 | 78 |
| RCS-512 | `r01-siap-rcs512-keccak512` | 64 | 65,628 | 148 | 142 |

All lengths are bytes. A 16-byte device identity followed by a four-byte big-endian index forms the 20-byte key identifier. The server identity occupies the first six bytes of the device identity. The core uses a 64-bit little-endian expiration. Both profiles use 1,024 leaves. Profile choice is fixed at build time and applies to the consumer as well as the library.

| Implementation | Inspection result and scope |
|---|---|
| [Record I/O](../Source/SIAP/siap.c#L66) | Six codecs check minimum capacity before transferring fixed fields. Decoders read a prefix. The [file reader](../Source/Server/appsrv.c#L348) checks exact size and transferred count. Record decoding alone establishes no authenticity. |
| [Issuance](../Source/SIAP/server.c#L443) | Tree generation sets the device identity, creates the leaves and returns the counter to zero. The server key uses ACP and an expiry derived from the clock. The caller supplies unique identities and associates each credential with the correct issuer. |
| [Factors](../Source/SIAP/server.c#L548) | Checked generation counts the NUL in the output capacity. Checked derivation takes 1–256 bytes, applies profile-specific preprocessing and SCB at the specified cost settings, and requires a nonzero output. The verifier tag stores a derived verifier. The authentication call receives the previously derived hash. |
| [Sealing](../Source/SIAP/server.c#L112) and [opening](../Source/SIAP/server.c#L329) | Both use the same context fields and profile. RCS processes the plaintext tree length. The sealed allocation additionally reserves the profile tag. The routines copy successful results from temporary buffers and dispose of QSC state. |
| [Authentication](../Source/SIAP/server.c#L184) | For disjoint caller-owned buffers, the function clears the token output, checks identifiers, time, counter and verifier, then opens a candidate and compares its tree and selected leaf. [Advancement](../Source/SIAP/siap.c#L235) erases the consumed plaintext leaf. Checked resealing precedes publication of the advanced records and token. The copy sequence assumes serialized access. |
| [Auxiliary operations](../Source/SIAP/server.h#L65) | Regeneration and plaintext extraction expose narrower operations. Extraction advances a decrypted tree. Tag verification compares a tree digest. Neither performs the complete authentication operation. Use the checked entry points when a caller needs success status. |
| [Logger](../Source/SIAP/logger.c#L71) and [status conversion](../Source/SIAP/siap.c#L259) | Logger access uses the configured mutex. The caller serializes initialization and disposal against all other operations. Status text is static. Log output is best effort and only suitable for non-secret messages. |
| [Server](../Source/Server/appsrv.c#L272) | A single-process demonstration uses platform-specific storage, checks record presence, prepares the records and brackets writes with a pending marker. It prints the generated disposable passphrase after enrollment succeeds. It discards the returned token after the demonstration. A marker indicates a store requiring operator attention. |

The [common header](../Source/SIAP/siapcommon.h) provides platform, linkage and debug definitions. [appsrv.h](../Source/Server/appsrv.h) selects local filenames. Both profiles use the same names, so evaluation accounts or stores must be separate. The [overview header](../Source/SIAP/doxymain.h) is descriptive. API preconditions in the public headers govern callers, including the non-overlap requirement. All 11 C and header files and the Python driver carry matching QRCS-PREL notices after removing encoding and language delimiters.

## Functional evidence

The six [hosted builds](README.md#retained-execution-results) each passed one registered suite. The table describes the contents of the test program. A suite summary alone cannot show which conditional cases ran. The separate Windows logs identify ten passes and three skips per profile. The four Linux and macOS runs also recorded seven Server scenarios each.

The [C driver](../Tests/siaptest.c#L810) calls each enabled test directly. Its code names 17 of the 26 public functions. Authentication also calls `siap_increment_device_key` and `siap_server_verify_device_tag`. Seven public functions fall outside the native driver call paths. They are the three void compatibility adapters, plaintext extraction, `siap_get_error_description`, `siap_log_error` and `siap_log_system_error`. The Server uses the last of these. Source references do not measure executed lines or branches.

| Group suffix under 01.01 | What is checked | Limit on the result |
|---|---|---|
| 001–003 | Historical serialized digest, field round trips, one-byte-short buffers, selected invalid inputs and error conversion | The stored digests establish compatibility with the regression baseline. Their generation by an independent implementation is unverified. |
| 004–006 | Generated key metadata, printable passphrase, derivation and verification, reused device storage | Functional checks provide no statistical entropy estimate. |
| 007–009 | Expected first token, leaf clearing, stale device against current tag, rejected factor, altered record, expiry and exhaustion | Group 008 compares both records after the wrong factor. Group 009 counts once for all 1,024 transitions and the exhaustion check. |
| 010 | Logger initialization, append, message bounds, reset and disposal | Size checks and sequential behavior only. |
| 011–013 | Selected allocation and entropy failures, clearing, preserved records and retry behavior | GNU linker wrapping applies only in the configured builds. |

The [Python driver](../Tests/serverdemo_test.py#L181) uses an isolated home directory. It checks invalid identity, enrollment, failed and successful authentication, record lengths, pending state, incomplete enrollment and interrupted writes. The four hosted POSIX logs contain all seven pass lines, including the denied-write scenario that the driver skips under root. On Windows the workflow builds Server and runs the native solution test. It does not exercise the Windows demonstration interactively.

The [Makefile](../Tests/Makefile) and [CMake](../CMakeLists.txt) select the same 16 QSC source modules. The [library Makefile](../SIAP/Makefile) builds a static archive for a matching external QSC. The [Visual Studio solution](../Source/SIAP.sln) includes the library, QSC, Server and SIAPTest. The [shared settings](../Source/SIAPProfile.props) select and separate SIAP profile outputs. The measured Windows solution runs used x64 Release on the hosted VS 2026 image. They do not qualify a specific VS 2022 installation, Debug or x86 builds.

## Maintenance observations

| ID | Observation | Disposition |
|---|---|---|
| SIAP-01 | Earlier enrollment failures all reached one file-copy diagnostic. | Corrected in [enrollment](../Source/Server/appsrv.c#L507). Nine fixed messages identify input, path resolution, existing or inaccessible records, server key generation, passphrase generation, derivation, sealing, serialization and publication. The first failure selects the message. |
| SIAP-02 | The tag description omitted the verifier. The server record description listed a device key. | Corrected the [tag and server key descriptions](../Source/SIAP/siap.h#L415) to match the existing fields. No field or layout changed. |
| SIAP-03 | The banner used a different first word for SIAP. Two status messages contained editorial errors. | The [banner](../Source/Server/appsrv.c#L145) now reads “Secure Infrastructure Access Protocol”. The [status table](../Source/SIAP/siap.h#L362) and related enumeration text use the corrected wording. Numeric values remain unchanged. |
| SIAP-04 | The former README omitted the optional Server from its inventory, listed an incomplete macOS matrix and used a [CTest option introduced in 3.20](https://cmake.org/cmake/help/v3.20/release/3.20.html#ctest) with a CMake 3.15 minimum. | Corrected in the project README using the verified runs and [CMake 3.15 directory command](https://cmake.org/cmake/help/v3.15/manual/cmake.1.html). |

### Change verification

The revised enrollment function retains the original order of generation, serialization, publication and cleanup calls. Each stage runs only if the preceding one succeeded. The [failure branch](../Source/Server/appsrv.c#L625) sends the fixed stage message to the existing best-effort logger. A logging failure does not change the enrollment result. The nine messages contain no supplied identifiers, paths or credential bytes. The test drivers, public signatures, record layouts, profile constants and repository notices remain unchanged.

The public syntax check used GCC 14.2.0 and the measured QSC headers with GNU C11, `-DNDEBUG -Wall -Wextra -Wpedantic -Werror -fsyntax-only`. The translation units were `appsrv.c`, `siap.c` and `server.c`, with the default profile and then `SIAP_EXTENDED_ENCRYPTION`. Both checks completed successfully. No binary was linked or executed. Earlier tests checked status and record effects. Their assertions do not verify the new diagnostic wording.

## Retained evidence decisions

The baseline review verified the original hosted archive manifest, 18 job log digests and the four earlier ISA logs. It found the two original compatibility digests in several generations of the native driver. They establish continuity of the fixture. The separate AT-15 drivers supply independent specification-derived bytes.

| Requirement | Disposition | Basis and boundary |
|---|---|---|
| DR-10 | Scoped | Sections 4–8 of the specification and the paper’s assumptions 1–8 map to the profile labels, fixed fields, checked seal and successor state. The dependency reports cover component contracts. Unique issuance, a trusted issuer, current persistent state and exclusive mutation remain external premises. |
| SR-09 | Scoped | The enrollment path preserves failure status and the cleanup sequence. Logging uses the first failed stage. The synchronous API has no cancellation handle. |
| SR-10 | Scoped | [Logger operations](../Source/SIAP/logger.c#L175) for existence, printing, reading, reset, size and writing each use a lock and unlock pair. The [lifecycle contract](../Source/SIAP/logger.h#L112) requires externally serialized initialization and disposal. AT-11 tracks concurrent execution separately. |
| SR-12 | Scoped | [Comparison and error handling](#sr-12-comparison-and-error-handling) covers source-level comparison lengths, index selection, status reporting and output handling. |
| SR-15 | Scoped | Existing notices match. The changed blocks follow the project control-flow and documentation conventions. The record comments agree with declarations. Tests still use direct sequential calls. |
| AT-06 | Scoped | [Group 007](../Tests/siaptest.c#L424) checks a mismatched identifier. The [file reader](../Source/Server/appsrv.c#L348) requires exact sizes and each record class differs in size across profiles. Four POSIX logs show rejection of altered device file lengths. AT-15 subsequently checked both profile lengths for each record class. The library codecs accept fixed prefixes. |
| AT-07 | Inapplicable | SIAP has no session handle, peer message stream or cross-session dispatch. This matches FP-18. The caller owns distinct credential records. This decision gives no multi-credential execution credit. |
| AT-11 | Scoped | [Group 010](../Tests/siaptest.c#L594) covers sequential lifecycle. The [logger job](https://github.com/QRCS-CORP/SIAP/actions/runs/52842827524/job/163580553758) covers concurrent writes between exclusive setup and disposal. |
| AT-15 | Scoped | [Independent fixtures](Campaign/records.c) matched both profiles in both directions. The [Server reader](Campaign/framing.c) distinguished all three file classes by profile length. There is no peer transport in this edition. |

### PA-04 evidence review

**30 December 2026 · Public RCS-256 and RCS-512 · Internal engineering review.** The criteria below come from the existing specification, paper and native assertions. The review traces the results back to the measured code and limits each conclusion to the evidence available. No new test, proof or repair contributed to these decisions.

The [Windows RCS-256](https://github.com/QRCS-CORP/SIAP/actions/runs/51224673225/job/158222921349) and [Windows RCS-512](https://github.com/QRCS-CORP/SIAP/actions/runs/51224673225/job/158222922196) solution logs at `7fd32a2` both report **PASS** for 01.01.007, 008 and 009. The assertion IDs identify the conditions inside those groups. The log records a single verdict per group. The library implementation files, regression driver and build settings match the reviewed revision. The edited status text and Server diagnostics receive inspection credit only.

| Retained group | Criterion and observed result | Evidence boundary |
|---|---|---|
| [007](../Tests/siaptest.c#L438) | S07.2 checked the first token against the issuer derivation and both KIDs at index 1. S07.3 reopened the updated tree and found its first leaf zeroed. S07.4 returned `siap_error_identity_mismatch` and a zero token for the stale device. | The expected token comes from the same library. The erasure check covers the updated plaintext. |
| [008](../Tests/siaptest.c#L483) | S08.2 returned `siap_error_passphrase_unrecognized`, preserved both records byte for byte and cleared the token. S08.3 returned `siap_error_decryption_failure` for the altered MAC and checked a zero token. S08.4 returned `siap_error_key_expired`. | Only S08.2 compared both records. S08.4 asserted status alone. MAC rejection and the separate tree-digest check occur at different stages. |
| [009](../Tests/siaptest.c#L520) | S09.2 completed all 1,024 advances with matching KIDs and the expected next index. S09.3 returned `siap_error_token_not_created` and a zero token at exhaustion. | One lifecycle per group. The driver inspected counters and outputs. It captured no seal key or nonce values. |
| [011](../Tests/siaptest.c#L690) | The historical SIAP-08 public-core logs explicitly record **PASS** in both profiles across four Linux builds. S11.2 requires denial, unchanged records and a zero token under selected allocation failures. S11.3 requires a successful retry. | Both Windows solution logs mark 011 **SKIP**. Later [Linux suite evidence](#coverage-and-fault-attribution) supports inclusion of the wrapped cases at suite level. |

The [execution ledger](hosted.json) records the primary job log sizes and hashes. The [register](campaign.json) identifies the retained archives, the four historical public-core records and the exact literature editions. These results are reused across claims without adding observations.

#### SR-12 comparison and error handling

**Criterion.** Paper §8.6 and Algorithm 1 steps 14 and 24 require verifier and token comparison in constant time with respect to secret values. This inspection checks whether SIAP passes complete, fixed-width fields to QSC’s documented constant-time comparison API. Specification §§9.1 and 10.3–10.4 separate the local library status from the application’s outward response. For a valid output buffer, Annex A.12 requires a zero token on failure and publication only after success.

**Source decision.** Both profiles use the pinned [QSC comparison contract](https://github.com/QRCS-CORP/QSC/blob/afa3f060f58397181ecb115b35e7ce38d414e0d4/Source/QSC/intutils.h#L660). The [nonzero hash check](../Source/SIAP/server.c#L71), [verifier](../Source/SIAP/server.c#L224), [tree digest](../Source/SIAP/server.c#L710), [selected leaf](../Source/SIAP/server.c#L252) and [direct hash check](../Source/SIAP/server.c#L680) use profile-sized comparisons and interpret zero as equality. The implementation checks the counter from the record KID against 1,024 before indexing the tree. Verification outcomes select distinct status paths. [Authentication](../Source/SIAP/server.c#L194) clears the writable token first and confines updates to a candidate until checked resealing succeeds.

The [evaluation Server](../Source/Server/appsrv.c#L466) receives the enum and can replace success with a file-publication error. It passes the local status to a [best-effort logger](../Source/SIAP/siap.c#L278) using a [fixed description](../Source/SIAP/siap.c#L321). Applications own log access and the non-secret response shown to an untrusted requester. The scoped decision covers these source contracts and the selected outcomes in groups 007–009 and 011. The QSC declaration and functional outcomes supply no SIAP timing statistics or optimized-image verdict.

### Formal correspondence

The [formal paper](https://qrcscorp.ca/documents/analysis/siap_formal.pdf) and [technical specification](https://qrcscorp.ca/documents/specification/siap_specification.pdf) both date from 7 December 2026 in the reviewed editions. The [register](campaign.json) identifies each reviewed copy by its SHA-256 digest. The review distinguishes three events.

| Event | Paper and specification | Source boundary |
|---|---|---|
| Issuance | Paper §§3.2–4.1 and specification Annex D.2–3 | [Generate the tree and tag](../Source/SIAP/server.c#L443) at index zero, then [seal the credential](../Source/SIAP/server.c#L112). The issuer supplies a unique identity. |
| Core success | Algorithm 1 and specification Annex A.12 | The [caller derives the hash](../Source/SIAP/server.c#L615) before [authentication](../Source/SIAP/server.c#L184). The core checks the current pair, verifies the candidate, [consumes the leaf](../Source/SIAP/siap.c#L235) and [publishes only after resealing](../Source/SIAP/server.c#L261). The caller owns the buffers and serializes access. |
| Reservation and grant | Paper §4.4, assumptions 6–7, Theorem 3 and Remark 1 | An external authority must commit irreversible consumption before use. The demonstration [marks interrupted publication](../Source/Server/appsrv.c#L472). It supplies neither an independent monotonic authority nor an access decision. |

The first four decisions establish a reachable example, stale-record rejection, advancement and file framing. PA-04 applies the same event definitions to the other four applicable properties below.

| ID | Supported conclusion | Limit |
|---|---|---|
| FP-01 | Under Theorem 1, choose an honestly issued live pair at index 0, valid server key, correct factor, disjoint buffers and successful operations. Algorithm 1 returns the first token with both identifiers at 1. [S07.2](../Tests/siaptest.c#L444) witnesses this outcome. | This constructs an honest run in the paper. Formal acceptance requires a reachable trace under the rules and restrictions of the accepted model. |
| FP-06 | Under Algorithm 1 steps 5–7, an unchanged device at index `i` and the current tag at any later index `j` have different four-byte index fields. The full identifier check denies the stale record. [S07.4](../Tests/siaptest.c#L453) also checks the cleared output. | Theorem 3 applies after a durable reservation with exclusive writers and a nondecreasing, nonforking authority. Restoring both records falls outside this reasoning. |
| FP-16 | For a synchronized live pair at `i < 1024`, Theorem 1 and steps 26–35 yield a sealed pair at `i + 1`. [S07.3](../Tests/siaptest.c#L451) checks erasure. [S09.2–3](../Tests/siaptest.c#L525) check all advances and rejection at 1,024. | This covers the successful in-memory transition. S08.2 and S11.2 supply selected failure observations. Full transition and failure invariants still require formal acceptance. |
| FP-17 | For stable, complete files the sets of allowed lengths are disjoint across profiles. The [Server](../Source/Server/appsrv.c#L348) requires exact size and complete transfer before decoding each record. No unchanged canonical file can satisfy the other profile’s size check. | Applies only at this boundary. The [prefix codecs](../Source/SIAP/siap.c#L66) rely on callers for framing. AT-15 confirms this length check in both builds. |

#### FP-02 local credential authentication

**Criterion and decision.** Accept the following necessary conditions for a successful local call under paper §4.2, specification §§8.1–8.3 and Annex A.12. Assume an honestly provisioned identity, trusted issuer key and clock, authoritative current tag, correctly derived input hash, conforming QSC operations and exclusive access to disjoint buffers.

The [only assignment of success](../Source/SIAP/server.c#L267) requires matching KIDs, valid time and an in-range index. The [remaining path](../Source/SIAP/server.c#L222) requires a matching verifier, authenticated opening, matching tree digest and equality between the selected leaf and the issuer-derived token. The core advances and reseals the candidate before copying either successor and the token to the caller. The failure paths leave the caller’s records in place. Group 007 supplies a successful witness and group 009 exercises the full progression.

This establishes which checks a local success necessarily passed. The issuer-to-credential relationship is a provisioning premise. The core authenticates no remote endpoint or human identity and grants no access. A universal proof of authorized origin remains outside this decision.

#### FP-07 credential rejection and leaf prediction

**Criterion and decision.** For the FP-02 event, require denial of the stale device, wrong derived factor, altered MAC and expired record in groups 007 and 008. Both profiles met those assertions with the output and state checks recorded above. The altered MAC case supplies evidence only for authenticated opening.

Paper §§6.2 and 7.2, Theorem 2, give a separate design result under assumption 1. With a secret base key, distinct non-target observations, an unexposed target KID, no target-dependent leakage and at most `q` distinct guesses, the paper bounds leaf prediction by the keyed cSHAKE distinguishing advantage plus `min(1, q / 2^λ)` for a λ-bit leaf. This narrower experiment supplies no probability bound for unauthorized credential acceptance. The scoped decision credits the stated conditional argument and the recorded denials separately.

#### FP-19 custody and exposure

**Criterion and decision.** Apply paper §§5.2–5.3, 7.4–7.5 and 11 and specification §10.4 to each event. The supported conclusion identifies which premises must hold and when a claim ceases to apply.

| Event or material | Consequence for the engineering claim |
|---|---|
| Sealed device alone | The paper’s §7.4.1 ciphertext-only argument depends on the assumed passphrase distribution, derived schedule, metadata binding and RCS conditions. It supplies no concrete strength estimate for a human-selected passphrase. |
| Verifier tag, alone or together with the device | The [tag generator](../Source/SIAP/server.c#L478) stores the KID, tree digest and derived verifier. The verifier is separate from the sealing precursor. The tag requires protection. Disclosure of the matching commitment places the combined case outside the ciphertext-only argument. |
| After a successful advance | S07.3 establishes removal of the consumed leaf from the updated plaintext tree. The result covers neither retained copies nor earlier outputs. |
| Loss of the issuer base key | Assumption 8 ends the authentication claim for credentials under that key. No forward secrecy for prior leaves or recovery guarantee follows from local erasure. |
| Rollback or loss of exclusive ownership | A restored or forked authority invalidates assumption 6. Concurrent unfenced updates invalidate assumption 7. The external operator owns recovery and any subsequent grant. |

These are custody limits on the supported events. The paper supplies no general, time-indexed proof of security after disclosure.

#### FP-20 sealing context progression

**Criterion and decision.** Under paper §§3.3, 4.1–4.4 and 7.1 and specification §§7.1–7.3, consider one unique device identity, one honest issuance, fixed profile, one seal per state and serialized forward progress without rollback. The initial KID ends in `BE32(0)`. [Advancement](../Source/SIAP/siap.c#L235) writes `BE32(i + 1)` before [resealing](../Source/SIAP/server.c#L258). The largest successor is 1,024. Every index from 0 through 1,024 has a distinct four-byte encoding in the same field.

The [metadata encoder](../Source/SIAP/server.c#L83) concatenates the seal label, KID and little-endian expiry. [Sealing](../Source/SIAP/server.c#L133) prefixes the server salt for derivation and supplies the metadata as RCS initialization information. Different index bytes therefore give distinct derivation contexts across the 1,025 states of a complete honest lifecycle. Groups 007 and 009 witness the counter transitions.

Distinct inputs do not prove distinct derived outputs. Assumption 4 requires nonce uniqueness for a fixed key. Theorem 3 counts irreversible reservations, whereas the caller can invoke sealing separately. The conclusion excludes repeat seals, retries at the same state, duplicate issuance and rollback. Key and nonce uniqueness across all invocations remains unproved.

#### Challenge review and full formal decision

A second internal review checked the group-level verdicts against the assertion bodies, the comparison contract against the callable API and the paper’s assumptions against each published claim. It separated local success from authorization, prediction from credential acceptance, erasure from post-compromise protection and context progression from output uniqueness. No new finding or repair arose from the assessment.

The [register](campaign.json) preserves the earlier decision on all eight applicable formal objectives. **Zero receive full formal credit.** The `rejected` value applies to the sufficiency of the submission for that gate. No product failure was inferred. Full formal credit requires accepted statements, assumptions, a reachable witness, proof outcomes and source correspondence under QRCS-PSAAS 1.1 §§4–5. SIAP has no key exchange. No new proof or alternative method is attributed to this review.

### Record conformance

Specification §6.2 and Tables 4–6 give the following zero-based byte positions. The review compared each field with the corresponding encoder and decoder in [siap.c](../Source/SIAP/siap.c#L66). Each row lists field starts in order, followed by total bytes in parentheses.

| Record and field order | RCS-256 | RCS-512 |
|---|---|---|
| Device — sealed tree including MAC, KID, expiry | 0, 32800, 32820 (32828) | 0, 65600, 65620 (65628) |
| Tag — KID, tree hash, verifier | 0, 20, 52 (84) | 0, 20, 84 (148) |
| Server — base key, SID, salt, expiry | 0, 32, 38, 70 (78) | 0, 64, 70, 134 (142) |

The retained Windows job logs 158222921349 and 158222922196 print the exact default and extended labels listed in the [contract review](#contract-review). The four historical public-core logs also print both labels. Each KID ends with a big-endian 32-bit index at relative offset 16. Each expiration is a little-endian 64-bit value. [S01.3](../Tests/siaptest.c#L248) checks a historical digest of all three records and [S02.2–4](../Tests/siaptest.c#L278) check round trips. Neither supplies independently generated bytes. Section 11 distinguishes this inspection from execution.

## Public conformance evidence

The conformance drivers answered two questions that the suite totals could not resolve. They compared the format against independently constructed bytes and observed the logger while both writers were active. Each observation below belongs to a single job, profile and attempt.

### Frozen public execution

[Run 52842827524](https://github.com/QRCS-CORP/SIAP/actions/runs/52842827524) completed all three jobs on the first attempt at [`c77b910`](https://github.com/QRCS-CORP/SIAP/tree/c77b91044463d9fcad7e2911ab8b07e064396d9d). The source tree matches `4c10dac`. The jobs used the pinned QSC revision and Ubuntu 24.04 image `20261129.29.1`, Clang and LLVM 18.1.3, CMake 3.31.6 and Ninja 1.13.2. Each archive contained the exact frozen job definition and the same manifest digest.

**AT-15** — Both [record builds](Campaign/records.c) compared device, tag and server bytes in both directions. Device and tag checks covered indices 0, 1023 and 1024. Each profile exercised all six codecs. Each [framing driver](Campaign/framing.c) called the actual Server file reader six times. It accepted the local length and rejected the opposite length for each record class. The fixtures use public patterns. The raw codecs retain their prefix contract.

**AT-11** — The [logger driver](Campaign/logger_overlap.c) used two writers in 64 synchronized rounds. The writer outcomes, 128 complete records, end of file and cleanup all passed. Initialization preceded worker creation. Disposal followed the join. The logger implementation and threading inputs are shared by both profiles. This result applies to active logging only. Credential mutations remain serialized by the caller.

| Driver and source | Profiles observed | Lines covered | Branches covered |
|---|---|---:|---:|
| Records in `siap.c` | 256 and 512, each | 94 / 151 | 18 / 50 |
| File admission in `appsrv.c` | 256 and 512, each | 4 / 426 | 3 / 198 |
| Logger in `logger.c` | 256, shared logger | 106 / 183 | 27 / 78 |

The five LLVM exports agree with the recorded checksums. These counts describe individual driver and file pairs. Overlapping lines and branches cannot be added to compute overall coverage. The record jobs used ASan and UBSan with leak detection. The logger used a separate TSan build. No sanitizer diagnostic appeared in the captured executions. The artifact upload action emitted Node runtime deprecation notices. Uploads and integrity checks succeeded.

The [ledger](hosted.json) records all nine passing verdicts by test ID. The [register](campaign.json) retains the frozen plan unchanged and points to the execution outcomes. QRCS checked archive sizes, ZIP integrity, all 45 internal payload digests, source and tool identities, driver exit codes and verdicts against the plan. Binary digests come from the runner. The archives contain coverage data and logs without executable binaries.

### Other qualification gates

**30 December 2026 · Retained evidence decision.** The owner’s scoped acceptance stands. The frozen public run is complete. The [register](campaign.json) separates seven pending disciplines from the eight formal properties with scoped conclusions. The table groups related evidence under the existing six entries in `execution_manifest.unscheduled_evidence`. Each row describes a qualification condition. No row authorizes or counts a job.

| Existing evidence area | What the review settled | What still prevents full credit |
|---|---|---|
| Integrated diagnostics, coverage and failure handling | Keep the instrumented record, file and logger results, the named fault outcomes below and the prior platform suites. | The authentication path lacks integrated memory, undefined-behavior and leak evidence. The distinct tree-digest failure and state postconditions remain unobserved. Whole-product feasible coverage and material failure-path dispositions are incomplete. |
| Static analysis | Both CodeQL matrices completed. The version and language match the shared control. | Recover the product review decisions for both uploads per configuration. The optional Server and subsequent maintenance delta lack matching analysis. A reviewed Clang static analyzer record is also absent. |
| Record input | SIAP accepts stored bytes and has a file reader. This keeps the input requirement applicable even without a transport. The independent fixtures settle representation and length checks. | No qualifying record-input campaign with a prior budget, actual executions, corpus, duration, coverage and disposition of outcomes was recovered. |
| Bounded verification | The fixed record widths, 1,024-leaf limit and caller ownership define relevant bounds. The full lifecycle is an execution witness. | Missing property outcomes for the selected bounds, ownership and state obligations, including assumptions and justification of unwinding. |
| Timing and optimized code | [SR-12](#sr-12-comparison-and-error-handling) settles the source and observable-error review. | The evidence contains neither SIAP measurements with controls, repetitions, samples, statistics and a prior threshold nor a verdict tied to a specific optimized image, flags, ISA and analysis assumptions. |
| Formal correspondence | The [eight scoped conclusions](#formal-correspondence) stand. The paper supports the exact statements described there. | No accepted proof record or approved equivalent covers the eight full objectives. A common account may support all eight with separately identifiable conclusions. |

#### Coverage and fault attribution

Each of the two [framing](Campaign/framing.c) reports includes `server.c` with **0 of 368 lines, 0 of 158 branches and 0 of 18 functions** executed. The raw records are `framing-coverage.json` in artifacts [18278791659](https://github.com/QRCS-CORP/SIAP/actions/runs/52842827524/artifacts/18278791659) and [18278452277](https://github.com/QRCS-CORP/SIAP/actions/runs/52842827524/artifacts/18278452277). The ordinary native suite demonstrably reaches authentication. That path cannot be removed as infeasible because the framing driver never calls it. The five separate exports supply no combined product denominator. Feasible totals remain unknown. The 95% line and 90% branch targets stand.

The [Linux 256](https://github.com/QRCS-CORP/SIAP/actions/runs/51224673225/job/158222921728) and [Linux 512](https://github.com/QRCS-CORP/SIAP/actions/runs/51224673225/job/158222921879) builds selected GNU 15.2.0. At the measured revision, [CMake](https://github.com/QRCS-CORP/SIAP/blob/7fd32a20cd69a60abfa608c43edf68ef3119e4e7/CMakeLists.txt#L91) enables wrapping on Linux with GNU or Clang. The [driver](../Tests/siaptest.c#L936) includes groups 011–013 in its [exit status](../Tests/siaptest.c#L995). Both `SIAPCore` suite verdicts therefore support inclusion of the wrapped assertions. The logs suppress successful group output. The explicit group verdicts remain in the historical Linux records. The Windows skips stand. No observation has been added.

| Retained assertion or scenario | Credit and boundary |
|---|---|
| [011](../Tests/siaptest.c#L690) and [012](../Tests/siaptest.c#L731) | Selected authentication allocation failures preserve the pair and zero the token. The derivation case checks cleared output and failed verification. Direct sealing failure preserves the original device. The recorded retries succeed. |
| [013](../Tests/siaptest.c#L771) | Failed key generation, partial passphrase generation and unusable entropy exercise clearing and termination. Host entropy availability remains external. |
| [POSIX Server](../Tests/serverdemo_test.py#L133) | An outstanding marker prevents use. Incomplete enrollment preserves the verifier. A denied device write leaves a marker and blocks subsequent use. Durable recovery remains an integration responsibility. |
| [008](../Tests/siaptest.c#L483) | Wrong-factor rejection checks both records and the output. RCS authentication failure checks the status and output. Expiry checks the status. None of these cases establishes the separate tree-digest decision. |

Under specification §§8–9 and 11, Table 12 and Annex A.12, the missing KHash outcome is `siap_error_token_tree_invalid` with both caller records unchanged and the valid token buffer cleared. The paper’s Algorithm 1 distinguishes authenticated opening from the subsequent tree comparison. This is one functional evidence gap within AT-03 and SR-08. The specification prescribes no separate workflow. The other named failure observations remain credited at their existing boundaries.

#### Static and formal records

##### CodeQL processing and review

Both CodeQL runs used SIAP `7fd32a2`, QSC `afa3f06` and CodeQL 2.27.7. Each covered the same six combinations of Ubuntu, macOS and Windows with RCS-256 and RCS-512.

| Run | Check suite | Completed uploads | Attached workflow artifacts | Reviewed result |
|---|---|---:|---:|---|
| [Push 51224673341](https://github.com/QRCS-CORP/SIAP/actions/runs/51224673341) | 138401805196 | 6 of 6 | 0 | Unavailable |
| [Scheduled 52047349643](https://github.com/QRCS-CORP/SIAP/actions/runs/52047349643) | 140711151450 | 6 of 6 | 0 | Unavailable |

Each retained log records SARIF export, upload and completed processing. Each reports **8 of 11 C files scanned**. The counts identify neither the files nor their union. The [manual analysis](../.github/workflows/codeql-analysis.yml) uses the [default Server-off setting](../CMakeLists.txt#L68). The optional Server and applicable maintenance changes still need coverage evidence.

The [register](campaign.json) records the log lines, categories and processing times under `reconciliation.codeql_receipts`. Match each job ID to the [original ledger](hosted.json) for its log digest. The logs contain no SARIF payload or review decision. GitHub check summaries and artifact inventories supply no alert totals. **The review disposition for each of the 12 uploads remains pending. Alert counts are unknown.** A dated reviewer record covering both sets of six categories can settle this item without a replay. It must identify the revision, outcomes and unresolved decisions. A current branch total cannot establish historical review.

##### Formal records

The formal review retained the following distinctions under the adopted template. The [formal decisions](#challenge-review-and-full-formal-decision) and all eight original property IDs remain in force.

| Objective | Missing part of the full statement |
|---|---|
| FP-01 and FP-16 | Reachability under the accepted assumptions and state invariants across both successful and unsuccessful transitions. Theorem 1 addresses honest success. |
| FP-02 and FP-07 | Authorized credential origin for local success and the separate complete credential-acceptance claim. Algorithm 1 gives the procedure. Theorem 2 concerns leaf prediction. |
| FP-06 and FP-17 | Correspondence between local success and irreversible consumption under the stated external premise, and profile separation across the declared interfaces. Theorem 3 starts at reservation. The file-length argument ends at the complete-file boundary. |
| FP-19 and FP-20 | Event-specific exposure guarantees and a justification of uniqueness for all in-scope seal events. Custody conditions and distinct successor contexts alone establish neither. |

There is no network peer, key exchange, session dispatch or transport failure path in this edition. A network interoperability campaign and key-exchange model are inapplicable. The logger contract assigns exclusive setup and disposal to its caller. Existing concurrency credit covers active use. The commercial SDK, production authority, host enforcement and physical devices remain outside the public decision. Full acceptance still requires review of the evidence above, disposition of resulting findings and a separate authority decision under QRCS-PSAAS 1.1 §5.

### Residual public execution manifest

The [register](campaign.json) contains the single residual plan under `residual_execution_manifest`. Its SHA-256 is `20d01417ccf7cbff0237058258b8b43e34537383ebaf7740c33af5b8d6b63f3f`. It uses the [reviewed revision](https://github.com/QRCS-CORP/SIAP/tree/4c10dacb91262f3f6e25d810a8532cb102c86c8a) and QSC `afa3f06`. The source tree, tests and CMake input match the [accepted register revision](https://github.com/QRCS-CORP/SIAP/tree/3bd204e73dac787d1f3a0954063efa08566c7e5f). The original three-job plan and [completed run](https://github.com/QRCS-CORP/SIAP/actions/runs/52842827524) remain historical records.

**The plan is frozen and execution remains disabled.** Five evidence areas require six distinct outputs across seven pending disciplines. The integration row combines diagnostics and coverage. SR-12 separates isolated timing from the optimized image review. Each row accounts for both profiles within one allocation. Retain distinct outcomes where profiles differ. The minute limits are planning ceilings for the public runner, with zero minutes authorized.

| Job ID | Missing evidence only | Maximum minutes |
|---|---|---:|
| `integration` | Integrated diagnostics, feasible coverage, remaining failure effects and the single [AT-03 and SR-08 outcome](#coverage-and-fault-attribution) | 30 |
| `static-delta` | Unmeasured Server and maintenance scope plus the missing Clang analyzer record | 30 |
| `record-input` | Stored-record corpus, budget, execution totals, coverage and outcome decisions | 75 |
| `bounded` | Selected bounds, ownership and state verdicts with justified assumptions | 30 |
| `timing` | Isolated product measurements with predeclared criteria and matching controls | 30 |
| `optimized-image` | Configuration-specific assessment tied to the exact optimized images | 30 |

The frozen register has no active workflow or approved command. Each entry identifies the missing inputs. Reconcile any matching evidence before binding a command. A recovered result removes the corresponding work. Treat an unmatched control, insufficient budget or inseparable repeat as a blocker. The [prior workflow](../.github/workflows/siap-pa02.yml) covers completed cases only.

[Historical CodeQL review](#codeql-processing-and-review), one shared [formal record](#formal-records) with eight conclusions and the final authority decision have no execution allocation. The scoped engineering decision stands. Full qualification remains blocked.

#### Staged public jobs

**Execution remains disabled.** The [six definitions](Campaign/residual.yml) sit outside the active workflow directory. Every job has a literal false condition. The [frozen register](campaign.json) still records zero authorized minutes, no approved commands, no private work and no dispatch. Its residual digest remains `20d01417ccf7cbff0237058258b8b43e34537383ebaf7740c33af5b8d6b63f3f`. This preparation does not amend the scoped owner decision.

The draft checker reads the original execution hold from the frozen plan. The plan records the engineering decision at that date. A future execution decision must separately identify the reviewed version and frozen digest. The draft does not implement an approval switch. Both profiles share one allocation per job and retain separate outcomes. First attempts only. Previously started observations in the same workflow stop the corresponding job for reconciliation. Completed PA-02 cases remain excluded.

| Job | Settled from retained records or static preparation | Remaining limit |
|---|---|---|
| `integration` | The draft assigns AT-03 and SR-08 to [one proposed observation](Campaign/tree_result.c). The draft applies the retained diagnostic configuration to the fixture, library and selected QSC units. All nine evidence paths have an assigned producer. | The optional Server is outside this fixture. Material failure effects, diagnostics, feasible coverage and any exclusions still require product evidence and review. |
| `static-delta` | [Measured](https://github.com/QRCS-CORP/SIAP/tree/7fd32a20cd69a60abfa608c43edf68ef3119e4e7) to [reviewed](https://github.com/QRCS-CORP/SIAP/tree/4c10dacb91262f3f6e25d810a8532cb102c86c8a), only `Source/SIAP/siap.h` and `Source/Server/appsrv.c` changed among the production files, tests, CMake and CodeQL workflow. The H-04 reference compiler matches 18.1.3. | Receipt intake only. No reviewed Server or maintenance result and no matched Clang checker disposition. [Previous CodeQL decisions](#codeql-processing-and-review) stay pending, with no replay allocation. |
| `record-input` | The H-06 compiler and target match at the version and architecture level. The 75-minute ceiling includes the two existing 30-minute profile allowances and 15 minutes of overhead. | Receipt intake only. Neither a product binding nor accepted equivalence of the target and control is on file. |
| `bounded` | The [progression model](Campaign/progression.c) covers a single valid step on one caller-owned record. Each of 1,025 possible initial indices is represented. The reachable step is loop-free. All 15 named obligations must appear once per profile with conclusive positive outcomes. All six paths have an assigned producer. | Tool and model compatibility on the selected host is unobserved. The model assumes the QSC load, store and erase contracts. It covers intervals, call order and counter progress only. It supplies no physical erasure, persistence or full FP-16 conclusion. |
| `timing` | The shared H-08 compiler is identified. Component trials carry no SIAP result. | Receipt intake only. The SIAP statistical decision and matching product record are absent. |
| `optimized-image` | The shared H-09 record identifies an i386 ELF32 control with an unconfirmed backend. Its scope cannot support the frozen x86-64 claim. | Receipt intake only. Configuration equivalence and an exact-image assessment are absent. |

**Retained control identities.** The following four ZIP digests match the pinned [PA-00 archive register](https://github.com/QRCS-CORP/DKTP/blob/f3d4d4573af8e7f6cb5826ebb4da6e0a935481ae/Assurance/Toolchain/hosted-evidence.json). The credit concerns infrastructure only. H-01, H-12 and H-13 retain existing credit. H-03 has no new work. H-10 and H-11 remain inapplicable.

| PA-00 archive | File | Observation |
|---|---|---|
| 17737521776 | `inventory.txt` | Ubuntu 24.04.5, x86-64, Clang 18.1.3 |
| 17739257916 | `compiler.txt`, `cpu.txt` | H-04, Clang 18.1.3, x86_64-pc-linux-gnu |
| 17740235184 | `compiler.txt`, `cpu.txt` | H-06, Clang 18.1.3, x86_64-pc-linux-gnu |
| 17740611889 | `version.txt`, `package.sha256` | H-07, CBMC 6.6.0, package SHA-256 `8add27e726425984852b1de8ef44c7624e19e6b736a65ee2b8113da27c55a204` |

The [HKDS control definition](https://github.com/QRCS-CORP/HKDS/blob/443125862985dd00a0599ebf0f64cac852e6b580/.github/workflows/hkds-pa00-controls.yml) identifies the same package digest. The [control result](https://github.com/QRCS-CORP/HKDS/blob/ad6fac98e06da5fee8167340e68dfce886f76b48/Assurance/Results/52167139929.json) supplies a separate configuration reference. No unknown result receives proof credit. The draft checks the immutable package identity and version before use. No package was installed.

**Raw coverage accounting.** The [ledger](hosted.json) ties profiles 256 and 512 to artifacts 18278791659 and 18278452277 respectively. Both used image 20261129.29.1, Clang and LLVM 18.1.3, CMake 3.31.6 and Ninja 1.13.2. The figures below apply independently to each profile. They cover four SIAP production translation units only. The framing export supplies the denominator. The record driver alone contributed hits for `siap.c`. The independent logger measurement uses a different instrumentation configuration and stays separate.

| Unit | Retained lines | Retained branch outcomes |
|---|---:|---:|
| `logger.c` | 0 / 183 | 0 / 78 |
| `server.c` | 0 / 368 | 0 / 158 |
| `siap.c` | 94 / 151 | 18 / 50 |
| `appsrv.c` | 4 / 426 | 3 / 198 |
| **Per profile** | **98 / 1,128** | **21 / 484** |

These counts describe only the retained record and framing exports. Whole-product feasible coverage remains undetermined. The draft checks segment and branch coordinates before combining file counts. It leaves changed mappings and overlapping hits unresolved. It uses no automatic exclusions, checks the unchanged 95% and 90% targets without rounding and keeps every result pending review.

**Custody and review.** The [checker](Campaign/residual.py) separates contract inspection, capture of the two supported contributions and offline receipt verification. The two drafts associate successful observations with the actual GitHub job, attempt, workflow revision, runner, tool versions and both profiles. They preserve available partial logs on failure. A partial archive cannot satisfy the full inventory. The proposed 30-day hosted retention does not establish durable custody.

For all six jobs the optional `--bundle` input is an existing unpacked directory outside Git. The exact registered file set, flat member digests, profile records and matching run, job, attempt and manifest identities are checked together. The optional original ZIP, independently retained byte count and SHA-256 are a single input set. The checker compares each archived member to its unpacked copy without extracting it. It never attributes reviewer approval. The four jobs with no producer remain on hold and do not request nonexistent bundles.

**Static inspection only.** The draft assigns 15 of 43 paths to two partial contributions. The remaining 28 belong to four unbound jobs. No new test ID, workflow registration, execution, finding, analytical approval or retention credit follows from preparation. No runner, product, build, proof, scanner or receipt checker was executed.

## Dependency evidence

The integrated builds recorded their QSC revision. This section separates a source match from measurements made with a particular compiler, processor or instrumented build. Only the latter can describe the behavior of that measured configuration.

The [measured QSC revision](https://github.com/QRCS-CORP/QSC/tree/afa3f060f58397181ecb115b35e7ce38d414e0d4) contains the component records below. The review checked interface contracts for the SIAP calls. The component programs retain ownership of their implementation results.

| Scope | QSC records | SIAP reliance |
|---|---|---|
| Derivation and digest | [cSHAKE](https://github.com/QRCS-CORP/QSC/tree/afa3f060f58397181ecb115b35e7ce38d414e0d4/Assurance/Components/CSHAKE), [SHAKE](https://github.com/QRCS-CORP/QSC/tree/afa3f060f58397181ecb115b35e7ce38d414e0d4/Assurance/Components/SHAKE), [Keccak](https://github.com/QRCS-CORP/QSC/tree/afa3f060f58397181ecb115b35e7ce38d414e0d4/Assurance/Components/Keccak) | The 512-labelled functions are QSC extensions. SIAP owns the profile choice, labels, identity encoding and field order. |
| Credential protection | [RCS](https://github.com/QRCS-CORP/QSC/tree/afa3f060f58397181ecb115b35e7ce38d414e0d4/Assurance/Components/RCS), [SCB](https://github.com/QRCS-CORP/QSC/tree/afa3f060f58397181ecb115b35e7ce38d414e0d4/Assurance/Components/SCB) | [RCS](https://github.com/QRCS-CORP/QSC/blob/afa3f060f58397181ecb115b35e7ce38d414e0d4/Source/QSC/rcs.h#L300) excludes the tag from its transform length. [SCB](https://github.com/QRCS-CORP/QSC/blob/afa3f060f58397181ecb115b35e7ce38d414e0d4/Source/QSC/scb.h#L182) reports completion by status. Component results remain conditional on their recorded profiles. |
| Generation and platform | [Entropy](https://github.com/QRCS-CORP/QSC/tree/afa3f060f58397181ecb115b35e7ce38d414e0d4/Assurance/Components/Entropy), [Utilities](https://github.com/QRCS-CORP/QSC/tree/afa3f060f58397181ecb115b35e7ce38d414e0d4/Assurance/Components/Utilities), [System utilities](https://github.com/QRCS-CORP/QSC/tree/afa3f060f58397181ecb115b35e7ce38d414e0d4/Assurance/Components/SystemUtilities), [Threading](https://github.com/QRCS-CORP/QSC/tree/afa3f060f58397181ecb115b35e7ce38d414e0d4/Assurance/Components/Threading) | The reviewed calls use ACP status, QSC allocation and release, explicit byte ordering, equality by zero return from `qsc_intutils_verify`, byte-count reads and mutex operations. Clock quality, persistence and serialized lifecycle remain integration conditions. |

### Component source identity

The [CMake module list](../CMakeLists.txt#L40) selects 16 QSC implementation files. Their Git blob IDs, those of the 16 corresponding headers and `qsccommon.h` match the measured dependency at all eight references below. The [source inventory](source.json) records the C file IDs. The [campaign register](campaign.json) records the additional header IDs and full revisions under `component_identity`.

| Component evidence | QSC revisions compared with `afa3f06` |
|---|---|
| RCS production, SCB source and execution | `6b9f223`, `8d2ed56`, `4cfb9f3` |
| SHAKE and cSHAKE hosted core | `867b83d` |
| Entropy, utilities and threading source, entropy core, utilities and threading workflows | `4889ff0`, `d923cd0`, `26d325f`, `eeb97b0` |

### Configuration and control decisions

The component review accepts the following source and interface matches at the pinned QSC revision. The build records establish the selected product profiles. No primitive executions are added to the protocol totals.

| Boundary | Evidence accepted | Limit retained |
|---|---|---|
| Derivation and digest | [SIAP profile selection](../CMakeLists.txt#L61) and [hash sizes](../Source/SIAP/siap.h#L137) select 32-byte SHAKE/cSHAKE-256 or 64-byte QSC SHAKE/cSHAKE-512. The [token](../Source/SIAP/server.c#L311) and [tree digest](../Source/SIAP/server.c#L705) paths agree with the component interfaces. | The 512 functions are QSC extensions. SIAP owns its labels, input ordering, KID encoding and integration. |
| Record protection | The [authenticated configuration](https://github.com/QRCS-CORP/QSC/blob/afa3f060f58397181ecb115b35e7ce38d414e0d4/Source/QSC/rcs.h#L127) and [default rounds](https://github.com/QRCS-CORP/QSC/blob/afa3f060f58397181ecb115b35e7ce38d414e0d4/Source/QSC/rcs.c#L10) correspond to RCS-256 with 14 rounds and RCS-512 with 21. [SCB](../Source/SIAP/server.c#L615) uses the profile-sized seed, configuration string and [CPU and memory cost parameters](../Source/SIAP/siap.h#L310) of 1 each. | This credits the registered API contracts. No independent strength estimate for these cost settings or equivalence with an optimized component binary follows. |
| Platform | [ACP](https://github.com/QRCS-CORP/QSC/blob/afa3f060f58397181ecb115b35e7ce38d414e0d4/Source/QSC/acp.c#L163) requires the OS provider. [CSP](https://github.com/QRCS-CORP/QSC/blob/afa3f060f58397181ecb115b35e7ce38d414e0d4/Source/QSC/csp.c#L40) selects Linux `getrandom`, macOS `arc4random_buf` or Windows `BCryptGenRandom`. [Mutex selection](https://github.com/QRCS-CORP/QSC/blob/afa3f060f58397181ecb115b35e7ce38d414e0d4/Source/QSC/async.h#L58) follows POSIX or Windows. | Native results belong to the recorded OS and compiler. Provider availability, trusted time, serialized mutation and durable state remain external. |

The three conformance archives retain verbose `library.log` commands for all 16 selected QSC units. They show Clang 18, Release optimization, coverage and the respective sanitizers. They contain no explicit accelerated ISA or extended-round selection. The [hosted build](../.github/workflows/build.yml#L40) identifies Release and both profiles. These records do not justify substituting a historical ISA build or component measurement for an exact SIAP image.

The [shared PA-00 register](https://github.com/QRCS-CORP/DKTP/tree/f3d4d4573af8e7f6cb5826ebb4da6e0a935481ae/Assurance/Toolchain) provides synthetic controls. H-01, H-02, H-03, H-05, H-12 and H-13 retain their recorded capability credit. The C/C++ CodeQL 2.27.7 match supports the CodeQL portion of H-04. The Clang analyzer control is separate. H-06 through H-09 remain conditional on matching the product configuration. In particular, the recorded i386 ELF32 control cannot qualify a 64-bit image. H-10 and H-11 are unused by the selected method. No synthetic result counts as a SIAP observation.


## Conclusion

QRCS accepted the measured public implementation for engineering evaluation. The native results establish the observed credential behavior. The independent record checks and concurrent logger run complete the original conformance selection. The four maintenance findings closed through inspection of the corrections and existing evidence.

The [owner’s decision](README.md#qualification-decision) preserves the assumptions on key custody, time and current state. Seven disciplines still require evidence for full qualification, the CodeQL reviews remain pending and the formal conclusions retain their stated scope. The six proposed jobs remain disabled. No additional result follows from preparing their definitions.
