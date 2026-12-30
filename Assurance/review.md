# Implementation and change review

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

The review verified the hosted archive manifest, all 18 job log digests and the four earlier ISA logs. It found the two original compatibility digests in several generations of the native driver. They establish continuity of the fixture. Independent generation remains unverified.

| Requirement | Disposition | Basis and boundary |
|---|---|---|
| DR-10 | Scoped | Sections 4–8 of the specification and the paper’s assumptions 1–8 map to the profile labels, fixed fields, checked seal and successor state. The dependency reports cover component contracts. Unique issuance, a trusted issuer, current persistent state and exclusive mutation remain external premises. |
| SR-09 | Scoped | The enrollment path preserves failure status and the cleanup sequence. Logging uses the first failed stage. The synchronous API has no cancellation handle. |
| SR-10 | Scoped | [Logger operations](../Source/SIAP/logger.c#L175) for existence, printing, reading, reset, size and writing each use a lock and unlock pair. The [lifecycle contract](../Source/SIAP/logger.h#L112) requires externally serialized initialization and disposal. AT-11 tracks concurrent execution separately. |
| SR-12 | Pending | QSC comparison contracts and component evidence do not supply SIAP-specific timing observations or a compiled-code disposition. |
| SR-15 | Scoped | Existing notices match. The changed blocks follow the project control-flow and documentation conventions. The record comments agree with declarations. Tests still use direct sequential calls. |
| AT-06 | Scoped | [Group 007](../Tests/siaptest.c#L424) checks a mismatched identifier. The [file reader](../Source/Server/appsrv.c#L348) requires exact sizes and each record class differs in size across profiles. Four POSIX logs show rejection of altered device file lengths. No direct profile interchange run is claimed. The library codecs accept fixed prefixes. |
| AT-07 | Inapplicable | SIAP has no session handle, peer message stream or cross-session dispatch. This matches FP-18. The caller owns distinct credential records. This decision gives no multi-credential execution credit. |
| AT-11 | Pending | [Group 010](../Tests/siaptest.c#L594) exercises the logger sequentially. No retained observation covers overlapping logger operations. |
| AT-15 | Pending | The fixed digests and record round trips demonstrate compatibility. An independent serialized fixture or accepted equivalent is missing. No network endpoint exists in this edition. |

### Formal correspondence

The [formal paper](https://qrcscorp.ca/documents/analysis/siap_formal.pdf) and [technical specification](https://qrcscorp.ca/documents/specification/siap_specification.pdf) both date from 7 December 2026 in the reviewed editions. The [register](campaign.json) identifies each reviewed copy by its SHA-256 digest. The review distinguishes three events.

| Event | Paper and specification | Source boundary |
|---|---|---|
| Issuance | Paper §§3.2–4.1 and specification Annex D.2–3 | [Generate the tree and tag](../Source/SIAP/server.c#L443) at index zero, then [seal the credential](../Source/SIAP/server.c#L112). The issuer supplies a unique identity. |
| Core success | Algorithm 1 and specification Annex A.12 | The [caller derives the hash](../Source/SIAP/server.c#L615) before [authentication](../Source/SIAP/server.c#L184). The core checks the current pair, verifies the candidate, [consumes the leaf](../Source/SIAP/siap.c#L235) and [publishes only after resealing](../Source/SIAP/server.c#L261). The caller owns the buffers and serializes access. |
| Reservation and grant | Paper §4.4, assumptions 6–7, Theorem 3 and Remark 1 | An external authority must commit irreversible consumption before use. The demonstration [marks interrupted publication](../Source/Server/appsrv.c#L472). It supplies neither an independent monotonic authority nor an access decision. |

Four **scoped engineering conclusions** follow. The first three use the paper and the recorded native assertions. The fourth follows from the specification and the actual file reader.

| ID | Supported conclusion | Limit |
|---|---|---|
| FP-01 | Under Theorem 1, choose an honestly issued live pair at index 0, valid server key, correct factor, disjoint buffers and successful operations. Algorithm 1 returns the first token with both identifiers at 1. [S07.2](../Tests/siaptest.c#L444) witnesses this outcome. | This constructs an honest run in the paper. Formal acceptance requires a reachable trace under the rules and restrictions of the accepted model. |
| FP-06 | Under Algorithm 1 steps 5–7, an unchanged device at index `i` and the current tag at any later index `j` have different four-byte index fields. The full identifier check denies the stale record. [S07.4](../Tests/siaptest.c#L453) also checks the cleared output. | Theorem 3 applies after a durable reservation with exclusive writers and a nondecreasing, nonforking authority. Restoring both records falls outside this reasoning. |
| FP-16 | For a synchronized live pair at `i < 1024`, Theorem 1 and steps 26–35 yield a sealed pair at `i + 1`. [S07.3](../Tests/siaptest.c#L451) checks erasure. [S09.2–3](../Tests/siaptest.c#L525) check all advances and rejection at 1,024. | This covers the successful in-memory transition. S08.2 and S11.2 supply selected failure observations. Full transition and failure invariants still require formal acceptance. |
| FP-17 | For stable, complete files the sets of allowed lengths are disjoint across profiles. The [Server](../Source/Server/appsrv.c#L348) requires exact size and complete transfer before decoding each record. No unchanged canonical file can satisfy the other profile’s size check. | Applies only at this boundary. The [prefix codecs](../Source/SIAP/siap.c#L66) rely on callers for framing. Independent execution remains under AT-15. |

The retained submission does not support engineering acceptance of the following four claims. They remain open in the property inventory.

| ID | What the paper establishes | Unresolved claim |
|---|---|---|
| FP-02 | Algorithm 1 steps 5–25 describe local verification. Section 11 excludes remote endpoint authentication. | A correspondence between local success and an authorized credential under stated issuer and state assumptions. |
| FP-07 | Theorem 2 bounds prediction of an unexposed leaf. Sections 6.2 and 7.2 expressly distinguish that experiment from credential acceptance. | Impersonation resistance for the complete credential decision. This can share the FP-02 event definition. |
| FP-19 | Sections 5.2–5.3, 7.4–7.5 and 11 distinguish device, tag and issuer custody. Assumption 8 ends the issuer-scoped assurance claim upon compromise. | Which event guarantees hold under each declared exposure and its timing. A custody premise alone cannot establish those guarantees. |
| FP-20 | Sections 3.3 and 10 and [seal metadata](../Source/SIAP/server.c#L83) identify distinct context bytes on honest index progression. | Assumption 4 presupposes nonce uniqueness. Theorem 3 counts reservations. A conclusion about every permitted sealing invocation requires its own justification. |

**Decision on the submission, 30 December 2026.** The internal engineering review considered all eight applicable objectives and withheld full formal credit for each. In the [register](campaign.json), `rejected` describes the sufficiency of the retained submission. It implies neither a counterexample nor a product failure. The four scoped engineering conclusions stand. The other four claims remain outstanding alongside SR-12, AT-11 and AT-15.

QRCS-PSAAS-1.1 §§4–5 and the incorporated §§6.2–6.3 require explicit statements, assumptions, reachable completion, proof outcomes and correspondence. A single account of the credential state can support all eight conclusions. An alternative method requires a rationale and acceptance authority. No new key-exchange model, second prover or repeated lifecycle run follows from these requirements.

### Record conformance

Specification §6.2 and Tables 4–6 give the following zero-based byte positions. The review compared each field with the corresponding encoder and decoder in [siap.c](../Source/SIAP/siap.c#L66). Each row lists field starts in order, followed by total bytes in parentheses.

| Record and field order | RCS-256 | RCS-512 |
|---|---|---|
| Device — sealed tree including MAC, KID, expiry | 0, 32800, 32820 (32828) | 0, 65600, 65620 (65628) |
| Tag — KID, tree hash, verifier | 0, 20, 52 (84) | 0, 20, 84 (148) |
| Server — base key, SID, salt, expiry | 0, 32, 38, 70 (78) | 0, 64, 70, 134 (142) |

The retained Windows job logs 158222921349 and 158222922196 print the exact default and extended labels listed in the [contract review](#contract-review). The four historical public-core logs also print both labels. Each KID ends with a big-endian 32-bit index at relative offset 16. Each expiration is a little-endian 64-bit value. [S01.3](../Tests/siaptest.c#L248) checks a historical digest of all three records and [S02.2–4](../Tests/siaptest.c#L278) check round trips. Neither supplies independently generated bytes. Section 11 distinguishes this inspection from execution.

## Minimum additional public evidence

The two outstanding functional requirements map to three distinct observations. The record layouts differ by profile. The logger does not use the profile selector, and both builds use the same threading implementation.

| Requirement | Minimum observation | Reuse decision |
|---|---|---|
| AT-11 | One group for overlapping operations on an initialized logger, with progress, integrity and reviewed TSan results. | A separate TSan build can cover this group. [logger.c](../Source/SIAP/logger.c) has no profile switch. Share the observation only with matching logger, OS, QSC threading and compiler inputs. Initialize and dispose exclusively. No cancellation or concurrent credential mutation is in scope. |
| AT-15 | One offline group in each profile. Compare independent specification-derived bytes and decoded fields in both directions for all six record/profile pairs. Check canonical lengths and byte order. Reuse the profile labels recorded in the Windows logs. Check indices 0, 1023 and 1024 as encoded values and cross-profile rejection at exact file admission. | Reuse the table above as a layout reference. The fixture producer must be independent of the codecs. Carry forward the measured exhaustion result. The API supplies no network endpoint. |

### Frozen public execution

The [campaign register](campaign.json) is the sole execution manifest. The `execution_manifest` header identifies the immutable inputs and references the three entries in `jobs`. Its SHA-256 covers the header without its digest field and the complete frozen job list. Future execution records belong in [hosted.json](hosted.json) under their actual run and job identities.

- **Records** — Each profile compares three [independent byte patterns](Campaign/records.c) with the encoder output, then supplies the independent bytes to the decoder. The [framing driver](Campaign/framing.c) uses the actual file reader from the Server translation unit under a renamed entry point. It checks exact local lengths and opposite-profile lengths without starting the interactive application. The fixed patterns contain no live credentials.
- **Logger** — The [logger driver](Campaign/logger_overlap.c) pairs two writers at each round and checks both records before accepting the file. Setup precedes thread creation and disposal follows the join. The representative 256 build covers this logger configuration only. The selected source and threading inputs do not depend on the credential profile.
- **Boundary** — The [runner](Campaign/qualify.py) requires the source tree at `4c10dac`, the dependency at `afa3f06`, and a matching frozen digest. The [workflow](../.github/workflows/siap-pa02.yml) accepts manual dispatch on public main only. It checks prior attempts and preserves partial evidence before proceeding to another observation. It builds the library with `BUILD_TESTING=OFF`. The historical suite and demonstration scenarios are excluded.

The planning estimate is 18 Ubuntu runner minutes in aggregate. The maximum is 45 minutes across three jobs. The shared controls support selection of Ubuntu 24.04 x86-64 with Clang and LLVM 18.1.3. Actual capacity, runner image and tool compatibility must be confirmed at execution. Results require individual verdicts, process status, diagnostics, coverage files and artifact digests. Coverage reports describe only observed paths.

Local preflight compiled and linked the five driver/profile combinations with GCC 14.2.0 and the pinned QSC modules. Static checks covered the manifest, workflow structure, shell blocks, Python syntax, tool references, source pins, verdicts and artifact paths. No new binary ran. No Clang instrumented build or hosted result is claimed.

### Other qualification gates

| Evidence | Minimum outstanding decision or result |
|---|---|
| Integrated memory, fault and coverage | Collect ASan, UBSan and LSan evidence on the relevant library, Server and dependency paths with compatible line and branch measurement where feasible. Reconcile raw and feasible figures against 95% lines and 90% branches. Preserve the wrapped failures in groups 011–013 and the POSIX write interruption. Account for remaining applicable failure outcomes, state preservation and cleanup in the same work. |
| Specification §11 | Use the record work for previously unobserved field and profile assertions. Retained success checks include the tree and expected leaf. Group 008 covers selected rejection outcomes. The retained record lacks a separately observed tree-hash rejection with both records preserved and token cleared. Account for this postcondition in the integrated evidence. Authority recovery and downstream enforcement are external. |
| Static analysis | Recover result files and reviewed dispositions for the two recorded CodeQL runs before considering more execution. The optional Server was off. Address the uncovered application and relevant source delta, and retain a reviewed Clang analyzer report. |
| Input and bounded evidence | Record-input fuzzing lacks an accepted budget and result record. Declare scope and budget before measurement. The 30-minute recommendation per selected target is advisory. Bounded verification needs justified protocol bounds and completed property outcomes. |
| SR-12 | The [core](../Source/SIAP/server.c#L184) returns distinct statuses and the [demo](../Source/Server/appsrv.c#L488) logs a status description. The selected token-output assertions leave the error policy, integrated timing and exact optimized binary assessments open. Count these once under SR-12. |
| Formal and governance | Resolve the eight formal objectives above. Match applicable PA-00 controls, reconcile QSC build conditions, complete the findings review, verify the final evidence and record authority and date. No waiver is on file. |

The [register](campaign.json) maps each unscheduled obligation to its properties and controls. The frozen jobs contribute partial evidence only. No completed platform build, ISA matrix, CodeQL matrix, historical test group, QSC primitive campaign or commercial job is queued. The next decision is whether the required formal record, outstanding assessments and source-specific evidence are sufficient for the remaining gates.

## Dependency evidence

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

The public profiles use 32- or 64-byte leaf, hash and key fields, authenticated RCS, and SCB with CPU and memory costs both set to 1. Source identity supports reuse of the recorded component contracts. Compiler options, acceleration, target architecture and calling context still govern machine-code evidence. No new QSC primitive campaign is warranted.

The [shared PA-00 record](https://github.com/QRCS-CORP/DKTP/tree/f3d4d4573af8e7f6cb5826ebb4da6e0a935481ae/Assurance/Toolchain) supplies hosted capability evidence. Its synthetic controls contribute zero SIAP test results. The current review credits the measured SIAP executions separately from QSC component and toolchain evidence.

The shared CodeQL control matches C/C++ version 2.27.7. Product diagnostics require separate review. The shared BINSEC control covers Intel 80386 ELF32. Its scope does not extend automatically to a hosted 64-bit SIAP binary. Match controls to the actual configurations before assigning credit.
