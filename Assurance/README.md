# SIAP public assurance

**SIAP-PA-05 · Scoped engineering acceptance · 30 December 2026**

Both profiles passed the native suite on Linux, macOS and Windows. Independent record fixtures matched both profiles, and the shared logger preserved all 128 concurrent writes. The QRCS project owner accepted the [findings and evidence](#qualification-decision) and **closed the engineering audit** for the public evaluation edition.

## Public conformance results

All three jobs in the [frozen public run](https://github.com/QRCS-CORP/SIAP/actions/runs/52842827524) passed on the first attempt. The Server file reader distinguished the profiles for all three record classes.

| Job | Observed result | Retained evidence |
|---|---|---|
| [RCS-256](https://github.com/QRCS-CORP/SIAP/actions/runs/52842827524/job/163580553719) | Device, tag, server and file admission passed | [18278791659](https://github.com/QRCS-CORP/SIAP/actions/runs/52842827524/artifacts/18278791659) |
| [RCS-512](https://github.com/QRCS-CORP/SIAP/actions/runs/52842827524/job/163580553301) | Device, tag, server and file admission passed | [18278452277](https://github.com/QRCS-CORP/SIAP/actions/runs/52842827524/artifacts/18278452277) |
| [Shared logger](https://github.com/QRCS-CORP/SIAP/actions/runs/52842827524/job/163580553758) | Concurrent progress and record integrity passed | [18278223480](https://github.com/QRCS-CORP/SIAP/actions/runs/52842827524/artifacts/18278223480) |

The three jobs produced **nine passing observations across five distinct checks**. Ubuntu 24.04 x86-64 ran Clang and LLVM 18.1.3. The two record jobs reported no address, undefined behavior or leak diagnostics. The separate logger job reported no ThreadSanitizer diagnostic. [Measured coverage](review.md#frozen-public-execution) applies to the paths each driver exercised.

## Scope and source

| Review input | Identity |
|---|---|
| Conformance source | [SIAP `c77b910`](https://github.com/QRCS-CORP/SIAP/tree/c77b91044463d9fcad7e2911ab8b07e064396d9d) shares the [maintenance source](https://github.com/QRCS-CORP/SIAP/tree/4c10dacb91262f3f6e25d810a8532cb102c86c8a) |
| Original build and analysis source | [SIAP `7fd32a20cd69a60abfa608c43edf68ef3119e4e7`](https://github.com/QRCS-CORP/SIAP/tree/7fd32a20cd69a60abfa608c43edf68ef3119e4e7) |
| QSC dependency for both revisions | [QSC `afa3f060f58397181ecb115b35e7ce38d414e0d4`](https://github.com/QRCS-CORP/QSC/tree/afa3f060f58397181ecb115b35e7ce38d414e0d4) |
| Design references | QRCS-SIAP-TS, protocol 1.0a, editorial revision 1.3, and the formal analysis revised 7 December 2026. See the [literature directory](../README.md#documentation). |
| Project owner and review | Codex performed the source and evidence review with separate technical cross-checks. The [challenge review](review.md#challenge-review-and-full-formal-decision) records the limits of that internal assessment. |
| Review boundary | Native library, optional Server, regression and conformance drivers, and build inputs. Deployment, commercial bindings and release approval are separate. |

## Retained execution results

The [six hosted builds](https://github.com/QRCS-CORP/SIAP/actions/runs/51224673225) passed at `7fd32a2`, including both macOS profiles. These jobs predate the maintenance edits. Source comparison confirms unchanged protocol logic, record declarations, test drivers and build settings. Runtime behavior of the revised messages has not been measured.

| Runner image | Compiler identified by CMake | RCS-256 | RCS-512 | Additional execution per profile |
|---|---|---|---|---|
| Ubuntu 26.04 | GCC 15.2.0 | [Pass](https://github.com/QRCS-CORP/SIAP/actions/runs/51224673225/job/158222921728) | [Pass](https://github.com/QRCS-CORP/SIAP/actions/runs/51224673225/job/158222921879) | 7 of 7 Server scenarios passed |
| macOS 26 ARM64 | AppleClang 21.0.0.21000101 | [Pass](https://github.com/QRCS-CORP/SIAP/actions/runs/51224673225/job/158222921885) | [Pass](https://github.com/QRCS-CORP/SIAP/actions/runs/51224673225/job/158222921886) | 7 of 7 Server scenarios passed |
| Windows 2025 | MSVC 19.52.37032.0 | [Pass](https://github.com/QRCS-CORP/SIAP/actions/runs/51224673225/job/158222921349) | [Pass](https://github.com/QRCS-CORP/SIAP/actions/runs/51224673225/job/158222922196) | x64 Release solution built, 10 native groups passed and 3 skipped |

CTest reports **one suite per job**. On successful runs it suppresses the individual group output. The additional POSIX runs provide 28 observations of seven distinct scenarios. The Windows solution builds used MSBuild 18.13.1 and the MSVC 14.44.35207 tool directory. These two runs provide 20 observations of ten distinct groups. Their six skips are the allocation, derivation and entropy injection groups that require GNU linker wrapping. These counts describe different units and should remain separate.

The [23 December analysis](https://github.com/QRCS-CORP/SIAP/actions/runs/51224673341) and [27 December scheduled analysis](https://github.com/QRCS-CORP/SIAP/actions/runs/52047349643) each completed six CodeQL 2.27.7 jobs and uploaded results. They cover the same six configurations. The [manual C/C++ build](../.github/workflows/codeql-analysis.yml) uses the default Server-off setting. The optional Server and Python driver are outside this analysis. The retained logs confirm upload. Alert review remains open.

Earlier SIAP-08 records show 13 named groups passing in each of eight Linux x64 builds across scalar, AVX-AESNI, AVX2-AESNI and AVX512-AESNI settings and two profiles. The 104 observations belong to that historical configuration. The current hosted runs did not reproduce that ISA matrix.

## What the implementation establishes

The issuer provisions a device identity and 1,024 leaves. The verifier retains the server key and current tag. The caller supplies a derived passphrase hash. The verifier checks the record pair and selects the current leaf. It prepares the next state in separate memory and returns the token and both successor records after resealing succeeds. The [source review](review.md) traces the transition, the test assertions and the distinction between typed records and stored bytes.

A verifier needs a trusted clock, unique provisioning, protected server material, a current authoritative tag and serialized access to each credential. The caller owns persistence, rollback protection, interrupted-write recovery and any access decision. The demonstration refuses to continue with an outstanding write marker. It supplies no production authority. The core provides no network session or key exchange.

The [formal correspondence](review.md#formal-correspondence) distinguishes issuance, successful local verification and an external grant. The paper supports design reasoning under its stated assumptions. The [review of retained results](review.md#pa-04-evidence-review) ties the native group verdicts to their individual assertions.

## Qualification decision

On 30 December 2026 the QRCS project owner accepted the [PA-04 assessment](https://github.com/QRCS-CORP/SIAP/tree/540aeac0ec26bc19babe7de717cf9b3a930d7b37/Assurance) under the QRCS Assurance Project Template, the adopted companion to QRCS-PSAAS 1.1. The [register](campaign.json) records **54 scoped acceptances and 16 inapplicable requirements**. All 70 property decisions are complete. The accepted source, original execution records and frozen plan remain unchanged.

| Area | Evidence and decision |
|---|---|
| Source and specification | All 26 declarations match Annex A. Annex B identifies the measured sources after line-ending reconciliation. The revised header has a new hash. The [inventory](source.json) separates the original 59 function records from the maintenance changes. |
| Findings | [SIAP-01 through SIAP-04](review.md#maintenance-observations) are corrected. The review verified the revised diagnostics, header comments and documentation by inspection. The earlier jobs provide no runtime verdict on the revised text. |
| Functional and platform results | Each profile passed its three platform builds and the independent record checks. AT-11 and AT-15 are accepted for the [measured scope](review.md#frozen-public-execution). |
| Protocol and dependencies | [Component source identity](review.md#component-source-identity) matches for 33 QSC files at eight references. Machine-code evidence remains configuration-specific. |

### Engineering disposition

The following decisions apply to both profiles. The [source review](review.md#pa-04-evidence-review) maps the criteria and results to the retained records.

| Requirement | Supported conclusion |
|---|---|
| [SR-12](review.md#sr-12-comparison-and-error-handling) | The native verifier uses fixed-length comparisons for the profile. Selected failure cases confirm the specified status and output handling. |
| [FP-02](review.md#fp-02-local-credential-authentication) | Local success requires a current matching credential pair, factor and issuer checks, authenticated opening and successful resealing under the stated trust assumptions. |
| [FP-07](review.md#fp-07-credential-rejection-and-leaf-prediction) | Both profiles rejected stale, incorrect-factor, altered-MAC and expired inputs. The paper’s prediction bound applies only to an unexposed leaf. |
| [FP-19](review.md#fp-19-custody-and-exposure) | The review identifies custody requirements and when issuer, erasure and monotonic-state claims cease to apply. |
| [FP-20](review.md#fp-20-sealing-context-progression) | Issuance and the 1,024 successful advances use distinct sealing contexts under one seal per state and forward-only progression. |

Of the 17 requirements referred for reconciliation, 16 received scoped acceptance. AT-07 was inapplicable because the public protocol has no sessions or cross-session dispatch.

**Full QRCS-PSAAS 1.1 qualification remains blocked.** Eight disciplines have scoped support, seven lack required evidence and one covers the separate SDK. The [retained evidence review](review.md#other-qualification-gates) groups the remaining evidence by requirement. It credits the existing [fault handling results](review.md#coverage-and-fault-attribution) and [component and tool matches](review.md#configuration-and-control-decisions). The eight applicable formal objectives retain their scoped conclusions. No full proof or approved equivalent was recovered. The original acceptance, thresholds and frozen execution plan stand.

The [residual public manifest](review.md#residual-public-execution-manifest) defines six proposed jobs for the remaining evidence. The [staged job definitions](review.md#staged-public-jobs) remain disabled. No run is authorized. The [CodeQL review](review.md#codeql-processing-and-review) verifies processing for all 12 uploads. The historical reviewer decisions remain outstanding and require no repeat jobs.

## Verification and records

The [catalogue](index.json) links the frozen plan and the [execution ledger](hosted.json). The ledger identifies each job, archive digest, driver result and source revision. The original plan retains its pre-dispatch values. The ledger records the actual outcomes.

QRCS retained the primary archives outside Git. The final review verified both archive digests, their 27 and 17 entries, the three original artifact ZIPs, 45 internal payloads and five coverage exports. The 21 log records comprise six builds, twelve CodeQL uploads across six configurations and three conformance jobs. The [register](campaign.json) identifies each bundle under `evidence.LOGS` and `evidence.CONFORMANCE.retention`. GitHub artifact access depends on retention and account permissions.

To verify this publication, use a checkout with Git line endings preserved and run the following command at the repository root.

```sh
sha256sum -c Assurance/SHA256SUMS
```

The checksum file covers all 47 other tracked files at publication. The [source inventory](source.json) preserves the original measurement. To check a baseline file independently, use its original Git bytes.

```sh
git show 7fd32a20cd69a60abfa608c43edf68ef3119e4e7:Source/SIAP/server.c | sha256sum
```

For historical reproduction only, the pinned SIAP and QSC revisions correspond to the [Build workflow](../.github/workflows/build.yml). It selects Ninja, Release, the selected profile and the optional Server. The [build guide](../README.md#building-siap) covers local builds. A moving QSC branch, a different compiler or another runner image changes the reproduction conditions.
