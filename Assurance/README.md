# SIAP public assurance

**All three public conformance jobs passed on 30 December 2026.** Both SIAP profiles matched independent record fixtures. The Server file reader distinguished the two profiles for every record class. Two concurrent writers completed 128 intact log entries. The [first attempt](https://github.com/QRCS-CORP/SIAP/actions/runs/52842827524) accounts for the complete frozen execution set.

## Public conformance results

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

The formal paper treats transition correctness and stale-index rejection under explicit assumptions. Its replay argument depends on monotonic authoritative state. The native tests observe rejection of an older device against a newer tag. They do not establish recovery after restoring both records. The review credits the paper as design evidence. No machine-checked SIAP proof, independent certification, vulnerability assessment or cryptanalysis is claimed.

## Qualification decision

| Area | Evidence and decision |
|---|---|
| Source and specification | All 26 declarations match Annex A. Annex B identifies the measured sources after line-ending reconciliation. The revised header has a new hash. The [inventory](source.json) separates the original 59 function records from the maintenance changes. |
| Implementation observations | [SIAP-01 through SIAP-03](review.md#maintenance-observations) are resolved by inspection. The previous README corrections remain in effect. |
| Functional and platform results | Each profile passed its three platform builds and the independent record checks. AT-11 and AT-15 are accepted for the [measured scope](review.md#frozen-public-execution). |
| Protocol and dependencies | [Component source identity](review.md#component-source-identity) matches for 33 QSC files at eight references. Machine-code evidence remains configuration-specific. |

### Engineering disposition

The [70-item register](campaign.json) records **49 scoped acceptances, 16 inapplicable requirements and five outstanding claims**. The current results resolve both outstanding functional requirements in the frozen public set. All three public jobs in that set are complete.

SR-12 covers the observable error, timing and compiled-code assessment. FP-02, FP-07, FP-19 and FP-20 concern credential authentication, impersonation, compromise boundaries and sealing uniqueness. The [paper review](review.md#formal-correspondence) supports narrower conclusions for FP-01, FP-06, FP-16 and FP-17. Full QRCS-PSAAS-1.1 qualification requires the [additional evidence](review.md#other-qualification-gates) listed separately. This publication records internal engineering results for the public evaluation edition.

## Verification and records

The [catalogue](index.json) links the frozen plan and the [execution ledger](hosted.json). The ledger identifies each job, archive digest, driver result and source revision. The original plan retains its pre-dispatch values. The ledger records the actual outcomes.

QRCS retained the three original artifact ZIPs, job logs and manifests outside Git. All three GitHub archive digests and 45 internal file checksums matched. The evidence bundle digest is recorded under `evidence.CONFORMANCE` in the [register](campaign.json). GitHub artifact access depends on retention and account permissions.

To verify this publication, use a checkout with Git line endings preserved and run the following command at the repository root.

```sh
sha256sum -c Assurance/SHA256SUMS
```

The checksum file covers the report, registers, review, project README, both revised source files, the frozen workflow and its drivers. It excludes itself. The [source inventory](source.json) records the earlier README at the measured revision. To check a baseline file independently, use its original Git bytes.

```sh
git show 7fd32a20cd69a60abfa608c43edf68ef3119e4e7:Source/SIAP/server.c | sha256sum
```

For historical reproduction only, the pinned SIAP and QSC revisions correspond to the [Build workflow](../.github/workflows/build.yml). It selects Ninja, Release, the selected profile and the optional Server. The [build guide](../README.md#building-siap) covers local builds. A moving QSC branch, a different compiler or another runner image changes the reproduction conditions.
