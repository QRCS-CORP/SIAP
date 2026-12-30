# SIAP public assurance

**SIAP-01, SIAP-02 and SIAP-03 are corrected.** The [maintenance source](https://github.com/QRCS-CORP/SIAP/tree/4c10dacb91262f3f6e25d810a8532cb102c86c8a) distinguishes nine enrollment failure stages, documents the actual record fields and corrects the protocol title and status text. GCC 14.2.0 accepted the public source in syntax-only mode for both profiles. No test, proof or workflow was run for these changes.

**30 December 2026** — The review supports the recorded public evaluation results. **Full QRCS-PSAAS-1.1 acceptance remains open.** This internal, AI-assisted assessment carries no independent certification or owner risk waiver.

| Review input | Identity |
|---|---|
| Measured source and workflows | [SIAP `7fd32a20cd69a60abfa608c43edf68ef3119e4e7`](https://github.com/QRCS-CORP/SIAP/tree/7fd32a20cd69a60abfa608c43edf68ef3119e4e7) |
| Dependency recorded in all 18 logs | [QSC `afa3f060f58397181ecb115b35e7ce38d414e0d4`](https://github.com/QRCS-CORP/QSC/tree/afa3f060f58397181ecb115b35e7ce38d414e0d4) |
| Design references | QRCS-SIAP-TS, protocol 1.0a, editorial revision 1.3, and the formal analysis revised 7 December 2026. See the [literature directory](../README.md#documentation). |
| Review boundary | Native library, optional Server, both test drivers and build inputs. Deployment, commercial bindings and release approval are separate. |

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
| Functional and platform results | The measured configurations and named observations above support evaluation. The native suite compares the serialized fixture with fixed profile-specific digests. Independent record conformance and the remaining scenario requirements are open. |
| Analysis and instrumentation | CodeQL alert dispositions, Clang analysis, current memory and leak checks, concurrency evidence for the logger, measured line and branch coverage, and applicable input and fault coverage remain open. |
| Protocol and dependencies | [QSC evidence](review.md#dependency-evidence) supports the listed component contracts. Integration-specific bounded, timing, binary, formal and dependency decisions remain open. The [campaign register](campaign.json) specifies each residual requirement and applicability decision. |

Of the **17 previously pending requirements**, five have scoped support and one concerns cross-session messages outside this API. [Eleven remain pending](review.md#retained-evidence-decisions). The full register contains 43 scoped dispositions, 16 inapplicable items and 11 pending items. These are requirement counts.

PA-02 remains open for SR-12, AT-11, AT-15 and eight formal objectives. Separate discipline gates in the register still apply. No new execution manifest has been authorized or dispatched.

## Verification and records

The [catalogue](index.json) links the registers. [Hosted results](hosted.json) identify every run, job, runner image, compiler, profile and retained log digest. The project retains the decoded logs separately. GitHub access to logs depends on account permissions and retention. No separate GitHub workflow artifact was listed for these jobs.

To verify this publication, use a checkout with Git line endings preserved and run the following command at the repository root.

```sh
sha256sum -c Assurance/SHA256SUMS
```

The manifest covers the report, registers, review, project README and both revised source files. It excludes itself. The [source inventory](source.json) records the earlier README at the measured revision. To check a baseline file independently, use its original Git bytes.

```sh
git show 7fd32a20cd69a60abfa608c43edf68ef3119e4e7:Source/SIAP/server.c | sha256sum
```

For reproduction, use the pinned SIAP and QSC revisions with the [Build workflow](../.github/workflows/build.yml). It selects Ninja, Release, the selected profile and the optional Server. The [build guide](../README.md#building-siap) covers local builds. A moving QSC branch, a different compiler or another runner image changes the reproduction conditions.
