# SIAP · Secure Infrastructure Access Protocol

[![Build](https://github.com/QRCS-CORP/SIAP/actions/workflows/build.yml/badge.svg)](https://github.com/QRCS-CORP/SIAP/actions/workflows/build.yml)
[![CodeQL](https://github.com/QRCS-CORP/SIAP/actions/workflows/codeql-analysis.yml/badge.svg)](https://github.com/QRCS-CORP/SIAP/actions/workflows/codeql-analysis.yml)
[![CodeFactor](https://www.codefactor.io/repository/github/qrcs-corp/siap/badge)](https://www.codefactor.io/repository/github/qrcs-corp/siap)
[![Edition](https://img.shields.io/badge/edition-public%20evaluation-blue)](#public-proof-of-concept-edition)
[![Security Policy](https://img.shields.io/badge/security-policy-blue)](.github/SECURITY.md)
[![License: QRCS-PREL](https://img.shields.io/badge/License-QRCS--PREL-blue.svg)](License.txt)
[![Language](https://img.shields.io/badge/language-C-blue)](#building-siap)
[![Docs](https://img.shields.io/badge/docs-online-brightgreen)](#documentation)
[![Release](https://img.shields.io/github/v/release/QRCS-CORP/SIAP)](https://github.com/QRCS-CORP/SIAP/releases)
[![Last Commit](https://img.shields.io/github/last-commit/QRCS-CORP/SIAP.svg)](https://github.com/QRCS-CORP/SIAP/commits)

SIAP lets a verifier check a credential and a passphrase locally. Each successful check spends one of 1,024 single-use tokens. A facility reader, for example, can verify a credential without contacting a certificate service. The controller must save the new state and apply its own access policy before it opens a door.

**RCS-256 and RCS-512 passed the native suite on Linux, macOS and Windows.** On 30 December 2026, QRCS closed the engineering audit for the [measured public implementation](Assurance/README.md#qualification-decision). The [test results](#assurance-tests-and-results) describe what each run demonstrated.

## Public Proof-of-Concept Edition

This repository contains the **public proof-of-concept implementation of SIAP**, published by Quantum Resistant Cryptographic Solutions Corporation (QRCS) for cryptographic transparency, independent research, technical evaluation and protocol verification.

The public edition includes the native C library, its regression application and an optional interactive Server demonstration. The demonstration stores credentials in local files. The application controls admission and persistent storage. Use is governed by the [QRCS Public Research and Evaluation License (QRCS-PREL)](License.txt).

### SIAPE: Commercial SDK

SIAPE is the extended, separately licensed SDK edition, designed for integration into physical access systems, privileged digital workflows and infrastructure security products. It builds on the same native protocol core and extends the integration and credential-management capabilities.

| Capability | SIAP public edition | SIAPE commercial SDK |
|---|---|---|
| Native C protocol implementation | Included | Included |
| RCS-256 and RCS-512 profiles | Included | Included |
| Core regression tests | Included | Included |
| Authority and verifier lifecycle APIs | Not included | Included |
| Credential issuance, renewal, revocation and key rotation | Core primitives | Managed workflows |
| Durable token consumption and interrupted-transaction recovery | Not included | Included |
| Authenticated checkpoints and protected-state provider interfaces | Not included | Included |
| Scoped authorization, policy and cancellation interfaces | Not included | Included |
| Windows and Linux storage/key-custody adapters | Not included | Included |
| Versioned C ABI and C++, C#, Python, Go, Rust and Java bindings | Not included | Included |
| Integration examples, operational guidance and extended qualification | Not included | Included |

The SDK is intended for integration with customer-owned readers, access controllers, identity systems and protected resources. Production deployment requires a qualified protected authority, key custody, trusted clock, media and host enforcement appropriate to the application. Commercial use of the SDK requires a separate written agreement with QRCS.

For SIAPE licensing, integration and commercial inquiries, visit **[qrcscorp.ca](https://qrcscorp.ca/)** or contact [licensing@qrcscorp.ca](mailto:licensing@qrcscorp.ca).

---

## Table of Contents

1. [Overview](#overview)
2. [Key Properties](#key-properties)
3. [Cryptographic Core](#cryptographic-core)
4. [Quick Start](#quick-start)
5. [How It Works](#how-it-works)
6. [Deployment Examples](#deployment-examples)
7. [Building SIAP](#building-siap)
8. [Assurance tests and results](#assurance-tests-and-results) · [Detailed assessment](Assurance/README.md)
9. [Documentation](#documentation)
10. [License](#license)

## Overview

SIAP is designed for environments in which certificate infrastructure is undesirable, connectivity is restricted, or symmetric cryptography is preferred for long-term security. Its architecture combines two factors:

- **Something you have:** a writable credential medium containing an encrypted tree of 1,024 one-time authentication tokens.
- **Something you know:** a passphrase hardened with the SCB key derivation function and used to protect credential material.

The verifier uses a server derivation key and a current device tag to authenticate the credential. A successful core authentication consumes one leaf, advances the credential and verifier state, and returns the corresponding authentication token. Secure operational use requires authoritative state to be durably committed and protected from rollback before any access is granted. SIAPE supplies the managed transaction and integration interfaces for that boundary.

## Key Properties

| Property | Detail |
|---|---|
| Symmetric post-quantum design | Keccak-family derivation and hashing, SCB passphrase hardening and RCS authenticated encryption; no asymmetric key exchange in the protocol core. |
| One-time token consumption | Successful authentication erases the consumed leaf and advances the credential and verifier tag. Replay resistance depends on preserving authoritative current state. |
| Two-factor credential model | Encrypted credential material and the corresponding passphrase are required for ordinary authentication. |
| Certificate-independent operation | Structured identifiers bind credential derivation to the server domain without X.509 certificate processing. |
| Offline verification | The core can operate locally without contacting a certificate authority or remote validation service. |
| Explicit failure behavior | Checked enrollment and authentication interfaces report failure, and authentication commits updated in-memory records only after successful verification and resealing. |
| Portable native implementation | C source and compile-time QSC acceleration, with separate standard and extended cryptographic profiles. |

## Cryptographic Core

| Primitive | Role |
|---|---|
| Keccak-family SHAKE/cSHAKE | Domain-separated token derivation, server salt derivation, passphrase preprocessing and verifier/key derivation. |
| Keccak-family hashing | Credential tree integrity and verifier state. |
| SCB-KDF | Passphrase hardening. |
| RCS-256 / RCS-512 | Authenticated encryption of the credential tree. |
| QSC ACP | Random server-key and passphrase generation. |

The server derives the token tree deterministically from its secret derivation key, the profile configuration and each composite key identifier. The credential stores the sealed tree and its associated identifier and expiration. A current verifier tag binds the credential state and passphrase-derived material. The server can derive an expected token on demand without retaining a plaintext copy of the entire tree.

| Profile | Token size | Plaintext tree size | Build selection |
|---|---:|---:|---|
| RCS-256 | 32 bytes | 32 KiB | Default |
| RCS-512 | 64 bytes | 64 KiB | `SIAP_EXTENDED_ENCRYPTION` |

The profiles have distinct configuration strings and record sizes. Build the library and consumer for the same profile. The technical specification defines the authoritative derivation, encoding and validation rules. The formal analysis describes the security model, assumptions and compromise boundaries; token erasure alone is not protection against server derivation-key compromise or coordinated state rollback.

## Quick Start

The public edition runs the native regression through `SIAPTest`. The optional interactive Server demonstrates enrollment and authentication using disposable evaluation credentials. Obtain the [QSC library](https://github.com/QRCS-CORP/QSC) and arrange the source directories as described in [Building SIAP](#building-siap).

On Linux with GNU Make and GCC, run from the SIAP repository root:

```sh
make -C Tests test
```

This builds and executes both RCS profiles using disposable test credentials. The regression runner exercises record compatibility, serialization, enrollment, valid and invalid authentication, the complete token lifecycle, logging and injected allocation/entropy failures where GNU linker wrapping is enabled.

Expected summary for each GNU profile:

```text
Summary: 13 passed, 0 failed.
SIAP native enabled tests: PASS
```

For Windows, build the `SIAPTest` project in `Source/SIAP.sln` and run it. GNU linker-wrapped fault cases are explicitly skipped on MSVC. Interactive console sessions display a key-to-exit prompt; unattended runs do not require keyboard input.

## How It Works

### Enrollment

1. Generate a server derivation key with `siap_server_generate_server_key()` using the structured server identity.
2. Generate a passphrase with `siap_server_passphrase_generate_checked()` where required, and derive its hardened hash with `siap_server_passphrase_hash_generate_checked()`.
3. Generate the device token tree and initial verifier tag with `siap_server_generate_device_key()` and `siap_server_generate_device_tag()`.
4. Seal the device key with `siap_server_encrypt_device_key_checked()` and use the bounded serialization interfaces for the records.

The device receives the sealed credential; the verifier retains its trusted derivation key and current tag. Check every status-returning operation and protect or erase secret buffers as required by the API contracts.

### Authentication

The caller supplies the derived passphrase hash, the sealed credential, the current verifier tag and the server key to `siap_server_authenticate_device()`. The verifier checks the identity, expiration, index and passphrase verifier. It opens a working copy of the tree, verifies the expected token and clears the spent leaf.

| Outcome | What the caller receives |
|---|---|
| The updated tree seals successfully | The authentication token and the next credential and tag in memory. |
| Verification or resealing fails with valid, separate caller buffers | The original credential and tag remain in place. The token buffer is cleared. |
| All 1,024 tokens have been spent | Authentication stops. The issuer must replace the exhausted credential. |

The application must serialize updates, protect the server key and save the current records together. Restoring both records from an older backup can undo token consumption. The application controls access after the update is durable. The native call establishes no network session.

## Deployment Examples

SIAP provides a cryptographic foundation for the following application classes. The public repository demonstrates the protocol; customer-facing integrations are within the SIAPE SDK scope.

| Application | Integration role |
|---|---|
| Secure facilities and data centres | Credential-and-passphrase verification alongside reader, controller and facility policy. |
| Privileged system access | Secondary authorization for administrative sessions, sensitive resources and maintenance actions. |
| Industrial and field-service access | Local credential verification at disconnected or restricted-connectivity sites. |
| Sensitive transaction approval | One-time authorization material bound by the application to a specific operation. |
| OEM infrastructure security | Native verification integrated into an equipment manufacturer's trusted access workflow. |

## Building SIAP

SIAP depends on QSC. Obtain the source revision selected for the SIAP build and place it alongside the SIAP repository:

```text
workspace/
├── QSC/
│   └── Source/QSC/          # QSC source and headers
└── SIAP/
    ├── SIAP/                # GNU Make entry point
    ├── Source/
    │   ├── SIAP/            # Canonical native protocol library
    │   ├── Server/          # Optional evaluation demonstration
    │   └── SIAP.sln
    ├── Tests/               # SIAPTest regression application
    └── CMakeLists.txt
```

### Linux (GNU Make)

```sh
make -C SIAP SIAP_PROFILE=256
make -C SIAP SIAP_PROFILE=512
make -C Tests test
```

For a different QSC location, supply `QSC_ROOT=/absolute/path/to/QSC` to each command. Link the resulting `libsiap.a` with a matching QSC library. Use separate build directories when changing compile-time ISA settings.

### CMake

CMake 3.15 or newer builds the native static library and registers `siaptest` with CTest. The default profile is RCS-256. The commands below use separate directories for the two profiles:

```sh
cmake -S . -B build/256 -DCMAKE_BUILD_TYPE=Release -DSIAP_PROFILE=256
cmake --build build/256 --config Release
cmake -E chdir build/256 ctest -C Release --output-on-failure

cmake -S . -B build/512 -DCMAKE_BUILD_TYPE=Release -DSIAP_PROFILE=512
cmake --build build/512 --config Release
cmake -E chdir build/512 ctest -C Release --output-on-failure
```

Set `-DQSC_ROOT=/absolute/path/to/QSC` at configure time to override the sibling layout. The CMake build uses the QSC modules required by the protocol and its tests and does not download a dependency implicitly. For CI, the repository variable `QSC_REF` selects a QSC revision; if unset, the workflows use `master` for integration testing. The checkout's commit is recorded in the workflow log. Set `QSC_REF` to a reviewed immutable commit for reproducible qualification.

### Windows (Visual Studio 2022)

Open `Source/SIAP.sln` in Visual Studio 2022 and select Release | x64. The solution contains QSC, the SIAP static library, Server and SIAPTest. The solution uses the current sibling QSC checkout layout above. From an x64 Developer PowerShell:

```powershell
msbuild Source/SIAP.sln /m /p:Configuration=Release /p:Platform=x64 /p:SIAPProfile=256
.\build\msvc\x64\Release\256\SIAPTest.exe
msbuild Source/SIAP.sln /m /p:Configuration=Release /p:Platform=x64 /p:SIAPProfile=512
.\build\msvc\x64\Release\512\SIAPTest.exe
```

The SIAPProfile property selects the library, regression and demonstration profile together. Output and intermediate directories are profile-specific. Keep the QSC and SIAP ISA configuration compatible.

### Interactive evaluation demonstration

Configure CMake with `-DSIAP_BUILD_SERVER=ON` and build the Server target. The application uses local demonstration records under the user's application-data directory on Windows or Documents on POSIX. Use a disposable evaluation account, retain the generated passphrase privately, and use a separate store for each profile. The demonstration detects incomplete record publication and refuses further use until the disposable records are restored or reset. For production authority, protected state and enforcement integration use the SIAPE SDK.

### CPU configuration and qualification

Use matching QSC and SIAP compiler settings on a compatible processor. The earlier SIAP-08 Linux x64 evaluation used scalar, AVX-AESNI, AVX2-AESNI and AVX512-AESNI builds. All 13 core groups passed for both profiles in each build. The hosted evaluation below used a different set of configurations.

## Assurance tests and results

The review followed a credential from enrollment through its last permitted use. The hosted builds used [SIAP 7fd32a2](https://github.com/QRCS-CORP/SIAP/commit/7fd32a20cd69a60abfa608c43edf68ef3119e4e7) and [QSC afa3f06](https://github.com/QRCS-CORP/QSC/commit/afa3f060f58397181ecb115b35e7ce38d414e0d4). Later [conformance checks](https://github.com/QRCS-CORP/SIAP/actions/runs/52842827524) at `c77b910` examined stored records and concurrent logging.

| Engineering question | How it was checked | Recorded result |
|---|---|---|
| Does a credential advance only on success? | The native tests compared the returned token and new index, reopened the tree to inspect the spent leaf, then tried stale, altered, expired and wrong-passphrase inputs. | [All six hosted suites](https://github.com/QRCS-CORP/SIAP/actions/runs/51224673225) passed. Both Windows runs explicitly recorded all 1,024 advances and rejection at exhaustion. Each passed ten named groups and skipped three that require GNU linker support. |
| Can a partial write be mistaken for a successful update? | The evaluation Server used disposable files. The driver interrupted publication, denied a write and supplied records of incorrect length. | [Seven scenarios](Assurance/review.md#functional-evidence) passed on each of the four Linux and macOS builds. An outstanding write marker blocked further use. |
| Can the two profiles be distinguished on disk? | Independent fixtures checked device, tag and server records in both directions. The Server reader received each local and alternate length. | Both [record jobs](Assurance/README.md#public-conformance-results) passed all four checks. The reader accepted each local size and rejected the other profile’s size. |
| Can two writers use the logger together? | Two writers each submitted one entry in 64 synchronized rounds. The driver checked the contents and end of file. | All 128 entries were intact. The [shared logger job](Assurance/review.md#frozen-public-execution) passed with no reported race. |

**Conclusion.** The measured builds support local credential evaluation in both profiles. The [assessment](Assurance/README.md) distinguishes the 54 accepted requirements from 16 that do not apply. Full QRCS-PSAAS 1.1 qualification remains open. The [CodeQL records](Assurance/review.md#codeql-processing-and-review) confirm processing of 12 uploads. They contain no reviewed alert counts. The [six remaining job definitions](Assurance/review.md#staged-public-jobs) are disabled.

## Documentation

QRCS maintains the authoritative published literature on its corporate website.

| Resource | Description |
|---|---|
| [Executive Summary](https://qrcscorp.ca/documents/summary/siap_summary.pdf) | Protocol overview, design rationale and principal applications. |
| [Formal Analysis](https://qrcscorp.ca/documents/analysis/siap_formal.pdf) | Security model, cryptographic arguments, assumptions and limitations. |
| [Technical Specification](https://qrcscorp.ca/documents/specification/siap_specification.pdf) | Protocol definition, cryptographic parameters, record encodings, state transitions and API contracts. |

The public C headers also document native API parameters, ownership, sizes and failure behavior. The SIAPE integration guide, operational manual and commercial SDK reference materials accompany the separately licensed edition.

## License

This repository is published under the **Quantum Resistant Cryptographic Solutions Public Research and Evaluation License (QRCS-PREL), 2025-2026**. See [License.txt](License.txt) for the complete controlling terms.

Permitted uses include non-commercial evaluation, academic research, cryptographic analysis, interoperability testing and feasibility assessment. Commercial use, production deployment, commercial redistribution and integration into products or services require a separate written agreement with QRCS. Public availability does not grant commercial or patent rights.

For commercial licensing inquiries, contact [licensing@qrcscorp.ca](mailto:licensing@qrcscorp.ca). For corporate inquiries and the QRCS technology portfolio, visit [qrcscorp.ca](https://qrcscorp.ca/).

---

*© 2025-2026 Quantum Resistant Cryptographic Solutions Corporation. All rights reserved.*
