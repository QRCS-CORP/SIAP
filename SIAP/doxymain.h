/* 2025-2026 Quantum Resistant Cryptographic Solutions Corporation
 * All Rights Reserved.
 *
 * NOTICE:
 * This software and all accompanying materials are the exclusive property of
 * Quantum Resistant Cryptographic Solutions Corporation (QRCS). The intellectual
 * and technical concepts contained herein are proprietary to QRCS and are
 * protected under applicable Canadian, U.S., and international copyright,
 * patent, and trade secret laws.
 *
 * CRYPTOGRAPHIC ALGORITHMS AND IMPLEMENTATIONS:
 * - This software includes implementations of cryptographic primitives and
 *   algorithms that are standardized or in the public domain, such as AES
 *   and SHA-3, which are not proprietary to QRCS.
 * - This software also includes cryptographic primitives, constructions, and
 *   algorithms designed by QRCS, including but not limited to RCS, SCB, CSX, QMAC, and
 *   related components, which are proprietary to QRCS.
 * - All source code, implementations, protocol compositions, optimizations,
 *   parameter selections, and engineering work contained in this software are
 *   original works of QRCS and are protected under this license.
 *
 * LICENSE AND USE RESTRICTIONS:
 * - This software is licensed under the Quantum Resistant Cryptographic Solutions
 *   Public Research and Evaluation License (QRCS-PREL), 2025-2026.
 * - Permission is granted solely for non-commercial evaluation, academic research,
 *   cryptographic analysis, interoperability testing, and feasibility assessment.
 * - Commercial use, production deployment, commercial redistribution, or
 *   integration into products or services is strictly prohibited without a
 *   separate written license agreement executed with QRCS.
 * - Licensing and authorized distribution are solely at the discretion of QRCS.
 *
 * EXPERIMENTAL CRYPTOGRAPHY NOTICE:
 * Portions of this software may include experimental, novel, or evolving
 * cryptographic designs. Use of this software is entirely at the user's risk.
 *
 * DISCLAIMER:
 * THIS SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO WARRANTIES OF MERCHANTABILITY, FITNESS
 * FOR A PARTICULAR PURPOSE, SECURITY, OR NON-INFRINGEMENT. QRCS DISCLAIMS ALL
 * LIABILITY FOR ANY DIRECT, INDIRECT, INCIDENTAL, OR CONSEQUENTIAL DAMAGES
 * ARISING FROM THE USE OR MISUSE OF THIS SOFTWARE.
 *
 * FULL LICENSE:
 * This software is subject to the Quantum Resistant Cryptographic Solutions
 * Public Research and Evaluation License (QRCS-PREL), 2025-2026. The complete license terms
 * are provided in the accompanying LICENSE file or at https://www.qrcscorp.ca.
 *
 * Written by: John G. Underhill
 * Contact: contact@qrcscorp.ca
 */

/*! \brief Include guard for doxymain.h. */
#ifndef SIAP_DOXYMAIN_H
#define SIAP_DOXYMAIN_H

/**
 * \mainpage Secure Infrastructure Access Protocol (SIAP)
 *
 * \section introduction Introduction
 *
 * The Secure Infrastructure Access Protocol (SIAP) is a post-quantum,
 * two-factor authentication framework based entirely on symmetric
 * cryptography. SIAP enables strong identity assurance using a removable
 * memory token containing an encrypted one-time key-tree, combined with a
 * user passphrase hardened through a SHAKE-based cost-amplified function.
 *
 * SIAP eliminates reliance on public-key infrastructures, certificate
 * authorities, or online validation services. All authentication material
 * is derived deterministically from Keccak-family functions without
 * asymmetric operations, allowing secure authentication in offline or
 * resource-constrained environments.
 *
 * SIAP is optimized for secure workstation access, encrypted storage
 * unlock, embedded industrial deployments, and field-service authentication.
 * Its design emphasizes deterministic security, one-time use through
 * token consumption, and robust protection against offline dictionary
 * attacks.
 *
 * \section problem Statement of the Problem
 *
 * Conventional authentication systems—including PKI-backed identity
 * frameworks, smart-card infrastructures, and network-mediated trust
 * validation—require consistent connectivity, certificate lifecycle
 * management, or complex cryptographic machinery. These systems present
 * challenges in environments where:
 *
 * - Devices operate offline or under intermittent connectivity.
 * - Certificate issuance, revocation, or validation is impractical.
 * - Long-term independence from asymmetric cryptography is required.
 * - Minimal attack surface and deterministic behaviors are mandatory.
 *
 * In such settings, public-key-based identity systems incur performance,
 * logistical, and operational burdens. SIAP was created to provide a
 * symmetric, verifiable alternative for environments
 * where asymmetric mechanisms are undesirable or unavailable.
 *
 * \section siap_solution The SIAP Solution
 *
 * SIAP uses a deterministic, single-branch key-tree stored on a memory
 * token. Each leaf of the tree is a unique one-time authentication token
 * generated from the server’s master derivation key (*K_base*) using
 * SHAKE-based expansion and a composite identity string (*Kid*). The
 * tree is encrypted under an AEAD stream cipher (RCS) using a key derived
 * from the user’s passphrase hash and the server salt.
 *
 * Authentication proceeds in three stages:
 *
 * - **Decryption and Verification:** The server verifies expiration,
 *   validates the passphrase by recomputing the SCB hash, decrypts the
 *   token-tree under RCS, and confirms its integrity using a SHAKE-based
 *   state hash.
 *
 * - **Server-Side Regeneration:** The server recomputes the expected
 *   authentication token using *K_base*, the protocol configuration
 *   string, and the current *Kid*. The candidate leaf must match.
 *
 * - **Token Consumption:** The server erases the matched leaf, advances
 *   the counter, updates the verifier tag and reseals the candidate tree.
 *   Updated in-memory records are returned only after successful resealing.
 *
 * External authorization requires durable commitment of the advanced records.
 * One-time-use enforcement depends on an authoritative, rollback-resistant
 * verifier state. The evaluation demonstration is not a durable transaction
 * manager. The derivation key can regenerate its token sequence.
 *
 * \section hierarchy Key-Tree Structure
 *
 * SIAP uses a deterministic key-tree containing 1024 authentication
 * tokens. Each token is derived from:
 *
 *   \f[
 *      K_i = \mathrm{cSHAKE}(K_\mathrm{base}, \mathrm{conf}, \mathrm{Kid}_i)
 *   \f]
 *
 * where the identity string *Kid* incorporates the domain ID, server
 * group ID, server ID, user group ID, user ID, device ID, and the
 * monotonic counter identifying the token index.
 *
 * The key-tree is protected through authenticated encryption using RCS.
 * The passphrase hash (*H_pass*) is computed from a cost-amplified SCB
 * function, mitigating offline dictionary attacks. A SHAKE-based hash
 * of the plaintext key-tree (*H_tree*) binds the device-tag to the
 * current state of the key-tree, detecting modifications and stale device state relative to the current
 * authoritative verifier tag.
 *
 * \section advantages Advantages of SIAP
 *
 * - **Entirely Symmetric and Post-Quantum:** All security derives from
 *   SHAKE-256/512, cSHAKE, and RCS. No asymmetric primitives are used.
 * - **Two-Factor Security:** The memory token and passphrase must both
 *   be correct before any token is decrypted.
 * - **One-Time Token Consumption:** A verified leaf is erased and its
 *   counter advanced before the next record is sealed.
 * - **Stale-Credential Rejection:** State hashes and counter-bound
 *   key derivations detect stale device states against the current verifier tag.
 * - **Offline Operation:** No certificate validation, server lookup,
 *   or PKI mechanism is necessary.
 * - **Low Implementation Complexity:** Compact, deterministic, and
 *   MISRA-aligned code suitable for embedded and industrial systems.
 *
 * \section applications Applications
 *
 * SIAP is suitable for:
 *
 * - Workstation login and secure local authentication.
 * - Access to encrypted drives or vaults requiring offline identity
 *   verification.
 * - Field-service authentication where devices cannot depend on network
 *   trust infrastructures.
 * - Embedded systems with hardware-enrolled identifiers and symmetric
 *   trust anchors.
 * - Industrial or SCADA environments requiring deterministic and
 *   verifiable authentication without asymmetric cost.
 *
 * \section conclusion Conclusion
 *
 * SIAP provides a robust, symmetric, and post-quantum authentication
 * protocol suitable for offline and highly regulated environments. Its
 * one-time token-tree design, SCB-hardened passphrase hashing, and
 * deterministic Keccak-based derivations provide one-time use against current authoritative state and
 * cost-amplified protection against offline brute-force attacks. By operating without PKI, asymmetric exchanges,
 * or online dependency, SIAP offers a practical and secure authentication
 * mechanism with predictable performance and a minimal attack surface.
 *
 * \section license_sec License
 *
 * QRCS-PREL research and evaluation license. See the source notice for details.
 * All rights reserved by QRCS Corporation; copyrighted
 * and patents pending.
 *
 * \author John G. Underhill
 * \date 2025-11-04
 */

#endif
