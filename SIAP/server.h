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

/*! \brief Include guard for server.h. */
#ifndef SIAP_SERVER_H
#define SIAP_SERVER_H

#include "siap.h"

QSC_CPLUSPLUS_ENABLED_START

/**
* \file server.h
* \brief SIAP Server functions.
*/

/*! \brief Authenticate and advance a sealed credential and authoritative tag in memory.
 * \param dtok: Writable SIAP_AUTHENTICATION_TOKEN_SIZE-byte output; zeroed on failure.
 * \param dkey: Writable sealed device key; unchanged on failure.
 * \param dtag: Writable current verifier tag; unchanged on failure.
 * \param skey: Borrowed server derivation key.
 * \param phash: Borrowed SIAP_HASH_SIZE-byte successfully derived passphrase hash.
 * \return siap_error_none on success; otherwise a SIAP error code.
 * \note Caller owns all buffers. Buffers must not overlap; serialize access to shared state. Durable commit is external. Do not grant external authorization until both updated records have been durably committed.
 */
SIAP_EXPORT_API siap_errors siap_server_authenticate_device(uint8_t* dtok, siap_device_key* dkey, siap_device_tag* dtag, const siap_server_key* skey, const uint8_t* phash);

/*! \brief Authenticate and decrypt a sealed token tree.
 * \param dkey: Writable device key; unchanged on failure.
 * \param skey: Borrowed server derivation key.
 * \param phash: Borrowed SIAP_HASH_SIZE-byte successfully derived passphrase hash.
 * \return True on success; false for invalid input, cryptographic or allocation failure.
 * \note Caller owns all buffers. Buffers must not overlap; serialize access to shared state. Durable commit is external.
 */
SIAP_EXPORT_API bool siap_server_decrypt_device_key(siap_device_key* dkey, const siap_server_key* skey, const uint8_t* phash);

/*! \brief Legacy sealing entry point; use the checked variant for enrollment.
 * \param dkey: Writable plaintext device key; unchanged if sealing fails.
 * \param skey: Borrowed server derivation key.
 * \param phash: Borrowed SIAP_HASH_SIZE-byte successfully derived passphrase hash.
 * \note Caller owns all buffers. Buffers must not overlap; serialize access to shared state. Durable commit is external. No success status is returned.
 */
SIAP_EXPORT_API void siap_server_encrypt_device_key(siap_device_key* dkey, const siap_server_key* skey, const uint8_t* phash);

/*! \brief Seal the plaintext token tree using authenticated RCS.
 * \param dkey: Writable device key; unchanged on failure.
 * \param skey: Borrowed server derivation key.
 * \param phash: Borrowed SIAP_HASH_SIZE-byte successfully derived passphrase hash.
 * \return True on success; false for invalid input, cryptographic or allocation failure.
 * \note Caller owns all buffers. Buffers must not overlap; serialize access to shared state. Durable commit is external.
 */
SIAP_EXPORT_API bool siap_server_encrypt_device_key_checked(siap_device_key* dkey, const siap_server_key* skey, const uint8_t* phash);

/*! \brief Extract and erase the next leaf of a decrypted tree and advance the counter.
 * \param token: Writable SIAP_AUTHENTICATION_TOKEN_SIZE-byte buffer.
 * \param dkey: Writable plaintext device key.
 * \param skey: Borrowed non-NULL server key.
 * \return True on success; false for invalid input or exhaustion, leaving state and output unchanged.
 * \note Caller owns all buffers. Buffers must not overlap; serialize access to shared state. Durable commit is external. This low-level operation does not authenticate the leaf.
 */
SIAP_EXPORT_API bool siap_server_extract_authentication_token(uint8_t* token, siap_device_key* dkey, const siap_server_key* skey);

/*! \brief Regenerate the server-side leaf for the tag counter.
 * \param token: Writable SIAP_AUTHENTICATION_TOKEN_SIZE-byte buffer.
 * \param dtag: Borrowed device tag.
 * \param skey: Borrowed server derivation key.
 * \return True on success; false for invalid input or exhaustion, leaving output unchanged.
 * \note Caller owns all buffers. Buffers must not overlap; serialize access to shared state. Durable commit is external.
 */
SIAP_EXPORT_API bool siap_server_generate_authentication_token(uint8_t* token, const siap_device_tag* dtag, const siap_server_key* skey);

/*! \brief Generate the plaintext token tree from a server key and unique device identity.
 * \param dkey: Writable device key; initialize the counter to zero.
 * \param skey: Borrowed server derivation key.
 * \param did: Borrowed SIAP_DID_SIZE-byte identity.
 * \note Caller owns all buffers. Buffers must not overlap; serialize access to shared state. Durable commit is external. NULL inputs leave the output unchanged. The authority must ensure unique issuance and seal before export.
 */
SIAP_EXPORT_API void siap_server_generate_device_key(siap_device_key* dkey, const siap_server_key* skey, const uint8_t* did);

/*! \brief Generate the verifier tag from a plaintext device tree and passphrase hash.
 * \param dtag: Writable verifier tag.
 * \param dkey: Borrowed decrypted device key.
 * \param phash: Borrowed SIAP_HASH_SIZE-byte successfully derived passphrase hash.
 * \note Caller owns all buffers. Buffers must not overlap; serialize access to shared state. Durable commit is external. NULL inputs or a reserved zero hash leave the output unchanged.
 */
SIAP_EXPORT_API void siap_server_generate_device_tag(siap_device_tag* dtag, const siap_device_key* dkey, const uint8_t* phash);

/*! \brief Generate a random server derivation key, salt and expiration.
 * \param skey: Writable server key; erased on failure.
 * \param sid: Borrowed SIAP_SID_SIZE-byte server identity.
 * \return True on success; false for invalid input, clock or entropy failure.
 * \note Caller owns all buffers. Buffers must not overlap; serialize access to shared state. Durable commit is external.
 */
SIAP_EXPORT_API bool siap_server_generate_server_key(siap_server_key* skey, const uint8_t* sid);

/*! \brief Legacy random passphrase generator; use checked variant in enrollment.
 * \param passphrase: Writable buffer; cleared on failure.
 * \param length: Buffer capacity including NUL; 2 to SIAP_CLIENT_PASSWORD_MAX + 1.
 * \note Caller owns non-overlapping buffers and must erase sensitive material after use.
 */
SIAP_EXPORT_API void siap_server_passphrase_generate(char* passphrase, size_t length);

/*! \brief Generate a uniformly sampled printable random passphrase.
 * \param passphrase: Writable buffer; cleared on failure.
 * \param length: Buffer capacity including NUL, between 2 and SIAP_CLIENT_PASSWORD_MAX + 1.
 * \return True only on complete generation; false for invalid input, entropy failure or exhaustion of the sampling limit.
 * \note Caller owns non-overlapping buffers and must erase sensitive material after use.
 */
SIAP_EXPORT_API bool siap_server_passphrase_generate_checked(char* passphrase, size_t length);

/*! \brief Legacy passphrase derivation; use checked variant to observe failure.
 * \param phash: Writable SIAP_HASH_SIZE-byte buffer; cleared on failure.
 * \param passphrase: Borrowed passphrase bytes.
 * \param passlen: Passphrase byte length, 1 to SIAP_CLIENT_PASSWORD_MAX.
 * \note Caller owns non-overlapping buffers and must erase sensitive material after use.
 */
SIAP_EXPORT_API void siap_server_passphrase_hash_generate(uint8_t* phash, const char* passphrase, size_t passlen);

/*! \brief Derive the SCB-hardened passphrase hash.
 * \param phash: Writable SIAP_HASH_SIZE-byte buffer; cleared on failure.
 * \param passphrase: Borrowed passphrase bytes, not necessarily NUL terminated.
 * \param passlen: Passphrase byte length, 1 to SIAP_CLIENT_PASSWORD_MAX.
 * \return True on successful nonzero derivation; false for invalid input or KDF failure.
 * \note Caller owns non-overlapping buffers and must erase sensitive material after use.
 */
SIAP_EXPORT_API bool siap_server_passphrase_hash_generate_checked(uint8_t* phash, const char* passphrase, size_t passlen);

/*! \brief Derive the candidate passphrase hash and compare it with the expected hash.
 * \param phash: Borrowed expected SIAP_HASH_SIZE-byte derived hash.
 * \param passphrase: Borrowed passphrase bytes.
 * \param passlen: Passphrase byte length, 1 to SIAP_CLIENT_PASSWORD_MAX.
 * \return True only if derivation succeeds and hashes match.
 * \note Caller owns non-overlapping buffers and must erase sensitive material after use.
 */
SIAP_EXPORT_API bool siap_server_passphrase_hash_verify(const uint8_t* phash, const char* passphrase, size_t passlen);

/*! \brief Verify the plaintext tree against the stored state hash.
 * \param dtag: Borrowed current verifier tag; not modified.
 * \param dkey: Borrowed decrypted device key.
 * \return True if the hashes match; false for NULL or mismatch.
 * \note Caller owns all buffers. Buffers must not overlap; serialize access to shared state. Durable commit is external. This function verifies the tree hash only.
 */
SIAP_EXPORT_API bool siap_server_verify_device_tag(siap_device_tag* dtag, const siap_device_key* dkey);

QSC_CPLUSPLUS_ENABLED_END

#endif
