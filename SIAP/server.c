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

#include "server.h"
#include "acp.h"
#include "async.h"
#include "encoding.h"
#include "intutils.h"
#include "memutils.h"
#include "rcs.h"
#include "scb.h"
#include "sha3.h"
#include "stringutils.h"
#include "timestamp.h"

/*! \brief Maximum random blocks sampled during one passphrase generation. */
#define SIAP_SERVER_PASSPHRASE_BLOCK_LIMIT 64U

/*! \brief Check for a nonzero passphrase hash.
 * \param phash: Borrowed SIAP_HASH_SIZE-byte derived hash, or NULL.
 * \return True for a nonzero hash; false for NULL or the reserved failure value.
 */
static bool siap_server_passphrase_hash_valid(const uint8_t* phash)
{
	const uint8_t zero[SIAP_HASH_SIZE] = { 0U };

	return (phash != NULL && qsc_intutils_verify(phash, zero, sizeof(zero)) != 0);
}

/*! \brief Encode the sealing domain and credential metadata.
 * \param info: Writable SIAP_SEAL_INFO_SIZE-byte buffer.
 * \param dkey: Borrowed device key.
 * \note Caller owns non-overlapping buffers and must erase sensitive material after use.
 */
static void siap_server_seal_info(uint8_t* info, const siap_device_key* dkey)
{
	qsc_memutils_copy(info, SIAP_SEAL_LABEL, SIAP_SEAL_LABEL_SIZE);
	qsc_memutils_copy(info + SIAP_SEAL_LABEL_SIZE, dkey->kid, SIAP_KID_SIZE);
	qsc_intutils_le64to8(info + SIAP_SEAL_LABEL_SIZE + SIAP_KID_SIZE, dkey->expiration);
}

/*! \brief Derive the counter-bound verifier from a passphrase hash.
 * \param verifier: Writable SIAP_HASH_SIZE-byte buffer.
 * \param phash: Borrowed SIAP_HASH_SIZE-byte derived hash.
 * \param kid: Borrowed SIAP_KID_SIZE-byte key identity.
 * \note Caller owns non-overlapping buffers and must erase sensitive material after use.
 */
static void siap_server_passphrase_verifier_generate(uint8_t* verifier, const uint8_t* phash, const uint8_t* kid)
{
#if defined(SIAP_EXTENDED_ENCRYPTION)
	qsc_cshake512_compute(verifier, SIAP_HASH_SIZE, phash, SIAP_HASH_SIZE, (const uint8_t*)SIAP_PASSVERIFY_LABEL, SIAP_PASSVERIFY_LABEL_SIZE, kid, SIAP_KID_SIZE);
#else
	qsc_cshake256_compute(verifier, SIAP_HASH_SIZE, phash, SIAP_HASH_SIZE, (const uint8_t*)SIAP_PASSVERIFY_LABEL, SIAP_PASSVERIFY_LABEL_SIZE, kid, SIAP_KID_SIZE);
#endif
}

/*! \brief Seal the plaintext token tree using authenticated RCS.
 * \param dkey: Writable device key; unchanged on failure.
 * \param skey: Borrowed server derivation key.
 * \param phash: Borrowed SIAP_HASH_SIZE-byte successfully derived passphrase hash.
 * \return True on success; false for invalid input, cryptographic or allocation failure.
 * \note Caller owns all buffers. Buffers must not overlap; serialize access to shared state. Durable commit is external.
 */
bool siap_server_encrypt_device_key_checked(siap_device_key* dkey, const siap_server_key* skey, const uint8_t* phash)
{
	uint8_t pkey[SIAP_SERVER_KEY_SIZE + SIAP_NONCE_SIZE] = { 0U };
	uint8_t info[SIAP_SEAL_INFO_SIZE] = { 0U };
	uint8_t pctx[SIAP_SALT_SIZE + SIAP_SEAL_INFO_SIZE] = { 0U };
	uint8_t* enkt;
	bool res;

	res = false;
	enkt = NULL;

	if (dkey != NULL && skey != NULL && siap_server_passphrase_hash_valid(phash) == true)
	{
		enkt = (uint8_t*)qsc_memutils_malloc(SIAP_KTREE_SIZE + SIAP_MAC_SIZE);

		if (enkt != NULL)
		{
			qsc_rcs_keyparams kp;
			qsc_rcs_state rstate = { 0U };

			qsc_memutils_clear(enkt, SIAP_KTREE_SIZE + SIAP_MAC_SIZE);
			siap_server_seal_info(info, dkey);
			qsc_memutils_copy(pctx, skey->dsalt, SIAP_SALT_SIZE);
			qsc_memutils_copy(pctx + SIAP_SALT_SIZE, info, SIAP_SEAL_INFO_SIZE);

			/* key hash is: passphrase-hash + protocol label + server-salt + device-id + counter + expiration */
#if defined(SIAP_EXTENDED_ENCRYPTION)
			qsc_cshake512_compute(pkey, sizeof(pkey), phash, SIAP_HASH_SIZE, (const uint8_t*)SIAP_SEAL_LABEL, SIAP_SEAL_LABEL_SIZE, pctx, sizeof(pctx));
#else
			qsc_cshake256_compute(pkey, sizeof(pkey), phash, SIAP_HASH_SIZE, (const uint8_t*)SIAP_SEAL_LABEL, SIAP_SEAL_LABEL_SIZE, pctx, sizeof(pctx));
#endif

			kp.key = pkey;
			kp.keylen = SIAP_SERVER_KEY_SIZE;
			kp.nonce = pkey + SIAP_SERVER_KEY_SIZE;
			kp.info = info;
			kp.infolen = sizeof(info);

			/* initialize the cipher */
			qsc_rcs_initialize(&rstate, &kp, true);
			/* encrypt the token tree */
			res = qsc_rcs_transform(&rstate, enkt, dkey->ktree, SIAP_KTREE_SIZE);

			if (res == true)
			{
				/* copy to device key token-tree */
				qsc_memutils_copy(dkey->ktree, enkt, SIAP_KTREE_SIZE + SIAP_MAC_SIZE);
			}

			/* cleanup */
			qsc_memutils_secure_erase(enkt, SIAP_KTREE_SIZE + SIAP_MAC_SIZE);
			qsc_memutils_alloc_free(enkt);
			enkt = NULL;
			qsc_memutils_secure_erase(pkey, sizeof(pkey));
			qsc_memutils_secure_erase(info, sizeof(info));
			qsc_memutils_secure_erase(pctx, sizeof(pctx));
			qsc_rcs_dispose(&rstate);
		}
	}

	return res;
}

/*! \brief Authenticate and advance a sealed credential and authoritative tag in memory.
 * \param dtok: Writable SIAP_AUTHENTICATION_TOKEN_SIZE-byte output; zeroed on failure.
 * \param dkey: Writable sealed device key; unchanged on failure.
 * \param dtag: Writable current verifier tag; unchanged on failure.
 * \param skey: Borrowed server derivation key.
 * \param phash: Borrowed SIAP_HASH_SIZE-byte successfully derived passphrase hash.
 * \return siap_error_none on success; otherwise a SIAP error code.
 * \note Caller owns all buffers. Buffers must not overlap; serialize access to shared state. Durable commit is external. Do not grant external authorization until both updated records have been durably committed.
 */
siap_errors siap_server_authenticate_device(uint8_t* dtok, siap_device_key* dkey, siap_device_tag* dtag, const siap_server_key* skey, const uint8_t* phash)
{
	uint8_t stok[SIAP_AUTHENTICATION_TOKEN_SIZE] = { 0U };
	uint8_t vhash[SIAP_HASH_SIZE] = { 0U };
	siap_device_tag nexttag = { 0U };
	siap_device_key* nextkey;
	siap_errors err;
	uint64_t tnow;
	uint32_t kidx;

	err = siap_error_invalid_input;
	nextkey = NULL;

	if (dtok != NULL)
	{
		qsc_memutils_secure_erase(dtok, SIAP_AUTHENTICATION_TOKEN_SIZE);
	}

	if (dtok != NULL && dkey != NULL && dtag != NULL && skey != NULL && siap_server_passphrase_hash_valid(phash) == true)
	{
		tnow = qsc_timestamp_epochtime_seconds();
		kidx = qsc_intutils_be8to32(dkey->kid + SIAP_DID_SIZE);

		if (qsc_memutils_are_equal(dkey->kid, dtag->kid, SIAP_KID_SIZE) == false)
		{
			err = siap_error_identity_mismatch;
		}
		else if (tnow == 0U || dkey->expiration <= tnow || dkey->expiration > skey->expiration ||
			dkey->expiration - tnow > SIAP_KEY_DURATION_SECONDS)
		{
			err = siap_error_key_expired;
		}
		else if (kidx >= SIAP_KTREE_COUNT)
		{
			err = siap_error_token_not_created;
		}
		else
		{
			siap_server_passphrase_verifier_generate(vhash, phash, dtag->kid);

			if (qsc_intutils_verify(dtag->phash, vhash, SIAP_HASH_SIZE) != 0)
			{
				err = siap_error_passphrase_unrecognized;
			}
			else
			{
				nextkey = (siap_device_key*)qsc_memutils_malloc(sizeof(siap_device_key));

				if (nextkey == NULL)
				{
					err = siap_error_decryption_failure;
				}
				else
				{
					qsc_memutils_copy(nextkey, dkey, sizeof(siap_device_key));

					if (siap_server_decrypt_device_key(nextkey, skey, phash) == false)
					{
						err = siap_error_decryption_failure;
					}
					else if (siap_server_verify_device_tag(dtag, nextkey) == false)
					{
						err = siap_error_token_tree_invalid;
					}
					else if (siap_server_generate_authentication_token(stok, dtag, skey) == false)
					{
						err = siap_error_token_not_created;
					}
					else if (qsc_intutils_verify(nextkey->ktree + (((size_t)kidx) * SIAP_AUTHENTICATION_TOKEN_SIZE), stok, SIAP_AUTHENTICATION_TOKEN_SIZE) != 0)
					{
						err = siap_error_authentication_failure;
					}
					else
					{
						siap_increment_device_key(nextkey);
						siap_server_generate_device_tag(&nexttag, nextkey, phash);

						if (siap_server_encrypt_device_key_checked(nextkey, skey, phash) == true)
						{
							/* Commit only fully sealed candidate state. Persistence is the caller's responsibility. */
							qsc_memutils_copy(dkey, nextkey, sizeof(siap_device_key));
							qsc_memutils_copy(dtag, &nexttag, sizeof(siap_device_tag));
							qsc_memutils_copy(dtok, stok, SIAP_AUTHENTICATION_TOKEN_SIZE);
							err = siap_error_none;
						}
						else
						{
							err = siap_error_decryption_failure;
						}
					}

					qsc_memutils_secure_erase(nextkey, sizeof(siap_device_key));
					qsc_memutils_alloc_free(nextkey);
				}
			}
		}
	}

	qsc_memutils_secure_erase(&nexttag, sizeof(nexttag));
	qsc_memutils_secure_erase(stok, sizeof(stok));
	qsc_memutils_secure_erase(vhash, sizeof(vhash));

	return err;
}

/*! \brief Regenerate the server-side leaf for the tag counter.
 * \param token: Writable SIAP_AUTHENTICATION_TOKEN_SIZE-byte buffer.
 * \param dtag: Borrowed device tag.
 * \param skey: Borrowed server derivation key.
 * \return True on success; false for invalid input or exhaustion, leaving output unchanged.
 * \note Caller owns all buffers. Buffers must not overlap; serialize access to shared state. Durable commit is external.
 */
bool siap_server_generate_authentication_token(uint8_t* token, const siap_device_tag* dtag, const siap_server_key* skey)
{
	uint32_t kidx;
	bool res;

	res = false;

	if (token != NULL && dtag != NULL && skey != NULL)
	{
		/* get the current key index and key pointer */
		kidx = qsc_intutils_be8to32(dtag->kid + SIAP_DID_SIZE);

		if (kidx < SIAP_KTREE_COUNT)
		{
#if defined(SIAP_EXTENDED_ENCRYPTION)
			qsc_cshake512_compute(token, SIAP_AUTHENTICATION_TOKEN_SIZE, skey->kbase, SIAP_SERVER_KEY_SIZE, (uint8_t*)SIAP_CONFIG_STRING, SIAP_CONFIG_SIZE, dtag->kid, SIAP_KID_SIZE);
#else
			qsc_cshake256_compute(token, SIAP_AUTHENTICATION_TOKEN_SIZE, skey->kbase, SIAP_SERVER_KEY_SIZE, (uint8_t*)SIAP_CONFIG_STRING, SIAP_CONFIG_SIZE, dtag->kid, SIAP_KID_SIZE);
#endif
			res = true;
		}
	}

	return res;
}

/*! \brief Authenticate and decrypt a sealed token tree.
 * \param dkey: Writable device key; unchanged on failure.
 * \param skey: Borrowed server derivation key.
 * \param phash: Borrowed SIAP_HASH_SIZE-byte successfully derived passphrase hash.
 * \return True on success; false for invalid input, cryptographic or allocation failure.
 * \note Caller owns all buffers. Buffers must not overlap; serialize access to shared state. Durable commit is external.
 */
bool siap_server_decrypt_device_key(siap_device_key* dkey, const siap_server_key* skey, const uint8_t* phash)
{
	uint8_t pkey[SIAP_SERVER_KEY_SIZE + SIAP_NONCE_SIZE] = { 0U };
	uint8_t info[SIAP_SEAL_INFO_SIZE] = { 0U };
	uint8_t pctx[SIAP_SALT_SIZE + SIAP_SEAL_INFO_SIZE] = { 0U };
	uint8_t* dect;
	bool res;

	res = false;
	dect = NULL;

	if (dkey != NULL && skey != NULL && siap_server_passphrase_hash_valid(phash) == true)
	{
		dect = (uint8_t*)qsc_memutils_malloc(SIAP_KTREE_SIZE);

		if (dect != NULL)
		{
			qsc_rcs_keyparams kp;
			qsc_rcs_state rstate = { 0U };

			qsc_memutils_clear(dect, SIAP_KTREE_SIZE);
			siap_server_seal_info(info, dkey);
			qsc_memutils_copy(pctx, skey->dsalt, SIAP_SALT_SIZE);
			qsc_memutils_copy(pctx + SIAP_SALT_SIZE, info, SIAP_SEAL_INFO_SIZE);

			/* key hash is: passphrase-hash + protocol label + server-salt + device-id + counter + expiration */
#if defined(SIAP_EXTENDED_ENCRYPTION)
			qsc_cshake512_compute(pkey, sizeof(pkey), phash, SIAP_HASH_SIZE, (const uint8_t*)SIAP_SEAL_LABEL, SIAP_SEAL_LABEL_SIZE, pctx, sizeof(pctx));
#else
			qsc_cshake256_compute(pkey, sizeof(pkey), phash, SIAP_HASH_SIZE, (const uint8_t*)SIAP_SEAL_LABEL, SIAP_SEAL_LABEL_SIZE, pctx, sizeof(pctx));
#endif

			kp.key = pkey;
			kp.keylen = SIAP_SERVER_KEY_SIZE;
			kp.nonce = pkey + SIAP_SERVER_KEY_SIZE;
			kp.info = info;
			kp.infolen = sizeof(info);

			/* initialize the cipher */
			qsc_rcs_initialize(&rstate, &kp, false);

			/* authenticate and conditionally decrypt token-tree */
			res = qsc_rcs_transform(&rstate, dect, dkey->ktree, SIAP_KTREE_SIZE);

			if (res == true)
			{
				/* copy to tree state */
				qsc_memutils_copy(dkey->ktree, dect, SIAP_KTREE_SIZE);
			}

			/* cleanup */
			qsc_memutils_secure_erase(dect, SIAP_KTREE_SIZE);
			qsc_memutils_alloc_free(dect);
			dect = NULL;
			qsc_memutils_secure_erase(pkey, sizeof(pkey));
			qsc_memutils_secure_erase(info, sizeof(info));
			qsc_memutils_secure_erase(pctx, sizeof(pctx));
			qsc_rcs_dispose(&rstate);
		}
	}

	return res;
}

/*! \brief Legacy sealing entry point; use the checked variant for enrollment.
 * \param dkey: Writable plaintext device key; unchanged if sealing fails.
 * \param skey: Borrowed server derivation key.
 * \param phash: Borrowed SIAP_HASH_SIZE-byte successfully derived passphrase hash.
 * \note Caller owns all buffers. Buffers must not overlap; serialize access to shared state. Durable commit is external. No success status is returned.
 */
void siap_server_encrypt_device_key(siap_device_key* dkey, const siap_server_key* skey, const uint8_t* phash)
{
	(void)siap_server_encrypt_device_key_checked(dkey, skey, phash);
}

/*! \brief Extract and erase the next leaf of a decrypted tree and advance the counter.
 * \param token: Writable SIAP_AUTHENTICATION_TOKEN_SIZE-byte buffer.
 * \param dkey: Writable plaintext device key.
 * \param skey: Borrowed non-NULL server key.
 * \return True on success; false for invalid input or exhaustion, leaving state and output unchanged.
 * \note Caller owns all buffers. Buffers must not overlap; serialize access to shared state. Durable commit is external. This low-level operation does not authenticate the leaf.
 */
bool siap_server_extract_authentication_token(uint8_t* token, siap_device_key* dkey, const siap_server_key* skey)
{
	uint32_t kidx;
	bool res;

	res = false;

	if (token != NULL && dkey != NULL && skey != NULL)
	{
		/* get the current key index and key pointer */
		kidx = qsc_intutils_be8to32(dkey->kid + SIAP_DID_SIZE);

		if (kidx < SIAP_KTREE_COUNT)
		{
			/* copy the token and clear it from the tree */
			qsc_memutils_copy(token, dkey->ktree + (((size_t)kidx) * SIAP_AUTHENTICATION_TOKEN_SIZE), SIAP_AUTHENTICATION_TOKEN_SIZE);
			qsc_memutils_secure_erase(dkey->ktree + (((size_t)kidx) * SIAP_AUTHENTICATION_TOKEN_SIZE), SIAP_AUTHENTICATION_TOKEN_SIZE);
			/* increment the kid counter */
			qsc_intutils_be8increment(dkey->kid + SIAP_DID_SIZE, SIAP_KEY_ID_SIZE);
			res = true;
		}
	}

	return res;
}

/*! \brief Generate the plaintext token tree from a server key and unique device identity.
 * \param dkey: Writable device key; initialize the counter to zero.
 * \param skey: Borrowed server derivation key.
 * \param did: Borrowed SIAP_DID_SIZE-byte identity.
 * \note Caller owns all buffers. Buffers must not overlap; serialize access to shared state. Durable commit is external. NULL inputs leave the output unchanged. The authority must ensure unique issuance and seal before export.
 */
void siap_server_generate_device_key(siap_device_key* dkey, const siap_server_key* skey, const uint8_t* did)
{

	if (dkey != NULL && skey != NULL && did != NULL)
	{
		/* copy the did */
		qsc_memutils_copy(dkey->kid, did, SIAP_DID_SIZE);
		qsc_memutils_clear(dkey->kid + SIAP_DID_SIZE, SIAP_KEY_ID_SIZE);
		qsc_memutils_clear(dkey->ktree + SIAP_KTREE_SIZE, SIAP_MAC_SIZE);

		/* set the expiration time */
		dkey->expiration = skey->expiration;

		/* generate the token set; the incrementing kid/kidx in custom param creates a keccak counter-mode generator */
		for (size_t i = 0U; i < SIAP_KTREE_COUNT; ++i)
		{
#if defined(SIAP_EXTENDED_ENCRYPTION)
			qsc_cshake512_compute(dkey->ktree + (i * SIAP_AUTHENTICATION_TOKEN_SIZE), SIAP_AUTHENTICATION_TOKEN_SIZE, skey->kbase, SIAP_SERVER_KEY_SIZE, (uint8_t*)SIAP_CONFIG_STRING, SIAP_CONFIG_SIZE, dkey->kid, SIAP_KID_SIZE);
#else
			qsc_cshake256_compute(dkey->ktree + (i * SIAP_AUTHENTICATION_TOKEN_SIZE), SIAP_AUTHENTICATION_TOKEN_SIZE, skey->kbase, SIAP_SERVER_KEY_SIZE, (uint8_t*)SIAP_CONFIG_STRING, SIAP_CONFIG_SIZE, dkey->kid, SIAP_KID_SIZE);
#endif
			qsc_intutils_be8increment(dkey->kid + SIAP_DID_SIZE, SIAP_KEY_ID_SIZE);
		}

		/* reset the counter */
		qsc_memutils_clear(dkey->kid + SIAP_DID_SIZE, SIAP_KEY_ID_SIZE);
	}
}

/*! \brief Generate the verifier tag from a plaintext device tree and passphrase hash.
 * \param dtag: Writable verifier tag.
 * \param dkey: Borrowed decrypted device key.
 * \param phash: Borrowed SIAP_HASH_SIZE-byte successfully derived passphrase hash.
 * \note Caller owns all buffers. Buffers must not overlap; serialize access to shared state. Durable commit is external. NULL inputs or a reserved zero hash leave the output unchanged.
 */
void siap_server_generate_device_tag(siap_device_tag* dtag, const siap_device_key* dkey, const uint8_t* phash)
{

	if (dtag != NULL && dkey != NULL && siap_server_passphrase_hash_valid(phash) == true)
	{
		/* copy the kid */
		qsc_memutils_copy(dtag->kid, dkey->kid, SIAP_KID_SIZE);
		/* store a passphrase verifier, not the sealing-key precursor */
		siap_server_passphrase_verifier_generate(dtag->phash, phash, dkey->kid);

		/* hash the entire key tree and add it to khash */
#if defined(SIAP_EXTENDED_ENCRYPTION)
		qsc_shake512_compute(dtag->khash, SIAP_KTAG_STATE_HASH, dkey->ktree, SIAP_KTREE_SIZE);
#else
		qsc_shake256_compute(dtag->khash, SIAP_KTAG_STATE_HASH, dkey->ktree, SIAP_KTREE_SIZE);
#endif
	}
}

/*! \brief Generate a random server derivation key, salt and expiration.
 * \param skey: Writable server key; erased on failure.
 * \param sid: Borrowed SIAP_SID_SIZE-byte server identity.
 * \return True on success; false for invalid input, clock or entropy failure.
 * \note Caller owns all buffers. Buffers must not overlap; serialize access to shared state. Durable commit is external.
 */
bool siap_server_generate_server_key(siap_server_key* skey, const uint8_t* sid)
{
	uint64_t tnow;
	bool res;

	res = false;

	if (skey != NULL && sid != NULL)
	{
		/* generate the base key */
		tnow = qsc_timestamp_epochtime_seconds();
		res = (tnow != 0U && tnow <= UINT64_MAX - SIAP_KEY_DURATION_SECONDS &&
			qsc_acp_generate(skey->kbase, SIAP_SERVER_KEY_SIZE) == true);

		if (res == true)
		{
			/* copy the sid */
			qsc_memutils_copy(skey->sid, sid, SIAP_SID_SIZE);

			/* set the expiration time */
			skey->expiration = tnow + SIAP_KEY_DURATION_SECONDS;

			/* generate the salt */
#if defined(SIAP_EXTENDED_ENCRYPTION)
			qsc_cshake512_compute(skey->dsalt, SIAP_SALT_SIZE, skey->kbase, SIAP_SERVER_KEY_SIZE, (uint8_t*)SIAP_CONFIG_STRING, SIAP_CONFIG_SIZE, skey->sid, SIAP_SID_SIZE);
#else
			qsc_cshake256_compute(skey->dsalt, SIAP_SALT_SIZE, skey->kbase, SIAP_SERVER_KEY_SIZE, (uint8_t*)SIAP_CONFIG_STRING, SIAP_CONFIG_SIZE, skey->sid, SIAP_SID_SIZE);
#endif
		}
	}

	if (res == false && skey != NULL)
	{
		qsc_memutils_secure_erase(skey, sizeof(*skey));
	}

	return res;
}

/*! \brief Generate a uniformly sampled printable random passphrase.
 * \param passphrase: Writable buffer; cleared on failure.
 * \param length: Buffer capacity including NUL, between 2 and SIAP_CLIENT_PASSWORD_MAX + 1.
 * \return True only on complete generation; false for invalid input, entropy failure or exhaustion of the sampling limit.
 * \note Caller owns non-overlapping buffers and must erase sensitive material after use.
 */
bool siap_server_passphrase_generate_checked(char* passphrase, size_t length)
{
	char trnd[128U] = { 0U };
	size_t attempts;
	size_t clen;
	bool res;

	res = false;
	attempts = 0U;
	clen = 0U;

	if (passphrase != NULL && length != 0U)
	{
		qsc_memutils_clear(passphrase, length);

		if (length > 1U && length <= SIAP_CLIENT_PASSWORD_MAX + 1U)
		{
			while (clen < length - 1U && attempts < SIAP_SERVER_PASSPHRASE_BLOCK_LIMIT)
			{
				++attempts;

				if (qsc_acp_generate((uint8_t*)trnd, sizeof(trnd)) == false)
				{
					break;
				}

				for (size_t i = 0U; i < sizeof(trnd) && clen < length - 1U; ++i)
				{
					if (trnd[i] > 32 && trnd[i] < 127)
					{
						passphrase[clen] = trnd[i];
						++clen;
					}
				}
			}

			res = (clen == length - 1U);

			if (res == false)
			{
				qsc_memutils_secure_erase(passphrase, length);
			}
		}
	}

	qsc_memutils_secure_erase(trnd, sizeof(trnd));

	return res;
}

/*! \brief Legacy random passphrase generator; use checked variant in enrollment.
 * \param passphrase: Writable buffer; cleared on failure.
 * \param length: Buffer capacity including NUL; 2 to SIAP_CLIENT_PASSWORD_MAX + 1.
 * \note Caller owns non-overlapping buffers and must erase sensitive material after use.
 */
void siap_server_passphrase_generate(char* passphrase, size_t length)
{
	(void)siap_server_passphrase_generate_checked(passphrase, length);
}

/*! \brief Derive the SCB-hardened passphrase hash.
 * \param phash: Writable SIAP_HASH_SIZE-byte buffer; cleared on failure.
 * \param passphrase: Borrowed passphrase bytes, not necessarily NUL terminated.
 * \param passlen: Passphrase byte length, 1 to SIAP_CLIENT_PASSWORD_MAX.
 * \return True on successful nonzero derivation; false for invalid input or KDF failure.
 * \note Caller owns non-overlapping buffers and must erase sensitive material after use.
 */
bool siap_server_passphrase_hash_generate_checked(uint8_t* phash, const char* passphrase, size_t passlen)
{
	qsc_scb_state sscb = { 0U };
	uint8_t seed[SIAP_HASH_SIZE] = { 0U };
	bool res;

	res = false;

	if (phash != NULL)
	{
		qsc_memutils_secure_erase(phash, SIAP_HASH_SIZE);

		if (passphrase != NULL && passlen != 0U && passlen <= SIAP_CLIENT_PASSWORD_MAX)
		{
#if defined(SIAP_EXTENDED_ENCRYPTION)
			qsc_cshake512_compute(seed, sizeof(seed), (const uint8_t*)passphrase, passlen, (const uint8_t*)SIAP_PASSHASH_LABEL, SIAP_PASSHASH_LABEL_SIZE, (const uint8_t*)SIAP_CONFIG_STRING, SIAP_CONFIG_SIZE);
#else
			qsc_cshake256_compute(seed, sizeof(seed), (const uint8_t*)passphrase, passlen, (const uint8_t*)SIAP_PASSHASH_LABEL, SIAP_PASSHASH_LABEL_SIZE, (const uint8_t*)SIAP_CONFIG_STRING, SIAP_CONFIG_SIZE);
#endif
			qsc_scb_initialize(&sscb, seed, sizeof(seed), (const uint8_t*)SIAP_CONFIG_STRING, SIAP_CONFIG_SIZE, SIAP_SCB_CPU_COST, SIAP_SCB_MEMORY_COST);

			res = (qsc_scb_generate(&sscb, phash, SIAP_HASH_SIZE) == true && siap_server_passphrase_hash_valid(phash) == true);

			if (res == false)
			{
				qsc_memutils_secure_erase(phash, SIAP_HASH_SIZE);
			}

			qsc_scb_dispose(&sscb);
		}
	}

	qsc_memutils_secure_erase(seed, sizeof(seed));

	return res;
}

/*! \brief Legacy passphrase derivation; use checked variant to observe failure.
 * \param phash: Writable SIAP_HASH_SIZE-byte buffer; cleared on failure.
 * \param passphrase: Borrowed passphrase bytes.
 * \param passlen: Passphrase byte length, 1 to SIAP_CLIENT_PASSWORD_MAX.
 * \note Caller owns non-overlapping buffers and must erase sensitive material after use.
 */
void siap_server_passphrase_hash_generate(uint8_t* phash, const char* passphrase, size_t passlen)
{
	(void)siap_server_passphrase_hash_generate_checked(phash, passphrase, passlen);
}

/*! \brief Derive the candidate passphrase hash and compare it with the expected hash.
 * \param phash: Borrowed expected SIAP_HASH_SIZE-byte derived hash.
 * \param passphrase: Borrowed passphrase bytes.
 * \param passlen: Passphrase byte length, 1 to SIAP_CLIENT_PASSWORD_MAX.
 * \return True only if derivation succeeds and hashes match.
 * \note Caller owns non-overlapping buffers and must erase sensitive material after use.
 */
bool siap_server_passphrase_hash_verify(const uint8_t* phash, const char* passphrase, size_t passlen)
{
	uint8_t tmph[SIAP_HASH_SIZE] = { 0U };
	bool res;

	res = false;

	if (phash != NULL && passphrase != NULL)
	{
		res = (siap_server_passphrase_hash_generate_checked(tmph, passphrase, passlen) == true &&
			qsc_intutils_verify(tmph, phash, SIAP_HASH_SIZE) == 0);
	}

	qsc_memutils_secure_erase(tmph, sizeof(tmph));

	return res;
}

/*! \brief Verify the plaintext tree against the stored state hash.
 * \param dtag: Borrowed current verifier tag; not modified.
 * \param dkey: Borrowed decrypted device key.
 * \return True if the hashes match; false for NULL or mismatch.
 * \note Caller owns all buffers. Buffers must not overlap; serialize access to shared state. Durable commit is external. This function verifies the tree hash only.
 */
bool siap_server_verify_device_tag(siap_device_tag* dtag, const siap_device_key* dkey)
{
	uint8_t tmph[SIAP_KTAG_STATE_HASH] = { 0U };
	bool res;

	res = false;

	if (dtag != NULL && dkey != NULL)
	{
		/* hash the entire key tree and compare it with khash */
#if defined(SIAP_EXTENDED_ENCRYPTION)
		qsc_shake512_compute(tmph, SIAP_KTAG_STATE_HASH, dkey->ktree, SIAP_KTREE_SIZE);
#else
		qsc_shake256_compute(tmph, SIAP_KTAG_STATE_HASH, dkey->ktree, SIAP_KTREE_SIZE);
#endif

		res = (qsc_intutils_verify(tmph, dtag->khash, SIAP_KTAG_STATE_HASH) == 0U);
	}

	qsc_memutils_secure_erase(tmph, sizeof(tmph));

	return res;
}
