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
#include "consoleutils.h"
#include "fileutils.h"
#include "folderutils.h"
#include "intutils.h"
#include "memutils.h"
#include "sha3.h"
#include "scb.h"
#include "stringutils.h"
#include "timestamp.h"
#include <stdio.h>
#include <stdlib.h>
#if defined(QSC_SYSTEM_OS_WINDOWS)
#	include <io.h>
#else
#	include <unistd.h>
#endif

/*! \file siaptest.c
 * \brief SIAP native regression qualification; only disposable test credentials.
 */

/*! \brief Fixed passphrase bytes used for deterministic record fixtures. */
static const char SIAP_TEST_PASSPHRASE[] = "SIAP baseline vector";

/*! \struct siap_test_fixture
 * \brief Owned in-memory records for a single evaluation credential.
 */
typedef struct siap_test_fixture
{
	siap_server_key skey;				/*!< Test derivation key. */
	siap_device_key dkey;				/*!< Test credential tree. */
	siap_device_tag dtag;				/*!< Current test verifier tag. */
	uint8_t phash[SIAP_HASH_SIZE];		/*!< Test passphrase hash. */
} siap_test_fixture;

/*! \def SIAP_TEST_FAULT_INJECTION
 * \brief Enable test-only fault injection using GNU linker wrapping.
 */
#if defined(SIAP_TEST_FAULT_INJECTION)
/*! \brief Test-only GNU linker wrapper allocation failure size; zero disables. */
static size_t m_fail_alloc_size = 0U;
/*! \brief Test-only entropy failure mode; zero disables; one fails immediately, two fails after one call, three returns unusable bytes. */
static size_t m_entropy_fail_mode = 0U;
/*! \brief Number of wrapped entropy calls in the active test. */
static size_t m_entropy_calls = 0U;

/*! \brief Linker-provided reference to the unwrapped QSC allocator.
 * \param length: Requested allocation size in bytes.
 * \return Allocated buffer or NULL.
 */
extern void* __real_qsc_memutils_malloc(size_t length);

/*! \brief Linker-provided reference to the unwrapped QSC entropy generator.
 * \param output: Writable random-byte buffer.
 * \param length: Requested byte count.
 * \return True if generation succeeds.
 */
extern bool __real_qsc_acp_generate(uint8_t* output, size_t length);

/*! \brief Inject allocation failure for a selected size in the test binary only.
 * \param length: Requested allocation size.
 * \return Allocated buffer or NULL.
 */
void* __wrap_qsc_memutils_malloc(size_t length)
{
	return (m_fail_alloc_size != 0U && length == m_fail_alloc_size) ? NULL : __real_qsc_memutils_malloc(length);
}

/*! \brief Inject incomplete entropy generation in the test binary only.
 * \param output: Writable random-byte buffer.
 * \param length: Requested byte count.
 * \return False at the selected fault point; otherwise true or the real generator result.
 */
bool __wrap_qsc_acp_generate(uint8_t* output, size_t length)
{
	bool res;

	if (m_entropy_fail_mode != 0U)
	{
		++m_entropy_calls;
		qsc_memutils_set_value(output, length, m_entropy_fail_mode == 3U ? 0U : (uint8_t)'A');
		res = (m_entropy_fail_mode == 3U || (m_entropy_fail_mode == 2U && m_entropy_calls == 1U));
	}
	else
	{
		res = __real_qsc_acp_generate(output, length);
	}

	return res;
}
#endif

/*! \brief Print a distinct test assertion diagnostic on failure.
 * \param condition: Result of the assertion.
 * \param diagnostic: Borrowed NUL-terminated diagnostic identifier and description.
 * \return The assertion result.
 */
static bool siaptest_expect(bool condition, const char* diagnostic)
{
	if (condition == false)
	{
		qsc_consoleutils_print_safe("       ");
		qsc_consoleutils_print_line(diagnostic);
	}

	return condition;
}

/*! \brief Construct an independent deterministic credential fixture.
 * \param fixture: Writable owned test fixture.
 * \param expiration: Expiration time from the caller, in Unix seconds.
 * \return True if derivation and sealing succeed.
 */
static bool siaptest_fixture_create(siap_test_fixture* fixture, uint64_t expiration)
{
	uint8_t did[SIAP_DID_SIZE] = { 0U };
	bool res;

	qsc_memutils_clear(fixture, sizeof(*fixture));

	for (size_t i = 0U; i < SIAP_SERVER_KEY_SIZE; ++i)
	{
		fixture->skey.kbase[i] = (uint8_t)(i + 1U);
	}

	for (size_t i = 0U; i < SIAP_SALT_SIZE; ++i)
	{
		fixture->skey.dsalt[i] = (uint8_t)(i + 101U);
	}

	for (size_t i = 0U; i < SIAP_DID_SIZE; ++i)
	{
		did[i] = (uint8_t)(i + 1U);
	}

	qsc_memutils_copy(fixture->skey.sid, did, SIAP_SID_SIZE);
	fixture->skey.expiration = expiration;
	res = siap_server_passphrase_hash_generate_checked(fixture->phash, SIAP_TEST_PASSPHRASE, sizeof(SIAP_TEST_PASSPHRASE) - 1U);

	if (res == true)
	{
		siap_server_generate_device_key(&fixture->dkey, &fixture->skey, did);
		siap_server_generate_device_tag(&fixture->dtag, &fixture->dkey, fixture->phash);
		res = siap_server_encrypt_device_key_checked(&fixture->dkey, &fixture->skey, fixture->phash);
	}

	qsc_memutils_secure_erase(did, sizeof(did));

	return res;
}

/*! \brief Construct a fixture valid at the current time.
 * \param fixture: Writable test fixture.
 * \return True on successful construction.
 */
static bool siaptest_fixture_live(siap_test_fixture* fixture)
{
	uint64_t tnow;

	tnow = qsc_timestamp_epochtime_seconds();

	return (tnow != 0U && tnow <= UINT64_MAX - SIAP_KEY_DURATION_SECONDS &&
		siaptest_fixture_create(fixture, tnow + SIAP_KEY_DURATION_SECONDS) == true);
}

/*! \brief Compare the serialized fixture with the original audited implementation.
 * \return True if the SHA3-256 digest matches the baseline record vector.
 */
static bool siaptest_record_vector(void)
{
#if defined(SIAP_EXTENDED_ENCRYPTION)
	const char expected[] = "e4ff115c6942afed62bae7a0026e0ed2a2c761c104d27f3ebbb963b4fcc3eb3e";
#else
	const char expected[] = "ed15f23bc631a4165c9fda777a44b51e9e7eefb1da393abc8d276e5750442d62";
#endif
	siap_test_fixture fixture = { 0U };
	uint8_t encoded[SIAP_SERVER_KEY_ENCODED_SIZE + SIAP_DEVICE_TAG_ENCODED_SIZE + SIAP_DEVICE_KEY_ENCODED_SIZE] = { 0U };
	uint8_t digest[32U] = { 0U };
	uint8_t ref[32U] = { 0U };
	bool res;

	qsc_intutils_hex_to_bin(expected, ref, sizeof(ref));
	res = siaptest_expect(siaptest_fixture_create(&fixture, 1900000000U), "S01.1: fixed fixture generation");

	if (res == true)
	{
		res = siaptest_expect(siap_serialize_server_key(encoded, SIAP_SERVER_KEY_ENCODED_SIZE, &fixture.skey) &&
			siap_serialize_device_tag(encoded + SIAP_SERVER_KEY_ENCODED_SIZE, SIAP_DEVICE_TAG_ENCODED_SIZE, &fixture.dtag) &&
			siap_serialize_device_key(encoded + SIAP_SERVER_KEY_ENCODED_SIZE + SIAP_DEVICE_TAG_ENCODED_SIZE, SIAP_DEVICE_KEY_ENCODED_SIZE, &fixture.dkey),
			"S01.2: fixed record encoding");

		if (res == true)
		{
			qsc_sha3_compute256(digest, encoded, sizeof(encoded));
			res = siaptest_expect(qsc_intutils_verify(digest, ref, sizeof(ref)) == 0, "S01.3: baseline format or cryptographic vector changed");
		}
	}

	qsc_memutils_secure_erase(&fixture, sizeof(fixture));
	qsc_memutils_secure_erase(encoded, sizeof(encoded));

	return res;
}

/*! \brief Test every fixed record serializer and decoder, including short inputs and output capacities.
 * \return True if complete records round-trip and invalid buffers are rejected.
 */
static bool siaptest_serialization(void)
{
	siap_test_fixture fixture = { 0U };
	siap_test_fixture restored = { 0U };
	uint8_t drec[SIAP_DEVICE_KEY_ENCODED_SIZE] = { 0U };
	uint8_t trec[SIAP_DEVICE_TAG_ENCODED_SIZE] = { 0U };
	uint8_t srec[SIAP_SERVER_KEY_ENCODED_SIZE] = { 0U };
	bool res;

	res = siaptest_expect(siaptest_fixture_live(&fixture), "S02.1: fixture");

	if (res == true)
	{
		res = siaptest_expect(siap_serialize_device_key(drec, sizeof(drec), &fixture.dkey) &&
			siap_deserialize_device_key(&restored.dkey, drec, sizeof(drec)) &&
			qsc_intutils_verify(restored.dkey.ktree, fixture.dkey.ktree, sizeof(fixture.dkey.ktree)) == 0 &&
			qsc_intutils_verify(restored.dkey.kid, fixture.dkey.kid, SIAP_KID_SIZE) == 0 &&
			restored.dkey.expiration == fixture.dkey.expiration, "S02.2: device round trip") &&
			siaptest_expect(siap_serialize_device_tag(trec, sizeof(trec), &fixture.dtag) &&
			siap_deserialize_device_tag(&restored.dtag, trec, sizeof(trec)) &&
			qsc_intutils_verify(restored.dtag.kid, fixture.dtag.kid, SIAP_KID_SIZE) == 0 &&
			qsc_intutils_verify(restored.dtag.khash, fixture.dtag.khash, SIAP_KTAG_STATE_HASH) == 0 &&
			qsc_intutils_verify(restored.dtag.phash, fixture.dtag.phash, SIAP_HASH_SIZE) == 0, "S02.3: tag round trip") &&
			siaptest_expect(siap_serialize_server_key(srec, sizeof(srec), &fixture.skey) &&
			siap_deserialize_server_key(&restored.skey, srec, sizeof(srec)) &&
			qsc_intutils_verify(restored.skey.kbase, fixture.skey.kbase, SIAP_SERVER_KEY_SIZE) == 0 &&
			qsc_intutils_verify(restored.skey.dsalt, fixture.skey.dsalt, SIAP_SALT_SIZE) == 0 &&
			qsc_intutils_verify(restored.skey.sid, fixture.skey.sid, SIAP_SID_SIZE) == 0 &&
			restored.skey.expiration == fixture.skey.expiration, "S02.4: server round trip") &&
			siaptest_expect(!siap_deserialize_device_key(&restored.dkey, drec, sizeof(drec) - 1U) &&
			!siap_deserialize_device_tag(&restored.dtag, trec, sizeof(trec) - 1U) &&
			!siap_deserialize_server_key(&restored.skey, srec, sizeof(srec) - 1U), "S02.5: truncated records") &&
			siaptest_expect(!siap_serialize_device_key(drec, sizeof(drec) - 1U, &fixture.dkey) &&
			!siap_serialize_device_tag(trec, sizeof(trec) - 1U, &fixture.dtag) &&
			!siap_serialize_server_key(srec, sizeof(srec) - 1U, &fixture.skey), "S02.6: short output buffers");
	}

	qsc_memutils_secure_erase(&fixture, sizeof(fixture));
	qsc_memutils_secure_erase(&restored, sizeof(restored));
	qsc_memutils_secure_erase(drec, sizeof(drec));
	qsc_memutils_secure_erase(trec, sizeof(trec));
	qsc_memutils_secure_erase(srec, sizeof(srec));

	return res;
}

/*! \brief Test null arguments in checked public operations without assertion termination.
 * \return True if invalid inputs are rejected without state mutation.
 */
static bool siaptest_invalid_inputs(void)
{
	siap_test_fixture fixture = { 0U };
	uint8_t tok[SIAP_AUTHENTICATION_TOKEN_SIZE] = { 0U };
	uint8_t hash[SIAP_HASH_SIZE] = { 0U };
	bool res;

	res = siaptest_expect(!siap_deserialize_device_key(NULL, NULL, 0U) &&
		!siap_serialize_device_key(NULL, 0U, NULL) &&
		!siap_deserialize_device_tag(NULL, NULL, 0U) &&
		!siap_serialize_device_tag(NULL, 0U, NULL) &&
		!siap_deserialize_server_key(NULL, NULL, 0U) &&
		!siap_serialize_server_key(NULL, 0U, NULL), "S03.1: null record inputs") &&
		siaptest_expect(!siap_server_encrypt_device_key_checked(NULL, NULL, NULL) &&
		!siap_server_decrypt_device_key(NULL, NULL, NULL) &&
		!siap_server_passphrase_generate_checked(NULL, 0U) &&
		!siap_server_passphrase_hash_generate_checked(hash, NULL, 1U) &&
		!siap_server_generate_server_key(NULL, NULL), "S03.2: null cryptographic inputs") &&
		siaptest_expect(siap_server_authenticate_device(tok, &fixture.dkey, &fixture.dtag, &fixture.skey, hash) == siap_error_invalid_input,
		"S03.3: reserved zero hash must not authenticate") &&
		siaptest_expect(siap_error_to_string((siap_errors)99U) == NULL, "S03.4: unknown error enumeration");

	return res;
}

/*! \brief Test successful entropy generation and checked passphrase boundary handling.
 * \return True if complete printable passphrases and server keys are generated.
 */
static bool siaptest_entropy(void)
{
	siap_server_key skey = { 0U };
	uint8_t sid[SIAP_SID_SIZE] = { 1U };
	char pass[SIAP_HASH_SIZE + 1U] = { 0 };
	char sml[1U] = { 'A' };
	bool res;

	res = siaptest_expect(siap_server_generate_server_key(&skey, sid) &&
		qsc_intutils_verify(skey.sid, sid, sizeof(sid)) == 0 &&
		skey.expiration > qsc_timestamp_epochtime_seconds(), "S04.1: server key generation") &&
		siaptest_expect(siap_server_passphrase_generate_checked(pass, sizeof(pass)) &&
		qsc_stringutils_string_size(pass) == sizeof(pass) - 1U, "S04.2: full passphrase generation") &&
		siaptest_expect(!siap_server_passphrase_generate_checked(sml, sizeof(sml)) && sml[0U] == '\0',
		"S04.3: insufficient passphrase capacity");

	if (res == true)
	{
		for (size_t i = 0U; i < sizeof(pass) - 1U; ++i)
		{
			if (pass[i] <= 32 || pass[i] >= 127)
			{
				res = siaptest_expect(false, "S04.4: invalid printable character");
				break;
			}
		}
	}

	qsc_memutils_secure_erase(&skey, sizeof(skey));
	qsc_memutils_secure_erase(pass, sizeof(pass));

	return res;
}

/*! \brief Test deterministic passphrase derivation, invalid lengths, and zero-hash rejection.
 * \return True if only valid equal hashes verify.
 */
static bool siaptest_passphrase(void)
{
	uint8_t hash[SIAP_HASH_SIZE] = { 0U };
	uint8_t zero[SIAP_HASH_SIZE] = { 0U };
	bool res;

	res = siaptest_expect(siap_server_passphrase_hash_generate_checked(hash, SIAP_TEST_PASSPHRASE, sizeof(SIAP_TEST_PASSPHRASE) - 1U) &&
		siap_server_passphrase_hash_verify(hash, SIAP_TEST_PASSPHRASE, sizeof(SIAP_TEST_PASSPHRASE) - 1U), "S05.1: correct passphrase") &&
		siaptest_expect(!siap_server_passphrase_hash_verify(hash, "wrong", 5U), "S05.2: wrong passphrase") &&
		siaptest_expect(!siap_server_passphrase_hash_generate_checked(hash, "", 0U) &&
		qsc_intutils_verify(hash, zero, sizeof(hash)) == 0 &&
		!siap_server_passphrase_hash_verify(zero, "", 0U), "S05.3: invalid zero-length derivation") &&
		siaptest_expect(!siap_server_passphrase_hash_generate_checked(hash, SIAP_TEST_PASSPHRASE, SIAP_CLIENT_PASSWORD_MAX + 1U),
		"S05.4: oversized passphrase");
	qsc_memutils_secure_erase(hash, sizeof(hash));

	return res;
}

/*! \brief Test deterministic credential generation into reused nonzero memory.
 * \return True if the generated sealed record equals a freshly initialized record.
 */
static bool siaptest_reused_device(void)
{
	siap_test_fixture fixture = { 0U };
	siap_device_key reused = { 0U };
	bool res;

	res = siaptest_expect(siaptest_fixture_live(&fixture), "S06.1: fixture");

	if (res == true)
	{
		qsc_memutils_set_value(&reused, sizeof(reused), 0x5AU);
		siap_server_generate_device_key(&reused, &fixture.skey, fixture.dkey.kid);
		res = siaptest_expect(qsc_intutils_be8to32(reused.kid + SIAP_DID_SIZE) == 0U &&
			siap_server_encrypt_device_key_checked(&reused, &fixture.skey, fixture.phash) &&
			qsc_intutils_verify(reused.ktree, fixture.dkey.ktree, sizeof(reused.ktree)) == 0,
			"S06.2: nonzero previous state must not alter token derivation");
	}

	qsc_memutils_secure_erase(&fixture, sizeof(fixture));
	qsc_memutils_secure_erase(&reused, sizeof(reused));

	return res;
}

/*! \brief Check successful authentication, counter advance, leaf erasure and stale credential rejection.
 * \return True if valid tokens are consumed once against current verifier state.
 */
static bool siaptest_authentication(void)
{
	siap_test_fixture fixture = { 0U };
	siap_device_key original = { 0U };
	siap_device_key decoded = { 0U };
	uint8_t tok[SIAP_AUTHENTICATION_TOKEN_SIZE] = { 0U };
	uint8_t exp[SIAP_AUTHENTICATION_TOKEN_SIZE] = { 0U };
	uint8_t zero[SIAP_AUTHENTICATION_TOKEN_SIZE] = { 0U };
	bool res;

	res = siaptest_expect(siaptest_fixture_live(&fixture), "S07.1: fixture");

	if (res == true)
	{
		qsc_memutils_copy(&original, &fixture.dkey, sizeof(original));
		res = siaptest_expect(siap_server_generate_authentication_token(exp, &fixture.dtag, &fixture.skey) &&
			siap_server_authenticate_device(tok, &fixture.dkey, &fixture.dtag, &fixture.skey, fixture.phash) == siap_error_none &&
			qsc_intutils_verify(tok, exp, sizeof(tok)) == 0 &&
			qsc_intutils_be8to32(fixture.dkey.kid + SIAP_DID_SIZE) == 1U &&
			qsc_intutils_verify(fixture.dkey.kid, fixture.dtag.kid, SIAP_KID_SIZE) == 0,
			"S07.2: expected first token and synchronized counters");

		if (res == true)
		{
			qsc_memutils_copy(&decoded, &fixture.dkey, sizeof(decoded));
			res = siaptest_expect(siap_server_decrypt_device_key(&decoded, &fixture.skey, fixture.phash) &&
				qsc_intutils_verify(decoded.ktree, zero, sizeof(zero)) == 0,
				"S07.3: consumed leaf must be erased") &&
				siaptest_expect(siap_server_authenticate_device(tok, &original, &fixture.dtag, &fixture.skey, fixture.phash) == siap_error_identity_mismatch &&
				qsc_intutils_verify(tok, zero, sizeof(tok)) == 0, "S07.4: stale credential denial and cleared token");
		}
	}

	qsc_memutils_secure_erase(&fixture, sizeof(fixture));
	qsc_memutils_secure_erase(&original, sizeof(original));
	qsc_memutils_secure_erase(&decoded, sizeof(decoded));
	qsc_memutils_secure_erase(tok, sizeof(tok));
	qsc_memutils_secure_erase(exp, sizeof(exp));

	return res;
}

/*! \brief Test failed authentication without mutation of credential and verifier tag.
 * \return True if invalid factors, tampering and expiry fail closed.
 */
static bool siaptest_rejection(void)
{
	siap_test_fixture fixture = { 0U };
	siap_device_key original = { 0U };
	siap_device_tag orig_tag = { 0U };
	uint8_t wrong[SIAP_HASH_SIZE] = { 1U };
	uint8_t tok[SIAP_AUTHENTICATION_TOKEN_SIZE] = { 0U };
	uint8_t zero[SIAP_AUTHENTICATION_TOKEN_SIZE] = { 0U };
	bool res;

	res = siaptest_expect(siaptest_fixture_live(&fixture), "S08.1: fixture");

	if (res == true)
	{
		qsc_memutils_copy(&original, &fixture.dkey, sizeof(original));
		qsc_memutils_copy(&orig_tag, &fixture.dtag, sizeof(orig_tag));
		qsc_memutils_set_value(tok, sizeof(tok), 0xA5U);
		res = siaptest_expect(siap_server_authenticate_device(tok, &fixture.dkey, &fixture.dtag, &fixture.skey, wrong) == siap_error_passphrase_unrecognized &&
			qsc_memutils_are_equal((const uint8_t*)&original, (const uint8_t*)&fixture.dkey, sizeof(original)) &&
			qsc_memutils_are_equal((const uint8_t*)&orig_tag, (const uint8_t*)&fixture.dtag, sizeof(orig_tag)) &&
			qsc_intutils_verify(tok, zero, sizeof(tok)) == 0, "S08.2: wrong factor must preserve state");

		fixture.dkey.ktree[SIAP_KTREE_SIZE] ^= 1U;
		res = siaptest_expect(siap_server_authenticate_device(tok, &fixture.dkey, &fixture.dtag, &fixture.skey, fixture.phash) == siap_error_decryption_failure &&
			qsc_intutils_verify(tok, zero, sizeof(tok)) == 0, "S08.3: modified MAC rejected") && res;
		qsc_memutils_copy(&fixture.dkey, &original, sizeof(original));
		fixture.dkey.expiration = qsc_timestamp_epochtime_seconds();
		res = siaptest_expect(siap_server_authenticate_device(tok, &fixture.dkey, &fixture.dtag, &fixture.skey, fixture.phash) == siap_error_key_expired,
			"S08.4: expired credential") && res;
	}

	qsc_memutils_secure_erase(&fixture, sizeof(fixture));
	qsc_memutils_secure_erase(&original, sizeof(original));
	qsc_memutils_secure_erase(&orig_tag, sizeof(orig_tag));
	qsc_memutils_secure_erase(tok, sizeof(tok));

	return res;
}

/*! \brief Consume the complete tree through the native authentication API.
 * \return True if every leaf authenticates and the exhausted credential is rejected.
 */
static bool siaptest_exhaustion(void)
{
	siap_test_fixture fixture = { 0U };
	uint8_t tok[SIAP_AUTHENTICATION_TOKEN_SIZE] = { 0U };
	uint8_t zero[SIAP_AUTHENTICATION_TOKEN_SIZE] = { 0U };
	bool res;

	res = siaptest_expect(siaptest_fixture_live(&fixture), "S09.1: fixture");

	for (size_t i = 0U; i < SIAP_KTREE_COUNT && res == true; ++i)
	{
		res = siaptest_expect(siap_server_authenticate_device(tok, &fixture.dkey, &fixture.dtag, &fixture.skey, fixture.phash) == siap_error_none &&
			qsc_intutils_be8to32(fixture.dkey.kid + SIAP_DID_SIZE) == i + 1U &&
			qsc_intutils_verify(fixture.dkey.kid, fixture.dtag.kid, SIAP_KID_SIZE) == 0,
			"S09.2: sequential token authentication or counter failure");

		if (res == false)
		{
			qsc_consoleutils_print_safe("       Failing token index: ");
			qsc_consoleutils_print_uint((uint32_t)i);
			qsc_consoleutils_print_line("");
		}
	}

	if (res == true)
	{
		res = siaptest_expect(siap_server_authenticate_device(tok, &fixture.dkey, &fixture.dtag, &fixture.skey, fixture.phash) == siap_error_token_not_created &&
			qsc_intutils_verify(tok, zero, sizeof(tok)) == 0, "S09.3: exhausted credential must fail closed");
	}

	qsc_memutils_secure_erase(&fixture, sizeof(fixture));
	qsc_memutils_secure_erase(tok, sizeof(tok));

	return res;
}

/*! \brief Create an exclusive disposable logger test directory outside the working directory.
 * \param directory: Writable zero-initialized QSC_SYSTEM_MAX_PATH-byte buffer.
 * \return True only when a new directory was created; clears output on failure.
 * \note Windows uses per-user local application data, POSIX uses a private temporary directory.
 */
static bool siaptest_logger_directory(char* directory)
{
#if defined(QSC_SYSTEM_OS_WINDOWS)
	char base[QSC_SYSTEM_MAX_PATH] = { 0 };
	uint8_t rnd[8U] = { 0U };
	char hex[17U] = { 0 };
	int32_t count;
	bool res;

	res = false;
	qsc_folderutils_get_directory(qsc_folderutils_directories_user_app_data, base);

	if (base[0U] != '\0' && qsc_acp_generate(rnd, sizeof(rnd)) == true)
	{
		qsc_intutils_bin_to_hex(rnd, hex, sizeof(rnd));
		qsc_folderutils_append_delimiter(base);
		count = snprintf(directory, QSC_SYSTEM_MAX_PATH, "%ssiaptest-%s", base, hex);

		if (count > 0 && (size_t)count < QSC_SYSTEM_MAX_PATH)
		{
			res = qsc_folderutils_create_directory(directory);
		}
	}
#else
	bool res;

	qsc_memutils_copy(directory, "/tmp/siaptest-XXXXXX", sizeof("/tmp/siaptest-XXXXXX"));
	res = (mkdtemp(directory) != NULL);
#endif

	if (res == false)
	{
		qsc_memutils_clear(directory, QSC_SYSTEM_MAX_PATH);
	}

	return res;
}

/*! \brief Test isolated logging, invalid messages, reset and repeated lifecycle operations.
 * \return True if only valid messages are appended, reinitialization preserves the file,
 * and disposal and cleanup succeed.
 */
static bool siaptest_logger(void)
{
	char directory[QSC_SYSTEM_MAX_PATH] = { 0 };
	char path[QSC_SYSTEM_MAX_PATH] = { 0 };
	char oversized[SIAP_LOGGING_MESSAGE_MAX + 2U] = { 0 };
	size_t appended;
	size_t size;
	int32_t count;
	bool initialized;
	bool res;

	initialized = false;
	siap_logger_dispose();
	res = siaptest_expect(!siap_logger_write("inactive") && !siap_logger_exists(), "S10.1: inactive logger");

	if (res == true)
	{
		res = siaptest_expect(siaptest_logger_directory(directory), "S10.2: create isolated temporary log directory");
	}

	if (res == true)
	{
		count = snprintf(path, sizeof(path), "%s%s%s", directory, QSC_FILEUTILS_DIRECTORY_SEPERATOR, "siaptest.log");
		res = siaptest_expect(count > 0 && (size_t)count < sizeof(path) && qsc_fileutils_valid_path(path) == true &&
			!qsc_fileutils_exists(path), "S10.3: valid disposable path; refuse to overwrite an existing log");
	}

	if (res == true)
	{
		siap_logger_initialize(path);
		initialized = true;
		size = siap_logger_size();

		res = siaptest_expect(siap_logger_exists() && size != 0U && qsc_fileutils_get_size(path) == size, "S10.4: initialize explicit log path");

		if (res == true)
		{
			qsc_memutils_set_value(oversized, sizeof(oversized) - 1U, (uint8_t)'X');
			res = siaptest_expect(!siap_logger_write("") && !siap_logger_write(oversized) && !siap_logger_write(NULL) &&
				siap_logger_size() == size, "S10.5: invalid messages must not report success") &&
				siaptest_expect(siap_logger_write("SIAP regression log entry") && siap_logger_size() > size, "S10.6: append valid message");
		}

		if (res == true)
		{
			appended = siap_logger_size();
			siap_logger_initialize(path);
			res = siaptest_expect(siap_logger_exists() && siap_logger_size() == appended &&
				qsc_fileutils_get_size(path) == appended, "S10.4a: reinitialize without replacing the log");
		}

		if (res == true)
		{
			siap_logger_reset();
			res = siaptest_expect(siap_logger_size() == size, "S10.7: reset log header");
		}
	}

	siap_logger_dispose();
	siap_logger_dispose();
	res = siaptest_expect(!siap_logger_exists() && !siap_logger_write("inactive"), "S10.8: repeated disposal") && res;

	if (initialized == true && (res == true || qsc_fileutils_exists(path) == true))
	{
		res = siaptest_expect(qsc_fileutils_delete(path), "S10.9: remove disposable log") && res;
	}

	if (directory[0U] != '\0')
	{
		res = siaptest_expect(qsc_folderutils_delete_directory(directory), "S10.10: remove disposable log directory") && res;
	}

	if (res == false && directory[0U] != '\0')
	{
		qsc_consoleutils_print_safe("       Temporary log directory: ");
		qsc_consoleutils_print_line(directory);
	}

	return res;
}

#if defined(SIAP_TEST_FAULT_INJECTION)
/*! \brief Inject candidate, decryption and resealing allocation faults.
 * \return True if both records remain unchanged, no token is released, and retry succeeds.
 */
static bool siaptest_allocation_failure(void)
{
	siap_test_fixture fixture = { 0U };
	siap_device_key original = { 0U };
	siap_device_tag orig_tag = { 0U };
	uint8_t tok[SIAP_AUTHENTICATION_TOKEN_SIZE] = { 0U };
	uint8_t zero[SIAP_AUTHENTICATION_TOKEN_SIZE] = { 0U };
	const size_t faults[] = { sizeof(siap_device_key), SIAP_KTREE_SIZE, SIAP_KTREE_SIZE + SIAP_MAC_SIZE };
	siap_errors err;
	bool res;

	res = siaptest_expect(siaptest_fixture_live(&fixture), "S11.1: fixture");

	if (res == true)
	{
		qsc_memutils_copy(&original, &fixture.dkey, sizeof(original));
		qsc_memutils_copy(&orig_tag, &fixture.dtag, sizeof(orig_tag));

		for (size_t i = 0U; i < sizeof(faults) / sizeof(faults[0U]) && res == true; ++i)
		{
			qsc_memutils_set_value(tok, sizeof(tok), 0xA5U);
			m_fail_alloc_size = faults[i];
			err = siap_server_authenticate_device(tok, &fixture.dkey, &fixture.dtag, &fixture.skey, fixture.phash);
			m_fail_alloc_size = 0U;
			res = siaptest_expect(err != siap_error_none &&
				qsc_memutils_are_equal((const uint8_t*)&original, (const uint8_t*)&fixture.dkey, sizeof(original)) &&
				qsc_memutils_are_equal((const uint8_t*)&orig_tag, (const uint8_t*)&fixture.dtag, sizeof(orig_tag)) &&
				qsc_intutils_verify(tok, zero, sizeof(tok)) == 0, "S11.2: failed authentication must not change state or release token");

			if (res == false)
			{
				qsc_consoleutils_print_safe("       Allocation fault size: ");
				qsc_consoleutils_print_ulong((uint64_t)faults[i]);
				qsc_consoleutils_print_line("");
			}
		}

		res = siaptest_expect(siap_server_authenticate_device(tok, &fixture.dkey, &fixture.dtag, &fixture.skey, fixture.phash) == siap_error_none,
			"S11.3: retry after injected failure") && res;
	}

	qsc_memutils_secure_erase(&fixture, sizeof(fixture));
	qsc_memutils_secure_erase(&original, sizeof(original));
	qsc_memutils_secure_erase(&orig_tag, sizeof(orig_tag));
	qsc_memutils_secure_erase(tok, sizeof(tok));

	return res;
}

/*! \brief Inject KDF and direct sealing allocation failures.
 * \return True if checked operations fail closed and plaintext state is preserved by the low-level seal API.
 */
static bool siaptest_kdf_seal_failure(void)
{
	siap_test_fixture fixture = { 0U };
	siap_device_key original = { 0U };
	uint8_t hash[SIAP_HASH_SIZE] = { 0U };
	uint8_t zero[SIAP_HASH_SIZE] = { 0U };
	bool res;
	bool verify;

	m_fail_alloc_size = QSC_SCB_MEMORY_COST_SIZE * SIAP_SCB_MEMORY_COST;
	qsc_memutils_set_value(hash, sizeof(hash), 0xA5U);
	res = siap_server_passphrase_hash_generate_checked(hash, SIAP_TEST_PASSPHRASE, sizeof(SIAP_TEST_PASSPHRASE) - 1U);
	verify = siap_server_passphrase_hash_verify(zero, SIAP_TEST_PASSPHRASE, sizeof(SIAP_TEST_PASSPHRASE) - 1U);
	m_fail_alloc_size = 0U;
	res = siaptest_expect(!res && !verify && qsc_intutils_verify(hash, zero, sizeof(hash)) == 0, "S12.1: KDF allocation failure must not verify") &&
		siaptest_expect(siaptest_fixture_live(&fixture) && siap_server_decrypt_device_key(&fixture.dkey, &fixture.skey, fixture.phash),
			"S12.2: plaintext fixture");

	if (res == true)
	{
		qsc_memutils_copy(&original, &fixture.dkey, sizeof(original));
		m_fail_alloc_size = SIAP_KTREE_SIZE + SIAP_MAC_SIZE;
		verify = siap_server_encrypt_device_key_checked(&fixture.dkey, &fixture.skey, fixture.phash);
		m_fail_alloc_size = 0U;
		res = siaptest_expect(!verify &&
			qsc_memutils_are_equal((const uint8_t*)&original, (const uint8_t*)&fixture.dkey, sizeof(original)),
			"S12.3: sealing failure must be reported without mutation") &&
			siaptest_expect(siap_server_encrypt_device_key_checked(&fixture.dkey, &fixture.skey, fixture.phash), "S12.4: sealing retry");
	}

	qsc_memutils_secure_erase(&fixture, sizeof(fixture));
	qsc_memutils_secure_erase(&original, sizeof(original));
	qsc_memutils_secure_erase(hash, sizeof(hash));

	return res;
}

/*! \brief Inject random-generator failure both immediately and after partial passphrase generation.
 * \return True if failed server keys and passphrases are erased and report failure.
 */
static bool siaptest_entropy_failure(void)
{
	siap_server_key skey = { 0U };
	uint8_t empty[sizeof(skey)] = { 0U };
	uint8_t sid[SIAP_SID_SIZE] = { 1U };
	char pass[201U] = { 0 };
	char zero[sizeof(pass)] = { 0 };
	bool res;
	bool status;

	qsc_memutils_set_value(&skey, sizeof(skey), 0xA5U);
	m_entropy_fail_mode = 1U;
	m_entropy_calls = 0U;
	status = siap_server_generate_server_key(&skey, sid);
	m_entropy_fail_mode = 0U;
	res = siaptest_expect(!status &&
		qsc_intutils_verify((const uint8_t*)&skey, empty, sizeof(empty)) == 0, "S13.1: entropy failure must erase server key");
	m_entropy_fail_mode = 2U;
	m_entropy_calls = 0U;
	status = siap_server_passphrase_generate_checked(pass, sizeof(pass));
	m_entropy_fail_mode = 0U;
	res = siaptest_expect(!status && m_entropy_calls == 2U &&
		qsc_intutils_verify((const uint8_t*)pass, (const uint8_t*)zero, sizeof(pass)) == 0,
		"S13.2: partial passphrase must be erased") && res;
	m_entropy_fail_mode = 3U;
	m_entropy_calls = 0U;
	status = siap_server_passphrase_generate_checked(pass, sizeof(pass));
	m_entropy_fail_mode = 0U;
	res = siaptest_expect(!status && m_entropy_calls != 0U &&
		qsc_intutils_verify((const uint8_t*)pass, (const uint8_t*)zero, sizeof(pass)) == 0,
		"S13.3: unusable entropy blocks must terminate generation without a passphrase") && res;

	return res;
}
#endif

/*! \brief Execute each regression test sequentially and report test-specific results.
 * \return EXIT_SUCCESS when all enabled tests pass, EXIT_FAILURE otherwise.
 */
int main(void)
{
	size_t passed;
	size_t failed;

	passed = 0U;
	failed = 0U;
	qsc_consoleutils_print_line("***********************************************************");
	qsc_consoleutils_print_line("* SIAP Native Regression Qualification                    *");
	qsc_consoleutils_print_line("* QRCS Corporation | Stage 1 | December 4, 2026           *");
	qsc_consoleutils_print_line("***********************************************************");
	qsc_consoleutils_print_safe("Profile: ");
	qsc_consoleutils_print_line(SIAP_CONFIG_STRING);
	qsc_consoleutils_print_line("Use disposable test credentials only.");
	qsc_consoleutils_print_line("");

	if (siaptest_record_vector() == true)
	{
		qsc_consoleutils_print_line("[PASS] 01.01.001  The original serialized-record compatibility vector.");
		++passed;
	}
	else
	{
		qsc_consoleutils_print_line("[FAIL] 01.01.001  The original serialized-record compatibility vector.");
		++failed;
	}

	if (siaptest_serialization() == true)
	{
		qsc_consoleutils_print_line("[PASS] 01.01.002  The device, tag and server record round-trip and bounds test.");
		++passed;
	}
	else
	{
		qsc_consoleutils_print_line("[FAIL] 01.01.002  The device, tag and server record round-trip and bounds test.");
		++failed;
	}

	if (siaptest_invalid_inputs() == true)
	{
		qsc_consoleutils_print_line("[PASS] 01.01.003  The native API invalid-input and error mapping test.");
		++passed;
	}
	else
	{
		qsc_consoleutils_print_line("[FAIL] 01.01.003  The native API invalid-input and error mapping test.");
		++failed;
	}

	if (siaptest_entropy() == true)
	{
		qsc_consoleutils_print_line("[PASS] 01.01.004  The full-length random passphrase and server key generation test.");
		++passed;
	}
	else
	{
		qsc_consoleutils_print_line("[FAIL] 01.01.004  The full-length random passphrase and server key generation test.");
		++failed;
	}

	if (siaptest_passphrase() == true)
	{
		qsc_consoleutils_print_line("[PASS] 01.01.005  The deterministic passphrase verification and length validation test.");
		++passed;
	}
	else
	{
		qsc_consoleutils_print_line("[FAIL] 01.01.005  The deterministic passphrase verification and length validation test.");
		++failed;
	}

	if (siaptest_reused_device() == true)
	{
		qsc_consoleutils_print_line("[PASS] 01.01.006  The device tree generation into reused memory test.");
		++passed;
	}
	else
	{
		qsc_consoleutils_print_line("[FAIL] 01.01.006  The device tree generation into reused memory test.");
		++failed;
	}

	if (siaptest_authentication() == true)
	{
		qsc_consoleutils_print_line("[PASS] 01.01.007  The credential authentication, leaf erasure and stale-state rejection test.");
		++passed;
	}
	else
	{
		qsc_consoleutils_print_line("[FAIL] 01.01.007  The credential authentication, leaf erasure and stale-state rejection test.");
		++failed;
	}

	if (siaptest_rejection() == true)
	{
		qsc_consoleutils_print_line("[PASS] 01.01.008  The invalid factor, tampered MAC and expiration rejection test.");
		++passed;
	}
	else
	{
		qsc_consoleutils_print_line("[FAIL] 01.01.008  The invalid factor, tampered MAC and expiration rejection test.");
		++failed;
	}

	if (siaptest_exhaustion() == true)
	{
		qsc_consoleutils_print_line("[PASS] 01.01.009  The complete 1,024-token authentication and exhaustion test.");
		++passed;
	}
	else
	{
		qsc_consoleutils_print_line("[FAIL] 01.01.009  The complete 1,024-token authentication and exhaustion test.");
		++failed;
	}

	if (siaptest_logger() == true)
	{
		qsc_consoleutils_print_line("[PASS] 01.01.010  The logger write, reset, reinitialization and disposal test.");
		++passed;
	}
	else
	{
		qsc_consoleutils_print_line("[FAIL] 01.01.010  The logger write, reset, reinitialization and disposal test.");
		++failed;
	}

#if defined(SIAP_TEST_FAULT_INJECTION)
	if (siaptest_allocation_failure() == true)
	{
		qsc_consoleutils_print_line("[PASS] 01.01.011  The candidate, decryption and reseal allocation-failure atomicity test.");
		++passed;
	}
	else
	{
		qsc_consoleutils_print_line("[FAIL] 01.01.011  The candidate, decryption and reseal allocation-failure atomicity test.");
		++failed;
	}

	if (siaptest_kdf_seal_failure() == true)
	{
		qsc_consoleutils_print_line("[PASS] 01.01.012  The checked KDF and sealing allocation-failure test.");
		++passed;
	}
	else
	{
		qsc_consoleutils_print_line("[FAIL] 01.01.012  The checked KDF and sealing allocation-failure test.");
		++failed;
	}

	if (siaptest_entropy_failure() == true)
	{
		qsc_consoleutils_print_line("[PASS] 01.01.013  The failed server key and partial passphrase entropy test.");
		++passed;
	}
	else
	{
		qsc_consoleutils_print_line("[FAIL] 01.01.013  The failed server key and partial passphrase entropy test.");
		++failed;
	}

#else
	qsc_consoleutils_print_line("[SKIP] 01.01.011  Allocation-failure injection requires GNU linker wrapping.");
	qsc_consoleutils_print_line("[SKIP] 01.01.012  KDF and seal failure injection requires GNU linker wrapping.");
	qsc_consoleutils_print_line("[SKIP] 01.01.013  Entropy failure injection requires GNU linker wrapping.");
#endif

	qsc_consoleutils_print_line("");
	qsc_consoleutils_print_safe("Summary: ");
	qsc_consoleutils_print_uint((uint32_t)passed);
	qsc_consoleutils_print_safe(" passed, ");
	qsc_consoleutils_print_uint((uint32_t)failed);
	qsc_consoleutils_print_line(" failed.");
	qsc_consoleutils_print_line(failed == 0U ? "SIAP native enabled tests: PASS" : "SIAP native enabled tests: FAIL");
	qsc_consoleutils_print_line("Paired-state rollback and durable recovery are reserved for SIAPE Stage 2.");

#if defined(QSC_SYSTEM_OS_WINDOWS)
	if (_isatty(_fileno(stdin)) != 0 && _isatty(_fileno(stdout)) != 0)
#else
	if (isatty(STDIN_FILENO) != 0 && isatty(STDOUT_FILENO) != 0)
#endif
	{
		qsc_consoleutils_print_line("Press any key to exit...");
		(void)qsc_consoleutils_get_wait();
	}

	return (failed == 0U) ? EXIT_SUCCESS : EXIT_FAILURE;
}
