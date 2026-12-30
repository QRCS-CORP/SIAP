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

/*! \file records.c
 * \brief Independent byte fixtures for QRCS-SIAP-TS revision 1.3, Tables 4–6 and section 6.2.
 * \details The fixtures contain only public patterns. They exercise representation without
 * issuing credentials, authenticating devices or using one codec to validate another.
 */

#include "siap.h"
#include "consoleutils.h"
#include "intutils.h"
#include "memutils.h"
#include <stdlib.h>

/*! \brief Record sizes and zero-based byte offsets from the specification, independent of the production macros. */
enum siaptest_record_layout
{
#if defined(SIAP_EXTENDED_ENCRYPTION)
	siaptest_device_size = 65628U,	/*!< Complete extended device record size. */
	siaptest_device_kid = 65600U,	/*!< Extended device identifier offset. */
	siaptest_device_time = 65620U,	/*!< Extended device expiration offset. */
	siaptest_tag_size = 148U,		/*!< Complete extended tag size. */
	siaptest_tag_verifier = 84U,	/*!< Extended verifier offset. */
	siaptest_server_size = 142U,	/*!< Complete extended server record size. */
	siaptest_server_sid = 64U,		/*!< Extended server identifier offset. */
	siaptest_server_salt = 70U,		/*!< Extended salt offset. */
	siaptest_server_time = 134U,	/*!< Extended server expiration offset. */
#else
	siaptest_device_size = 32828U,	/*!< Complete default device record size. */
	siaptest_device_kid = 32800U,	/*!< Default device identifier offset. */
	siaptest_device_time = 32820U,	/*!< Default device expiration offset. */
	siaptest_tag_size = 84U,		/*!< Complete default tag size. */
	siaptest_tag_verifier = 52U,	/*!< Default verifier offset. */
	siaptest_server_size = 78U,		/*!< Complete default server record size. */
	siaptest_server_sid = 32U,		/*!< Default server identifier offset. */
	siaptest_server_salt = 38U,		/*!< Default salt offset. */
	siaptest_server_time = 70U,		/*!< Default server expiration offset. */
#endif
	siaptest_tag_hash = 20U			/*!< Tree hash offset after the complete key identifier. */
};

_Static_assert(SIAP_DEVICE_KEY_ENCODED_SIZE == siaptest_device_size, "AT-15-D device length");
_Static_assert(SIAP_DEVICE_TAG_ENCODED_SIZE == siaptest_tag_size, "AT-15-T tag length");
_Static_assert(SIAP_SERVER_KEY_ENCODED_SIZE == siaptest_server_size, "AT-15-S server length");
_Static_assert(SIAP_KTREE_SIZE + SIAP_MAC_SIZE == siaptest_device_kid, "AT-15-D sealed tree length");
_Static_assert(SIAP_DID_SIZE == 16U && SIAP_KID_SIZE == 20U && SIAP_SID_SIZE == 6U, "AT-15 identity lengths");
_Static_assert(SIAP_KTAG_STATE_HASH == siaptest_tag_verifier - siaptest_tag_hash, "AT-15-T hash length");
_Static_assert(SIAP_SERVER_KEY_SIZE == siaptest_server_sid, "AT-15-S base key length");

/*! \brief Initial, last usable and exhausted index values used only as record fields. */
static const uint32_t SIAPTEST_INDICES[3U] = { 0U, 1023U, 1024U };

/*! \brief Literal big-endian bytes for the three index values. */
static const uint8_t SIAPTEST_BE32[3U][4U] =
{
	{ 0x00U, 0x00U, 0x00U, 0x00U },
	{ 0x00U, 0x00U, 0x03U, 0xFFU },
	{ 0x00U, 0x00U, 0x04U, 0x00U }
};

/*! \brief Numeric expiration chosen to distinguish all eight byte positions. */
static const uint64_t SIAPTEST_EXPIRATION = UINT64_C(0x0102030405060708);

/*! \brief Literal little-endian representation of the numeric expiration. */
static const uint8_t SIAPTEST_LE64[8U] = { 8U, 7U, 6U, 5U, 4U, 3U, 2U, 1U };

/*! \brief Fill the caller's record with a position-dependent public byte pattern.
 * \param output: Borrowed non-null storage for length bytes, exclusively writable during the call.
 * \param length: Size of the complete fixture in bytes.
 */
static void siaptest_record_pattern(uint8_t* output, size_t length)
{
	for (size_t i = 0U; i < length; ++i)
	{
		output[i] = (uint8_t)(1U + (i % 251U));
	}
}

/*! \brief Compare the device codec independently in both directions for all three index values.
 * \return True when all encoded bytes and all decoded fields agree with the fixture.
 * \note Uses local storage and reports the first failing direction and index on the console.
 */
static bool siaptest_device_record(void)
{
	siap_device_key fields = { 0U };
	siap_device_key decoded;
	uint8_t fixture[siaptest_device_size];
	uint8_t encoded[siaptest_device_size];
	bool res;

	siaptest_record_pattern(fixture, sizeof(fixture));
	qsc_memutils_copy(fixture + siaptest_device_time, SIAPTEST_LE64, sizeof(SIAPTEST_LE64));
	qsc_memutils_copy(fields.ktree, fixture, sizeof(fields.ktree));
	qsc_memutils_copy(fields.kid, fixture + siaptest_device_kid, 16U);
	fields.expiration = SIAPTEST_EXPIRATION;
	res = true;

	for (size_t i = 0U; i < 3U && res == true; ++i)
	{
		qsc_memutils_copy(fixture + siaptest_device_kid + 16U, SIAPTEST_BE32[i], 4U);
		qsc_intutils_be32to8(fields.kid + 16U, SIAPTEST_INDICES[i]);
		qsc_memutils_set_value(encoded, sizeof(encoded), 0xFCU);
		qsc_memutils_set_value(&decoded, sizeof(decoded), 0xFCU);

		if (siap_serialize_device_key(encoded, sizeof(encoded), &fields) == false ||
			qsc_memutils_are_equal(encoded, fixture, sizeof(fixture)) == false)
		{
			qsc_consoleutils_print_safe("AT-15-D1 Device encoding differs at index ");
			qsc_consoleutils_print_uint(SIAPTEST_INDICES[i]);
			qsc_consoleutils_print_line(".");
			res = false;
		}
		else if (siap_deserialize_device_key(&decoded, fixture, sizeof(fixture)) == false ||
			qsc_memutils_are_equal(decoded.ktree, fields.ktree, sizeof(fields.ktree)) == false ||
			qsc_memutils_are_equal(decoded.kid, fields.kid, sizeof(fields.kid)) == false ||
			decoded.expiration != fields.expiration)
		{
			qsc_consoleutils_print_safe("AT-15-D2 Device decoding differs at index ");
			qsc_consoleutils_print_uint(SIAPTEST_INDICES[i]);
			qsc_consoleutils_print_line(".");
			res = false;
		}
	}

	return res;
}

/*! \brief Compare the tag codec independently in both directions for all three index values.
 * \return True when the identifier, hash and verifier agree in both representations.
 * \note Uses local storage and reports the first failing direction and index on the console.
 */
static bool siaptest_tag_record(void)
{
	siap_device_tag fields = { 0U };
	siap_device_tag decoded;
	uint8_t fixture[siaptest_tag_size];
	uint8_t encoded[siaptest_tag_size];
	bool res;

	siaptest_record_pattern(fixture, sizeof(fixture));
	qsc_memutils_copy(fields.kid, fixture, 16U);
	qsc_memutils_copy(fields.khash, fixture + siaptest_tag_hash, sizeof(fields.khash));
	qsc_memutils_copy(fields.phash, fixture + siaptest_tag_verifier, sizeof(fields.phash));
	res = true;

	for (size_t i = 0U; i < 3U && res == true; ++i)
	{
		qsc_memutils_copy(fixture + 16U, SIAPTEST_BE32[i], 4U);
		qsc_intutils_be32to8(fields.kid + 16U, SIAPTEST_INDICES[i]);
		qsc_memutils_set_value(encoded, sizeof(encoded), 0xFCU);
		qsc_memutils_set_value(&decoded, sizeof(decoded), 0xFCU);

		if (siap_serialize_device_tag(encoded, sizeof(encoded), &fields) == false ||
			qsc_memutils_are_equal(encoded, fixture, sizeof(fixture)) == false)
		{
			qsc_consoleutils_print_safe("AT-15-T1 Tag encoding differs at index ");
			qsc_consoleutils_print_uint(SIAPTEST_INDICES[i]);
			qsc_consoleutils_print_line(".");
			res = false;
		}
		else if (siap_deserialize_device_tag(&decoded, fixture, sizeof(fixture)) == false ||
			qsc_memutils_are_equal(decoded.kid, fields.kid, sizeof(fields.kid)) == false ||
			qsc_memutils_are_equal(decoded.khash, fields.khash, sizeof(fields.khash)) == false ||
			qsc_memutils_are_equal(decoded.phash, fields.phash, sizeof(fields.phash)) == false)
		{
			qsc_consoleutils_print_safe("AT-15-T2 Tag decoding differs at index ");
			qsc_consoleutils_print_uint(SIAPTEST_INDICES[i]);
			qsc_consoleutils_print_line(".");
			res = false;
		}
	}

	return res;
}

/*! \brief Compare the server codec independently in both directions.
 * \return True when the complete encoding and all four decoded fields agree with the fixture.
 * \note Uses local storage and reports the first failing direction on the console.
 */
static bool siaptest_server_record(void)
{
	siap_server_key fields = { 0U };
	siap_server_key decoded;
	uint8_t fixture[siaptest_server_size];
	uint8_t encoded[siaptest_server_size];
	bool res;

	siaptest_record_pattern(fixture, sizeof(fixture));
	qsc_memutils_copy(fixture + siaptest_server_time, SIAPTEST_LE64, sizeof(SIAPTEST_LE64));
	qsc_memutils_copy(fields.kbase, fixture, sizeof(fields.kbase));
	qsc_memutils_copy(fields.sid, fixture + siaptest_server_sid, sizeof(fields.sid));
	qsc_memutils_copy(fields.dsalt, fixture + siaptest_server_salt, sizeof(fields.dsalt));
	fields.expiration = SIAPTEST_EXPIRATION;
	qsc_memutils_set_value(encoded, sizeof(encoded), 0xFCU);
	qsc_memutils_set_value(&decoded, sizeof(decoded), 0xFCU);
	res = false;

	if (siap_serialize_server_key(encoded, sizeof(encoded), &fields) == false ||
		qsc_memutils_are_equal(encoded, fixture, sizeof(fixture)) == false)
	{
		qsc_consoleutils_print_line("AT-15-S1 Server encoding differs from the fixture.");
	}
	else if (siap_deserialize_server_key(&decoded, fixture, sizeof(fixture)) == false ||
		qsc_memutils_are_equal(decoded.kbase, fields.kbase, sizeof(fields.kbase)) == false ||
		qsc_memutils_are_equal(decoded.sid, fields.sid, sizeof(fields.sid)) == false ||
		qsc_memutils_are_equal(decoded.dsalt, fields.dsalt, sizeof(fields.dsalt)) == false ||
		decoded.expiration != fields.expiration)
	{
		qsc_consoleutils_print_line("AT-15-S2 Server decoding differs from the fixture.");
	}
	else
	{
		res = true;
	}

	return res;
}

/*! \brief Run the three public AT-15 record checks in order without an interactive prompt.
 * \return EXIT_SUCCESS when every check passes, otherwise EXIT_FAILURE.
 * \note Writes results to the process console from the main thread only.
 */
int main(void)
{
	uint32_t passed;

	passed = 0U;
	qsc_consoleutils_print_line("SIAP AT-15 independent record conformance");
	qsc_consoleutils_print_line(SIAP_CONFIG_STRING);

	if (siaptest_device_record() == true)
	{
		qsc_consoleutils_print_line("[PASS] AT-15-D Device record bytes and fields");
		++passed;
	}
	else
	{
		qsc_consoleutils_print_line("[FAIL] AT-15-D Device record bytes and fields");
	}

	if (siaptest_tag_record() == true)
	{
		qsc_consoleutils_print_line("[PASS] AT-15-T Tag record bytes and fields");
		++passed;
	}
	else
	{
		qsc_consoleutils_print_line("[FAIL] AT-15-T Tag record bytes and fields");
	}

	if (siaptest_server_record() == true)
	{
		qsc_consoleutils_print_line("[PASS] AT-15-S Server record bytes and fields");
		++passed;
	}
	else
	{
		qsc_consoleutils_print_line("[FAIL] AT-15-S Server record bytes and fields");
	}

	qsc_consoleutils_print_uint(passed);
	qsc_consoleutils_print_line(" of 3 record checks passed.");

	return (passed == 3U) ? EXIT_SUCCESS : EXIT_FAILURE;
}
