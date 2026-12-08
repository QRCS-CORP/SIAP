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

#include "siap.h"
#include "acp.h"
#include "intutils.h"
#include "memutils.h"
#include "timestamp.h"
#include "stringutils.h"

/*! \brief Decode a device key from the fixed record prefix.
 * \param dkey: Writable device key structure.
 * \param input: Borrowed encoded byte array.
 * \param inputlen: Available input bytes, at least SIAP_DEVICE_KEY_ENCODED_SIZE.
 * \return True on decode; false for NULL or insufficient input, leaving destination unchanged.
 * \note Caller owns storage. Input and output must not overlap; serialize access to shared records. Decoding does not authenticate records.
 */
bool siap_deserialize_device_key(siap_device_key* dkey, const uint8_t* input, size_t inputlen)
{
	size_t pos;
	bool res;

	res = false;

	if (dkey != NULL && input != NULL && inputlen >= SIAP_DEVICE_KEY_ENCODED_SIZE)
	{
		qsc_memutils_copy(dkey->ktree, input, SIAP_KTREE_SIZE + SIAP_MAC_SIZE);
		pos = SIAP_KTREE_SIZE + SIAP_MAC_SIZE;
		qsc_memutils_copy(dkey->kid, input + pos, SIAP_KID_SIZE);
		pos += SIAP_KID_SIZE;
		dkey->expiration = qsc_intutils_le8to64(input + pos);
		res = true;
	}

	return res;
}


/*! \brief Encode a device key into its fixed record representation.
 * \param output: Writable byte array.
 * \param outputlen: Capacity in bytes, at least SIAP_DEVICE_KEY_ENCODED_SIZE.
 * \param dkey: Borrowed device key structure.
 * \return True on success; false for NULL or insufficient capacity, leaving destination unchanged.
 * \note Caller owns storage. Input and output must not overlap; serialize access to shared records. Seal the device tree before exporting credentials.
 */
bool siap_serialize_device_key(uint8_t* output, size_t outputlen, const siap_device_key* dkey)
{
	size_t pos;
	bool res;

	res = false;

	if (output != NULL && dkey != NULL && outputlen >= SIAP_DEVICE_KEY_ENCODED_SIZE)
	{
		qsc_memutils_copy(output, dkey->ktree, SIAP_KTREE_SIZE + SIAP_MAC_SIZE);
		pos = SIAP_KTREE_SIZE + SIAP_MAC_SIZE;
		qsc_memutils_copy(output + pos, dkey->kid, SIAP_KID_SIZE);
		pos += SIAP_KID_SIZE;
		qsc_intutils_le64to8(output + pos, dkey->expiration);
		res = true;
	}

	return res;
}


/*! \brief Decode a device tag from the fixed record prefix.
 * \param dtag: Writable device tag structure.
 * \param input: Borrowed encoded byte array.
 * \param inputlen: Available input bytes, at least SIAP_DEVICE_TAG_ENCODED_SIZE.
 * \return True on decode; false for NULL or insufficient input, leaving destination unchanged.
 * \note Caller owns storage. Input and output must not overlap; serialize access to shared records. Decoding does not authenticate records.
 */
bool siap_deserialize_device_tag(siap_device_tag* dtag, const uint8_t* input, size_t inputlen)
{
	size_t pos;
	bool res;

	res = false;

	if (dtag != NULL && input != NULL && inputlen >= SIAP_DEVICE_TAG_ENCODED_SIZE)
	{
		qsc_memutils_copy(dtag->kid, input, SIAP_KID_SIZE);
		pos = SIAP_KID_SIZE;
		qsc_memutils_copy(dtag->khash, input + pos, SIAP_KTAG_STATE_HASH);
		pos += SIAP_KTAG_STATE_HASH;
		qsc_memutils_copy(dtag->phash, input + pos, SIAP_HASH_SIZE);
		res = true;
	}

	return res;
}


/*! \brief Encode a device tag into its fixed record representation.
 * \param output: Writable byte array.
 * \param outputlen: Capacity in bytes, at least SIAP_DEVICE_TAG_ENCODED_SIZE.
 * \param dtag: Borrowed device tag structure.
 * \return True on success; false for NULL or insufficient capacity, leaving destination unchanged.
 * \note Caller owns storage. Input and output must not overlap; serialize access to shared records. Encoded bytes are not a protected storage envelope.
 */
bool siap_serialize_device_tag(uint8_t* output, size_t outputlen, const siap_device_tag* dtag)
{
	size_t pos;
	bool res;

	res = false;

	if (output != NULL && dtag != NULL && outputlen >= SIAP_DEVICE_TAG_ENCODED_SIZE)
	{
		qsc_memutils_copy(output, dtag->kid, SIAP_KID_SIZE);
		pos = SIAP_KID_SIZE;
		qsc_memutils_copy(output + pos, dtag->khash, SIAP_KTAG_STATE_HASH);
		pos += SIAP_KTAG_STATE_HASH;
		qsc_memutils_copy(output + pos, dtag->phash, SIAP_HASH_SIZE);
		res = true;
	}

	return res;
}


/*! \brief Decode a server key from the fixed record prefix.
 * \param skey: Writable server key structure.
 * \param input: Borrowed encoded byte array.
 * \param inputlen: Available input bytes, at least SIAP_SERVER_KEY_ENCODED_SIZE.
 * \return True on decode; false for NULL or insufficient input, leaving destination unchanged.
 * \note Caller owns storage. Input and output must not overlap; serialize access to shared records. Decoding does not authenticate records.
 */
bool siap_deserialize_server_key(siap_server_key* skey, const uint8_t* input, size_t inputlen)
{
	size_t pos;
	bool res;

	res = false;

	if (skey != NULL && input != NULL && inputlen >= SIAP_SERVER_KEY_ENCODED_SIZE)
	{
		qsc_memutils_copy(skey->kbase, input, SIAP_SERVER_KEY_SIZE);
		pos = SIAP_SERVER_KEY_SIZE;
		qsc_memutils_copy(skey->sid, input + pos, SIAP_SID_SIZE);
		pos += SIAP_SID_SIZE;
		qsc_memutils_copy(skey->dsalt, input + pos, SIAP_SALT_SIZE);
		pos += SIAP_SALT_SIZE;
		skey->expiration = qsc_intutils_le8to64(input + pos);
		res = true;
	}

	return res;
}


/*! \brief Encode a server key into its fixed record representation.
 * \param output: Writable byte array.
 * \param outputlen: Capacity in bytes, at least SIAP_SERVER_KEY_ENCODED_SIZE.
 * \param skey: Borrowed server key structure.
 * \return True on success; false for NULL or insufficient capacity, leaving destination unchanged.
 * \note Caller owns storage. Input and output must not overlap; serialize access to shared records. Encoded bytes are not a protected storage envelope.
 */
bool siap_serialize_server_key(uint8_t* output, size_t outputlen, const siap_server_key* skey)
{
	size_t pos;
	bool res;

	res = false;

	if (output != NULL && skey != NULL && outputlen >= SIAP_SERVER_KEY_ENCODED_SIZE)
	{
		qsc_memutils_copy(output, skey->kbase, SIAP_SERVER_KEY_SIZE);
		pos = SIAP_SERVER_KEY_SIZE;
		qsc_memutils_copy(output + pos, skey->sid, SIAP_SID_SIZE);
		pos += SIAP_SID_SIZE;
		qsc_memutils_copy(output + pos, skey->dsalt, SIAP_SALT_SIZE);
		pos += SIAP_SALT_SIZE;
		qsc_intutils_le64to8(output + pos, skey->expiration);
		res = true;
	}

	return res;
}


/*! \brief Erase the current plaintext token and advance the key counter.
 * \param dkey: Writable decrypted device key; NULL is ignored.
 * \note At exhaustion or an out-of-range counter, no change is made. Do not call on a sealed record. Caller serializes mutation.
 */
void siap_increment_device_key(siap_device_key* dkey)
{
	uint32_t ctr;

	if (dkey != NULL)
	{
		/* get the key id */
		ctr = qsc_intutils_be8to32(dkey->kid + SIAP_DID_SIZE);

		if (ctr < SIAP_KTREE_COUNT)
		{
			/* clear the key at the current position */
			qsc_memutils_secure_erase(dkey->ktree + (((size_t)ctr) * SIAP_AUTHENTICATION_TOKEN_SIZE), SIAP_AUTHENTICATION_TOKEN_SIZE);
			/* increment and write the new key index to the kid */
			++ctr;
			qsc_intutils_be32to8(dkey->kid + SIAP_DID_SIZE, ctr);
		}
	}
}

/*! \brief Return the immutable descriptive string for an error code.
 * \param emsg: SIAP error value.
 * \return Borrowed static string or NULL for unknown values.
 */
const char* siap_get_error_description(siap_errors emsg)
{
	const char* dsc;

	dsc = NULL;

	if ((uint32_t)emsg < SIAP_ERROR_STRING_DEPTH)
	{
		dsc = SIAP_ERROR_STRINGS[(uint32_t)emsg];

	}

	return dsc;
}

/*! \brief Write the description of a system error.
 * \param err: SIAP error value.
 * \note Logging is best-effort; initialize the logger before use.
 */
void siap_log_system_error(siap_errors err)
{
	const char* pmsg;

	pmsg = siap_error_to_string(err);
	
	if (pmsg != NULL)
	{
		siap_logger_write(pmsg);
	}
}

/*! \brief Write a system error description and optional message.
 * \param emsg: SIAP error value.
 * \param msg: Borrowed NUL-terminated non-secret message or NULL.
 * \note Logging is best-effort; initialize the logger before use.
 */
void siap_log_error(siap_errors emsg, const char* msg)
{
	char mtmp[SIAP_ERROR_STRING_WIDTH * 2U] = { 0 };
	const char* pmsg;

	pmsg = siap_get_error_description(emsg);

	if (pmsg != NULL)
	{
		if (msg != NULL)
		{
			qsc_stringutils_copy_string(mtmp, sizeof(mtmp), pmsg);
			qsc_stringutils_concat_strings(mtmp, sizeof(mtmp), msg);
			siap_logger_write(mtmp);
		}
		else
		{
			siap_logger_write(pmsg);
		}
	}
}

/*! \brief Return the immutable descriptive string for an error code.
 * \param error: SIAP error value.
 * \return Borrowed static string or NULL for unknown values.
 */
const char* siap_error_to_string(siap_errors error)
{
	const char* dsc;

	dsc = NULL;

	if ((uint32_t)error < SIAP_ERROR_STRING_DEPTH)
	{
		dsc = SIAP_ERROR_STRINGS[(size_t)error];
	}

	return dsc;
}
