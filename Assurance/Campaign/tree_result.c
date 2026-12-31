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

/*! \file tree_result.c
 * \brief Check the single tree-state rejection specified for AT-03 and SR-08.
 * \details Uses one disposable, locally issued record and no external input or persistence.
 */

#include "server.h"
#include "consoleutils.h"
#include "memutils.h"
#include <stdlib.h>

/*! \brief Check the status, both caller-owned records and the entire writable output together.
 * \return True only for the specified tree error, unchanged fields and a cleared output.
 * \note Run serially. The clock and entropy source must be available. No fixture data is logged.
 */
static bool siaptest_tree_result(void)
{
	const uint8_t did[SIAP_DID_SIZE] = { 1U, 2U, 3U, 4U, 5U, 6U, 7U };
	const uint8_t zero[SIAP_AUTHENTICATION_TOKEN_SIZE] = { 0U };
	uint8_t phash[SIAP_HASH_SIZE] = { 0U };
	uint8_t token[SIAP_AUTHENTICATION_TOKEN_SIZE] = { 0U };
	siap_device_key device = { 0U };
	siap_device_key original = { 0U };
	siap_device_tag tag = { 0U };
	siap_device_tag saved = { 0U };
	siap_server_key server = { 0U };
	siap_errors status;
	bool res;

	res = false;

	if (siap_server_generate_server_key(&server, did) == false)
	{
		qsc_consoleutils_print_line("AT-03-T1 Fixture key generation failed.");
	}
	else
	{
		qsc_memutils_set_value(phash, sizeof(phash), 0x35U);
		siap_server_generate_device_key(&device, &server, did);
		siap_server_generate_device_tag(&tag, &device, phash);

		if (siap_server_encrypt_device_key_checked(&device, &server, phash) == false)
		{
			qsc_consoleutils_print_line("AT-03-T2 Fixture sealing failed.");
		}
		else
		{
			/* A mismatched stored digest is the sole fixture difference. */
			tag.khash[0U] ^= 1U;
			qsc_memutils_copy(&original, &device, sizeof(original));
			qsc_memutils_copy(&saved, &tag, sizeof(saved));
			qsc_memutils_set_value(token, sizeof(token), 0xA5U);
			status = siap_server_authenticate_device(token, &device, &tag, &server, phash);
			res = true;

			if (status != siap_error_token_tree_invalid)
			{
				qsc_consoleutils_print_line("AT-03-T3 Expected the tree-state rejection status.");
				res = false;
			}

			if (device.expiration != original.expiration ||
				qsc_memutils_are_equal(device.kid, original.kid, sizeof(device.kid)) == false ||
				qsc_memutils_are_equal(device.ktree, original.ktree, sizeof(device.ktree)) == false)
			{
				qsc_consoleutils_print_line("SR-08-T4 The device record changed.");
				res = false;
			}

			if (qsc_memutils_are_equal(tag.kid, saved.kid, sizeof(tag.kid)) == false ||
				qsc_memutils_are_equal(tag.khash, saved.khash, sizeof(tag.khash)) == false ||
				qsc_memutils_are_equal(tag.phash, saved.phash, sizeof(tag.phash)) == false)
			{
				qsc_consoleutils_print_line("SR-08-T5 The verifier record changed.");
				res = false;
			}

			if (qsc_memutils_are_equal(token, zero, sizeof(token)) == false)
			{
				qsc_consoleutils_print_line("SR-08-T6 The token output was not fully cleared.");
				res = false;
			}
		}
	}

	qsc_memutils_secure_erase(&server, sizeof(server));
	qsc_memutils_secure_erase(&device, sizeof(device));
	qsc_memutils_secure_erase(&original, sizeof(original));
	qsc_memutils_secure_erase(&tag, sizeof(tag));
	qsc_memutils_secure_erase(&saved, sizeof(saved));
	qsc_memutils_secure_erase(phash, sizeof(phash));
	qsc_memutils_secure_erase(token, sizeof(token));

	return res;
}

/*! \brief Run one noninteractive observation for the selected build profile.
 * \return EXIT_SUCCESS on the complete observation, otherwise EXIT_FAILURE.
 * \note Single-threaded. A fixture failure cannot satisfy the expected rejection.
 */
int main(void)
{
	int result;

#if defined(SIAP_EXTENDED_ENCRYPTION)
	qsc_consoleutils_print_line("SIAP RCS-512 tree-state contract");
#else
	qsc_consoleutils_print_line("SIAP RCS-256 tree-state contract");
#endif

	if (siaptest_tree_result() == true)
	{
		qsc_consoleutils_print_line("[PASS] AT-03/SR-08 Tree rejection preserved both records and cleared the token.");
		result = EXIT_SUCCESS;
	}
	else
	{
		qsc_consoleutils_print_line("[FAIL] AT-03/SR-08 Tree rejection contract incomplete.");
		result = EXIT_FAILURE;
	}

	return result;
}
