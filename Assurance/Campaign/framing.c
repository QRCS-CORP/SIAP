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

/*! \file framing.c
 * \brief Verify the Server's fixed-length file contract for both SIAP profiles.
 * \note Use a new disposable working directory with no other writers.
 */

/*! \brief Give the demo entry point a private test-build name so its static reader is in scope. */
#define main siaptest_demo_entry
#include "../../Source/Server/appsrv.c"
#undef main

/*! \brief Compare the actual Server reader with a specification length from Table 4.
 * \param expected: Local record size in bytes.
 * \param other: Canonical record size in bytes for the other profile.
 * \return True if the local bytes are read exactly and the alternate size is rejected.
 * \note Creates and removes its own synthetic record. Run serially in an isolated directory.
 */
static bool siaptest_file_contract(size_t expected, size_t other)
{
	const char path[] = "siap-framing.bin";
	uint8_t sample[65628U] = { 0U };
	uint8_t result[65628U] = { 0U };
	FILE* fp;
	bool res;

	res = false;

	if (expected > 0U && expected <= sizeof(sample) && other > 0U && other <= sizeof(sample))
	{
		qsc_memutils_set_value(sample, sizeof(sample), 0x57U);
		fp = fopen(path, "wbx");

		if (fp != NULL)
		{
			res = (fwrite(sample, 1U, expected, fp) == expected);

			if (fclose(fp) != 0)
			{
				res = false;
			}

			if (res == true)
			{
				res = (server_read_record(path, result, expected) == true &&
					qsc_memutils_are_equal(sample, result, expected) == true &&
					qsc_fileutils_copy_stream_to_file(path, (const char*)sample, other) == true &&
					qsc_fileutils_get_size(path) == other &&
					server_read_record(path, result, expected) == false);
			}

			if (qsc_fileutils_delete(path) == false)
			{
				res = false;
			}
		}
	}

	return res;
}

/*! \brief Check profile-specific framing of all three file classes.
 * \return True on complete agreement with both canonical sets of lengths.
 * \note Requires exclusive access to the working directory.
 */
static bool siaptest_profile_framing(void)
{
#if defined(SIAP_EXTENDED_ENCRYPTION)
	const size_t device = 32828U;
	const size_t tag = 84U;
	const size_t server = 78U;
#else
	const size_t device = 65628U;
	const size_t tag = 148U;
	const size_t server = 142U;
#endif
	bool res;

	res = true;

	if (siaptest_file_contract(SIAP_DEVICE_KEY_ENCODED_SIZE, device) == false)
	{
		qsc_consoleutils_print_line("F01 Device record framing or file operation failed.");
		res = false;
	}

	if (siaptest_file_contract(SIAP_DEVICE_TAG_ENCODED_SIZE, tag) == false)
	{
		qsc_consoleutils_print_line("F02 Device tag framing or file operation failed.");
		res = false;
	}

	if (siaptest_file_contract(SIAP_SERVER_KEY_ENCODED_SIZE, server) == false)
	{
		qsc_consoleutils_print_line("F03 Server record framing or file operation failed.");
		res = false;
	}

	return res;
}

/*! \brief Run the isolated file admission portion of AT-15 without starting the demo.
 * \return EXIT_SUCCESS on agreement, otherwise EXIT_FAILURE.
 */
int main(void)
{
	int status;

	qsc_consoleutils_print_line("SIAP PA-02 | Server file admission");
	qsc_consoleutils_print_line(SIAP_CONFIG_STRING);

	if (siaptest_profile_framing() == true)
	{
		qsc_consoleutils_print_line("[PASS] AT-15-F Canonical length separation");
		qsc_consoleutils_print_line("1 passed, 0 failed");
		status = EXIT_SUCCESS;
	}
	else
	{
		qsc_consoleutils_print_line("[FAIL] AT-15-F Canonical length separation");
		qsc_consoleutils_print_line("0 passed, 1 failed");
		status = EXIT_FAILURE;
	}

	return status;
}
