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

/*! \file logger_overlap.c
 * \brief Public SIAP AT-11 logger qualification for a disposable Linux working directory.
 */
#include "logger.h"
#include "consoleutils.h"
#include "fileutils.h"
#include "memutils.h"
#include "timestamp.h"
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>

/*! \brief Each of the two writers appends one public record per synchronized round. */
#define SIAPTEST_LOG_ROUNDS 64U

/*! \brief Shared barrier initialized before thread creation and destroyed after join. */
static pthread_barrier_t m_start;

/*! \brief Append a fixed message after each two-writer rendezvous.
 * \param arg: Borrowed NUL-terminated message, unchanged and live through join.
 * \return The supplied pointer if all writes succeeded, otherwise NULL.
 * \note Both writers finish all rounds even on write failure. A barrier error terminates
 * the isolated process because the other writer may still be blocked.
 */
static void* siaptest_log_writer(void* arg)
{
	bool res;

	res = true;

	for (size_t i = 0U; i < SIAPTEST_LOG_ROUNDS; ++i)
	{
		int status;

		status = pthread_barrier_wait(&m_start);

		if (status != 0 && status != PTHREAD_BARRIER_SERIAL_THREAD)
		{
			(void)fprintf(stderr, "[FAIL] AT-11 writer barrier returned %d\n", status);
			_Exit(EXIT_FAILURE);
		}

		if (siap_logger_write((const char*)arg) == false)
		{
			res = false;
		}
	}

	return (res == true) ? arg : NULL;
}

/*! \brief Validate paired timestamped records in either order, with no trailing bytes.
 * \param path: Borrowed NUL-terminated path to the closed test log.
 * \param offset: Initial logger header size in bytes.
 * \return True for exactly one intact line from each writer per round and clean EOF.
 * \note Call only after joining the worker. The reader owns its stream.
 */
static bool siaptest_log_records(const char* path, size_t offset)
{
	const uint8_t left[] = " : AT11-A\n";
	const uint8_t right[] = " : AT11-B\n";
	char line[QSC_TIMESTAMP_STRING_SIZE - 1U + sizeof(left) - 1U] = { 0 };
	FILE* fp;
	bool res;

	fp = qsc_fileutils_open(path, qsc_fileutils_mode_read, true);
	res = false;

	if (fp != NULL)
	{
		res = qsc_fileutils_seekto(fp, offset);

		for (size_t i = 0U; i < SIAPTEST_LOG_ROUNDS && res == true; ++i)
		{
			bool a;
			bool b;

			a = false;
			b = false;

			for (size_t j = 0U; j < 2U && res == true; ++j)
			{
				struct tm stamp;
				const uint8_t* suffix;

				res = (fread(line, 1U, sizeof(line), fp) == sizeof(line));

				if (res == true)
				{
					suffix = (const uint8_t*)line + QSC_TIMESTAMP_STRING_SIZE - 1U;
					a = a || qsc_memutils_are_equal(suffix, left, sizeof(left) - 1U);
					b = b || qsc_memutils_are_equal(suffix, right, sizeof(right) - 1U);
					line[QSC_TIMESTAMP_STRING_SIZE - 1U] = '\0';
					res = qsc_timestamp_string_to_time_struct_checked(&stamp, line);
				}
			}

			res = res && a && b;
		}

		res = res && fgetc(fp) == EOF && feof(fp) != 0 && ferror(fp) == 0;
		qsc_fileutils_close(fp);
	}

	return res;
}

/*! \brief Exercise overlapping writers between exclusive logger setup and teardown.
 * \return True if both writers finish and the resulting log and cleanup are correct.
 * \note Run in an empty private working directory. On join failure the process exits
 * without disposing the logger while the worker might still be active.
 */
static bool siaptest_logger_overlap(void)
{
	const char path[] = "./overlap.log";
	char left[] = "AT11-A";
	char right[] = "AT11-B";
	pthread_t worker;
	size_t offset;
	bool res;

	if (qsc_fileutils_valid_path(path) == false || qsc_fileutils_exists(path) == true)
	{
		qsc_consoleutils_print_line("AT11.1 invalid or occupied test path");
		return false;
	}

	siap_logger_initialize(path);
	offset = siap_logger_size();
	res = false;

	if (offset == 0U || qsc_fileutils_get_size(path) != offset)
	{
		qsc_consoleutils_print_line("AT11.2 isolated log initialization failed");
	}
	else if (pthread_barrier_init(&m_start, NULL, 2U) != 0)
	{
		qsc_consoleutils_print_line("AT11.3 writer barrier initialization failed");
	}
	else
	{
		if (pthread_create(&worker, NULL, siaptest_log_writer, right) == 0)
		{
			void* first;
			void* second;

			first = siaptest_log_writer(left);

			if (pthread_join(worker, &second) != 0)
			{
				(void)fprintf(stderr, "[FAIL] AT-11 worker join failed\n");
				_Exit(EXIT_FAILURE);
			}

			res = (first == left && second == right);

			if (res == false)
			{
				qsc_consoleutils_print_line("AT11.4 incomplete writer progress");
			}
		}
		else
		{
			qsc_consoleutils_print_line("AT11.5 writer creation failed");
		}

		if (pthread_barrier_destroy(&m_start) != 0)
		{
			qsc_consoleutils_print_line("AT11.6 writer barrier teardown failed");
			res = false;
		}
	}

	siap_logger_dispose();

	if (res == true && siaptest_log_records(path, offset) == false)
	{
		qsc_consoleutils_print_line("AT11.7 missing, malformed, duplicated or extra log records");
		res = false;
	}

	if (qsc_fileutils_exists(path) == true && qsc_fileutils_delete(path) == false)
	{
		qsc_consoleutils_print_line("AT11.8 temporary log cleanup failed");
		res = false;
	}

	return res;
}

/*! \brief Run the single noninteractive Linux logger qualification.
 * \return EXIT_SUCCESS on complete progress and record integrity, otherwise EXIT_FAILURE.
 */
int main(void)
{
	qsc_consoleutils_print_line("SIAP AT-11 Linux logger qualification | 2 writers, 64 synchronized rounds");

	if (siaptest_logger_overlap() == true)
	{
		qsc_consoleutils_print_line("[PASS] AT-11 concurrent logger progress and record integrity");
		qsc_consoleutils_print_line("1 passed, 0 failed");
		return EXIT_SUCCESS;
	}
	else
	{
		qsc_consoleutils_print_line("[FAIL] AT-11 concurrent logger progress and record integrity");
		qsc_consoleutils_print_line("0 passed, 1 failed");
		return EXIT_FAILURE;
	}
}
