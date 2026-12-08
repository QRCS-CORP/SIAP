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

#include "logger.h"
#include "async.h"
#include "consoleutils.h"
#include "fileutils.h"
#include "folderutils.h"
#include "memutils.h"
#include "stringutils.h"
#include "timestamp.h"

/*! \brief Configured log path; protected by the logger mutex after initialization. */
static char m_log_path[QSC_SYSTEM_MAX_PATH] = { 0 };
/*! \brief Logger mutex; lifecycle externally serialized. */
static qsc_mutex m_log_mutex = NULL;

/*! \brief Construct the default log file path, creating the directory if needed.
 * \param path: Writable QSC_SYSTEM_MAX_PATH-byte buffer.
 * \param pathlen: Buffer capacity in bytes.
 * \note Clears path if construction fails.
 */
static void logger_default_path(char* path, size_t pathlen)
{
	bool res;

#if defined(QSC_SYSTEM_OS_WINDOWS)
	qsc_folderutils_get_directory(qsc_folderutils_directories_user_app_data, path);
#else
	qsc_folderutils_get_directory(qsc_folderutils_directories_user_documents, path);
#endif

	res = (qsc_stringutils_string_size(path) != 0U &&
		qsc_stringutils_string_size(path) + sizeof(SIAP_LOGGER_PATH) + sizeof(SIAP_LOGGER_FILE) + 1U <= pathlen);

	if (res == true)
	{
		qsc_folderutils_append_delimiter(path);
		qsc_stringutils_concat_strings(path, pathlen, SIAP_LOGGER_PATH);

		if (qsc_folderutils_directory_exists(path) == false)
		{
			res = qsc_folderutils_create_directory_tree(path);
		}

		if (res == true)
		{
			qsc_folderutils_append_delimiter(path);
			qsc_stringutils_concat_strings(path, pathlen, SIAP_LOGGER_FILE);
		}
	}

	if (res == false)
	{
		qsc_memutils_clear(path, pathlen);
	}
}

/*! \brief Check whether the configured log file exists.
 * \return True if the file exists.
 * \note Caller holds logger mutex.
 */
static bool logger_exists_unlocked(void)
{
	return (m_log_path[0U] != '\0' && qsc_fileutils_valid_path(m_log_path) == true &&
		qsc_fileutils_exists(m_log_path) == true);
}

/*! \brief Release logger resources; safe to repeat.
 * \note Initialize and dispose only when no concurrent logger operations are active.
 */
void siap_logger_dispose(void)
{
	if (m_log_mutex != NULL)
	{
		qsc_async_mutex_destroy(m_log_mutex);
		m_log_mutex = NULL;
	}

	qsc_memutils_clear(m_log_path, sizeof(m_log_path));
}

/*! \brief Initialize or replace the logger configuration.
 * \param path: Borrowed NUL-terminated file path; NULL or invalid path selects default.
 * \note Initialize and dispose only when no concurrent logger operations are active. Failure leaves the logger inactive or without a usable file.
 */
void siap_logger_initialize(const char* path)
{
	/* Lifecycle calls must be externally serialized with all logger operations. */
	siap_logger_dispose();
	m_log_mutex = qsc_async_mutex_create();

	if (m_log_mutex == NULL)
	{
		return;
	}

	if (path != NULL)
	{
		size_t plen = qsc_stringutils_string_size(path);

		if (plen < QSC_SYSTEM_MAX_PATH && qsc_fileutils_valid_path(path) == true)
		{
			qsc_memutils_copy(m_log_path, path, plen);
		}
	}

	if (qsc_stringutils_string_size(m_log_path) == 0U)
	{
		logger_default_path(m_log_path, QSC_SYSTEM_MAX_PATH);
	}

	if (m_log_path[0U] == '\0')
	{
		siap_logger_dispose();
	}
	else if (siap_logger_exists() == false)
	{
		siap_logger_reset();
	}
}

/*! \brief Check whether the logger has an existing file.
 * \return True if the configured log file exists.
 * \note Initialize and dispose only when no concurrent logger operations are active.
 */
bool siap_logger_exists(void)
{
	bool res;

	res = false;

	if (m_log_mutex != NULL)
	{
		qsc_async_mutex_lock(m_log_mutex);
		res = logger_exists_unlocked();
		qsc_async_mutex_unlock(m_log_mutex);
	}

	return res;
}

/*! \brief Print the configured log to the console.
 * \note Initialize and dispose only when no concurrent logger operations are active.
 */
void siap_logger_print(void)
{
	char buf[SIAP_LOGGING_MESSAGE_MAX + QSC_TIMESTAMP_STRING_SIZE + 4U] = { 0 };
	size_t lctr;
	int64_t mlen;

	if (m_log_mutex != NULL)
	{
		qsc_async_mutex_lock(m_log_mutex);

		if (logger_exists_unlocked() == true)
		{
			lctr = 0U;

			do
			{
				qsc_memutils_clear(buf, sizeof(buf));
				mlen = qsc_fileutils_read_line(m_log_path, buf, sizeof(buf) - 1U, lctr);
				++lctr;

				if (mlen > 0)
				{
					qsc_consoleutils_print_line(buf);
				}
			}
			while (mlen > 0);
		}

		qsc_async_mutex_unlock(m_log_mutex);
	}
}

/*! \brief Read up to the supplied capacity of log bytes.
 * \param output: Writable byte buffer, cleared before reading.
 * \param otplen: Buffer capacity in bytes.
 * \note Initialize and dispose only when no concurrent logger operations are active. No NUL termination is guaranteed when capacity is filled.
 */
void siap_logger_read(char* output, size_t otplen)
{
	if (output != NULL && otplen != 0U)
	{
		qsc_memutils_clear(output, otplen);

		if (m_log_mutex != NULL)
		{
			qsc_async_mutex_lock(m_log_mutex);

			if (logger_exists_unlocked() == true)
			{
				(void)qsc_fileutils_safe_read(m_log_path, 0U, output, otplen);
			}

			qsc_async_mutex_unlock(m_log_mutex);
		}
	}
}

/*! \brief Create or reset the configured log file and header.
 * \note Initialize and dispose only when no concurrent logger operations are active. Best-effort operation.
 */
void siap_logger_reset(void)
{
	char dtm[QSC_TIMESTAMP_STRING_SIZE] = { 0 };
	char msg[SIAP_LOGGING_MESSAGE_MAX] = "Created: ";
	size_t mlen;
	bool res;

	if (m_log_mutex != NULL)
	{
		qsc_async_mutex_lock(m_log_mutex);

		if (m_log_path[0U] != '\0' && qsc_fileutils_valid_path(m_log_path) == true)
		{
			if (logger_exists_unlocked() == true)
			{
				res = qsc_fileutils_erase(m_log_path);
			}
			else
			{
				res = qsc_fileutils_create(m_log_path);
			}

			if (res == true && qsc_fileutils_write_line(m_log_path, SIAP_LOGGER_HEAD, sizeof(SIAP_LOGGER_HEAD) - 1U) == true)
			{
				qsc_timestamp_current_datetime(dtm);
				mlen = qsc_stringutils_concat_strings(msg, sizeof(msg), dtm);
				(void)qsc_fileutils_write_line(m_log_path, msg, mlen);
			}
		}

		qsc_async_mutex_unlock(m_log_mutex);
	}
}

/*! \brief Get the configured log file size.
 * \return File size in bytes, or zero if unavailable.
 * \note Initialize and dispose only when no concurrent logger operations are active.
 */
size_t siap_logger_size(void)
{
	size_t res;

	res = 0U;

	if (m_log_mutex != NULL)
	{
		qsc_async_mutex_lock(m_log_mutex);

		if (logger_exists_unlocked() == true)
		{
			res = qsc_fileutils_get_size(m_log_path);
		}

		qsc_async_mutex_unlock(m_log_mutex);
	}

	return res;
}

/*! \brief Append a timestamped non-secret message to the log.
 * \param message: Borrowed nonempty NUL-terminated string, at most SIAP_LOGGING_MESSAGE_MAX bytes.
 * \return True only if the message was successfully written.
 * \note Initialize and dispose only when no concurrent logger operations are active.
 */
bool siap_logger_write(const char* message)
{
	char buf[SIAP_LOGGING_MESSAGE_MAX + QSC_TIMESTAMP_STRING_SIZE + 4U] = { 0 };
	const char dlm[] = " : ";
	size_t blen;
	size_t mlen;
	bool res;

	res = false;

	if (message != NULL && m_log_mutex != NULL)
	{
		mlen = qsc_stringutils_string_size(message);

		if (mlen != 0U && mlen <= SIAP_LOGGING_MESSAGE_MAX)
		{
			qsc_async_mutex_lock(m_log_mutex);

			if (logger_exists_unlocked() == true)
			{
				qsc_timestamp_current_datetime(buf);
				qsc_stringutils_concat_strings(buf, sizeof(buf), dlm);
				blen = qsc_stringutils_concat_strings(buf, sizeof(buf), message);
				res = qsc_fileutils_write_line(m_log_path, buf, blen);
			}

			qsc_async_mutex_unlock(m_log_mutex);
		}
	}

	return res;
}
