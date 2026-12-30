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

/*! \file appsrv.c
 * \brief Single-process SIAP evaluation enrollment and authentication application.
 */
#include "appsrv.h"
#include "logger.h"
#include "siap.h"
#include "server.h"
#include "consoleutils.h"
#include "fileutils.h"
#include "folderutils.h"
#include "memutils.h"
#include "intutils.h"
#if defined(QSC_SYSTEM_OS_WINDOWS)
#	include <io.h>
#	include <Windows.h>
#else
#	include <unistd.h>
#	include <sys/stat.h>
#	include <errno.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include "stringutils.h"

/*! \brief Print a single line to the demonstration console.
 * \param message: Borrowed NUL-terminated string or NULL.
 */
static void server_print_line(const char* message)
{
	if (message != NULL)
	{
		qsc_consoleutils_print_line(message);
	}
}

/*! \brief Display a newly generated evaluation passphrase to the operator.
 * \param pass: Borrowed NUL-terminated passphrase.
 * \note Use disposable credentials only; never log this value.
 */
static void server_print_passphrase(const char* pass)
{
	qsc_consoleutils_print_safe("server> ");
	qsc_consoleutils_print_safe("The user passphrase has been generated: ");
	qsc_consoleutils_print_line(pass);
}

/*! \brief Print the server prompt.
 */
static void server_print_prompt(void)
{
	qsc_consoleutils_print_safe("server> ");
}

/*! \brief Print a prefixed status message.
 * \param message: Borrowed NUL-terminated message or NULL.
 */
static void server_print_message(const char* message)
{
	size_t slen;

	if (message != NULL)
	{
		slen = qsc_stringutils_string_size(message);

		if (slen != 0U)
		{
			qsc_consoleutils_print_safe("server> ");
			qsc_consoleutils_print_line(message);
		}
		else
		{
			qsc_consoleutils_print_safe("server> ");
		}
	}
}

/*! \brief Print a prefixed string without a newline.
 * \param message: Borrowed NUL-terminated string or NULL.
 */
static void server_print_string(const char* message)
{
	if (message != NULL)
	{
		qsc_consoleutils_print_safe("server> ");
		qsc_consoleutils_print_safe(message);
	}
}

/*! \brief Print the SIAP evaluation demonstration banner.
 */
static void server_print_banner(void)
{
	qsc_consoleutils_print_line("***********************************************************");
	qsc_consoleutils_print_line("* SIAP: Secure Infrastructure Access Protocol             *");
	qsc_consoleutils_print_line("*                                                         *");
	qsc_consoleutils_print_line("* Release:   v1.0.0.0b (A1)                               *");
	qsc_consoleutils_print_line("* Date:      December 4, 2026                             *");
	qsc_consoleutils_print_line("* Evaluation only - use disposable test credentials.      *");
	qsc_consoleutils_print_line("* Contact:   contact@qrcscorp.ca                          *");
	qsc_consoleutils_print_line("***********************************************************");
	qsc_consoleutils_print_line("");
}

/*! \brief Construct the evaluation storage directory and create it if needed.
 * \param fpath: Writable QSC_SYSTEM_MAX_PATH-byte buffer.
 * \param pathlen: Buffer capacity in bytes.
 * \return True if the directory is available.
 */
static bool server_get_storage_path(char* fpath, size_t pathlen)
{
	bool res;

#if defined(QSC_SYSTEM_OS_WINDOWS)
	qsc_folderutils_get_directory(qsc_folderutils_directories_user_app_data, fpath);
#else
	qsc_folderutils_get_directory(qsc_folderutils_directories_user_documents, fpath);
#endif
	if (qsc_stringutils_string_size(fpath) == 0U ||
		qsc_stringutils_string_size(fpath) + sizeof(SIAP_APP_PATH) + 1U > pathlen)
	{
		return false;
	}

	qsc_folderutils_append_delimiter(fpath);
	qsc_stringutils_concat_strings(fpath, pathlen, SIAP_APP_PATH);
	res = qsc_folderutils_directory_exists(fpath);

	if (res == false)
	{
		res = qsc_folderutils_create_directory_tree(fpath);
	}

	return res;
}

/*! \brief Construct a path beneath the evaluation storage directory.
 * \param fpath: Writable QSC_SYSTEM_MAX_PATH-byte buffer.
 * \param pathlen: Buffer capacity in bytes.
 * \param name: Borrowed NUL-terminated fixed file name.
 * \return True on path construction; file need not exist.
 */
static bool server_get_path(char* fpath, size_t pathlen, const char* name)
{
	bool res;

	qsc_stringutils_clear_string(fpath);
	res = server_get_storage_path(fpath, pathlen);

	if (res == true)
	{
		res = (qsc_stringutils_string_size(fpath) + qsc_stringutils_string_size(name) + 2U <= pathlen);

		if (res == true)
		{
			qsc_folderutils_append_delimiter(fpath);
			qsc_stringutils_concat_strings(fpath, pathlen, name);
		}
	}

	return res;
}

/*! \brief Distinguish a missing local record from an inaccessible or nonregular path.
 * \param path: Borrowed NUL-terminated evaluation record path.
 * \param exists: Writable presence flag on success.
 * \return True for a regular file or confirmed absence; false on other errors.
 * \note The QSC readability test alone cannot distinguish absence from access denial.
 */
static bool server_probe_path(const char* path, bool* exists)
{
	bool res;

	*exists = false;

#if defined(QSC_SYSTEM_OS_WINDOWS)
	const DWORD attr = GetFileAttributesA(path);

	if (attr == INVALID_FILE_ATTRIBUTES)
	{
		const DWORD err = GetLastError();
		res = (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND);
	}
	else
	{
		*exists = true;
		res = ((attr & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0U);
	}
#else
	struct stat st;

	if (lstat(path, &st) == 0)
	{
		*exists = true;
		res = S_ISREG(st.st_mode);
	}
	else
	{
		res = (errno == ENOENT);
	}
#endif

	return res;
}

/*! \brief Confirm that the named path is absent before creating a new record.
 * \param path: Borrowed NUL-terminated evaluation record path.
 * \return True only when absence is confirmed.
 */
static bool server_path_absent(const char* path)
{
	bool exists;

	return (server_probe_path(path, &exists) == true && exists == false);
}

/*! \brief Determine whether the evaluation store can enroll or authenticate.
 * \param existing: Writable flag indicating an existing server key on success.
 * \return True for an empty or consistent store without a pending publication.
 * \note A device credential may reside on separate media.
 */
static bool server_check_storage(bool* existing)
{
	char spath[QSC_SYSTEM_MAX_PATH] = { 0 };
	char tpath[QSC_SYSTEM_MAX_PATH] = { 0 };
	char dpath[QSC_SYSTEM_MAX_PATH] = { 0 };
	char ppath[QSC_SYSTEM_MAX_PATH] = { 0 };
	bool tag_exists;
	bool device_exists;
	bool pending_exists;
	bool res;

	*existing = false;
	res = (server_get_path(spath, sizeof(spath), SIAP_SERVER_KEY_NAME) == true &&
		server_get_path(tpath, sizeof(tpath), SIAP_USER_DATABASE_NAME) == true &&
		server_get_path(dpath, sizeof(dpath), SIAP_DEVICE_KEY_NAME) == true &&
		server_get_path(ppath, sizeof(ppath), SIAP_PENDING_FILE_NAME) == true);

	if (res == true)
	{
		res = (server_probe_path(spath, existing) == true &&
			server_probe_path(tpath, &tag_exists) == true &&
			server_probe_path(dpath, &device_exists) == true &&
			server_probe_path(ppath, &pending_exists) == true &&
			pending_exists == false && *existing == tag_exists &&
			(*existing == true || device_exists == false));

		if (res == false)
		{
			server_print_message("Incomplete evaluation records detected. Restore or reset the disposable evaluation store before retrying.");
		}
	}

	return res;
}

/*! \brief Mark a record publication as pending before modifying credentials.
 * \param path: Writable QSC_SYSTEM_MAX_PATH-byte marker path.
 * \param pathlen: Marker path capacity in bytes.
 * \return True if the marker was written successfully.
 * \note Single-process evaluation only; not a durable transaction or lock.
 */
static bool server_begin_publication(char* path, size_t pathlen)
{
	return (server_get_path(path, pathlen, SIAP_PENDING_FILE_NAME) == true &&
		server_path_absent(path) == true &&
		qsc_fileutils_copy_stream_to_file(path, "1", 1U) == true);
}

/*! \brief Remove the marker after all record writes complete successfully.
 * \param path: Borrowed NUL-terminated marker path.
 * \return True if the marker was removed.
 */
static bool server_end_publication(const char* path)
{
	return qsc_fileutils_delete(path);
}

/*! \brief Initialize evaluation logging.
 */
static void server_start_logger(void)
{
	char fpath[QSC_SYSTEM_MAX_PATH] = { 0 };

	if (server_get_path(fpath, sizeof(fpath), SIAP_LOGGER_FILE) == true)
	{
		siap_logger_initialize(fpath);
	}
}

/*! \brief Read an exact-size evaluation record.
 * \param path: Borrowed NUL-terminated file path.
 * \param output: Writable byte buffer.
 * \param length: Expected record size and output capacity.
 * \return True only for a matching file size and complete read.
 * \note Single-process demonstration; not a concurrent storage adapter.
 */
static bool server_read_record(const char* path, uint8_t* output, size_t length)
{
	return (qsc_fileutils_get_size(path) == length &&
		qsc_fileutils_copy_file_to_stream(path, (char*)output, length) == length);
}

/*! \brief Release evaluation logging resources.
 */
static void server_stop_logger(void)
{
	siap_logger_dispose();
}

/*! \brief Read a nonempty console line without the newline.
 * \param line: Writable input buffer.
 * \param linelen: Buffer capacity in bytes.
 * \param outlen: Writable character-count output.
 * \return True if the input is nonempty and within capacity.
 */
static bool server_get_console_line(char* line, size_t linelen, size_t* outlen)
{
	bool res;

	res = false;

	if (line != NULL && outlen != NULL && linelen != 0U)
	{
		*outlen = qsc_consoleutils_get_line(line, linelen);

		res = (*outlen != 0U && *outlen < linelen);
	}

	return res;
}

/*! \brief Authenticate the test credential and persist advanced records.
 * \return True only if verification and both writes succeed.
 * \note Single-process evaluation only; no durable transaction or crash recovery.
 */
static bool server_authenticate_existing_key(void)
{
	siap_device_key dkey = { 0 };
	siap_device_tag dtag = { 0 };
	siap_server_key skey = { 0U };
	char upass[SIAP_SERVER_PASSWORD_MAX + 1U] = { 0 };
	uint8_t dskey[SIAP_DEVICE_KEY_ENCODED_SIZE] = { 0U };
	uint8_t dstag[SIAP_DEVICE_TAG_ENCODED_SIZE] = { 0U };
	uint8_t dtok[SIAP_AUTHENTICATION_TOKEN_SIZE] = { 0U };
	uint8_t phash[SIAP_HASH_SIZE] = { 0U };
	uint8_t sskey[SIAP_SERVER_KEY_ENCODED_SIZE] = { 0U };
	char dpath[QSC_SYSTEM_MAX_PATH] = { 0 };
	char fpath[QSC_SYSTEM_MAX_PATH] = { 0 };
	char ppath[QSC_SYSTEM_MAX_PATH] = { 0 };
	size_t len;
	siap_errors err;
	bool res;

	res = false;
	err = siap_error_invalid_input;
	len = 0U;

	res = (server_get_path(fpath, sizeof(fpath), SIAP_SERVER_KEY_NAME) == true &&
		server_read_record(fpath, sskey, sizeof(sskey)) == true);

	if (res == true)
	{
		res = siap_deserialize_server_key(&skey, sskey, sizeof(sskey));
	}

	if (res == true)
	{
		server_print_message("The server-key has been loaded.");
		server_print_message("Enter the full path to the device key to begin authentication:");
		server_print_prompt();
		len = qsc_consoleutils_get_line(dpath, sizeof(dpath));

		res = (len > sizeof(SIAP_DEVICE_KEY_NAME) &&
			qsc_fileutils_exists(dpath) == true &&
			qsc_stringutils_string_contains(dpath, SIAP_DEVICE_KEY_NAME) == true);
	}

	if (res == true)
	{
		res = server_read_record(dpath, dskey, sizeof(dskey));
	}

	if (res == true)
	{
		res = siap_deserialize_device_key(&dkey, dskey, sizeof(dskey));
	}

	if (res == true)
	{
		server_print_message("Enter the passphrase associated with this device key:");
		server_print_prompt();
		res = server_get_console_line(upass, sizeof(upass), &len);
	}

	if (res == true)
	{
		res = (len != 0U && len < sizeof(upass));
	}

	if (res == true)
	{
		res = (siap_server_passphrase_hash_generate_checked(phash, upass, len) == true &&
			server_get_path(fpath, sizeof(fpath), SIAP_USER_DATABASE_NAME) == true &&
			server_read_record(fpath, dstag, sizeof(dstag)) == true);
	}

	if (res == true)
	{
		res = siap_deserialize_device_tag(&dtag, dstag, sizeof(dstag));
	}

	if (res == true)
	{
		server_print_message("The device-key has been loaded.");
		err = siap_server_authenticate_device(dtok, &dkey, &dtag, &skey, phash);

		if (err == siap_error_none)
		{
			res = (siap_serialize_device_tag(dstag, sizeof(dstag), &dtag) == true &&
				siap_serialize_device_key(dskey, sizeof(dskey), &dkey) == true &&
				server_begin_publication(ppath, sizeof(ppath)) == true &&
				qsc_fileutils_copy_stream_to_file(fpath, (char*)dstag, sizeof(dstag)) == true &&
				qsc_fileutils_copy_stream_to_file(dpath, (char*)dskey, sizeof(dskey)) == true &&
				server_end_publication(ppath) == true);

			if (res == false)
			{
				err = siap_error_file_copy_failure;
			}
		}
		else
		{
			res = false;
		}
	}

	siap_log_system_error(err);
	qsc_memutils_secure_erase(&dkey, sizeof(dkey));
	qsc_memutils_secure_erase(&dtag, sizeof(dtag));
	qsc_memutils_secure_erase(&skey, sizeof(skey));
	qsc_memutils_secure_erase(upass, sizeof(upass));
	qsc_memutils_secure_erase(dskey, sizeof(dskey));
	qsc_memutils_secure_erase(dstag, sizeof(dstag));
	qsc_memutils_secure_erase(dtok, sizeof(dtok));
	qsc_memutils_secure_erase(phash, sizeof(phash));
	qsc_memutils_secure_erase(sskey, sizeof(sskey));

	return res;
}

/*! \brief Create, seal, and save an evaluation credential, tag and server key.
 * \return True only if generation and all writes succeed.
 * \note Use disposable credentials and serialize access to the evaluation store.
 * Existing records are preserved. Failure logging identifies the stage without recording credential data.
 */
static bool server_generate_new_keyset(void)
{
	siap_device_key dkey = { 0 };
	siap_device_tag dtag = { 0 };
	siap_server_key skey = { 0U };
	char upass[SIAP_SERVER_PASSWORD_MAX + 1U] = { 0 };
	uint8_t dskey[SIAP_DEVICE_KEY_ENCODED_SIZE] = { 0U };
	uint8_t dstag[SIAP_DEVICE_TAG_ENCODED_SIZE] = { 0U };
	uint8_t keyid[SIAP_KID_SIZE] = { 0U };
	uint8_t phash[SIAP_HASH_SIZE] = { 0U };
	uint8_t sskey[SIAP_SERVER_KEY_ENCODED_SIZE] = { 0U };
	char spath[QSC_SYSTEM_MAX_PATH] = { 0 };
	char tpath[QSC_SYSTEM_MAX_PATH] = { 0 };
	char dpath[QSC_SYSTEM_MAX_PATH] = { 0 };
	char ppath[QSC_SYSTEM_MAX_PATH] = { 0 };
	char strid[(SIAP_DID_SIZE * 2U) + 2U] = { 0 };
	const char* failure;
	size_t ctr;
	size_t len;
	bool res;

	server_print_message("The server-key was not detected, generating new server/device keys.");
	failure = "Enrollment failed because the identifier was invalid or unavailable.";
	ctr = 0U;
	len = 0U;
	res = false;

	while (ctr < 3U)
	{
		++ctr;
		server_print_message("Enter a 32 character hexadecimal server/device key identity, ex. 000102030405060708090A0B0C0D0E0F");
		server_print_prompt();
		res = server_get_console_line(strid, sizeof(strid), &len);

		if (res == true && len == (2U * SIAP_DID_SIZE) && qsc_stringutils_is_hex(strid, len) == true)
		{
			qsc_intutils_hex_to_bin(strid, keyid, SIAP_DID_SIZE);
			res = true;
			break;
		}

		res = false;
	}

	if (res == true)
	{
		failure = "Enrollment could not resolve the record paths.";
		res = (server_get_path(spath, sizeof(spath), SIAP_SERVER_KEY_NAME) == true &&
			server_get_path(tpath, sizeof(tpath), SIAP_USER_DATABASE_NAME) == true &&
			server_get_path(dpath, sizeof(dpath), SIAP_DEVICE_KEY_NAME) == true);
	}

	if (res == true)
	{
		failure = "Enrollment found an existing or inaccessible record path.";
		res = (server_path_absent(spath) == true &&
			server_path_absent(tpath) == true &&
			server_path_absent(dpath) == true);
	}

	if (res == true)
	{
		failure = "Enrollment could not generate the server key.";
		res = siap_server_generate_server_key(&skey, keyid);
	}

	if (res == true)
	{
		failure = "Enrollment could not generate the passphrase.";
		res = siap_server_passphrase_generate_checked(upass, SIAP_HASH_SIZE + 1U);
	}

	if (res == true)
	{
		failure = "Enrollment could not derive the passphrase hash.";
		res = siap_server_passphrase_hash_generate_checked(phash, upass, SIAP_HASH_SIZE);
	}

	if (res == true)
	{
		siap_server_generate_device_key(&dkey, &skey, keyid);
		siap_server_generate_device_tag(&dtag, &dkey, phash);
		failure = "Enrollment could not seal the device key.";
		res = siap_server_encrypt_device_key_checked(&dkey, &skey, phash);
	}

	if (res == true)
	{
		failure = "Enrollment could not serialize the credential records.";
		res = (siap_serialize_server_key(sskey, sizeof(sskey), &skey) == true &&
			siap_serialize_device_tag(dstag, sizeof(dstag), &dtag) == true &&
			siap_serialize_device_key(dskey, sizeof(dskey), &dkey) == true);
	}

	if (res == true)
	{
		/* The demonstration is single-process only. Production recovery is a separate stage. */
		failure = "Enrollment could not complete record publication.";
		res = (server_begin_publication(ppath, sizeof(ppath)) == true &&
			qsc_fileutils_copy_stream_to_file(tpath, (char*)dstag, sizeof(dstag)) == true &&
			qsc_fileutils_copy_stream_to_file(dpath, (char*)dskey, sizeof(dskey)) == true &&
			qsc_fileutils_copy_stream_to_file(spath, (char*)sskey, sizeof(sskey)) == true &&
			server_end_publication(ppath) == true);
	}

	if (res == true)
	{
		server_print_string("The server-key has been saved to ");
		server_print_line(spath);
		server_print_string("The database has been saved to ");
		server_print_line(tpath);
		server_print_string("The device-key has been saved to ");
		server_print_line(dpath);
		server_print_passphrase(upass);
		server_print_message("Distribute the device-key to the intended client.");
	}
	else
	{
		(void)siap_logger_write(failure);
	}

	qsc_memutils_secure_erase(&dkey, sizeof(dkey));
	qsc_memutils_secure_erase(&dtag, sizeof(dtag));
	qsc_memutils_secure_erase(&skey, sizeof(skey));
	qsc_memutils_secure_erase(upass, sizeof(upass));
	qsc_memutils_secure_erase(dskey, sizeof(dskey));
	qsc_memutils_secure_erase(dstag, sizeof(dstag));
	qsc_memutils_secure_erase(keyid, sizeof(keyid));
	qsc_memutils_secure_erase(phash, sizeof(phash));
	qsc_memutils_secure_erase(sskey, sizeof(sskey));

	return res;
}

/*! \brief Run the SIAP proof-of-concept demonstration.
 * \return EXIT_SUCCESS on successful operation, EXIT_FAILURE otherwise.
 */
int main(void)
{
	bool keyex;
	bool res;

#if !defined(QSC_SYSTEM_OS_WINDOWS)
	/* Newly created evaluation records are private to the invoking user. */
	(void)umask(S_IRWXG | S_IRWXO);
#endif

	server_print_banner();
	res = server_check_storage(&keyex);

	if (res == true)
	{
		server_start_logger();

		if (keyex == true)
		{
			res = server_authenticate_existing_key();
		}
		else
		{
			res = server_generate_new_keyset();
		}
	}

	if (res == true)
	{
		if (keyex == true)
		{
			server_print_message("Success! The device has been authenticated.");
		}
		else
		{
			server_print_message("Success! The server and device keys have been created, restart to test.");
		}
	}
	else
	{
		if (keyex == true)
		{
			server_print_message("Failure! The device authentication has failed.");
		}
		else
		{
			server_print_message("Failure! The server and device keys could not be created.");
		}
	}

	server_stop_logger();
#if defined(QSC_SYSTEM_OS_WINDOWS)
	if (_isatty(_fileno(stdin)) != 0 && _isatty(_fileno(stdout)) != 0)
#else
	if (isatty(STDIN_FILENO) != 0 && isatty(STDOUT_FILENO) != 0)
#endif
	{
		server_print_message("Press any key to close...");
		(void)qsc_consoleutils_get_wait();
	}

	return (res == true) ? EXIT_SUCCESS : EXIT_FAILURE;
}
