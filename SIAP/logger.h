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

/*! \brief Include guard for logger.h. */
#ifndef SIAP_LOGGER_H
#define SIAP_LOGGER_H

#include "siapcommon.h"

QSC_CPLUSPLUS_ENABLED_START

/**
 * \file logger.h
 * \brief SIAP logging functions.
 *
 * \details
 * This header file defines the internal logging functions for the Secure Infrastructure Access Protocol (SIAP).
 * The logging subsystem provides basic functionality to create, manage, and inspect log files. These functions
 * allow the SIAP system to record operational events, errors, and other informational messages which can be used
 * for debugging and monitoring purposes.
 *
 * The following constants are defined:
 *
 * - \c SIAP_LOGGING_MESSAGE_MAX: Maximum length allowed for a single log message.
 * - \c SIAP_LOGGER_PATH: The default directory path for SIAP log files.
 * - \c SIAP_LOGGER_FILE: The default filename for the SIAP log.
 * - \c SIAP_LOGGER_HEAD: The header string for the log file, which typically includes version information.
 *
 * \note These functions and constants are internal and non-exportable.
 */

/**
 * \def SIAP_LOGGING_MESSAGE_MAX
 * \brief Maximum length of a log message.
 *
 * This macro defines the maximum number of characters that a single log message may contain.
 */
#define SIAP_LOGGING_MESSAGE_MAX 256U

/**
 * \var SIAP_LOGGER_PATH
 * \brief Default directory path for SIAP log files.
 *
 * This static constant defines the default directory where the SIAP log file is stored.
 */
static const char SIAP_LOGGER_PATH[] = "SIAP";

/**
 * \var SIAP_LOGGER_FILE
 * \brief Default log file name.
 *
 * This static constant defines the default name of the SIAP log file.
 */
static const char SIAP_LOGGER_FILE[] = "siap.log";

/**
 * \var SIAP_LOGGER_HEAD
 * \brief Default log file header.
 *
 * This static constant contains the header information written to the log file, typically including version information.
 */
static const char SIAP_LOGGER_HEAD[] = "SIAP Version 1.1a";

/*! \brief Release logger resources; safe to repeat.
 * \note Initialize and dispose only when no concurrent logger operations are active.
 */
void siap_logger_dispose(void);

/*! \brief Check whether the logger has an existing file.
 * \return True if the configured log file exists.
 * \note Initialize and dispose only when no concurrent logger operations are active.
 */
bool siap_logger_exists(void);

/*! \brief Initialize or replace the logger configuration.
 * \param path: Borrowed NUL-terminated file path; NULL or invalid path selects default.
 * \note Initialize and dispose only when no concurrent logger operations are active. Failure leaves the logger inactive or without a usable file.
 */
void siap_logger_initialize(const char* path);

/*! \brief Print the configured log to the console.
 * \note Initialize and dispose only when no concurrent logger operations are active.
 */
void siap_logger_print(void);

/*! \brief Read up to the supplied capacity of log bytes.
 * \param output: Writable byte buffer, cleared before reading.
 * \param otplen: Buffer capacity in bytes.
 * \note Initialize and dispose only when no concurrent logger operations are active. No NUL termination is guaranteed when capacity is filled.
 */
void siap_logger_read(char* output, size_t otplen);

/*! \brief Create or reset the configured log file and header.
 * \note Initialize and dispose only when no concurrent logger operations are active. Best-effort operation.
 */
void siap_logger_reset(void);

/*! \brief Get the configured log file size.
 * \return File size in bytes, or zero if unavailable.
 * \note Initialize and dispose only when no concurrent logger operations are active.
 */
size_t siap_logger_size(void);

/*! \brief Append a timestamped non-secret message to the log.
 * \param message: Borrowed nonempty NUL-terminated string, at most SIAP_LOGGING_MESSAGE_MAX bytes.
 * \return True only if the message was successfully written.
 * \note Initialize and dispose only when no concurrent logger operations are active.
 */
bool siap_logger_write(const char* message);

QSC_CPLUSPLUS_ENABLED_END

#endif
