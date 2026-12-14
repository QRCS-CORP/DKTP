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

/*! \file logger.h
 * \brief Process-wide internal DKTP diagnostic logging.
 * \details All operations are serialized within one process. Explicit initialization
 * and session references have independent lifetimes. A log path must be trusted
 * and externally protected against replacement; cross-process locking is not provided.
 * Do not include credentials, keys or plaintext application data in messages.
 * Logging failure does not terminate a DKTP session.
 */
/*! \def DKTP_LOGGER_H
 * \brief Internal logger header guard.
 */
#ifndef DKTP_LOGGER_H
#define DKTP_LOGGER_H

#include "dktpcommon.h"

/*! \def DKTP_LOGGING_MESSAGE_MAX
 * \brief Maximum unprefixed message length in bytes, excluding the terminator.
 */
#define DKTP_LOGGING_MESSAGE_MAX 256U

/*! \brief Default per-user log directory name. */
static const char DKTP_LOGGER_PATH[] = "DKTP";

/*! \brief Default log filename. */
static const char DKTP_LOGGER_FILE[] = "dktp.log";

/*! \brief Header written to newly created or reset logs. */
static const char DKTP_LOGGER_HEAD[] = "DKTP Version 1.1a";

/*! \brief Release explicit logger ownership; repeated calls are safe.
 * \details Active session references keep the current log available until released.
 * Without references, subsequent operations safely report unavailable or do nothing.
 */
void dktp_logger_dispose(void);

/*! \brief Check whether the active regular log file exists.
 * \return True if a configured regular file exists; false otherwise.
 */
bool dktp_logger_exists(void);

/*! \brief Configure an explicitly owned process logger.
 * \param path Borrowed null-terminated filename, or NULL for the default.
 * \details Defaults to LocalAppData/DKTP/dktp.log on Windows and
 * $HOME/.local/state/DKTP/dktp.log on POSIX. Invalid or unavailable paths
 * disable logging without fallback. Existing contents are retained; new and
 * empty logs receive a header. Repeated initialization replaces the previous
 * configuration only when no sessions hold references; otherwise it is a no-op.
 * No ownership of the path argument is retained.
 */
void dktp_logger_initialize(const char* path);

/*! \brief Print the active log to standard output, or do nothing if unavailable.
 * \details The logger lock is held during output; concurrent logger calls wait.
 */
void dktp_logger_print(void);

/*! \brief Read raw log bytes and zero-fill unread output capacity.
 * \param output Writable buffer of otplen bytes, or NULL for a no-op.
 * \param otplen Output capacity in bytes; zero is a no-op.
 * \note A full output buffer is not necessarily null-terminated.
 */
void dktp_logger_read(char* output, size_t otplen);

/*! \brief Erase active log contents and recreate the header and creation time.
 * \details Uses QSC file erasure for nonempty files; this does not guarantee
 * physical removal. A reset failure disables logging; unavailable logs are a no-op.
 */
void dktp_logger_reset(void);

/*! \brief Acquire a session reference to the shared process logger.
 * \return True if acquired; false if no usable log or reference capacity remains.
 * \details The first implicit session configures the default log. An explicitly
 * selected log is retained. Pair each successful call with one release after all
 * session logging has finished. No reference is acquired on failure.
 */
bool dktp_logger_session_acquire(void);

/*! \brief Release a successfully acquired session reference.
 * \details The last reference disables logging unless explicit ownership remains.
 * Only a session that acquired a reference may release it, exactly once.
 */
void dktp_logger_session_release(void);

/*! \brief Get the active log size.
 * \return File size in bytes, or zero when unavailable or on read failure.
 */
size_t dktp_logger_size(void);

/*! \brief Append a timestamped diagnostic line.
 * \param message Borrowed null-terminated nonsecret message of 1 to DKTP_LOGGING_MESSAGE_MAX bytes.
 * \return True only if the entire line is written, flushed and closed; false on failure.
 * \note Flush and close do not guarantee crash-durable storage.
 */
bool dktp_logger_write(const char* message);

/*! \brief Legacy manual logger test declaration; implementation is not in the current library.
 * \return True on successful test completion when supplied by a test project.
 */
bool dktp_logger_test(void);

#endif
