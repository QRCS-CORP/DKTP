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
#include "consoleutils.h"
#include "fileutils.h"
#include "folderutils.h"
#include "memutils.h"
#include "stringutils.h"
#include "timestamp.h"
#include <stdlib.h>
#include <sys/stat.h>

#if defined(QSC_SYSTEM_OS_WINDOWS)
#	include <windows.h>
/*! \brief Process-lifetime logger lock; requires no dynamic allocation or destruction. */
static SRWLOCK m_log_lock = SRWLOCK_INIT;
#else
#	include <pthread.h>
/*! \brief Process-lifetime logger lock; requires no dynamic allocation or destruction. */
static pthread_mutex_t m_log_lock = PTHREAD_MUTEX_INITIALIZER;
#endif

/*! \brief Active log filename, protected by m_log_lock. Empty means logging is disabled. */
static char m_log_path[QSC_SYSTEM_MAX_PATH] = { 0 };
/*! \brief Number of active session references, protected by m_log_lock. */
static size_t m_log_sessions = 0U;
/*! \brief Explicit initialization ownership, protected by m_log_lock. */
static bool m_log_explicit = false;

/*! \brief Acquire the process-lifetime logger lock. */
static void logger_lock(void)
{
#if defined(QSC_SYSTEM_OS_WINDOWS)
	AcquireSRWLockExclusive(&m_log_lock);
#else
	(void)pthread_mutex_lock(&m_log_lock);
#endif
}

/*! \brief Release the process-lifetime logger lock. */
static void logger_unlock(void)
{
#if defined(QSC_SYSTEM_OS_WINDOWS)
	ReleaseSRWLockExclusive(&m_log_lock);
#else
	(void)pthread_mutex_unlock(&m_log_lock);
#endif
}

/*! \brief Select a default filename in a per-user state directory.
 * \param path Writable QSC_SYSTEM_MAX_PATH-byte buffer, initially zeroed.
 * \return True on success; false on missing directory information, capacity or creation failure.
 * \note The caller holds the logger lock. No fallback to the working directory is made.
 */
static bool logger_default_path(char path[QSC_SYSTEM_MAX_PATH])
{
	bool res;

	res = false;
#if defined(QSC_SYSTEM_OS_WINDOWS)
	qsc_folderutils_get_directory(qsc_folderutils_directories_user_app_data, path);
#else
	const char* home;

	home = getenv("HOME");

	if (home != NULL && home[0U] == '/' && qsc_stringutils_string_size(home) < QSC_SYSTEM_MAX_PATH)
	{
		qsc_stringutils_copy_string(path, QSC_SYSTEM_MAX_PATH, home);

		if (qsc_stringutils_concat_strings(path, QSC_SYSTEM_MAX_PATH, "/.local/state") == 0U)
		{
			path[0U] = '\0';
		}
	}
#endif

	if (path[0U] != '\0' && qsc_stringutils_string_size(path) + sizeof(DKTP_LOGGER_PATH) + sizeof(DKTP_LOGGER_FILE) + 1U < QSC_SYSTEM_MAX_PATH)
	{
		qsc_folderutils_append_delimiter(path);

		if (qsc_stringutils_concat_strings(path, QSC_SYSTEM_MAX_PATH, DKTP_LOGGER_PATH) != 0U &&
			qsc_folderutils_create_directory_tree(path) == true)
		{
			qsc_folderutils_append_delimiter(path);
			res = (qsc_stringutils_concat_strings(path, QSC_SYSTEM_MAX_PATH, DKTP_LOGGER_FILE) != 0U);
		}
	}

	return res;
}

/*! \brief Inspect a trusted filename without opening a directory or special file.
 * \param path Borrowed null-terminated filename.
 * \param exists Receives true if an existing regular file is present.
 * \param empty Optional output, true if an existing file is empty.
 * \return True for a regular file or a missing filename; false on other filesystem errors or nonregular files.
 * \note The caller holds the logger lock. This is not protection against external path replacement.
 */
static bool logger_file_status(const char* path, bool* exists, bool* empty)
{
	bool res;

	*exists = false;

	if (empty != NULL)
	{
		*empty = false;
	}

	res = false;

	if (path[0U] != '\0')
	{
#if defined(QSC_SYSTEM_OS_WINDOWS)
		struct _stat64 info;

		if (_stat64(path, &info) == 0)
		{
			*exists = ((info.st_mode & _S_IFMT) == _S_IFREG);
			res = *exists;

			if (empty != NULL && *exists == true)
			{
				*empty = (info.st_size == 0);
			}
		}
#else
		struct stat info;

		if (stat(path, &info) == 0)
		{
			*exists = (S_ISREG(info.st_mode) != 0);
			res = *exists;

			if (empty != NULL && *exists == true)
			{
				*empty = (info.st_size == 0);
			}
		}
#endif
		else
		{
			res = (errno == ENOENT);
		}
	}

	return res;
}

/*! \brief Append a complete line to an open stream.
 * \param fp Borrowed writable file stream.
 * \param message Borrowed byte string.
 * \param length Number of message bytes excluding the terminator.
 * \return True when the message and newline are accepted by the stream.
 * \note The caller holds the logger lock and owns the stream.
 */
static bool logger_write_line(FILE* fp, const char* message, size_t length)
{
	return (fwrite(message, 1U, length, fp) == length && fputc('\n', fp) != EOF);
}

/*! \brief Close a writable stream and check deferred I/O failures.
 * \param fp Owned stream to close on every path.
 * \return True if flush and close succeed.
 */
static bool logger_close_write(FILE* fp)
{
	bool res;

	res = (fflush(fp) == 0);

	if (fclose(fp) != 0)
	{
		res = false;
	}

	return res;
}

/*! \brief Write the log header and creation timestamp, truncating the selected regular file.
 * \param path Borrowed null-terminated filename.
 * \return True if the complete header is written and closed successfully.
 * \note The caller holds the logger lock. Existing nonempty logs use QSC file erase; physical removal is not guaranteed.
 */
static bool logger_reset_path(const char* path)
{
	char dtm[QSC_TIMESTAMP_STRING_SIZE] = { 0 };
	char msg[DKTP_LOGGING_MESSAGE_MAX] = "Created: ";
	FILE* fp;
	size_t mlen;
	bool empty;
	bool exists;
	bool res;

	res = false;

	if (logger_file_status(path, &exists, &empty) == true)
	{
		qsc_timestamp_current_datetime(dtm);
		mlen = qsc_stringutils_concat_strings(msg, sizeof(msg), dtm);

		if (mlen != 0U && (exists == false || empty == true || qsc_fileutils_erase(path) == true))
		{
			fp = qsc_fileutils_open(path, qsc_fileutils_mode_write, false);

			if (fp != NULL)
			{
				res = (logger_write_line(fp, DKTP_LOGGER_HEAD, sizeof(DKTP_LOGGER_HEAD) - 1U) == true &&
					logger_write_line(fp, msg, mlen) == true);

				if (logger_close_write(fp) == false)
				{
					res = false;
				}
			}
		}
	}

	return res;
}

/*! \brief Configure the log without falling back from an invalid explicit filename.
 * \param path Borrowed null-terminated filename, or NULL for the default.
 * \return True if the selected log is ready; false leaves logging disabled.
 * \note The caller holds the logger lock and no session references may exist.
 */
static bool logger_configure(const char* path)
{
	char candidate[QSC_SYSTEM_MAX_PATH] = { 0 };
	FILE* fp;
	bool empty;
	bool exists;
	bool res;

	qsc_memutils_clear(m_log_path, sizeof(m_log_path));
	res = false;

	if (path == NULL)
	{
		res = logger_default_path(candidate);
	}
	else if (qsc_stringutils_string_size(path) < sizeof(candidate) && qsc_fileutils_valid_path(path) == true)
	{
		qsc_stringutils_copy_string(candidate, sizeof(candidate), path);
		res = true;
	}

	if (res == true)
	{
		res = logger_file_status(candidate, &exists, &empty);

		if (res == true)
		{
			if (exists == false || empty == true)
			{
				res = logger_reset_path(candidate);
			}
			else
			{
				fp = qsc_fileutils_open(candidate, qsc_fileutils_mode_append, false);
				res = (fp != NULL);

				if (fp != NULL)
				{
					res = logger_close_write(fp);
				}
			}
		}

		if (res == true)
		{
			qsc_stringutils_copy_string(m_log_path, sizeof(m_log_path), candidate);
		}
	}

	return res;
}

/*! \brief Release explicit ownership; active sessions retain their log. */
void dktp_logger_dispose(void)
{
	logger_lock();
	m_log_explicit = false;

	if (m_log_sessions == 0U)
	{
		qsc_memutils_clear(m_log_path, sizeof(m_log_path));
	}

	logger_unlock();
}

/*! \brief Configure an explicitly owned log when no sessions hold it.
 * \param path Borrowed filename or NULL for the default; invalid paths disable logging.
 */
void dktp_logger_initialize(const char* path)
{
	logger_lock();

	if (m_log_sessions == 0U)
	{
		m_log_explicit = true;
		(void)logger_configure(path);
	}

	logger_unlock();
}

/*! \brief Acquire a session reference to the process logger.
 * \return True if a reference was acquired; false if no usable log or reference capacity remains.
 */
bool dktp_logger_session_acquire(void)
{
	bool res;

	logger_lock();
	res = false;

	if (m_log_sessions == 0U && m_log_explicit == false)
	{
		(void)logger_configure(NULL);
	}

	if (m_log_path[0U] != '\0' && m_log_sessions < SIZE_MAX)
	{
		++m_log_sessions;
		res = true;
	}

	logger_unlock();

	return res;
}

/*! \brief Release one successful session reference; the last unowned log is disabled. */
void dktp_logger_session_release(void)
{
	logger_lock();

	if (m_log_sessions != 0U)
	{
		--m_log_sessions;

		if (m_log_sessions == 0U && m_log_explicit == false)
		{
			qsc_memutils_clear(m_log_path, sizeof(m_log_path));
		}
	}

	logger_unlock();
}

/*! \brief Check if the configured regular log file exists.
 * \return True if the active file exists; false when disabled or inaccessible.
 */
bool dktp_logger_exists(void)
{
	bool exists;
	bool res;

	logger_lock();
	res = (logger_file_status(m_log_path, &exists, NULL) == true && exists == true);
	logger_unlock();

	return res;
}

/*! \brief Print the current log while excluding in-process reset and write operations. */
void dktp_logger_print(void)
{
	char buf[DKTP_LOGGING_MESSAGE_MAX + QSC_TIMESTAMP_STRING_SIZE + 6U] = { 0 };
	FILE* fp;
	bool exists;

	logger_lock();

	if (logger_file_status(m_log_path, &exists, NULL) == true && exists == true)
	{
		fp = qsc_fileutils_open(m_log_path, qsc_fileutils_mode_read, false);

		if (fp != NULL)
		{
			while (fgets(buf, (int32_t)sizeof(buf), fp) != NULL)
			{
				qsc_consoleutils_print_safe(buf);
			}

			qsc_fileutils_close(fp);
		}
	}

	logger_unlock();
}

/*! \brief Read log bytes, zero-filling any unread output capacity.
 * \param output Writable buffer of otplen bytes, or NULL for no operation.
 * \param otplen Output capacity in bytes; zero is a no-op.
 * \note A full buffer need not be null-terminated.
 */
void dktp_logger_read(char* output, size_t otplen)
{
	bool exists;

	if (output != NULL && otplen != 0U)
	{
		qsc_memutils_clear(output, otplen);
		logger_lock();

		if (logger_file_status(m_log_path, &exists, NULL) == true && exists == true)
		{
			(void)qsc_fileutils_safe_read(m_log_path, 0U, output, otplen);
		}

		logger_unlock();
	}
}

/*! \brief Erase the active log contents and recreate its header. */
void dktp_logger_reset(void)
{
	logger_lock();

	if (m_log_path[0U] != '\0' && logger_reset_path(m_log_path) == false)
	{
		qsc_memutils_clear(m_log_path, sizeof(m_log_path));
	}

	logger_unlock();
}

/*! \brief Get the active log size.
 * \return File size in bytes, or zero when unavailable.
 */
size_t dktp_logger_size(void)
{
	size_t res;
	bool exists;

	res = 0U;
	logger_lock();

	if (logger_file_status(m_log_path, &exists, NULL) == true && exists == true)
	{
		res = qsc_fileutils_get_size(m_log_path);
	}

	logger_unlock();

	return res;
}

/*! \brief Append a timestamped message to the active log.
 * \param message Borrowed null-terminated nonsecret message of 1 to DKTP_LOGGING_MESSAGE_MAX bytes.
 * \return True only if the complete line is written, flushed and closed; false on invalid input or I/O failure.
 */
bool dktp_logger_write(const char* message)
{
	char buf[DKTP_LOGGING_MESSAGE_MAX + QSC_TIMESTAMP_STRING_SIZE + 4U] = { 0 };
	FILE* fp;
	size_t blen;
	size_t mlen;
	bool exists;
	bool res;

	res = false;

	if (message != NULL)
	{
		mlen = qsc_stringutils_string_size(message);

		if (mlen != 0U && mlen <= DKTP_LOGGING_MESSAGE_MAX)
		{
			logger_lock();

			if (logger_file_status(m_log_path, &exists, NULL) == true && exists == true)
			{
				qsc_timestamp_current_datetime(buf);

				if (buf[0U] != '\0' && qsc_stringutils_concat_strings(buf, sizeof(buf), " : ") != 0U)
				{
					blen = qsc_stringutils_concat_strings(buf, sizeof(buf), message);

					if (blen != 0U)
					{
						fp = qsc_fileutils_open(m_log_path, qsc_fileutils_mode_append, false);

						if (fp != NULL)
						{
							res = logger_write_line(fp, buf, blen);

							if (logger_close_write(fp) == false)
							{
								res = false;
							}
						}
					}
				}
			}

			logger_unlock();
		}
	}

	return res;
}
