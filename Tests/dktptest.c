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

/*! \file dktptest.c
 * \brief Independent native DKTP qualification using disposable credentials and loopback sockets.
 * \details No production credentials, external endpoints, interactive prompts or persistent test state.
 */
#include "client.h"
#include "dktptest_client.h"
#include "kex.h"
#include "logger.h"
#include "async.h"
#include "fileutils.h"
#include "intutils.h"
#include "memutils.h"
#include "socketbase.h"
#include "timestamp.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(QSC_SYSTEM_OS_WINDOWS)
#	include <windows.h>
#	include <ws2tcpip.h>
#else
#	include <netinet/in.h>
#	include <sys/socket.h>
#	include <unistd.h>
#endif

/*! \brief Diagnostic assertion for a test condition; jumps to the enclosing test's cleanup label.
 * \param expr: Condition evaluated once.
 * \param id: Stable diagnostic identifying the failing condition.
 */
#define DKTP_TEST_CHECK(expr, id) \
	do \
	{ \
		if (!(expr)) \
		{ \
			fprintf(stderr, "    %s (line %d)\n", (id), __LINE__); \
			goto cleanup; \
		} \
	} while (0)

/*! \brief Validate header serialization against a deterministic independent byte vector.
 * \return True on exact wire representation and round-trip agreement.
 */
static bool dktptest_header(void)
{
	const uint8_t expected[DKTP_HEADER_SIZE] = { 0x04U, 0x41U, 0x00U, 0x00U, 0x00U, 0x08U, 0x07U, 0x06U, 0x05U, 0x04U, 0x03U, 0x02U, 0x01U, 0x18U, 0x17U, 0x16U, 0x15U, 0x14U, 0x13U, 0x12U, 0x11U };
	uint8_t wire[DKTP_HEADER_SIZE] = { 0U };
	dktp_network_packet in = { 0 };
	dktp_network_packet out = { 0 };
	bool res;

	res = false;
	in.flag = dktp_flag_encrypted_message;
	in.msglen = 65U;
	in.sequence = UINT64_C(0x0102030405060708);
	in.utctime = UINT64_C(0x1112131415161718);
	dktp_packet_header_serialize(&in, wire);
	DKTP_TEST_CHECK(qsc_memutils_are_equal(wire, expected, sizeof(wire)), "HDR-01 canonical bytes");
	dktp_packet_header_deserialize(wire, &out);
	DKTP_TEST_CHECK(out.flag == in.flag && out.msglen == in.msglen && out.sequence == in.sequence && out.utctime == in.utctime, "HDR-02 round trip");
	res = true;
cleanup:
	return res;
}

/*! \brief Check one profile-dependent packet capacity with disposable heap buffers.
 * \param flag: Supported packet type.
 * \param length: Exact body size in bytes.
 * \return True on accepted exact size, rejected short capacity and unchanged output on rejection.
 */
static bool dktptest_packet_capacity(uint8_t flag, size_t length)
{
	dktp_network_packet in = { 0 };
	dktp_network_packet out = { 0 };
	uint8_t* body;
	uint8_t* frame;
	uint8_t* decoded;
	bool res;

	res = false;
	body = qsc_memutils_calloc(length, 1U);
	frame = qsc_memutils_calloc(length + DKTP_HEADER_SIZE + 1U, 1U);
	decoded = qsc_memutils_calloc(length, 1U);
	DKTP_TEST_CHECK(body != NULL && frame != NULL && decoded != NULL, "CAP-01 allocation");
	body[0U] = 0x53U;
	body[length - 1U] = 0xA7U;
	in.pmessage = body;
	out.pmessage = decoded;
	dktp_header_create(&in, (dktp_flags)flag, 1U, (uint32_t)length);
	DKTP_TEST_CHECK(dktp_packet_payload_valid(flag, length), "CAP-02 exact payload");
	DKTP_TEST_CHECK(dktp_packet_to_stream_checked(&in, length, frame, length + DKTP_HEADER_SIZE - 1U) == 0U, "CAP-03 short destination");
	DKTP_TEST_CHECK(qsc_memutils_zeroed(frame, length + DKTP_HEADER_SIZE + 1U), "CAP-04 unchanged destination");
	DKTP_TEST_CHECK(dktp_packet_to_stream_checked(&in, length, frame, length + DKTP_HEADER_SIZE) == length + DKTP_HEADER_SIZE, "CAP-05 exact serialization");
	DKTP_TEST_CHECK(!dktp_stream_to_packet_checked(frame, length + DKTP_HEADER_SIZE - 1U, &out, length), "CAP-06 incomplete record");
	DKTP_TEST_CHECK(!dktp_stream_to_packet_checked(frame, length + DKTP_HEADER_SIZE + 1U, &out, length), "CAP-07 trailing byte");
	DKTP_TEST_CHECK(!dktp_stream_to_packet_checked(frame, length + DKTP_HEADER_SIZE, &out, length - 1U), "CAP-08 short output");
	DKTP_TEST_CHECK(out.msglen == 0U && qsc_memutils_zeroed(decoded, length), "CAP-09 unchanged output");
	DKTP_TEST_CHECK(dktp_stream_to_packet_checked(frame, length + DKTP_HEADER_SIZE, &out, length), "CAP-10 exact decode");
	DKTP_TEST_CHECK(out.flag == flag && out.msglen == length && out.sequence == in.sequence && qsc_memutils_are_equal(body, decoded, length), "CAP-11 decoded bytes");
	res = true;
cleanup:
	if (body != NULL)
	{
		qsc_memutils_alloc_free(body);
	}
	if (frame != NULL)
	{
		qsc_memutils_alloc_free(frame);
	}
	if (decoded != NULL)
	{
		qsc_memutils_alloc_free(decoded);
	}
	if (res == false)
	{
		fprintf(stderr, "    packet flag %u, length %zu\n", (unsigned int)flag, length);
	}
	return res;
}

/*! \brief Check all six handshake and two asymmetric ratchet body sizes.
 * \return True if all eight control packet contracts pass.
 */
static bool dktptest_control_capacity(void)
{
	bool res;

	res = false;
	DKTP_TEST_CHECK(dktptest_packet_capacity(dktp_flag_connect_request, DKTP_KEX_CONNECT_REQUEST_MESSAGE_SIZE), "CTRL-01 connect request");
	DKTP_TEST_CHECK(dktptest_packet_capacity(dktp_flag_connect_response, DKTP_KEX_CONNECT_RESPONSE_MESSAGE_SIZE), "CTRL-02 connect response");
	DKTP_TEST_CHECK(dktptest_packet_capacity(dktp_flag_exchange_request, DKTP_KEX_EXCHANGE_REQUEST_MESSAGE_SIZE), "CTRL-03 exchange request");
	DKTP_TEST_CHECK(dktptest_packet_capacity(dktp_flag_exchange_response, DKTP_KEX_EXCHANGE_RESPONSE_MESSAGE_SIZE), "CTRL-04 exchange response");
	DKTP_TEST_CHECK(dktptest_packet_capacity(dktp_flag_establish_request, DKTP_KEX_ESTABLISH_MESSAGE_SIZE), "CTRL-05 establish request");
	DKTP_TEST_CHECK(dktptest_packet_capacity(dktp_flag_establish_response, DKTP_KEX_ESTABLISH_MESSAGE_SIZE), "CTRL-06 establish response");
	DKTP_TEST_CHECK(dktptest_packet_capacity(dktp_flag_asymmetric_ratchet_request, DKTP_ASYMMETRIC_RATCHET_REQUEST_MESSAGE_SIZE), "CTRL-07 ratchet request");
	DKTP_TEST_CHECK(dktptest_packet_capacity(dktp_flag_asymmetric_ratchet_response, DKTP_ASYMMETRIC_RATCHET_RESPONSE_MESSAGE_SIZE), "CTRL-08 ratchet response");
	res = true;
cleanup:
	return res;
}

/*! \brief Check application message boundaries independently of control packet sizes.
 * \return True if minimum, maximum and invalid body sizes behave as documented.
 */
static bool dktptest_application_capacity(void)
{
	bool res;

	res = false;
	DKTP_TEST_CHECK(!dktp_packet_payload_valid(dktp_flag_encrypted_message, DKTP_MACTAG_SIZE), "APP-01 empty plaintext");
	DKTP_TEST_CHECK(!dktp_packet_payload_valid(dktp_flag_encrypted_message, DKTP_MESSAGE_MAX + 1U), "APP-02 oversized body");
	DKTP_TEST_CHECK(dktptest_packet_capacity(dktp_flag_encrypted_message, DKTP_MACTAG_SIZE + 1U), "APP-03 minimum body");
	DKTP_TEST_CHECK(dktptest_packet_capacity(dktp_flag_encrypted_message, DKTP_MESSAGE_MAX), "APP-04 maximum body");
	res = true;
cleanup:
	return res;
}

/*! \brief Generate, bind, encode and import disposable real credentials for the active profile.
 * \return True if round trips, invalid lengths, expiration, profile and identity checks pass.
 */
static bool dktptest_credentials(void)
{
	dktp_local_peer_key local = { 0 };
	dktp_local_peer_key copy = { 0 };
	dktp_remote_peer_key remote = { 0 };
	dktp_remote_peer_key rcopy = { 0 };
	uint8_t id[DKTP_KEYID_SIZE] = { 0x21U };
	uint8_t lbuf[DKTP_LOCAL_PEER_KEY_ENCODED_SIZE + 1U] = { 0U };
	uint8_t rbuf[DKTP_REMOTE_PEER_KEY_ENCODED_SIZE + 1U] = { 0U };
	uint8_t compare[DKTP_LOCAL_PEER_KEY_ENCODED_SIZE] = { 0U };
	bool res;

	res = false;
	dktp_generate_keypair(&remote, &local, id);
	qsc_memutils_copy(local.peerid, remote.keyid, sizeof(local.peerid));
	DKTP_TEST_CHECK(dktp_peer_keys_validate(&local, &remote) == dktp_error_none, "CRED-01 generated metadata");
	dktp_local_peer_key_serialize(lbuf, &local);
	dktp_remote_peer_key_serialize(rbuf, &remote);
	DKTP_TEST_CHECK(dktp_local_peer_key_deserialize_checked(&copy, lbuf, DKTP_LOCAL_PEER_KEY_ENCODED_SIZE) == dktp_error_none, "CRED-02 local import");
	dktp_local_peer_key_serialize(compare, &copy);
	DKTP_TEST_CHECK(qsc_intutils_verify(lbuf, compare, sizeof(compare)) == 0, "CRED-03 local encoded equality");
	DKTP_TEST_CHECK(dktp_remote_peer_key_deserialize_checked(&rcopy, rbuf, DKTP_REMOTE_PEER_KEY_ENCODED_SIZE) == dktp_error_none && dktp_remote_peer_key_compare(&remote, &rcopy), "CRED-04 remote round trip");
	DKTP_TEST_CHECK(dktp_local_peer_key_deserialize_checked(&copy, lbuf, DKTP_LOCAL_PEER_KEY_ENCODED_SIZE - 1U) == dktp_error_invalid_input && qsc_memutils_zeroed(&copy, sizeof(copy)), "CRED-05 local length and erasure");
	DKTP_TEST_CHECK(dktp_remote_peer_key_deserialize_checked(&rcopy, rbuf, sizeof(rbuf)) == dktp_error_invalid_input && qsc_memutils_zeroed(&rcopy, sizeof(rcopy)), "CRED-06 remote length and erasure");
	lbuf[0U] ^= 0x01U;
	rbuf[0U] ^= 0x01U;
	DKTP_TEST_CHECK(dktp_local_peer_key_deserialize_checked(&copy, lbuf, DKTP_LOCAL_PEER_KEY_ENCODED_SIZE) == dktp_error_unknown_protocol, "CRED-07 local profile");
	DKTP_TEST_CHECK(dktp_remote_peer_key_deserialize_checked(&rcopy, rbuf, DKTP_REMOTE_PEER_KEY_ENCODED_SIZE) == dktp_error_unknown_protocol, "CRED-08 remote profile");
	local.peerid[0U] ^= 0x01U;
	DKTP_TEST_CHECK(dktp_peer_keys_validate(&local, &remote) == dktp_error_peer_key_mismatch, "CRED-09 peer identity");
	local.peerid[0U] ^= 0x01U;
	local.expiration = 0U;
	DKTP_TEST_CHECK(dktp_peer_keys_validate(&local, &remote) == dktp_error_key_expired, "CRED-10 expiration");
	res = true;
cleanup:
	dktp_local_peer_key_erase(&local);
	dktp_local_peer_key_erase(&copy);
	dktp_remote_peer_key_erase(&remote);
	dktp_remote_peer_key_erase(&rcopy);
	qsc_memutils_secure_erase(lbuf, sizeof(lbuf));
	qsc_memutils_secure_erase(rbuf, sizeof(rbuf));
	qsc_memutils_secure_erase(compare, sizeof(compare));
	if (!qsc_memutils_zeroed(&local, sizeof(local)) || !qsc_memutils_zeroed(&remote, sizeof(remote)))
	{
		puts("    CRED-11 final credential erasure");
		res = false;
	}
	return res;
}

/*! \brief Verify all six other supported wire identifiers are rejected by both import APIs.
 * \return True if the current profile is recognized and every other profile is rejected.
 */
static bool dktptest_profile_isolation(void)
{
	const uint8_t profiles[7U][DKTP_CONFIG_SIZE] =
	{
		"dilithium-s5_kyber-s5_sha3_rcs",
		"dilithium-s5_mceliece-s5_sha3_rcs",
		"sphincs-s5s_mceliece-s5_sha3_rcs",
		"dilithium-s5_hqc-s5_sha3_rcs",
		"sphincs-s5s_hqc-s5_sha3_rcs",
		"dilithium-s5_frodo-s5_sha3_rcs",
		"sphincs-s5s_frodo-s5_sha3_rcs"
	};
	dktp_local_peer_key local = { 0 };
	dktp_remote_peer_key remote = { 0 };
	uint8_t lbuf[DKTP_LOCAL_PEER_KEY_ENCODED_SIZE] = { 0U };
	uint8_t rbuf[DKTP_REMOTE_PEER_KEY_ENCODED_SIZE] = { 0U };
	size_t rejected;
	size_t recognized;
	bool res;

	res = false;
	rejected = 0U;
	recognized = 0U;
	/* This is a metadata test only: no synthetic credential is used for a connection. */
	qsc_intutils_le64to8(lbuf + DKTP_CONFIG_SIZE, UINT64_MAX);
	qsc_intutils_le64to8(rbuf + DKTP_CONFIG_SIZE, UINT64_MAX);
	for (size_t i = 0U; i < 7U; ++i)
	{
		if (qsc_memutils_are_equal(profiles[i], (const uint8_t*)DKTP_CONFIG_STRING, DKTP_CONFIG_SIZE))
		{
			++recognized;
		}
		else
		{
			qsc_memutils_copy(lbuf, profiles[i], DKTP_CONFIG_SIZE);
			qsc_memutils_copy(rbuf, profiles[i], DKTP_CONFIG_SIZE);
			DKTP_TEST_CHECK(dktp_local_peer_key_deserialize_checked(&local, lbuf, sizeof(lbuf)) == dktp_error_unknown_protocol && qsc_memutils_zeroed(&local, sizeof(local)), "PROFILE-01 local identifier rejection");
			DKTP_TEST_CHECK(dktp_remote_peer_key_deserialize_checked(&remote, rbuf, sizeof(rbuf)) == dktp_error_unknown_protocol && qsc_memutils_zeroed(&remote, sizeof(remote)), "PROFILE-02 remote identifier rejection");
			++rejected;
		}
	}
	DKTP_TEST_CHECK(recognized == 1U && rejected == 6U, "PROFILE-03 exact seven-profile matrix");
	res = true;
cleanup:
	dktp_local_peer_key_erase(&local);
	dktp_remote_peer_key_erase(&remote);
	return res;
}

/*! \brief Create a unique, owned temporary log filename; no existing application file is selected.
 * \param path: Writable QSC_SYSTEM_MAX_PATH-byte array.
 * \return True if an empty disposable file was created and closed.
 */
static bool dktptest_tempfile(char path[QSC_SYSTEM_MAX_PATH])
{
#if defined(QSC_SYSTEM_OS_WINDOWS)
	char dir[QSC_SYSTEM_MAX_PATH] = { 0 };
	DWORD len;

	len = GetTempPathA((DWORD)sizeof(dir), dir);
	return (len > 0U && len < sizeof(dir) && GetTempFileNameA(dir, "dkt", 0U, path) != 0U);
#else
	const char pattern[] = "/tmp/dktptest-XXXXXX.log";
	int fd;

	qsc_memutils_copy(path, pattern, sizeof(pattern));
	fd = mkstemps(path, 4);
	if (fd >= 0)
	{
		if (close(fd) == 0)
		{
			return true;
		}
		(void)unlink(path);
	}
	return false;
#endif
}

/*! \brief Verify logger initialization, bounded messages, reset, ownership and inactive behavior.
 * \return True on all checks and successful disposable-file removal.
 */
static bool dktptest_logger(void)
{
	char path[QSC_SYSTEM_MAX_PATH] = { 0 };
	char buf[2048U] = { 0 };
	char message[DKTP_LOGGING_MESSAGE_MAX + 2U] = { 0 };
	bool owned;
	bool acquired;
	bool res;

	owned = false;
	acquired = false;
	res = false;
	dktp_logger_dispose();
	DKTP_TEST_CHECK(!dktp_logger_exists() && !dktp_logger_write("inactive"), "LOG-01 inactive");
	owned = dktptest_tempfile(path);
	DKTP_TEST_CHECK(owned, "LOG-02 temporary file");
	dktp_logger_initialize(path);
	DKTP_TEST_CHECK(dktp_logger_exists() && dktp_logger_write("disposable marker"), "LOG-03 initialize/write");
	dktp_logger_read(buf, sizeof(buf) - 1U);
	DKTP_TEST_CHECK(strstr(buf, "disposable marker") != NULL, "LOG-04 read");
	for (size_t i = 0U; i < DKTP_LOGGING_MESSAGE_MAX + 1U; ++i)
	{
		message[i] = 'x';
	}
	DKTP_TEST_CHECK(!dktp_logger_write(message), "LOG-05 oversized message");
	message[DKTP_LOGGING_MESSAGE_MAX] = '\0';
	DKTP_TEST_CHECK(dktp_logger_write(message), "LOG-06 maximum message");
	dktp_logger_initialize(path);
	dktp_logger_read(buf, sizeof(buf) - 1U);
	DKTP_TEST_CHECK(strstr(buf, "disposable marker") != NULL, "LOG-07 reinitialize retains contents");
	acquired = dktp_logger_session_acquire();
	DKTP_TEST_CHECK(acquired, "LOG-08 session reference");
	dktp_logger_dispose();
	DKTP_TEST_CHECK(dktp_logger_write("session owned"), "LOG-09 session retains log");
	dktp_logger_reset();
	dktp_logger_read(buf, sizeof(buf) - 1U);
	DKTP_TEST_CHECK(dktp_logger_exists() && strstr(buf, "disposable marker") == NULL && strstr(buf, DKTP_LOGGER_HEAD) != NULL, "LOG-10 reset");
	dktp_logger_session_release();
	acquired = false;
	DKTP_TEST_CHECK(!dktp_logger_exists(), "LOG-11 last release");
	res = true;
cleanup:
	if (acquired == true)
	{
		dktp_logger_session_release();
	}
	dktp_logger_dispose();
	if (owned == true && !qsc_fileutils_delete(path))
	{
		puts("    LOG-12 temporary file removal");
		res = false;
	}
	return res;
}

/*! \brief Logger writer context; result is read only after the worker is joined. */
typedef struct dktptest_log_job
{
	const char* marker; /*!< Borrowed constant marker string. */
	bool result; /*!< True if all writes succeeded. */
} dktptest_log_job;

/*! \brief Write a fixed number of nonsecret diagnostic lines.
 * \param state: Borrowed dktptest_log_job, retained until the thread returns.
 */
static void dktptest_log_writer(void* state)
{
	dktptest_log_job* job;

	job = state;
	job->result = true;
	for (size_t i = 0U; i < 32U; ++i)
	{
		if (!dktp_logger_write(job->marker))
		{
			job->result = false;
			break;
		}
	}
}

/*! \brief Count complete occurrences of a known marker in test-only text.
 * \param text: Null-terminated log text.
 * \param marker: Nonempty null-terminated marker.
 * \return Number of nonoverlapping occurrences.
 */
static size_t dktptest_marker_count(const char* text, const char* marker)
{
	const char* pos;
	size_t count;
	size_t len;

	count = 0U;
	len = strlen(marker);
	pos = text;
	while ((pos = strstr(pos, marker)) != NULL)
	{
		++count;
		pos += len;
	}
	return count;
}

/*! \brief Verify two concurrent writers produce complete, noninterleaved log messages.
 * \return True if both writer results, all line counts and file cleanup pass.
 */
static bool dktptest_logger_concurrency(void)
{
	char path[QSC_SYSTEM_MAX_PATH] = { 0 };
	dktptest_log_job first = { "DKTP_TEST_WRITER_A_END", false };
	dktptest_log_job second = { "DKTP_TEST_WRITER_B_END", false };
	qsc_thread a;
	qsc_thread b;
	char* text;
	size_t len;
	bool owned;
	bool res;

	res = false;
	owned = false;
	text = NULL;
	a = (qsc_thread)0;
	b = (qsc_thread)0;
	owned = dktptest_tempfile(path);
	DKTP_TEST_CHECK(owned, "LOGC-01 temporary file");
	dktp_logger_initialize(path);
	DKTP_TEST_CHECK(dktp_logger_exists(), "LOGC-02 initialization");
	a = qsc_async_thread_create(dktptest_log_writer, &first);
	b = qsc_async_thread_create(dktptest_log_writer, &second);
	DKTP_TEST_CHECK(a != (qsc_thread)0 && b != (qsc_thread)0, "LOGC-03 worker creation");
	qsc_async_thread_wait(a);
	a = (qsc_thread)0;
	qsc_async_thread_wait(b);
	b = (qsc_thread)0;
	DKTP_TEST_CHECK(first.result && second.result, "LOGC-04 writes");
	len = dktp_logger_size();
	DKTP_TEST_CHECK(len > 0U && len < 65536U, "LOGC-05 file size");
	text = qsc_memutils_calloc(len + 1U, 1U);
	DKTP_TEST_CHECK(text != NULL, "LOGC-06 allocation");
	dktp_logger_read(text, len);
	DKTP_TEST_CHECK(dktptest_marker_count(text, first.marker) == 32U && dktptest_marker_count(text, second.marker) == 32U, "LOGC-07 all 64 complete markers");
	res = true;
cleanup:
	if (a != (qsc_thread)0)
	{
		qsc_async_thread_wait(a);
	}
	if (b != (qsc_thread)0)
	{
		qsc_async_thread_wait(b);
	}
	if (text != NULL)
	{
		qsc_memutils_alloc_free(text);
	}
	dktp_logger_dispose();
	if (owned == true && !qsc_fileutils_delete(path))
	{
		puts("    LOGC-08 temporary file removal");
		res = false;
	}
	return res;
}

/*! \brief Server exchange worker arguments. All pointers borrowed until thread join. */
typedef struct dktptest_server_job
{
	dktp_kex_server_state* state; /*!< Heap-owned exchange fixture. */
	dktp_connection_state* connection; /*!< Heap-owned server connection. */
	dktp_errors result; /*!< Worker result, read only after joining. */
} dktptest_server_job;

/*! \brief Execute the native server KEX on the connected local test socket.
 * \param state: Borrowed dktptest_server_job; valid until thread completion.
 */
static void dktptest_server_exchange(void* state)
{
	dktptest_server_job* job;

	job = state;
	job->result = dktp_kex_server_key_exchange(job->state, job->connection);
	if (job->result != dktp_error_none)
	{
		dktp_connection_shutdown(job->connection, job->result, false);
	}
}

/*! \brief Bind the supplied listener to loopback with an OS-assigned ephemeral port.
 * \param listener: Owned socket initialized by caller to invalid handle.
 * \param family: IPv4 or IPv6.
 * \param address: Corresponding loopback address string.
 * \param port: Writable selected port on success.
 * \return True when bind, local address query and listen succeed; caller closes on all paths.
 */
static bool dktptest_listen(qsc_socket* listener, qsc_socket_address_families family, const char* address, uint16_t* port)
{
	struct sockaddr_storage sa = { 0 };
	socklen_t len;

	len = sizeof(sa);
	if (qsc_socket_create(listener, family, qsc_socket_transport_stream, qsc_socket_protocol_tcp) != qsc_socket_exception_success ||
		qsc_socket_bind(listener, address, 0U) != qsc_socket_exception_success ||
		getsockname(listener->connection, (struct sockaddr*)&sa, &len) != 0 ||
		qsc_socket_listen(listener, 1) != qsc_socket_exception_success)
	{
		return false;
	}
	if (family == qsc_socket_address_family_ipv4)
	{
		*port = ntohs(((const struct sockaddr_in*)&sa)->sin_port);
	}
	else
	{
		*port = ntohs(((const struct sockaddr_in6*)&sa)->sin6_port);
	}
	return (*port != 0U);
}

/*! \brief Verify the actual send and receive inactivity timeout settings.
 * \param connection: Borrowed connected test endpoint, exclusively owned by caller.
 * \param timeout: Expected socket timeout in milliseconds; zero means blocking I/O.
 * \return True if both socket options can be read and match the expected value.
 */
static bool dktptest_timeouts_match(const dktp_connection_state* connection, int32_t timeout)
{
	int32_t receive;
	int32_t send;

	receive = -1;
	send = -1;

	return (qsc_socket_get_option(&connection->target, qsc_socket_protocol_socket, qsc_socket_option_receive_time_out, &receive) == qsc_socket_exception_success &&
		qsc_socket_get_option(&connection->target, qsc_socket_protocol_socket, qsc_socket_option_send_time_out, &send) == qsc_socket_exception_success &&
		receive == timeout && send == timeout);
}

/*! \brief Set bounded inactivity timeouts for direct transfer tests or restore blocking session I/O.
 * \param connection: Connected test endpoint, exclusively owned by caller; no active receive worker.
 * \param timeout: Socket inactivity timeout in milliseconds; zero restores blocking I/O.
 * \return True when both options are accepted and read back correctly.
 */
static bool dktptest_timeouts(dktp_connection_state* connection, int32_t timeout)
{
	return (qsc_socket_set_option(&connection->target, qsc_socket_protocol_socket, qsc_socket_option_receive_time_out, timeout) == qsc_socket_exception_success &&
		qsc_socket_set_option(&connection->target, qsc_socket_protocol_socket, qsc_socket_option_send_time_out, timeout) == qsc_socket_exception_success &&
		dktptest_timeouts_match(connection, timeout));
}

/*! \brief Exchange one generated binary message using the actual established transmit and receive APIs.
 * \param sender: Borrowed established endpoint, exclusive transmit ownership.
 * \param receiver: Borrowed established endpoint, exclusive receive ownership.
 * \param length: Nonzero application plaintext length in bytes.
 * \return True if valid transfer and rejected insufficient capacity preserve sequence contracts.
 */
static bool dktptest_message(dktp_connection_state* sender, dktp_connection_state* receiver, size_t length)
{
	dktp_network_packet packet = { 0 };
	uint8_t* plain;
	uint8_t* output;
	uint8_t* frame;
	uint8_t header[DKTP_HEADER_SIZE] = { 0U };
	uint64_t seq;
	size_t capacity;
	size_t received;
	bool res;

	res = false;
	capacity = length + DKTP_HEADER_SIZE + DKTP_MACTAG_SIZE;
	plain = qsc_memutils_malloc(length);
	output = qsc_memutils_malloc(length);
	frame = qsc_memutils_malloc(capacity);
	DKTP_TEST_CHECK(plain != NULL && output != NULL && frame != NULL, "MSG-01 allocation");
	for (size_t i = 0U; i < length; ++i)
	{
		plain[i] = (uint8_t)(i & 0xFFU);
	}
	seq = sender->txseq;
	DKTP_TEST_CHECK(dktp_send_message(sender, frame, capacity - 1U, plain, length) == dktp_error_invalid_input && sender->txseq == seq, "MSG-02 insufficient send capacity");
	DKTP_TEST_CHECK(dktp_send_message(sender, frame, capacity, plain, length) == dktp_error_none, "MSG-03 send");
	DKTP_TEST_CHECK(qsc_socket_receive_all(&receiver->target, header, sizeof(header), qsc_socket_receive_flag_none) == sizeof(header), "MSG-04 receive header");
	dktp_packet_header_deserialize(header, &packet);
	DKTP_TEST_CHECK(packet.flag == dktp_flag_encrypted_message && packet.msglen == length + DKTP_MACTAG_SIZE, "MSG-05 expected body");
	packet.pmessage = frame;
	DKTP_TEST_CHECK(qsc_socket_receive_all(&receiver->target, frame, packet.msglen, qsc_socket_receive_flag_none) == packet.msglen, "MSG-06 receive body");
	seq = receiver->rxseq;
	DKTP_TEST_CHECK(dktp_packet_decrypt_checked(receiver, output, length - 1U, &received, &packet, packet.msglen) == dktp_error_invalid_input && received == 0U && receiver->rxseq == seq, "MSG-07 insufficient receive capacity");
	DKTP_TEST_CHECK(dktp_packet_decrypt_checked(receiver, output, length, &received, &packet, packet.msglen) == dktp_error_none, "MSG-08 decrypt");
	DKTP_TEST_CHECK(received == length && qsc_memutils_are_equal(plain, output, length), "MSG-09 binary equality");
	res = true;
cleanup:
	if (plain != NULL)
	{
		qsc_memutils_secure_erase(plain, length);
		qsc_memutils_alloc_free(plain);
	}
	if (output != NULL)
	{
		qsc_memutils_secure_erase(output, length);
		qsc_memutils_alloc_free(output);
	}
	if (frame != NULL)
	{
		qsc_memutils_alloc_free(frame);
	}
	return res;
}

/*! \brief Perform a real two-party exchange using disposable provisioned credentials and loopback TCP.
 * \param family: Requested IPv4 or IPv6 family.
 * \param address: Matching loopback address only.
 * \return True for successful KEX, bidirectional data at both boundaries and orderly teardown.
 */
static bool dktptest_loopback(qsc_socket_address_families family, const char* address)
{
	dktp_kex_client_state* cs;
	dktp_kex_server_state* ss;
	dktp_connection_state* client;
	dktp_connection_state* server;
	dktp_local_peer_key cl = { 0 };
	dktp_local_peer_key sl = { 0 };
	dktp_remote_peer_key cr = { 0 };
	dktp_remote_peer_key sr = { 0 };
	uint8_t cid[DKTP_KEYID_SIZE] = { 0x11U };
	uint8_t sid[DKTP_KEYID_SIZE] = { 0x22U };
	qsc_socket listener = { 0 };
	dktptest_server_job job = { 0 };
	qsc_thread worker;
	dktp_errors err;
	uint16_t port;
	bool started;
	bool res;

	res = false;
	started = false;
	worker = (qsc_thread)0;
	listener.connection = QSC_UNINITIALIZED_SOCKET;
	cs = qsc_memutils_calloc(1U, sizeof(*cs));
	ss = qsc_memutils_calloc(1U, sizeof(*ss));
	client = qsc_memutils_aligned_alloc((int32_t)_Alignof(dktp_connection_state), sizeof(*client));
	server = qsc_memutils_aligned_alloc((int32_t)_Alignof(dktp_connection_state), sizeof(*server));
	if (client != NULL)
	{
		qsc_memutils_clear(client, sizeof(*client));
		client->target.connection = QSC_UNINITIALIZED_SOCKET;
	}
	if (server != NULL)
	{
		qsc_memutils_clear(server, sizeof(*server));
		server->target.connection = QSC_UNINITIALIZED_SOCKET;
	}
	DKTP_TEST_CHECK(cs != NULL && ss != NULL && client != NULL && server != NULL, "NET-01 allocate heap fixtures");
	dktp_generate_keypair(&cr, &cl, cid);
	dktp_generate_keypair(&sr, &sl, sid);
	qsc_memutils_copy(cl.peerid, sid, sizeof(sid));
	qsc_memutils_copy(sl.peerid, cid, sizeof(cid));
	DKTP_TEST_CHECK(dktp_peer_keys_validate(&cl, &sr) == dktp_error_none && dktp_peer_keys_validate(&sl, &cr) == dktp_error_none, "NET-02 credentials");
	qsc_memutils_copy(cs->keyid, sid, sizeof(sid));
	qsc_memutils_copy(ss->keyid, sid, sizeof(sid));
	qsc_memutils_copy(cs->sigkey, cl.sigkey, sizeof(cl.sigkey));
	qsc_memutils_copy(cs->verkey, cl.verkey, sizeof(cl.verkey));
	qsc_memutils_copy(cs->rverkey, sr.verkey, sizeof(sr.verkey));
	qsc_memutils_copy(ss->sigkey, sl.sigkey, sizeof(sl.sigkey));
	qsc_memutils_copy(ss->verkey, sl.verkey, sizeof(sl.verkey));
	qsc_memutils_copy(ss->rverkey, cr.verkey, sizeof(cr.verkey));
	qsc_memutils_copy(cs->pssl, cl.pss, sizeof(cl.pss));
	qsc_memutils_copy(cs->pssr, sr.pss, sizeof(sr.pss));
	qsc_memutils_copy(ss->pssl, sl.pss, sizeof(sl.pss));
	qsc_memutils_copy(ss->pssr, cr.pss, sizeof(cr.pss));
	cs->expiration = (cl.expiration < sr.expiration) ? cl.expiration : sr.expiration;
	ss->expiration = cs->expiration;
	server->receiver = true;
	started = qsc_socket_start_sockets();
	DKTP_TEST_CHECK(started, "NET-03 socket subsystem");
	DKTP_TEST_CHECK(dktptest_listen(&listener, family, address, &port), "NET-04 ephemeral loopback listener");
	DKTP_TEST_CHECK(qsc_socket_create(&client->target, family, qsc_socket_transport_stream, qsc_socket_protocol_tcp) == qsc_socket_exception_success, "NET-05 client socket");
	DKTP_TEST_CHECK(qsc_socket_connect(&client->target, address, port) == qsc_socket_exception_success, "NET-06 connect");
	DKTP_TEST_CHECK(qsc_socket_accept(&listener, &server->target) == qsc_socket_exception_success, "NET-07 accept");
	(void)qsc_socket_close_socket(&listener);
	job.connection = server;
	job.state = ss;
	job.result = dktp_error_general_failure;
	worker = qsc_async_thread_create(dktptest_server_exchange, &job);
	DKTP_TEST_CHECK(worker != (qsc_thread)0, "NET-08 server worker");
	err = dktp_kex_client_key_exchange(cs, client);
	if (err != dktp_error_none)
	{
		dktp_connection_shutdown(client, err, false);
	}
	qsc_async_thread_wait(worker);
	worker = (qsc_thread)0;
	if (err != dktp_error_none || job.result != dktp_error_none)
	{
		fprintf(stderr, "    NET-09 KEX status client=%d server=%d\n", (int)err, (int)job.result);
		goto cleanup;
	}
	DKTP_TEST_CHECK(client->exflag == dktp_flag_session_established && server->exflag == dktp_flag_session_established, "NET-10 established states");
	DKTP_TEST_CHECK(qsc_intutils_verify(cs->pssl, ss->pssr, DKTP_SECRET_SIZE) == 0 && qsc_intutils_verify(cs->pssr, ss->pssl, DKTP_SECRET_SIZE) == 0, "NET-11 evolved secret agreement");
	DKTP_TEST_CHECK(dktptest_timeouts_match(client, 0) && dktptest_timeouts_match(server, 0), "NET-18 KEX restores blocking session I/O");
	client->txlock = qsc_async_mutex_create();
	server->txlock = qsc_async_mutex_create();
	DKTP_TEST_CHECK(client->txlock != NULL && server->txlock != NULL && dktptest_timeouts(client, 30000) && dktptest_timeouts(server, 30000), "NET-12 locks and timeouts");
	DKTP_TEST_CHECK(dktptest_message(client, server, 1U), "NET-13 client minimum");
	DKTP_TEST_CHECK(dktptest_message(server, client, 1U), "NET-14 server minimum");
	DKTP_TEST_CHECK(dktptest_message(client, server, DKTP_APPLICATION_PLAINTEXT_MAX), "NET-15 client maximum");
	DKTP_TEST_CHECK(dktptest_message(server, client, DKTP_APPLICATION_PLAINTEXT_MAX), "NET-16 server maximum");
	qsc_memutils_copy(client->sigkey, cl.sigkey, sizeof(client->sigkey));
	qsc_memutils_copy(client->verkey, sr.verkey, sizeof(client->verkey));
	qsc_memutils_copy(server->sigkey, sl.sigkey, sizeof(server->sigkey));
	qsc_memutils_copy(server->verkey, cr.verkey, sizeof(server->verkey));
	qsc_memutils_copy(client->pssl, cs->pssl, sizeof(client->pssl));
	qsc_memutils_copy(client->pssr, cs->pssr, sizeof(client->pssr));
	qsc_memutils_copy(server->pssl, ss->pssl, sizeof(server->pssl));
	qsc_memutils_copy(server->pssr, ss->pssr, sizeof(server->pssr));
	/* Match the production established-session I/O contract before starting workers. */
	DKTP_TEST_CHECK(dktptest_timeouts(client, 0) && dktptest_timeouts(server, 0), "NET-19 restore blocking worker I/O");
	DKTP_TEST_CHECK(dktptest_native_ratchets(client, server), "NET-17 native workers and sequential directional ratchets");
	res = true;
cleanup:
	if (worker != (qsc_thread)0)
	{
		dktp_connection_shutdown(client, dktp_error_none, false);
		qsc_async_thread_wait(worker);
	}
	if (listener.connection != QSC_UNINITIALIZED_SOCKET)
	{
		(void)qsc_socket_close_socket(&listener);
	}
	if (client != NULL)
	{
		dktp_connection_close(client, dktp_error_none, false);
		if (client->txlock != NULL)
		{
			(void)qsc_async_mutex_destroy(client->txlock);
			client->txlock = NULL;
		}
		dktp_connection_state_dispose(client);
		qsc_memutils_secure_erase(client, sizeof(*client));
		qsc_memutils_aligned_free(client);
	}
	if (server != NULL)
	{
		dktp_connection_close(server, dktp_error_none, false);
		if (server->txlock != NULL)
		{
			(void)qsc_async_mutex_destroy(server->txlock);
			server->txlock = NULL;
		}
		dktp_connection_state_dispose(server);
		qsc_memutils_secure_erase(server, sizeof(*server));
		qsc_memutils_aligned_free(server);
	}
	if (cs != NULL)
	{
		qsc_memutils_secure_erase(cs, sizeof(*cs));
		qsc_memutils_alloc_free(cs);
	}
	if (ss != NULL)
	{
		qsc_memutils_secure_erase(ss, sizeof(*ss));
		qsc_memutils_alloc_free(ss);
	}
	dktp_local_peer_key_erase(&cl);
	dktp_local_peer_key_erase(&sl);
	dktp_remote_peer_key_erase(&cr);
	dktp_remote_peer_key_erase(&sr);
	if (started == true)
	{
		(void)qsc_socket_shut_down_sockets();
	}
	return res;
}

/*! \brief Execute the native IPv4 loopback test. \return True on success. */
static bool dktptest_ipv4(void)
{
	return dktptest_loopback(qsc_socket_address_family_ipv4, "127.0.0.1");
}

/*! \brief Execute the native IPv6 loopback test. \return True on success. */
static bool dktptest_ipv6(void)
{
	return dktptest_loopback(qsc_socket_address_family_ipv6, "::1");
}

/*! \brief Run the independently reported native test groups, without an interactive pause.
 * \return Zero when every test passes; nonzero otherwise.
 */
int main(void)
{
	unsigned int passed;
	unsigned int failed;

	passed = 0U;
	failed = 0U;
	puts("DKTP Native Qualification Suite 1.0");
	printf("Profile: %s\n", DKTP_CONFIG_STRING);
	puts("Disposable test credentials; loopback only; no interactive pause.");
	if (dktptest_header() == true)
	{
		puts("[PASS] Canonical 21-byte header serialization.");
		++passed;
	}
	else
	{
		puts("[FAIL] Canonical header serialization.");
		++failed;
	}
	if (dktptest_control_capacity() == true)
	{
		puts("[PASS] Eight profile-specific control packet capacities.");
		++passed;
	}
	else
	{
		puts("[FAIL] Profile-specific control packet capacities.");
		++failed;
	}
	if (dktptest_application_capacity() == true)
	{
		puts("[PASS] Minimum and maximum application packet boundaries.");
		++passed;
	}
	else
	{
		puts("[FAIL] Application packet boundaries.");
		++failed;
	}
	if (dktptest_credentials() == true)
	{
		puts("[PASS] Randomized disposable credential round trip, metadata and erasure.");
		++passed;
	}
	else
	{
		puts("[FAIL] Credential round trip, metadata or erasure.");
		++failed;
	}
	if (dktptest_profile_isolation() == true)
	{
		puts("[PASS] All six other profile identifiers rejected by both import APIs.");
		++passed;
	}
	else
	{
		puts("[FAIL] Credential profile isolation.");
		++failed;
	}
	if (dktptest_logger() == true)
	{
		puts("[PASS] Logger lifecycle, ownership and bounded writes.");
		++passed;
	}
	else
	{
		puts("[FAIL] Logger lifecycle, ownership or bounded writes.");
		++failed;
	}
	if (dktptest_logger_concurrency() == true)
	{
		puts("[PASS] Concurrent logger writers and all 64 complete messages.");
		++passed;
	}
	else
	{
		puts("[FAIL] Concurrent logger writers or incomplete messages.");
		++failed;
	}
	if (dktptest_ipv4() == true)
	{
		puts("[PASS] IPv4 randomized KEX, bidirectional binary transfer and ratchets.");
		++passed;
	}
	else
	{
		puts("[FAIL] IPv4 KEX, bidirectional binary transfer or ratchets.");
		++failed;
	}
	if (dktptest_ipv6() == true)
	{
		puts("[PASS] IPv6 randomized KEX, bidirectional binary transfer and ratchets.");
		++passed;
	}
	else
	{
		puts("[FAIL] IPv6 KEX, bidirectional binary transfer or ratchets.");
		++failed;
	}
	printf("Summary: %u passed, %u failed.\n", passed, failed);
	return (failed == 0U) ? EXIT_SUCCESS : EXIT_FAILURE;
}
