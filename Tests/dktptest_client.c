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

/*! \file dktptest_client.c
 * \brief Test-only bridge to the existing native receive workers.
 * \details Compiles client.c exactly once in the test target, in this translation unit.
 * No test hooks or new symbols are added to the production library. All sockets are
 * established by the loopback test; only one test session may use this bridge at once.
 */
#include "dktptest_client.h"
#include "../DKTP/client.c"
#include "intutils.h"
#include "timerex.h"
#include <stdio.h>

/*! \brief Client callback receipt flag; accessed atomically by the test and native worker. */
static volatile bool m_client_seen = false;
/*! \brief Listener callback receipt flag; accessed atomically by the test and native worker. */
static volatile bool m_listener_seen = false;

/*! \brief Record a known one-byte test message at the client.
 * \param cns: Borrowed connection during callback.
 * \param message: Borrowed message for length bytes.
 * \param length: Received plaintext byte count.
 */
static void dktptest_client_callback(dktp_connection_state* cns, const uint8_t* message, size_t length)
{
	(void)cns;
	if (length == 1U && message[0U] == 0x35U)
	{
		qsc_async_atomic_bool_store(&m_client_seen, true);
	}
}

/*! \brief Record a known one-byte test message at the listener.
 * \param cns: Borrowed connection during callback.
 * \param message: Borrowed message for length bytes.
 * \param length: Received plaintext byte count.
 */
static void dktptest_listener_callback(dktp_connection_state* cns, const uint8_t* message, size_t length)
{
	(void)cns;
	if (length == 1U && message[0U] == 0x35U)
	{
		qsc_async_atomic_bool_store(&m_listener_seen, true);
	}
}

/*! \brief Wait for an atomic callback receipt flag with a bounded polling interval.
 * \param flag: Borrowed atomic flag set by the native receive callback.
 * \return True if callback receipt is observed within 30 seconds.
 */
static bool dktptest_wait_callback(volatile bool* flag)
{
	for (size_t i = 0U; i < 3000U; ++i)
	{
		if (qsc_async_atomic_bool_load(flag) == true)
		{
			return true;
		}
		qsc_async_thread_sleep(10U);
	}
	return false;
}

/*! \brief Send a known message through the established application interface.
 * \param cns: Borrowed connection with exclusive transmit ownership through the native lock.
 * \param seen: Borrowed atomic receipt flag belonging to the opposite worker.
 * \param phase: Borrowed descriptive diagnostic label, never secret data.
 * \return True if the complete message is sent and delivered through the actual callback.
 */
static bool dktptest_callback_message(dktp_connection_state* cns, volatile bool* seen, const char* phase)
{
	const uint8_t message = 0x35U;
	uint8_t frame[DKTP_HEADER_SIZE + DKTP_MACTAG_SIZE + 1U] = { 0U };
	dktp_errors err;
	bool res;

	qsc_async_atomic_bool_store(seen, false);
	err = dktp_send_message(cns, frame, sizeof(frame), &message, 1U);
	res = false;

	if (err != dktp_error_none)
	{
		fprintf(stderr, "    %s send status=%d\n", phase, (int)err);
	}
	else if (dktptest_wait_callback(seen) == false)
	{
		fprintf(stderr, "    %s callback not observed\n", phase);
	}
	else
	{
		res = true;
	}

	return res;
}

/*! \brief Initiate one native ratchet and verify actual secret evolution and ephemeral-key consumption.
 * \param cns: Borrowed established connection with running receive worker.
 * \param phase: Borrowed descriptive diagnostic label, never secret data.
 * \return True on completed key transition and cleared ephemeral keys, false otherwise.
 * \note The original post-send polling budget is retained. The external process timeout bounds blocking calls.
 */
static bool dktptest_ratchet_wait(dktp_connection_state* cns, const char* phase)
{
	uint8_t previous[DKTP_SECRET_SIZE] = { 0U };
	uint64_t start;
	uint64_t elapsed;
	bool complete;
	bool res;
	bool sent;

	res = false;
	qsc_async_mutex_lock(cns->txlock);
	qsc_memutils_copy(previous, cns->pssl, sizeof(previous));
	qsc_async_mutex_unlock(cns->txlock);
	start = qsc_timerex_stopwatch_start();
	sent = dktp_send_asymmetric_ratchet_request(cns);
	elapsed = qsc_timerex_stopwatch_elapsed(start);

	if (sent == false)
	{
		fprintf(stderr, "    %s request failed (elapsed=%llu ms)\n", phase, (unsigned long long)elapsed);
	}
	else
	{
		printf("    %s request sent (elapsed=%llu ms)\n", phase, (unsigned long long)elapsed);

		for (size_t i = 0U; i < 3000U; ++i)
		{
			qsc_async_mutex_lock(cns->txlock);
			complete = qsc_memutils_zeroed(cns->enckey, sizeof(cns->enckey)) && qsc_memutils_zeroed(cns->deckey, sizeof(cns->deckey));

			if (complete == true)
			{
				res = (qsc_intutils_verify(previous, cns->pssl, sizeof(previous)) != 0);
			}

			qsc_async_mutex_unlock(cns->txlock);

			if (complete == true)
			{
				if (res == false)
				{
					fprintf(stderr, "    %s ephemeral keys cleared without secret evolution\n", phase);
				}

				break;
			}

			qsc_async_thread_sleep(10U);
		}

		if (complete == false)
		{
			fprintf(stderr, "    %s completion not observed\n", phase);
		}
	}

	qsc_memutils_secure_erase(previous, sizeof(previous));

	return res;
}

/*! \brief Run both native receive workers, two sequential directional ratchets, callbacks and shutdown.
 * \param client: Borrowed established client with ratchet keys and mutex initialized.
 * \param server: Borrowed established listener with ratchet keys and mutex initialized.
 * \return True if both directions evolve correctly and both workers exit before returning.
 * \warning Always shuts down both connections. The caller retains final socket and state ownership.
 */
bool dktptest_native_ratchets(dktp_connection_state* client, dktp_connection_state* server)
{
	client_receiver_state cr = { 0 };
	listener_receiver_state sr = { 0 };
	listener_receive_loop_args args = { 0 };
	uint8_t cprev[DKTP_SECRET_SIZE];
	uint8_t sprev[DKTP_SECRET_SIZE];
	qsc_thread ct;
	qsc_thread st;
	bool res;

	res = false;
	qsc_memutils_copy(cprev, client->pssl, sizeof(cprev));
	qsc_memutils_copy(sprev, server->pssl, sizeof(sprev));
	cr.pcns = client;
	cr.callback = dktptest_client_callback;
	sr.pcns = server;
	sr.callback = dktptest_listener_callback;
	args.prcv = &sr;
	ct = qsc_async_thread_create(client_receive_loop, &cr);
	st = qsc_async_thread_create(listener_receive_loop_wrapper, &args);
	if (ct == (qsc_thread)0 || st == (qsc_thread)0)
	{
		puts("    RAT-01 native worker creation");
	}
	else if (!dktptest_ratchet_wait(client, "RAT-02A client ratchet") ||
		!dktptest_callback_message(client, &m_listener_seen, "RAT-02B client to listener") ||
		!dktptest_callback_message(server, &m_client_seen, "RAT-02C listener to client"))
	{
		puts("    RAT-02 client-initiated ratchet and callbacks");
	}
	else if (!dktptest_ratchet_wait(server, "RAT-03A listener ratchet") ||
		!dktptest_callback_message(server, &m_client_seen, "RAT-03B listener to client") ||
		!dktptest_callback_message(client, &m_listener_seen, "RAT-03C client to listener"))
	{
		puts("    RAT-03 listener-initiated ratchet and callbacks");
	}
	else
	{
		res = true;
	}
	dktp_connection_shutdown(client, dktp_error_none, false);
	dktp_connection_shutdown(server, dktp_error_none, false);
	if (ct != (qsc_thread)0)
	{
		qsc_async_thread_wait(ct);
	}
	if (st != (qsc_thread)0)
	{
		qsc_async_thread_wait(st);
	}
	if (res == true && (qsc_intutils_verify(cprev, client->pssl, DKTP_SECRET_SIZE) == 0 ||
		qsc_intutils_verify(sprev, server->pssl, DKTP_SECRET_SIZE) == 0 ||
		qsc_intutils_verify(client->pssl, server->pssr, DKTP_SECRET_SIZE) != 0 ||
		qsc_intutils_verify(server->pssl, client->pssr, DKTP_SECRET_SIZE) != 0))
	{
		puts("    RAT-04 evolved directional secret agreement");
		res = false;
	}
	if (client->target.connection == QSC_UNINITIALIZED_SOCKET || server->target.connection == QSC_UNINITIALIZED_SOCKET)
	{
		puts("    RAT-05 socket ownership after workers return");
		res = false;
	}
	qsc_memutils_secure_erase(cprev, sizeof(cprev));
	qsc_memutils_secure_erase(sprev, sizeof(sprev));
	return res;
}
