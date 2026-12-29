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

/*! \file endpoint.c
 * \brief AT-15 native process compatibility on an isolated Linux loopback network.
 * \details Each process owns its native records. Only the initial remote records travel over
 * a private socket pair. The reconnect uses the records committed by the first session.
 */
#include "client.h"
#include "async.h"
#include "intutils.h"
#include "memutils.h"

#if !defined(QSC_SYSTEM_OS_LINUX) || !defined(DKTP_CONFIG_DILITHIUM_KYBER)
#	error This fixture requires the recorded Linux default profile.
#endif

#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

/*! \brief Process-local readiness channel borrowed from the peer driver until both calls return. */
static int m_channel = -1;

/*! \brief Linker reference to the actual Linux listen interface.
 * \param fd: Borrowed native listening descriptor.
 * \param backlog: Requested queue length.
 * \return Native listen status with errno on failure.
 */
extern int __real_listen(int fd, int backlog);

/*! \brief Notify the other test process only after the native listener is ready.
 * \param fd: Borrowed native socket owned by the listener.
 * \param backlog: Queue length passed through unchanged.
 * \return Unmodified system result. The driver exclusively owns the side channel.
 * \details This test-only synchronization point eliminates connection retries and startup sleeps.
 */
int __wrap_listen(int fd, int backlog)
{
	int result;

	result = __real_listen(fd, backlog);

	if (result == 0 && m_channel >= 0)
	{
		const uint8_t ready = 1U;
		const int saved = errno;

		if (send(m_channel, &ready, sizeof(ready), MSG_NOSIGNAL) != (ssize_t)sizeof(ready))
		{
			perror("AT-15 listener readiness");
			(void)shutdown(m_channel, SHUT_RDWR);
		}

		errno = saved;
	}

	return result;
}

/*! \brief Role in this process, immutable throughout both callbacks. */
static bool m_listener;

/*! \brief Session number set before the native workers start and reused only after join. */
static uint8_t m_session;

/*! \brief Receive status shared with the sender. Zero means waiting, one valid and negative invalid. */
static atomic_int m_received;

/*! \brief Sender result read by its owning thread after the native call returns. */
static bool m_sent;

/*! \brief Validate one binary application message on the receiver thread.
 * \param cns: Borrowed native connection, owned by the synchronous API.
 * \param message: Borrowed data valid only for the duration of this call.
 * \param length: Readable bytes in message. A wrong length, payload or duplicate fails the session.
 */
static void endpoint_receive(dktp_connection_state* cns, const uint8_t* message, size_t length)
{
	const uint8_t expected[] = { 0x00U, 0xA5U, m_session, m_listener ? 0x43U : 0x53U, 0xFFU };
	int prior;

	(void)cns;
	prior = 0;

	if (message == NULL || length != sizeof(expected) ||
		qsc_intutils_verify(message, expected, sizeof(expected)) != 0 ||
		!atomic_compare_exchange_strong(&m_received, &prior, 1))
	{
		atomic_store(&m_received, -1);
	}
}

/*! \brief Wait at most 30 seconds of requested sleeps for the receiving thread.
 * \return True only after the complete expected message arrived once.
 */
static bool endpoint_received(void)
{
	for (size_t i = 0U; i < 3000U && atomic_load(&m_received) == 0; ++i)
	{
		qsc_async_thread_sleep(10U);
	}

	return atomic_load(&m_received) == 1;
}

/*! \brief Send one binary record from the owning thread, after a directional update in session one.
 * \param cns: Borrowed, established native connection. Only the owning callback calls this helper.
 * \return True on one complete transmission. A pending update has sent no application data.
 */
static bool endpoint_transmit(dktp_connection_state* cns)
{
	const uint8_t payload[] = { 0x00U, 0xA5U, m_session, m_listener ? 0x53U : 0x43U, 0xFFU };
	uint8_t frame[DKTP_HEADER_SIZE + sizeof(payload) + DKTP_MACTAG_SIZE] = { 0U };
	dktp_errors err;

	if (m_session == 1U && !dktp_send_asymmetric_ratchet_request(cns))
	{
		return false;
	}

	for (size_t i = 0U; i < 3000U; ++i)
	{
		err = dktp_send_message(cns, frame, sizeof(frame), payload, sizeof(payload));

		if (err != dktp_error_keychain_fail || m_session != 1U)
		{
			return err == dktp_error_none;
		}

		qsc_async_thread_sleep(10U);
	}

	return false;
}

/*! \brief Coordinate directional updates and a single orderly closer from the synchronous send callback.
 * \param cns: Borrowed state valid for this invocation. The native owner joins and closes the connection.
 * \details The listener replies after receiving the client record. It waits for the native receiver to
 * finish shutdown without consuming its input. The enclosing API must also report orderly completion.
 */
static void endpoint_send(dktp_connection_state* cns)
{
	if (m_listener)
	{
		struct pollfd waitfd = { 0 };

		waitfd.fd = cns->target.connection;
		m_sent = endpoint_received() && endpoint_transmit(cns);

		if (m_sent)
		{
			m_sent = poll(&waitfd, 1U, 30000) == 1 && (waitfd.revents & POLLHUP) != 0 &&
				(waitfd.revents & (POLLERR | POLLNVAL)) == 0;
		}
	}
	else
	{
		m_sent = endpoint_transmit(cns) && endpoint_received();

		if (m_sent)
		{
			dktp_connection_shutdown(cns, dktp_error_none, true);
		}
	}

	if (!m_sent)
	{
		dktp_connection_shutdown(cns, dktp_error_invalid_input, false);
	}
}

/*! \brief Provision disposable independent peers before starting any native worker.
 * \param fd: Borrowed connected local sequenced-packet descriptor, exclusive to this process.
 * \param local: Caller-owned writable credential for this endpoint.
 * \param remote: Caller-owned writable peer credential. Both records must be erased on return to the driver.
 * \return True only for an exact record transfer and successful native validation.
 */
static bool endpoint_pair(int fd, dktp_local_peer_key* local, dktp_remote_peer_key* remote)
{
	dktp_remote_peer_key outbound = { 0 };
	uint8_t encoded[DKTP_REMOTE_PEER_KEY_ENCODED_SIZE] = { 0U };
	uint8_t id[DKTP_KEYID_SIZE] = { 0U };
	bool accepted;

	id[0U] = m_listener ? 0x53U : 0x43U;
	dktp_generate_keypair(&outbound, local, id);
	accepted = local->expiration != 0U && outbound.expiration != 0U;

	if (accepted)
	{
		dktp_remote_peer_key_serialize(encoded, &outbound);
		accepted = send(fd, encoded, sizeof(encoded), MSG_NOSIGNAL) == (ssize_t)sizeof(encoded) &&
			recv(fd, encoded, sizeof(encoded), MSG_TRUNC) == (ssize_t)sizeof(encoded) &&
			dktp_remote_peer_key_deserialize_checked(remote, encoded, sizeof(encoded)) == dktp_error_none;
	}

	if (accepted)
	{
		qsc_memutils_copy(local->peerid, remote->keyid, sizeof(local->peerid));
		accepted = dktp_peer_keys_validate(local, remote) == dktp_error_none;
	}

	qsc_memutils_secure_erase(encoded, sizeof(encoded));
	dktp_remote_peer_key_erase(&outbound);

	return accepted;
}

/*! \brief Invoke one public listen or connect operation using the selected address family.
 * \param ipv6: Select IPv6 when true and IPv4 otherwise.
 * \param local: Exclusive writable endpoint record.
 * \param remote: Exclusive writable peer record. No worker survives return.
 * \return The native status or a connection failure when readiness is unconfirmed.
 */
static dktp_errors endpoint_open(bool ipv6, dktp_local_peer_key* local, dktp_remote_peer_key* remote)
{
	uint8_t ready = 0U;
	struct pollfd waitfd = { 0 };

	if (m_listener)
	{
		if (ipv6)
		{
			return dktp_client_listen_ipv6(local, remote, endpoint_send, endpoint_receive);
		}

		return dktp_client_listen_ipv4(local, remote, endpoint_send, endpoint_receive);
	}

	waitfd.fd = m_channel;
	waitfd.events = POLLIN;

	if (poll(&waitfd, 1U, 10000) != 1 || (waitfd.revents & POLLIN) == 0 ||
		recv(m_channel, &ready, sizeof(ready), MSG_TRUNC) != (ssize_t)sizeof(ready) || ready != 1U)
	{
		fputs("[FAIL] AT-15 listener readiness\n", stderr);
		return dktp_error_connection_failure;
	}

	if (ipv6)
	{
		const qsc_ipinfo_ipv6_address address = qsc_ipinfo_ipv6_address_loopback();

		return dktp_client_connect_ipv6(local, remote, &address, DKTP_CLIENT_PORT, endpoint_send, endpoint_receive);
	}
	else
	{
		const qsc_ipinfo_ipv4_address address = qsc_ipinfo_ipv4_address_loopback();

		return dktp_client_connect_ipv4(local, remote, &address, DKTP_CLIENT_PORT, endpoint_send, endpoint_receive);
	}
}

/*! \brief Verify one connection, both callback results and committed changes in both directions.
 * \param ipv6: True for IPv6, false for IPv4.
 * \param session: One for initial exchange and ratchets, two for reconnect.
 * \param local: Caller-owned local credential for exclusive use during this operation.
 * \param remote: Caller-owned peer credential for exclusive use during this operation.
 * \return True only after a successful exchange, delivery and record update.
 */
static bool endpoint_session(bool ipv6, uint8_t session, dktp_local_peer_key* local, dktp_remote_peer_key* remote)
{
	uint8_t before_local[DKTP_SECRET_SIZE] = { 0U };
	uint8_t before_remote[DKTP_SECRET_SIZE] = { 0U };
	dktp_errors err;
	bool accepted;

	m_session = session;
	m_sent = false;
	atomic_store(&m_received, 0);
	qsc_memutils_copy(before_local, local->pss, sizeof(before_local));
	qsc_memutils_copy(before_remote, remote->pss, sizeof(before_remote));
	err = endpoint_open(ipv6, local, remote);
	accepted = err == dktp_error_none && m_sent && atomic_load(&m_received) == 1 &&
		qsc_intutils_verify(before_local, local->pss, sizeof(before_local)) != 0 &&
		qsc_intutils_verify(before_remote, remote->pss, sizeof(before_remote)) != 0;
	qsc_memutils_secure_erase(before_local, sizeof(before_local));
	qsc_memutils_secure_erase(before_remote, sizeof(before_remote));

	if (!accepted)
	{
		fprintf(stderr, "[FAIL] AT-15 IPv%d %s session %u status %d sent %d received %d or record update failed\n",
			ipv6 ? 6 : 4, m_listener ? "listener" : "client", (unsigned int)session, (int)err, (int)m_sent, atomic_load(&m_received));
	}

	return accepted;
}

/*! \brief Run one process with a private provisioning channel and fresh paired records.
 * \param fd: Owned descriptor for provisioning and readiness, closed before return. No credential is saved to disk.
 * \param ipv6: Address family selector, shared by the two processes.
 * \return True on a first exchange followed by a successful reconnect with the updated records.
 */
static bool endpoint_peer(int fd, bool ipv6)
{
	dktp_local_peer_key local = { 0 };
	dktp_remote_peer_key remote = { 0 };
	bool accepted;

	m_channel = fd;
	accepted = endpoint_pair(fd, &local, &remote);

	if (!accepted)
	{
		fputs("[FAIL] AT-15 disposable pairing or transfer failed\n", stderr);
	}
	else
	{
		accepted = endpoint_session(ipv6, 1U, &local, &remote);

		if (accepted)
		{
			accepted = endpoint_session(ipv6, 2U, &local, &remote);
		}
	}

	m_channel = -1;
	(void)close(fd);
	dktp_local_peer_key_erase(&local);
	dktp_remote_peer_key_erase(&remote);

	return accepted;
}

/*! \brief Start the listener in a distinct process before any worker or credential exists.
 * \param ipv6: True for IPv6 loopback, false for IPv4 loopback.
 * \return True only when the client and listener both succeed. The outer runner bounds process lifetime.
 */
static bool endpoint_processes(bool ipv6)
{
	int channel[2U];
	int status;
	pid_t child;
	bool client;

	if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, channel) != 0)
	{
		perror("AT-15 provisioning channel");
		return false;
	}

	(void)fflush(NULL);
	child = fork();

	if (child == 0)
	{
		(void)close(channel[0U]);
		m_listener = true;
		exit(endpoint_peer(channel[1U], ipv6) ? EXIT_SUCCESS : EXIT_FAILURE);
	}

	(void)close(channel[1U]);

	if (child < 0)
	{
		perror("AT-15 listener process");
		(void)close(channel[0U]);
		return false;
	}

	m_listener = false;
	client = endpoint_peer(channel[0U], ipv6);

	if (!client)
	{
		(void)kill(child, SIGTERM);
	}

	return waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS && client;
}

/*! \brief Check the IPv4 fixed-port public listener and native reconnect.
 * \return True when both processes complete both IPv4 sessions.
 */
static bool endpoint_ipv4_test(void)
{
	return endpoint_processes(false);
}

/*! \brief Check the IPv6 fixed-port public listener and native reconnect.
 * \return True when both processes complete both IPv6 sessions.
 */
static bool endpoint_ipv6_test(void)
{
	return endpoint_processes(true);
}

/*! \brief Run the selected native compatibility checks once in an isolated network namespace.
 * \param argc: Two arguments including the program name.
 * \param argv: Process-owned arguments. Select 4, 6 or b for both families.
 * \return EXIT_SUCCESS if every selected family passed, EXIT_FAILURE otherwise.
 */
int main(int argc, char** argv)
{
	unsigned int passed;
	unsigned int failed;
	char family;

	if (argc != 2 || argv[1U][0U] == '\0' || argv[1U][1U] != '\0')
	{
		return EXIT_FAILURE;
	}

	family = argv[1U][0U];

	if (family != '4' && family != '6' && family != 'b')
	{
		return EXIT_FAILURE;
	}

	puts("DKTP AT-15 | native independent processes | Linux x64 | ML-DSA-87 / ML-KEM-1024");
	passed = 0U;
	failed = 0U;

	if (family == '4' || family == 'b')
	{
		if (endpoint_ipv4_test())
		{
			puts("[PASS] AT-15 IPv4 listener, directional updates, binary exchange and reconnect");
			++passed;
		}
		else
		{
			puts("[FAIL] AT-15 IPv4 endpoint exchange or reconnect");
			++failed;
		}
	}

	if (family == '6' || family == 'b')
	{
		if (endpoint_ipv6_test())
		{
			puts("[PASS] AT-15 IPv6 listener, directional updates, binary exchange and reconnect");
			++passed;
		}
		else
		{
			puts("[FAIL] AT-15 IPv6 endpoint exchange or reconnect");
			++failed;
		}
	}

	printf("Summary: %u passed, %u failed.\n", passed, failed);

	return (failed == 0U) ? EXIT_SUCCESS : EXIT_FAILURE;
}
