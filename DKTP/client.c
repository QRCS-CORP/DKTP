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

#include "client.h"
#if defined(DKTP_SDK_ENABLED)
#	include "dktpsdk_internal.h"
#endif
#include "kex.h"
#include "logger.h"
#include "acp.h"
#include "async.h"
#include "intutils.h"
#include "memutils.h"
#include "sha3.h"
#include "socketserver.h"
#include "timestamp.h"

/** \cond */
/*! \brief Invoke a legacy callback, recording shutdown on this thread only.
 * \param cns: Borrowed connection, retained by the owner.
 * \param send_func: Send callback, or NULL for a receive invocation.
 * \param receive_func: Receive callback, or NULL for a send invocation.
 * \param message: Borrowed authenticated plaintext or NULL for a send invocation.
 * \param length: Plaintext byte count or zero for a send invocation.
 * \param status: Writable shutdown result, valid only on a true return.
 * \return True if the callback requested shutdown of this connection.
 */
extern bool dktp_callback_invoke(dktp_connection_state* cns, void (*send_func)(dktp_connection_state*),
	void (*receive_func)(dktp_connection_state*, const uint8_t*, size_t), const uint8_t* message, size_t length, dktp_errors* status);

/*! \struct client_receiver_state
 * \brief Receive context for either legacy role. The owner reads results only after joining.
 */
typedef struct client_receiver_state
{
	dktp_connection_state* pcns;	/*!< Borrowed connection state owned by the enclosing connection routine. */
	void (*callback)(dktp_connection_state*, const uint8_t*, size_t);	/*!< Receive callback; connection and message are borrowed for the invocation only; length is in bytes. */
	dktp_errors result;	/*!< Terminal worker status. */
	bool interrupted;	/*!< True for a shutdown or EOF before the first byte of a new record. */
	bool peer_pending;	/*!< A new receive generation awaits authenticated peer traffic. */
#if !defined(DKTP_ASYMMETRIC_RATCHET)
	uint8_t pssl[DKTP_SECRET_SIZE];	/*!< Local post-exchange secret staged until orderly shutdown. */
	uint8_t pssr[DKTP_SECRET_SIZE];	/*!< Remote post-exchange secret staged until orderly shutdown. */
#endif
} client_receiver_state;

/*! \brief The listener uses the same authenticated receive policy as the connecting peer. */
typedef client_receiver_state listener_receiver_state;

/*! \struct listener_receive_loop_args
 * \brief Borrowed listener receiver argument retained through thread join.
 */
typedef struct listener_receive_loop_args
{
	listener_receiver_state* prcv;	/*!< Borrowed receiver state. */
} listener_receive_loop_args;
/** \endcond */

#if defined(DKTP_ASYMMETRIC_RATCHET)
/** \cond */
/*! \brief ratchet request packet size in bytes. */
#define DKTP_ASYMMETRIC_RATCHET_REQUEST_PACKET_SIZE (DKTP_HEADER_SIZE + DKTP_ASYMMETRIC_RATCHET_REQUEST_MESSAGE_SIZE)
/*! \brief ratchet response packet size in bytes. */
#define DKTP_ASYMMETRIC_RATCHET_RESPONSE_PACKET_SIZE (DKTP_HEADER_SIZE + DKTP_ASYMMETRIC_RATCHET_RESPONSE_MESSAGE_SIZE)

//static dktp_asymmetric_cipher_keypair* m_ckeyset;
//static dktp_asymmetric_signature_keypair* m_skeyset;
/** \endcond */
#endif

/* Private Functions */

/** \cond */
/*! \brief Check the platform socket failure value as well as the QSC initialization marker.
 * \param sock: Borrowed socket immediately after creation or acceptance.
 * \return True if neither sentinel is present. This does not test peer connectivity.
 */
static bool client_socket_valid(const qsc_socket* sock)
{
#if defined(QSC_SYSTEM_OS_WINDOWS)
	/* Some QSC builds widen a 32-bit marker, whereas INVALID_SOCKET has SOCKET width. */
	if (sock->connection == (socket_t)INVALID_SOCKET)
	{
		return false;
	}
#endif

	return sock->connection != QSC_UNINITIALIZED_SOCKET;
}

/*! \brief Create a TCP socket after successful socket subsystem startup.
 * \param sock: Exclusively owned output without a live descriptor.
 * \param family: IPv4 or IPv6 address family.
 * \return True on success, with socket ownership transferred to the caller.
 * Failure leaves a cleared socket and does not release the caller's startup reference.
 */
#if !defined(DKTP_SDK_ENABLED)
static
#endif
bool dktp_socket_create(qsc_socket* sock, qsc_socket_address_families family)
{
	qsc_socket_clear_socket(sock);

	if (qsc_socket_create(sock, family, qsc_socket_transport_stream, qsc_socket_protocol_tcp) != qsc_socket_exception_success ||
		!client_socket_valid(sock))
	{
		qsc_socket_clear_socket(sock);
		return false;
	}

	return true;
}

/*! \brief Accept a single TCP socket and normalize an invalid descriptor on failure.
 * \param source: Borrowed listening socket, with one accept operation at a time.
 * \param target: Exclusive output without a live descriptor. The caller owns a successful result.
 * \return The QSC accept result, or a socket error if a reported success has no valid handle.
 */
#if !defined(DKTP_SDK_ENABLED)
static
#endif
qsc_socket_exceptions dktp_socket_accept(const qsc_socket* source, qsc_socket* target)
{
	qsc_socket_exceptions err;

	err = qsc_socket_accept(source, target);

	if (err == qsc_socket_exception_success && !client_socket_valid(target))
	{
		err = qsc_socket_exception_error;
	}

	if (err != qsc_socket_exception_success)
	{
		qsc_socket_clear_socket(target);
	}

	return err;
}

/*! \brief Accept one connection using the QSC server options and a checked TCP handle.
 * \param source: Caller-owned listening socket, closed by the caller whenever creation succeeds.
 * \param target: Caller-owned accepted socket, cleared on failure.
 * \param family: IPv4 or IPv6 address family on the default DKTP port.
 * \return True on acceptance. Both sockets share the caller's socket subsystem reference.
 */
static bool listener_accept(qsc_socket* source, qsc_socket* target, qsc_socket_address_families family)
{
	qsc_socket_exceptions serr;

	qsc_socket_clear_socket(target);

	if (!dktp_socket_create(source, family))
	{
		return false;
	}

#if defined(QSC_SOCKET_DUAL_IPV6_STACK)
	if (family == qsc_socket_address_family_ipv6)
	{
		(void)qsc_socket_set_option(source, qsc_socket_protocol_ipv6, qsc_socket_option_ipv6_only, 0);
	}
#endif
	(void)qsc_socket_set_option(source, qsc_socket_protocol_socket, qsc_socket_option_reuse_address, 1);

	if (family == qsc_socket_address_family_ipv4)
	{
		qsc_ipinfo_ipv4_address address = qsc_ipinfo_ipv4_address_any();

		serr = qsc_socket_bind_ipv4(source, &address, DKTP_CLIENT_PORT);
	}
	else
	{
		qsc_ipinfo_ipv6_address address = qsc_ipinfo_ipv6_address_any();

		serr = qsc_socket_bind_ipv6(source, &address, DKTP_CLIENT_PORT);
	}

	return serr == qsc_socket_exception_success &&
		qsc_socket_listen(source, (int32_t)QSC_SOCKET_SERVER_LISTEN_BACKLOG) == qsc_socket_exception_success &&
		dktp_socket_accept(source, target) == qsc_socket_exception_success;
}

/*! \brief Initialize client exchange and connection state.
 * \param kcs: Writable caller-owned exchange state.
 * \param cns: Writable caller-owned connection state.
 * \param lpk: Borrowed local credential.
 * \param rpk: Borrowed remote credential.
 */
static void client_state_initialize(dktp_kex_client_state* kcs, dktp_connection_state* cns, const dktp_local_peer_key* lpk, const dktp_remote_peer_key* rpk)
{
	qsc_memutils_copy(kcs->verkey, lpk->verkey, DKTP_ASYMMETRIC_VERIFY_KEY_SIZE);
	qsc_memutils_copy(kcs->sigkey, lpk->sigkey, DKTP_ASYMMETRIC_SIGNING_KEY_SIZE);
	qsc_memutils_copy(kcs->keyid, rpk->keyid, DKTP_KEYID_SIZE);
	qsc_memutils_copy(kcs->rverkey, rpk->verkey, DKTP_ASYMMETRIC_VERIFY_KEY_SIZE);
	qsc_memutils_copy(kcs->pssl, lpk->pss, DKTP_SECRET_SIZE);
	qsc_memutils_copy(kcs->pssr, rpk->pss, DKTP_SECRET_SIZE);
	kcs->expiration = (lpk->expiration < rpk->expiration) ? lpk->expiration : rpk->expiration;
	cns->target.instance = qsc_acp_uint32();
	qsc_rcs_dispose(&cns->rxcpr);
	qsc_rcs_dispose(&cns->txcpr);
	cns->exflag = dktp_flag_none;
	cns->cid = 0U;
	cns->rxseq = 0U;
	cns->txseq = 0U;
	cns->receiver = false;
}

/*! \brief Initialize listener exchange and connection state.
 * \param kss: Writable caller-owned exchange state.
 * \param rcv: Writable listener receiver state.
 * \param lpk: Borrowed local credential.
 * \param rpk: Borrowed remote credential.
 */
static void listener_state_initialize(dktp_kex_server_state* kss, listener_receiver_state* rcv, const dktp_local_peer_key* lpk, const dktp_remote_peer_key* rpk)
{
	qsc_memutils_copy(kss->keyid, lpk->keyid, DKTP_KEYID_SIZE);
	qsc_memutils_copy(kss->sigkey, lpk->sigkey, DKTP_ASYMMETRIC_SIGNING_KEY_SIZE);
	qsc_memutils_copy(kss->verkey, lpk->verkey, DKTP_ASYMMETRIC_VERIFY_KEY_SIZE);
	qsc_memutils_copy(kss->rverkey, rpk->verkey, DKTP_ASYMMETRIC_VERIFY_KEY_SIZE);
	kss->expiration = (lpk->expiration < rpk->expiration) ? lpk->expiration : rpk->expiration;
	qsc_memutils_secure_erase((uint8_t*)&rcv->pcns->rxcpr, sizeof(qsc_rcs_state));
	qsc_memutils_secure_erase((uint8_t*)&rcv->pcns->txcpr, sizeof(qsc_rcs_state));
	qsc_memutils_copy(kss->pssl, lpk->pss, DKTP_SECRET_SIZE);
	qsc_memutils_copy(kss->pssr, rpk->pss, DKTP_SECRET_SIZE);
	rcv->pcns->exflag = dktp_flag_none;
	rcv->pcns->cid = 0U;
	rcv->pcns->rxseq = 0U;
	rcv->pcns->txseq = 0U;
	rcv->pcns->receiver = true;
}

#if defined(DKTP_ASYMMETRIC_RATCHET)
/*! \brief Derive and install the next directional cipher state.
 * \param cpr: Writable caller-owned cipher state.
 * \param pss: Writable DKTP_SECRET_SIZE-byte secret.
 * \param ssec: Readable DKTP_SECRET_SIZE-byte shared secret.
 * \param encrypt: True for the transmit direction.
 */
static void asymmetric_ratchet_update(qsc_rcs_state* cpr, uint8_t* pss, const uint8_t* ssec, bool encrypt)
{
	uint8_t prnd[DKTP_SYMMETRIC_KEY_SIZE + DKTP_SYMMETRIC_NONCE_SIZE] = { 0U };

	/* compute the new cipher key and nonce */
	qsc_cshake512_compute(prnd, sizeof(prnd), ssec, DKTP_SECRET_SIZE, (uint8_t*)DKTP_DOMAIN_IDENTITY_STRING, DKTP_DOMAIN_IDENTITY_SIZE, pss, DKTP_SECRET_SIZE);

	/* initialize and raise host channel */
	qsc_rcs_keyparams kp;
	kp.key = prnd;
	kp.keylen = DKTP_SYMMETRIC_KEY_SIZE;
	kp.nonce = ((uint8_t*)prnd + DKTP_SYMMETRIC_KEY_SIZE);
	kp.info = NULL;
	kp.infolen = 0U;
	qsc_rcs_dispose(cpr);
	qsc_rcs_initialize(cpr, &kp, encrypt);
	qsc_memutils_secure_erase((uint8_t*)&kp, sizeof(qsc_rcs_keyparams));

	/* update the pre-shared secret */
	qsc_cshake512_compute(pss, DKTP_SECRET_SIZE, prnd, DKTP_SECRET_SIZE, NULL, 0, pss, DKTP_SECRET_SIZE);
	qsc_memutils_secure_erase(prnd, sizeof(prnd));
}

/*! \brief Process a ratchet request and send the response with the transmit mutex held.
 * \param cns: Borrowed connection state.
 * \param packetin: Borrowed validated input packet.
 * \return True on success; terminate the session on failure.
 */
static bool asymmetric_ratchet_response_locked(dktp_connection_state* cns, const dktp_network_packet* packetin)
{
	size_t mlen;
	bool res;

	res = false;

	if (packetin->sequence == cns->rxseq + 1U && packetin->msglen == DKTP_ASYMMETRIC_RATCHET_REQUEST_MESSAGE_SIZE)
	{
		if (dktp_packet_time_valid(packetin) == true)
		{
			uint8_t imsg[DKTP_ASYMMETRIC_ENCAPSULATION_KEY_SIZE + DKTP_ASYMMETRIC_SIGNATURE_SIZE + DKTP_HASH_SIZE] = { 0U };
			uint8_t hdr[DKTP_HEADER_SIZE] = { 0U };

			/* serialize the header and add it to the ciphers associated data */
			dktp_packet_header_serialize(packetin, hdr);
			qsc_rcs_set_associated(&cns->rxcpr, hdr, DKTP_HEADER_SIZE);
			mlen = packetin->msglen - (size_t)DKTP_MACTAG_SIZE;

			/* authenticate then decrypt the data */
			if (qsc_rcs_transform(&cns->rxcpr, imsg, packetin->pmessage, mlen) == true)
			{
				uint8_t rhash[DKTP_HASH_SIZE] = { 0U };
				const uint8_t* rpub = imsg + DKTP_ASYMMETRIC_SIGNATURE_SIZE + DKTP_HASH_SIZE;

				/* verify the signature */
				if (dktp_signature_verify(rhash, &mlen, imsg, DKTP_ASYMMETRIC_SIGNATURE_SIZE + DKTP_HASH_SIZE, cns->verkey) == true && mlen == DKTP_HASH_SIZE)
				{
					uint8_t lhash[DKTP_HASH_SIZE] = { 0U };

					/* hash the public key */
					qsc_sha3_compute512(lhash, rpub, DKTP_ASYMMETRIC_ENCAPSULATION_KEY_SIZE);

					/* compare the signed hash with the local hash */
					if (qsc_intutils_verify(rhash, lhash, DKTP_HASH_SIZE) == 0)
					{
						dktp_network_packet pkt = { 0 };
						uint8_t omsg[DKTP_ASYMMETRIC_RATCHET_RESPONSE_PACKET_SIZE] = { 0U };
						uint8_t mtmp[DKTP_ASYMMETRIC_SIGNATURE_SIZE + DKTP_HASH_SIZE + DKTP_ASYMMETRIC_CIPHER_TEXT_SIZE] = { 0 };
						uint8_t khash[DKTP_HASH_SIZE] = { 0U };
						uint8_t ssec[DKTP_SECRET_SIZE] = { 0U };
						size_t slen;

						cns->rxseq += 1U;

						mlen = DKTP_ASYMMETRIC_SIGNATURE_SIZE + DKTP_HASH_SIZE;

						/* encapsulate a secret with the public key */
						if (dktp_cipher_encapsulate(ssec, mtmp + mlen, rpub, qsc_acp_generate) == false)
						{
							qsc_memutils_secure_erase(ssec, sizeof(ssec));
							return false;
						}

						/* compute a hash of the cipher-text */
						qsc_sha3_compute512(khash, mtmp + mlen, DKTP_ASYMMETRIC_CIPHER_TEXT_SIZE);

						/* sign the hash */
						mlen = 0U;
						if (dktp_signature_sign(mtmp, &mlen, khash, sizeof(khash), cns->sigkey, qsc_acp_generate) == false || mlen != DKTP_ASYMMETRIC_SIGNATURE_SIZE + DKTP_HASH_SIZE)
						{
							qsc_memutils_secure_erase(ssec, sizeof(ssec));
							return false;
						}

						/* create the outbound packet */
						cns->txseq += 1U;
						pkt.flag = dktp_flag_asymmetric_ratchet_response;
						pkt.msglen = DKTP_ASYMMETRIC_RATCHET_RESPONSE_MESSAGE_SIZE;
						pkt.sequence = cns->txseq;
						dktp_packet_set_utc_time(&pkt);
						mlen += DKTP_HEADER_SIZE + DKTP_ASYMMETRIC_CIPHER_TEXT_SIZE;

						/* serialize the header */
						dktp_packet_header_serialize(&pkt, omsg);
						/* add the header to the ciphers associated data */
						qsc_rcs_set_associated(&cns->txcpr, omsg, DKTP_HEADER_SIZE);
						/* encrypt the message */
						if (qsc_rcs_transform(&cns->txcpr, omsg + DKTP_HEADER_SIZE, mtmp, sizeof(mtmp)) == true)
						{
							mlen += DKTP_MACTAG_SIZE;
							/* send the encrypted message */
							slen = qsc_socket_send_all(&cns->target, omsg, mlen, qsc_socket_send_flag_none);

							if (slen == mlen)
							{
								/* pass the secret to the symmetric ratchet */
								asymmetric_ratchet_update(&cns->rxcpr, cns->pssr, ssec, false);
								res = true;
							}
						}

						qsc_memutils_secure_erase(ssec, sizeof(ssec));
					}
				}
			}
		}
	}

	return res;
}

/*! \brief Process the ratchet response and update the transmit state with the transmit mutex held.
 * \param cns: Borrowed connection state.
 * \param packetin: Borrowed validated input packet.
 * \return True on success; terminate the session on failure.
 */
static bool asymmetric_ratchet_finalize_locked(dktp_connection_state* cns, const dktp_network_packet* packetin)
{
	uint8_t hdr[DKTP_HEADER_SIZE] = { 0 };
	uint8_t imsg[DKTP_ASYMMETRIC_CIPHER_TEXT_SIZE + DKTP_ASYMMETRIC_SIGNATURE_SIZE + DKTP_HASH_SIZE] = { 0 };
	uint8_t rhash[DKTP_HASH_SIZE] = { 0 };
	uint8_t ssec[DKTP_SECRET_SIZE] = { 0 };
	size_t mlen;
	size_t mpos;
	bool res;

	res = false;
	mlen = 0U;
	mpos = DKTP_ASYMMETRIC_SIGNATURE_SIZE + DKTP_HASH_SIZE;

	if (packetin->sequence == cns->rxseq + 1U && packetin->msglen == DKTP_ASYMMETRIC_RATCHET_RESPONSE_MESSAGE_SIZE)
	{
		if (dktp_packet_time_valid(packetin) == true)
		{
			/* serialize the header and add it to the ciphers associated data */
			dktp_packet_header_serialize(packetin, hdr);
			qsc_rcs_set_associated(&cns->rxcpr, hdr, DKTP_HEADER_SIZE);
			mlen = packetin->msglen - (size_t)DKTP_MACTAG_SIZE;

			/* authenticate then decrypt the data */
			if (qsc_rcs_transform(&cns->rxcpr, imsg, packetin->pmessage, mlen) == true)
			{
				/* verify the signature using the senders public key */
				if (dktp_signature_verify(rhash, &mlen, imsg, mpos, cns->verkey) == true && mlen == DKTP_HASH_SIZE)
				{
					uint8_t lhash[DKTP_HASH_SIZE] = { 0U };

					/* compute a hash of cipher-text */
					qsc_sha3_compute512(lhash, imsg + mpos, DKTP_ASYMMETRIC_CIPHER_TEXT_SIZE);

					/* verify the embedded hash against a hash of the cipher-text */
					if (qsc_intutils_verify(rhash, lhash, DKTP_HASH_SIZE) == 0)
					{
						cns->rxseq += 1U;

						/* decapsulate the secret */
						res = dktp_cipher_decapsulate(ssec, imsg + mpos, cns->deckey);

						if (res == true)
						{
							/* pass the secret to the symmetric ratchet */
							asymmetric_ratchet_update(&cns->txcpr, cns->pssl, ssec, true);
						}
					}
				}
			}
		}
	}

	qsc_memutils_secure_erase(ssec, sizeof(ssec));

	return res;
}

/*! \brief Process an incoming ratchet request under exclusive transmit ownership.
 * \param cns: Borrowed established connection; its owner retains the lock and socket.
 * \param packetin: Borrowed validated packet; receive state belongs to the receiver.
 * \return True on success; false requires session termination.
 */
static bool asymmetric_ratchet_response(dktp_connection_state* cns, const dktp_network_packet* packetin)
{
	bool res;

	res = false;

	if (cns->txlock != NULL)
	{
		qsc_async_mutex_lock(cns->txlock);

		/* DKTP ratchets are sequential. A retained public key identifies a pending local request. */
		if (qsc_memutils_zeroed(cns->enckey, sizeof(cns->enckey)) == true)
		{
			res = asymmetric_ratchet_response_locked(cns, packetin);
		}

		if (res == false)
		{
			(void)qsc_socket_shut_down(&cns->target, qsc_socket_shut_down_flag_both);
		}

		qsc_async_mutex_unlock(cns->txlock);
	}

	return res;
}

/*! \brief Consume the outstanding local ratchet once, under exclusive transmit ownership.
 * \param cns: Borrowed established connection; its owner retains the lock and socket.
 * \param packetin: Borrowed validated packet; receive state belongs to the receiver.
 * \return True on success; false requires session termination. Pending keys are erased on completion or failure.
 */
static bool asymmetric_ratchet_finalize(dktp_connection_state* cns, const dktp_network_packet* packetin)
{
	bool res;

	res = false;

	if (cns->txlock != NULL)
	{
		qsc_async_mutex_lock(cns->txlock);

		if (qsc_memutils_zeroed(cns->enckey, sizeof(cns->enckey)) == false)
		{
			res = asymmetric_ratchet_finalize_locked(cns, packetin);
		}

		qsc_memutils_secure_erase(cns->deckey, sizeof(cns->deckey));
		qsc_memutils_secure_erase(cns->enckey, sizeof(cns->enckey));

		if (res == false)
		{
			(void)qsc_socket_shut_down(&cns->target, qsc_socket_shut_down_flag_both);
		}

		qsc_async_mutex_unlock(cns->txlock);
	}

	return res;
}
#endif

#if defined(DKTP_SDK_ENABLED)
/*! \brief Read one bounded established record and delegate to existing native operations.
 * \param cns: Borrowed established connection; sole receive owner.
 * \param frame: Reusable QSC-owned scratch pointer, retained by caller.
 * \param framecap: Scratch allocation capacity in bytes.
 * \param message: Writable application message buffer of capacity bytes.
 * \param capacity: At least DKTP_APPLICATION_PLAINTEXT_MAX.
 * \param length: Writable message length, zero except on application success.
 * \param event: Writable event distinguishing a record, a boundary EOF, socket shutdown or a fault.
 * \param remote: Writable authenticated peer status, valid only on a successful disconnect event.
 * \return Native status; failure requires owner shutdown and join.
 */
dktp_errors dktp_sdk_native_receive(dktp_connection_state* cns, uint8_t** frame, size_t* framecap, uint8_t* message, size_t capacity, size_t* length, dktp_sdk_native_event* event, dktp_errors* remote)
{
	dktp_network_packet pkt = { 0 };
	uint8_t header[DKTP_HEADER_SIZE] = { 0U };
	uint8_t* resized;
	size_t received;
	size_t total;
	qsc_socket_exceptions status;
	dktp_errors err;

	*length = 0U;
	*event = dktp_sdk_native_fault;
	*remote = dktp_error_none;
	/* QSC maps both EOF and an explicit not-connected error to the same result. */
	qsc_socket_set_last_error(qsc_socket_exception_success);
	status = qsc_socket_receive_progress(&cns->target, header, sizeof(header), qsc_socket_receive_flag_none, &received);

	if (status != qsc_socket_exception_success || received != sizeof(header))
	{
		/* Only an empty read between records can indicate an orderly end of input. */
		if (received == 0U && status == qsc_socket_exception_not_connected &&
			qsc_socket_get_last_error() != qsc_socket_exception_not_connected)
		{
			*event = dktp_sdk_native_eof;
		}
		else if (received == 0U && status == qsc_socket_exception_shut_down)
		{
			*event = dktp_sdk_native_shutdown;
		}

		return dktp_error_receive_failure;
	}

	dktp_packet_header_deserialize(header, &pkt);
	if (!dktp_packet_payload_valid(pkt.flag, pkt.msglen) ||
		(pkt.flag != dktp_flag_encrypted_message && pkt.flag != dktp_flag_error_condition &&
		pkt.flag != dktp_flag_asymmetric_ratchet_request && pkt.flag != dktp_flag_asymmetric_ratchet_response) ||
		(pkt.flag == dktp_flag_error_condition && pkt.msglen != DKTP_MACTAG_SIZE + DKTP_ERROR_MESSAGE_SIZE))
	{
		return dktp_error_invalid_request;
	}
	total = DKTP_HEADER_SIZE + (size_t)pkt.msglen;
	if (*framecap < total)
	{
		resized = (*frame == NULL) ? qsc_memutils_malloc(total) : qsc_memutils_realloc(*frame, total);
		if (resized == NULL)
		{
			return dktp_error_memory_allocation;
		}
		*frame = resized;
		*framecap = total;
	}
	qsc_memutils_copy(*frame, header, sizeof(header));
	pkt.pmessage = *frame + DKTP_HEADER_SIZE;
	status = qsc_socket_receive_progress(&cns->target, pkt.pmessage, pkt.msglen, qsc_socket_receive_flag_none, &received);

	if (status != qsc_socket_exception_success || received != pkt.msglen)
	{
		return dktp_error_receive_failure;
	}

	err = dktp_error_invalid_request;
	if (pkt.flag == dktp_flag_encrypted_message)
	{
		err = dktp_packet_decrypt_checked(cns, message, capacity, length, &pkt, pkt.msglen);
		*event = dktp_sdk_native_message;
	}
	else if (pkt.flag == dktp_flag_error_condition)
	{
		err = dktp_decrypt_error_message(remote, cns, *frame) ? dktp_error_none : dktp_error_authentication_failure;
		*event = dktp_sdk_native_disconnect;
	}
#if defined(DKTP_ASYMMETRIC_RATCHET)
	else if (pkt.flag == dktp_flag_asymmetric_ratchet_request)
	{
		err = asymmetric_ratchet_response(cns, &pkt) ? dktp_error_none : dktp_error_keychain_fail;
		*event = dktp_sdk_native_ratchet_peer;
	}
	else if (pkt.flag == dktp_flag_asymmetric_ratchet_response)
	{
		err = asymmetric_ratchet_finalize(cns, &pkt) ? dktp_error_none : dktp_error_keychain_fail;
		*event = dktp_sdk_native_ratchet_local;
	}
#endif
	if (err != dktp_error_none)
	{
		*event = dktp_sdk_native_fault;
	}

	return err;
}
#endif

/*! \brief Erase client exchange state.
 * \param kcs: Writable caller-owned client exchange state.
 */
static void client_kex_reset(dktp_kex_client_state* kcs)
{
	DKTP_ASSERT(kcs != NULL);

	if (kcs != NULL)
	{
		qsc_memutils_secure_erase(kcs->deckey, DKTP_ASYMMETRIC_DECAPSULATION_KEY_SIZE);
		qsc_memutils_secure_erase(kcs->enckey, DKTP_ASYMMETRIC_ENCAPSULATION_KEY_SIZE);
		qsc_memutils_clear(kcs->keyid, DKTP_KEYID_SIZE);
		qsc_memutils_secure_erase(kcs->pssl, DKTP_SECRET_SIZE);
		qsc_memutils_secure_erase(kcs->pssr, DKTP_SECRET_SIZE);
		qsc_memutils_secure_erase(kcs->rverkey, DKTP_ASYMMETRIC_VERIFY_KEY_SIZE);
		qsc_memutils_clear(kcs->schash, DKTP_HASH_SIZE);
		qsc_memutils_secure_erase(kcs->secl, DKTP_SECRET_SIZE);
		qsc_memutils_secure_erase(kcs->sigkey, DKTP_ASYMMETRIC_SIGNING_KEY_SIZE);
		qsc_memutils_secure_erase(kcs->verkey, DKTP_ASYMMETRIC_VERIFY_KEY_SIZE);
		kcs->expiration = 0U;
	}
}

/*! \brief Erase server exchange state.
 * \param kss: Writable caller-owned server exchange state.
 */
static void server_kex_reset(dktp_kex_server_state* kss)
{
	DKTP_ASSERT(kss != NULL);

	if (kss != NULL)
	{
		qsc_memutils_secure_erase(kss->deckey, DKTP_ASYMMETRIC_DECAPSULATION_KEY_SIZE);
		qsc_memutils_secure_erase(kss->enckey, DKTP_ASYMMETRIC_ENCAPSULATION_KEY_SIZE);
		qsc_memutils_clear(kss->keyid, DKTP_KEYID_SIZE);
		qsc_memutils_secure_erase(kss->pssl, DKTP_SECRET_SIZE);
		qsc_memutils_secure_erase(kss->pssr, DKTP_SECRET_SIZE);
		qsc_memutils_secure_erase(kss->rverkey, DKTP_ASYMMETRIC_VERIFY_KEY_SIZE);
		qsc_memutils_clear(kss->schash, DKTP_HASH_SIZE);
		qsc_memutils_secure_erase(kss->sigkey, DKTP_ASYMMETRIC_SIGNING_KEY_SIZE);
		qsc_memutils_secure_erase(kss->verkey, DKTP_ASYMMETRIC_VERIFY_KEY_SIZE);
		kss->expiration = 0U;
	}
}

/*! \brief Dispose the connection resources held by the receiver context.
 * \param prcv: Caller-owned receiver context.
 */
static void client_connection_dispose(client_receiver_state* prcv)
{
	/* send a close notification to the server */
	dktp_connection_close(prcv->pcns, dktp_error_none, false);

	/* dispose of resources */
	dktp_connection_state_dispose(prcv->pcns);
}

/*! \brief Receive established records for either legacy role and publish a terminal result.
 * \param prcv: Borrowed client_receiver_state, retained until the owner joins this worker.
 */
static void client_receive_loop(void* prcv)
{
	DKTP_ASSERT(prcv != NULL);

	dktp_network_packet pkt = { 0 };
	uint8_t header[DKTP_HEADER_SIZE] = { 0U };
	client_receiver_state* rcv;
	dktp_connection_state* cns;
	const char* cadd;
	uint8_t* frame;
	size_t capacity;
	size_t received;
	size_t total;
	qsc_socket_exceptions serr;
	dktp_errors err;

	rcv = (client_receiver_state*)prcv;
	cns = rcv->pcns;
	cadd = (const char*)cns->target.address;
	rcv->interrupted = false;
	rcv->peer_pending = false;
	frame = NULL;
	capacity = 0U;
	err = dktp_error_receive_failure;

	while (cns->target.connection_status == qsc_socket_state_connected)
	{
		qsc_socket_set_last_error(qsc_socket_exception_success);
		serr = qsc_socket_receive_progress(&cns->target, header, sizeof(header), qsc_socket_receive_flag_none, &received);

		if (serr != qsc_socket_exception_success || received != sizeof(header))
		{
			rcv->interrupted = (received == 0U && (serr == qsc_socket_exception_shut_down ||
				(serr == qsc_socket_exception_not_connected && qsc_socket_get_last_error() != qsc_socket_exception_not_connected)));
			err = dktp_error_receive_failure;
			break;
		}

		dktp_packet_header_deserialize(header, &pkt);

		if (!dktp_packet_payload_valid(pkt.flag, pkt.msglen) ||
			(pkt.flag != dktp_flag_encrypted_message && pkt.flag != dktp_flag_error_condition &&
			pkt.flag != dktp_flag_asymmetric_ratchet_request && pkt.flag != dktp_flag_asymmetric_ratchet_response) ||
			(pkt.flag == dktp_flag_error_condition && pkt.msglen != DKTP_MACTAG_SIZE + DKTP_ERROR_MESSAGE_SIZE))
		{
			err = dktp_error_invalid_request;
			dktp_log_write(dktp_messages_receive_fail, cadd);
			break;
		}

		total = DKTP_HEADER_SIZE + (size_t)pkt.msglen;

		if (capacity < total)
		{
			uint8_t* resized;

			resized = (frame == NULL) ? qsc_memutils_malloc(total) : qsc_memutils_realloc(frame, total);

			if (resized == NULL)
			{
				err = dktp_error_memory_allocation;
				dktp_log_write(dktp_messages_allocate_fail, cadd);
				break;
			}

			frame = resized;
			capacity = total;
		}

		qsc_memutils_copy(frame, header, sizeof(header));
		pkt.pmessage = frame + DKTP_HEADER_SIZE;

		if (qsc_socket_receive_all(&cns->target, pkt.pmessage, pkt.msglen, qsc_socket_receive_flag_none) != pkt.msglen)
		{
			err = dktp_error_receive_failure;
			dktp_log_write(dktp_messages_receive_fail, cadd);
			break;
		}

		if (pkt.flag == dktp_flag_encrypted_message)
		{
			uint8_t* message;
			size_t capacity_message;
			size_t length;
			bool requested;

			capacity_message = (size_t)pkt.msglen - DKTP_MACTAG_SIZE;
			message = (uint8_t*)qsc_memutils_malloc(capacity_message);

			if (message == NULL)
			{
				err = dktp_error_memory_allocation;
				dktp_log_write(dktp_messages_allocate_fail, cadd);
				break;
			}

			requested = false;
			err = dktp_packet_decrypt_checked(cns, message, capacity_message, &length, &pkt, pkt.msglen);

			if (err == dktp_error_none)
			{
				rcv->peer_pending = false;
				requested = dktp_callback_invoke(cns, NULL, rcv->callback, message, length, &err);
			}
			else
			{
				dktp_log_write(dktp_messages_decryption_fail, cadd);
			}

			qsc_memutils_secure_erase(message, capacity_message);
			qsc_memutils_alloc_free(message);

			if (requested || err != dktp_error_none)
			{
				break;
			}
		}
		else if (pkt.flag == dktp_flag_error_condition)
		{
			if (!dktp_decrypt_error_message(&err, cns, frame))
			{
				err = dktp_error_authentication_failure;
				dktp_log_write(dktp_messages_decryption_fail, cadd);
			}
			else if (err == dktp_error_none)
			{
				rcv->peer_pending = false;
				dktp_log_write(dktp_messages_disconnect, cadd);
			}
			else
			{
				dktp_log_system_error(err);
			}

			break;
		}
#if defined(DKTP_ASYMMETRIC_RATCHET)
		else if (pkt.flag == dktp_flag_asymmetric_ratchet_request)
		{
			if (!asymmetric_ratchet_response(cns, &pkt))
			{
				err = dktp_error_keychain_fail;
				dktp_log_write(dktp_messages_asymmetric_ratchet, cadd);
				break;
			}

			rcv->peer_pending = true;
		}
		else if (pkt.flag == dktp_flag_asymmetric_ratchet_response)
		{
			if (!asymmetric_ratchet_finalize(cns, &pkt))
			{
				err = dktp_error_keychain_fail;
				dktp_log_write(dktp_messages_asymmetric_ratchet, cadd);
				break;
			}

			rcv->peer_pending = false;
		}
#endif

		/* Falling out of the loop without a protected close is a transport failure. */
		err = dktp_error_receive_failure;
	}

	if (frame != NULL)
	{
		qsc_memutils_alloc_free(frame);
	}

	rcv->result = err;
	(void)qsc_socket_shut_down(&cns->target, qsc_socket_shut_down_flag_both);
}

/*! \brief Adapt the listener receive worker to the thread callback.
 * \param state: Borrowed listener_receive_loop_args retained through thread join.
 */
static void listener_receive_loop_wrapper(void* state)
{
	listener_receive_loop_args* args = (listener_receive_loop_args*)state;

	if (args != NULL)
	{
		client_receive_loop(args->prcv);
	}
}

/*! \brief Stage post-exchange secrets privately until both callbacks have returned.
 * \param rcv: Exclusively owned receiver state.
 * \param pssl: Borrowed local secret of DKTP_SECRET_SIZE bytes.
 * \param pssr: Borrowed remote secret of DKTP_SECRET_SIZE bytes.
 */
static void client_stage_secrets(client_receiver_state* rcv, const uint8_t* pssl, const uint8_t* pssr)
{
#if defined(DKTP_ASYMMETRIC_RATCHET)
	qsc_memutils_copy(rcv->pcns->pssl, pssl, DKTP_SECRET_SIZE);
	qsc_memutils_copy(rcv->pcns->pssr, pssr, DKTP_SECRET_SIZE);
#else
	qsc_memutils_copy(rcv->pssl, pssl, DKTP_SECRET_SIZE);
	qsc_memutils_copy(rcv->pssr, pssr, DKTP_SECRET_SIZE);
#endif
}

/*! \brief Run either callback role, join the receiver and commit only a completed session.
 * \param rcv: Borrowed initialized receiver with staged post-exchange secrets.
 * \param lpk: Exclusive local record, unchanged on failure.
 * \param rpk: Exclusive remote record, unchanged on failure.
 * \param send_func: Synchronous send callback, borrowing the established connection.
 * \return Native worker or shutdown status, including an unfinished ratchet.
 */
static dktp_errors client_run_callbacks(client_receiver_state* rcv, dktp_local_peer_key* lpk, dktp_remote_peer_key* rpk,
	void (*send_func)(dktp_connection_state*))
{
	listener_receive_loop_args args = { 0 };
	dktp_connection_state* cns;
	qsc_thread trcv;
	dktp_errors err;
	dktp_errors local;
	bool requested;

	cns = rcv->pcns;
	args.prcv = rcv;
	trcv = (qsc_thread)0;
	err = dktp_error_memory_allocation;
#if defined(DKTP_ASYMMETRIC_RATCHET)
	qsc_memutils_copy(cns->sigkey, lpk->sigkey, DKTP_ASYMMETRIC_SIGNING_KEY_SIZE);
	qsc_memutils_copy(cns->verkey, rpk->verkey, DKTP_ASYMMETRIC_VERIFY_KEY_SIZE);
	cns->txlock = qsc_async_mutex_create();

	if (cns->txlock != NULL)
#endif
	{
		if (cns->receiver)
		{
			trcv = qsc_async_thread_create(&listener_receive_loop_wrapper, &args);
		}
		else
		{
			trcv = qsc_async_thread_create(&client_receive_loop, rcv);
		}
	}

	if (trcv != (qsc_thread)0)
	{
		requested = dktp_callback_invoke(cns, send_func, NULL, NULL, 0U, &local);
		(void)qsc_socket_shut_down(&cns->target, qsc_socket_shut_down_flag_both);
		qsc_async_thread_wait(trcv);
		err = rcv->result;

		/* Only a record-boundary wake can be explained by a local shutdown. */
		if (requested && (rcv->interrupted || err == dktp_error_none))
		{
			err = local;
		}

#if defined(DKTP_ASYMMETRIC_RATCHET)
		if (err == dktp_error_none && (rcv->peer_pending || !qsc_memutils_zeroed(cns->enckey, sizeof(cns->enckey))))
		{
			err = dktp_error_keychain_fail;
		}
#endif

		if (err == dktp_error_none)
		{
#if defined(DKTP_ASYMMETRIC_RATCHET)
			qsc_memutils_copy(lpk->pss, cns->pssl, DKTP_SECRET_SIZE);
			qsc_memutils_copy(rpk->pss, cns->pssr, DKTP_SECRET_SIZE);
#else
			qsc_memutils_copy(lpk->pss, rcv->pssl, DKTP_SECRET_SIZE);
			qsc_memutils_copy(rpk->pss, rcv->pssr, DKTP_SECRET_SIZE);
#endif
		}
	}
	else
	{
		dktp_log_message(dktp_messages_allocate_fail);
	}

#if defined(DKTP_ASYMMETRIC_RATCHET)
	qsc_memutils_secure_erase(cns->sigkey, DKTP_ASYMMETRIC_SIGNING_KEY_SIZE);
	qsc_memutils_secure_erase(cns->verkey, DKTP_ASYMMETRIC_VERIFY_KEY_SIZE);
	(void)qsc_async_mutex_destroy(cns->txlock);
	cns->txlock = NULL;
#endif

	return err;
}

/*! \brief Perform the listener exchange and run the connection callbacks.
 * \param lpk: Writable local credential.
 * \param rpk: Writable remote credential.
 * \param prcv: Borrowed listener context.
 * \param send_func: Send callback; the connection is borrowed for the invocation.
 * \return Existing DKTP operation status.
 */
static dktp_errors listener_start(dktp_local_peer_key* lpk, 
	dktp_remote_peer_key* rpk, 
	listener_receiver_state* prcv, 
	void (*send_func)(dktp_connection_state*))
{
	DKTP_ASSERT(lpk != NULL);
	DKTP_ASSERT(prcv != NULL);
	DKTP_ASSERT(send_func != NULL);

	dktp_kex_server_state* pkss;
	dktp_errors err;

	err = dktp_error_invalid_input;
	pkss = (dktp_kex_server_state*)qsc_memutils_malloc(sizeof(dktp_kex_server_state));

	if (pkss != NULL)
	{
		qsc_memutils_clear((uint8_t*)pkss, sizeof(dktp_kex_server_state));

		/* initialize the kex */
		listener_state_initialize(pkss, prcv, lpk, rpk);
		err = dktp_kex_server_key_exchange(pkss, prcv->pcns);

		if (err == dktp_error_none)
		{
			client_stage_secrets(prcv, pkss->pssl, pkss->pssr);
		}

		server_kex_reset(pkss);
		qsc_memutils_alloc_free(pkss);
		pkss = NULL;

		if (err == dktp_error_none)
		{
			err = client_run_callbacks(prcv, lpk, rpk, send_func);
		}
	}
	else
	{
		err = dktp_error_memory_allocation;
		dktp_log_message(dktp_messages_allocate_fail);
	}

	return err;
}

/** \endcond */

/* Public Functions */

/* The Signal ratchet system:
* Signal forwards a set of public cipher keys from the server to client.
* The client uses a public key to encrypt a shared secret and forward the cipher-text to the server.
* The server decrypts the cipher-text, and both client and server use the secret to re-key a symmetric cipher,
* used to encrypt/decrypt text and files.
* This system is very 'top heavy'. 
* It requires the client and server to cache large asymmetric public/private keys,
* changes the key frequently (per message), and large transfers of asymmetric key chains.
* When a server connects to multiple clients, it must track which key-set belongs to which client,
* cache multiple keys while waiting for cipher-text response, scan cached keys for time-outs,
* and generate and send large sets of keys to clients.
* 
* To make this a more efficient model, asymmetric keys should only be cached for as long as they are needed;
* they are created, transmitted, deployed, and the memory released. 
* The symmetric cipher keys can still be replaced, either periodically or with every message, 
* and a periodic injection of entropy with an asymmetric exchange, that can be triggered by the application,
* ex. exceeding a bandwidth count, or per session or even per message, triggers exchange and injection.
* Previous keys can still be protected by running keccak permute on a persistant key state, and using that to
* re-key the symmetric ciphers (possibly with a salt sent over the encrypted channel).
* This will still require key tracking when dealing with server/client, but keys are removed as soon as they are used,
* in a variable collection (item|tag: find/add/remove).
* In a p2p configuration, clients can each sign their piece of the exchange, public key and cipher-text, 
* and no need to track keys as calls are receive-waiting and can be executed in one function.
*/

#if defined(DKTP_ASYMMETRIC_RATCHET)
/*! \brief Send an asymmetric ratchet request using the established connection.
 * \param cns: Borrowed established connection; caller retains the socket and mutex through completion.
 * \return True on successful send, false on failure. A false result requires session termination.
 * \warning Both peers must coordinate ratchets; an overlapping request is not supported.
 */
bool dktp_send_asymmetric_ratchet_request(dktp_connection_state* cns)
{
	bool res;

	DKTP_ASSERT(cns != NULL);

	res = false;

	if (cns != NULL && cns->exflag == dktp_flag_session_established && cns->txlock != NULL)
	{
		dktp_network_packet pkt = { 0 };
		uint8_t khash[DKTP_HASH_SIZE] = { 0U };
		uint8_t pmsg[DKTP_ASYMMETRIC_SIGNATURE_SIZE + DKTP_HASH_SIZE + DKTP_ASYMMETRIC_ENCAPSULATION_KEY_SIZE] = { 0U };
		uint8_t spct[DKTP_ASYMMETRIC_RATCHET_REQUEST_PACKET_SIZE] = { 0U };
		size_t smlen;

		qsc_async_mutex_lock(cns->txlock);

		/* The all-zero public-key storage represents no outstanding request. */
		if (qsc_memutils_zeroed(cns->enckey, sizeof(cns->enckey)) == true)
		{
			if (dktp_cipher_generate_keypair(cns->enckey, cns->deckey, qsc_acp_generate) == true &&
				qsc_memutils_zeroed(cns->enckey, sizeof(cns->enckey)) == false)
			{
				qsc_sha3_compute512(khash, cns->enckey, DKTP_ASYMMETRIC_ENCAPSULATION_KEY_SIZE);
				smlen = 0U;

				if (dktp_signature_sign(pmsg, &smlen, khash, sizeof(khash), cns->sigkey, qsc_acp_generate) == true &&
					smlen == DKTP_ASYMMETRIC_SIGNATURE_SIZE + DKTP_HASH_SIZE)
				{
					qsc_memutils_copy(pmsg + smlen, cns->enckey, DKTP_ASYMMETRIC_ENCAPSULATION_KEY_SIZE);
					pkt.pmessage = spct + DKTP_HEADER_SIZE;
					pkt.flag = dktp_flag_asymmetric_ratchet_request;
					pkt.msglen = DKTP_ASYMMETRIC_RATCHET_REQUEST_MESSAGE_SIZE;
					pkt.sequence = cns->txseq + 1U;
					dktp_packet_set_utc_time(&pkt);
					dktp_packet_header_serialize(&pkt, spct);
					qsc_rcs_set_associated(&cns->txcpr, spct, DKTP_HEADER_SIZE);

					if (qsc_rcs_transform(&cns->txcpr, pkt.pmessage, pmsg, sizeof(pmsg)) == true)
					{
						cns->txseq += 1U;
						res = (qsc_socket_send_all(&cns->target, spct, sizeof(spct), qsc_socket_send_flag_none) == sizeof(spct));
					}
				}
			}
		}

		if (res == false)
		{
			qsc_memutils_secure_erase(cns->deckey, sizeof(cns->deckey));
			qsc_memutils_secure_erase(cns->enckey, sizeof(cns->enckey));
			(void)qsc_socket_shut_down(&cns->target, qsc_socket_shut_down_flag_both);
		}

		qsc_async_mutex_unlock(cns->txlock);
	}

	return res;
}
#endif

/*! \brief Run a IPV4 connect session using the supplied credentials and callbacks.
 * \param lpk: Writable local credential.
 * \param rpk: Writable remote credential.
 * \param address: Borrowed target address.
 * \param port: Target TCP port.
 * \param send_func: Send callback; connection is borrowed for the invocation; request shutdown instead of closing the socket.
 * \param receive_callback: Receive callback; connection and message are borrowed for the invocation, length is in bytes; request shutdown instead of closing the socket.
 * \return Existing DKTP operation status.
 */
dktp_errors dktp_client_connect_ipv4(dktp_local_peer_key* lpk, 
	dktp_remote_peer_key* rpk, 
	const qsc_ipinfo_ipv4_address* address, uint16_t port,
	void (*send_func)(dktp_connection_state*), 
	void (*receive_callback)(dktp_connection_state*, const uint8_t*, size_t))
{
	DKTP_ASSERT(lpk != NULL);
	DKTP_ASSERT(rpk != NULL);
	DKTP_ASSERT(send_func != NULL);
	DKTP_ASSERT(send_func != NULL);
	DKTP_ASSERT(receive_callback != NULL);

	dktp_kex_client_state* kcs;
	client_receiver_state* prcv;
	dktp_errors err;
	bool logging;
	bool started;

	kcs = NULL;
	prcv = NULL;
	logging = dktp_logger_session_acquire();

	if (lpk != NULL && rpk != NULL && address != NULL && send_func != NULL && receive_callback != NULL)
	{
		/* validate existing credential metadata and peer identity before network I/O */
		err = dktp_peer_keys_validate(lpk, rpk);

		if (err == dktp_error_none)
		{
			kcs = (dktp_kex_client_state*)qsc_memutils_malloc(sizeof(dktp_kex_client_state));

			if (kcs != NULL)
			{
				prcv = (client_receiver_state*)qsc_memutils_malloc(sizeof(client_receiver_state));

				if (prcv != NULL)
				{
					qsc_memutils_clear(kcs, sizeof(dktp_kex_client_state));
					qsc_memutils_clear(prcv, sizeof(client_receiver_state));

					prcv->pcns = (dktp_connection_state*)qsc_memutils_aligned_alloc((int32_t)_Alignof(dktp_connection_state), sizeof(dktp_connection_state));

					if (prcv->pcns != NULL)
					{
						qsc_memutils_clear(prcv->pcns, sizeof(dktp_connection_state));
						prcv->callback = receive_callback;
						started = qsc_socket_start_sockets();

						if (started && dktp_socket_create(&prcv->pcns->target, qsc_socket_address_family_ipv4) &&
							qsc_socket_connect_ipv4(&prcv->pcns->target, address, port) == qsc_socket_exception_success)
						{
							/* initialize the client */
							client_state_initialize(kcs, prcv->pcns, lpk, rpk);
							/* perform the simplex key exchange */
							err = dktp_kex_client_key_exchange(kcs, prcv->pcns);

							if (err == dktp_error_none)
							{
								client_stage_secrets(prcv, kcs->pssl, kcs->pssr);
							}

							client_kex_reset(kcs);
							qsc_memutils_alloc_free(kcs);
							kcs = NULL;

							if (err == dktp_error_none)
							{
								err = client_run_callbacks(prcv, lpk, rpk, send_func);
							}
							else
							{
								dktp_log_write(dktp_messages_kex_fail, (const char*)prcv->pcns->target.address);
							}

							/* disconnect the socket */
							client_connection_dispose(prcv);
						}
						else
						{
							dktp_log_write(dktp_messages_connection_fail, (const char*)prcv->pcns->target.address);
							err = dktp_error_connection_failure;

							if (started && client_socket_valid(&prcv->pcns->target))
							{
								(void)qsc_socket_close_socket(&prcv->pcns->target);
							}
						}

						if (started)
						{
							(void)qsc_socket_shut_down_sockets();
						}

						qsc_memutils_secure_erase(prcv->pcns, sizeof(dktp_connection_state));
						qsc_memutils_aligned_free(prcv->pcns);
						prcv->pcns = NULL;
					}
					else
					{
						dktp_log_message(dktp_messages_allocate_fail);
						err = dktp_error_memory_allocation;
					}

					qsc_memutils_secure_erase(prcv, sizeof(client_receiver_state));
					qsc_memutils_alloc_free(prcv);
					prcv = NULL;
				}
				else
				{
					dktp_log_message(dktp_messages_allocate_fail);
					err = dktp_error_memory_allocation;
				}

				if (kcs != NULL)
				{
					qsc_memutils_alloc_free(kcs);
					kcs = NULL;
				}
			}
			else
			{
				dktp_log_message(dktp_messages_allocate_fail);
				err = dktp_error_memory_allocation;
			}
		}
		else
		{
			if (err == dktp_error_peer_key_mismatch)
			{
				dktp_log_message(dktp_messages_peer_key_mismatch);
			}
			else
			{
				dktp_log_message(dktp_messages_invalid_request);
			}
		}
	}
	else
	{
		dktp_log_message(dktp_messages_invalid_request);
		err = dktp_error_invalid_input;
	}

	if (logging == true)
	{
		dktp_logger_session_release();
	}

	return err;
}

/*! \brief Run a IPV6 connect session using the supplied credentials and callbacks.
 * \param lpk: Writable local credential.
 * \param rpk: Writable remote credential.
 * \param address: Borrowed target address.
 * \param port: Target TCP port.
 * \param send_func: Send callback; connection is borrowed for the invocation; request shutdown instead of closing the socket.
 * \param receive_callback: Receive callback; connection and message are borrowed for the invocation, length is in bytes; request shutdown instead of closing the socket.
 * \return Existing DKTP operation status.
 */
dktp_errors dktp_client_connect_ipv6(dktp_local_peer_key* lpk, 
	dktp_remote_peer_key* rpk,
	const qsc_ipinfo_ipv6_address* address, uint16_t port,
	void (*send_func)(dktp_connection_state*),
	void (*receive_callback)(dktp_connection_state*, const uint8_t*, size_t))
{
	DKTP_ASSERT(lpk != NULL);
	DKTP_ASSERT(rpk != NULL);
	DKTP_ASSERT(send_func != NULL);
	DKTP_ASSERT(send_func != NULL);
	DKTP_ASSERT(receive_callback != NULL);

	dktp_kex_client_state* kcs;
	client_receiver_state* prcv;
	dktp_errors err;
	bool logging;
	bool started;

	kcs = NULL;
	prcv = NULL;
	logging = dktp_logger_session_acquire();

	if (lpk != NULL && rpk != NULL && address != NULL && send_func != NULL && receive_callback != NULL)
	{
		/* validate existing credential metadata and peer identity before network I/O */
		err = dktp_peer_keys_validate(lpk, rpk);

		if (err == dktp_error_none)
		{
			kcs = (dktp_kex_client_state*)qsc_memutils_malloc(sizeof(dktp_kex_client_state));

			if (kcs != NULL)
			{
				prcv = (client_receiver_state*)qsc_memutils_malloc(sizeof(client_receiver_state));

				if (prcv != NULL)
				{
					qsc_memutils_clear(kcs, sizeof(dktp_kex_client_state));
					qsc_memutils_clear(prcv, sizeof(client_receiver_state));

					prcv->pcns = (dktp_connection_state*)qsc_memutils_aligned_alloc((int32_t)_Alignof(dktp_connection_state), sizeof(dktp_connection_state));

					if (prcv->pcns != NULL)
					{
						qsc_memutils_clear(prcv->pcns, sizeof(dktp_connection_state));
						prcv->callback = receive_callback;
						started = qsc_socket_start_sockets();

						if (started && dktp_socket_create(&prcv->pcns->target, qsc_socket_address_family_ipv6) &&
							qsc_socket_connect_ipv6(&prcv->pcns->target, address, port) == qsc_socket_exception_success)
						{
							/* initialize the client */
							client_state_initialize(kcs, prcv->pcns, lpk, rpk);
							/* perform the simplex key exchange */
							err = dktp_kex_client_key_exchange(kcs, prcv->pcns);

							if (err == dktp_error_none)
							{
								client_stage_secrets(prcv, kcs->pssl, kcs->pssr);
							}

							client_kex_reset(kcs);
							qsc_memutils_alloc_free(kcs);
							kcs = NULL;

							if (err == dktp_error_none)
							{
								err = client_run_callbacks(prcv, lpk, rpk, send_func);
							}
							else
							{
								dktp_log_write(dktp_messages_kex_fail, (const char*)prcv->pcns->target.address);
							}

							/* disconnect the socket */
							client_connection_dispose(prcv);
						}
						else
						{
							dktp_log_write(dktp_messages_connection_fail, (const char*)prcv->pcns->target.address);
							err = dktp_error_connection_failure;

							if (started && client_socket_valid(&prcv->pcns->target))
							{
								(void)qsc_socket_close_socket(&prcv->pcns->target);
							}
						}

						if (started)
						{
							(void)qsc_socket_shut_down_sockets();
						}

						qsc_memutils_secure_erase(prcv->pcns, sizeof(dktp_connection_state));
						qsc_memutils_aligned_free(prcv->pcns);
						prcv->pcns = NULL;
					}
					else
					{
						dktp_log_message(dktp_messages_allocate_fail);
						err = dktp_error_memory_allocation;
					}

					qsc_memutils_secure_erase(prcv, sizeof(client_receiver_state));
					qsc_memutils_alloc_free(prcv);
					prcv = NULL;
				}
				else
				{
					dktp_log_message(dktp_messages_allocate_fail);
					err = dktp_error_memory_allocation;
				}

				if (kcs != NULL)
				{
					qsc_memutils_alloc_free(kcs);
					kcs = NULL;
				}
			}
			else
			{
				dktp_log_message(dktp_messages_allocate_fail);
				err = dktp_error_memory_allocation;
			}
		}
		else
		{
			if (err == dktp_error_peer_key_mismatch)
			{
				dktp_log_message(dktp_messages_peer_key_mismatch);
			}
			else
			{
				dktp_log_message(dktp_messages_invalid_request);
			}
		}
	}
	else
	{
		dktp_log_message(dktp_messages_invalid_request);
		err = dktp_error_invalid_input;
	}

	if (logging == true)
	{
		dktp_logger_session_release();
	}

	return err;
}

/*! \brief Run a IPV4 listen session using the supplied credentials and callbacks.
 * \param lpk: Writable local credential.
 * \param rpk: Writable remote credential.
 * \param send_func: Send callback; connection is borrowed for the invocation; request shutdown instead of closing the socket.
 * \param receive_callback: Receive callback; connection and message are borrowed for the invocation, length is in bytes; request shutdown instead of closing the socket.
 * \return Existing DKTP operation status.
 */
dktp_errors dktp_client_listen_ipv4(dktp_local_peer_key* lpk, 
	dktp_remote_peer_key* rpk, 
	void (*send_func)(dktp_connection_state*), 
	void (*receive_callback)(dktp_connection_state*, const uint8_t*, size_t))
{
	DKTP_ASSERT(lpk != NULL);
	DKTP_ASSERT(rpk != NULL);
	DKTP_ASSERT(send_func != NULL);
	DKTP_ASSERT(receive_callback != NULL);

	listener_receiver_state* prcv;
	qsc_socket srvs;
	dktp_errors err;
	bool logging;
	bool started;

	logging = dktp_logger_session_acquire();
	prcv = NULL;

	if (lpk != NULL && rpk != NULL && send_func != NULL && receive_callback != NULL)
	{
		/* validate existing credential metadata and peer identity before network I/O */
		err = dktp_peer_keys_validate(lpk, rpk);

		if (err == dktp_error_none)
		{
			prcv = (listener_receiver_state*)qsc_memutils_malloc(sizeof(listener_receiver_state));

			if (prcv != NULL)
			{
				prcv->pcns = (dktp_connection_state*)qsc_memutils_aligned_alloc((int32_t)_Alignof(dktp_connection_state), sizeof(dktp_connection_state));

				if (prcv->pcns != NULL)
				{
					qsc_memutils_clear((uint8_t*)prcv->pcns, sizeof(dktp_connection_state));
					prcv->callback = receive_callback;

					started = qsc_socket_start_sockets();

					if (started && listener_accept(&srvs, &prcv->pcns->target, qsc_socket_address_family_ipv4))
					{
						err = listener_start(lpk, rpk, prcv, send_func);
						dktp_connection_close(prcv->pcns, dktp_error_none, false);
					}
					else
					{
						dktp_log_message(dktp_messages_connection_fail);
						err = dktp_error_connection_failure;
					}

					if (started)
					{
						if (client_socket_valid(&srvs))
						{
							(void)qsc_socket_close_socket(&srvs);
						}

						(void)qsc_socket_shut_down_sockets();
					}

					qsc_memutils_secure_erase(prcv->pcns, sizeof(dktp_connection_state));
					qsc_memutils_aligned_free(prcv->pcns);
					prcv->pcns = NULL;
				}
				else
				{
					dktp_log_message(dktp_messages_allocate_fail);
					err = dktp_error_memory_allocation;
				}

				qsc_memutils_secure_erase(prcv, sizeof(listener_receiver_state));
				qsc_memutils_alloc_free(prcv);
				prcv = NULL;
			}
			else
			{
				dktp_log_message(dktp_messages_allocate_fail);
				err = dktp_error_memory_allocation;
			}
		}
		else
		{
			if (err == dktp_error_peer_key_mismatch)
			{
				dktp_log_message(dktp_messages_peer_key_mismatch);
			}
			else
			{
				dktp_log_message(dktp_messages_invalid_request);
			}
		}
	}
	else
	{
		dktp_log_message(dktp_messages_invalid_request);
		err = dktp_error_invalid_input;
	}

	if (logging == true)
	{
		dktp_logger_session_release();
	}

	return err;
}

/*! \brief Run a IPV6 listen session using the supplied credentials and callbacks.
 * \param lpk: Writable local credential.
 * \param rpk: Writable remote credential.
 * \param send_func: Send callback; connection is borrowed for the invocation; request shutdown instead of closing the socket.
 * \param receive_callback: Receive callback; connection and message are borrowed for the invocation, length is in bytes; request shutdown instead of closing the socket.
 * \return Existing DKTP operation status.
 */
dktp_errors dktp_client_listen_ipv6(dktp_local_peer_key* lpk,
	dktp_remote_peer_key* rpk, 
	void (*send_func)(dktp_connection_state*),
	void (*receive_callback)(dktp_connection_state*, const uint8_t*, size_t))
{
	DKTP_ASSERT(lpk != NULL);
	DKTP_ASSERT(rpk != NULL);
	DKTP_ASSERT(send_func != NULL);
	DKTP_ASSERT(receive_callback != NULL);

	listener_receiver_state* prcv;
	qsc_socket srvs;
	dktp_errors err;
	bool logging;
	bool started;

	logging = dktp_logger_session_acquire();
	prcv = NULL;

	if (lpk != NULL && rpk != NULL && send_func != NULL && receive_callback != NULL)
	{
		/* validate existing credential metadata and peer identity before network I/O */
		err = dktp_peer_keys_validate(lpk, rpk);

		if (err == dktp_error_none)
		{
			prcv = (listener_receiver_state*)qsc_memutils_malloc(sizeof(listener_receiver_state));

			if (prcv != NULL)
			{
				prcv->pcns = (dktp_connection_state*)qsc_memutils_aligned_alloc((int32_t)_Alignof(dktp_connection_state), sizeof(dktp_connection_state));

				if (prcv->pcns != NULL)
				{
					qsc_memutils_clear((uint8_t*)prcv->pcns, sizeof(dktp_connection_state));
					prcv->callback = receive_callback;

					started = qsc_socket_start_sockets();

					if (started && listener_accept(&srvs, &prcv->pcns->target, qsc_socket_address_family_ipv6))
					{
						err = listener_start(lpk, rpk, prcv, send_func);
						dktp_connection_close(prcv->pcns, dktp_error_none, false);
					}
					else
					{
						dktp_log_message(dktp_messages_connection_fail);
						err = dktp_error_connection_failure;
					}

					if (started)
					{
						if (client_socket_valid(&srvs))
						{
							(void)qsc_socket_close_socket(&srvs);
						}

						(void)qsc_socket_shut_down_sockets();
					}

					qsc_memutils_secure_erase(prcv->pcns, sizeof(dktp_connection_state));
					qsc_memutils_aligned_free(prcv->pcns);
					prcv->pcns = NULL;
				}
				else
				{
					dktp_log_message(dktp_messages_allocate_fail);
					err = dktp_error_memory_allocation;
				}

				qsc_memutils_secure_erase(prcv, sizeof(listener_receiver_state));
				qsc_memutils_alloc_free(prcv);
				prcv = NULL;
			}
			else
			{
				dktp_log_message(dktp_messages_allocate_fail);
				err = dktp_error_memory_allocation;
			}
		}
		else
		{
			if (err == dktp_error_peer_key_mismatch)
			{
				dktp_log_message(dktp_messages_peer_key_mismatch);
			}
			else
			{
				dktp_log_message(dktp_messages_invalid_request);
			}
		}
	}
	else
	{
		dktp_log_message(dktp_messages_invalid_request);
		err = dktp_error_invalid_input;
	}

	if (logging == true)
	{
		dktp_logger_session_release();
	}

	return err;
}
