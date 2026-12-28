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

/*! \file dktp.c
 * \brief Core protocol, credential codecs and packet operations.
 */

#include "dktp.h"
#if defined(DKTP_SDK_ENABLED)
#	include "dktpsdk_internal.h"
#endif
#include "logger.h"
#include "async.h"
#include "acp.h"
#include "encoding.h"
#include "intutils.h"
#include "memutils.h"
#include "stringutils.h"
#include "timestamp.h"

/*! \brief Default domain identity constant. */
const char DKTP_DOMAIN_IDENTITY_STRING[DKTP_DOMAIN_IDENTITY_SIZE + sizeof(char)] = "QRCS:PDEF:DKTP1A";

#if defined(DKTP_CONFIG_DILITHIUM_KYBER)
/*! \brief Category 5 ML-DSA-87/ML-KEM-1024 wire configuration identifier. */
const char DKTP_CONFIG_STRING[DKTP_CONFIG_SIZE] = "dilithium-s5_kyber-s5_sha3_rcs";
#elif defined(DKTP_CONFIG_DILITHIUM_MCELIECE)
/*! \brief Category 5 ML-DSA-87/McEliece-6688128pc wire configuration identifier. */
const char DKTP_CONFIG_STRING[DKTP_CONFIG_SIZE] = "dilithium-s5_mceliece-s5_sha3_rcs";
#elif defined(DKTP_CONFIG_SPHINCS_MCELIECE)
/*! \brief Category 5 SLH-DSA-SHAKE-256s/McEliece-6688128pc wire configuration identifier. */
const char DKTP_CONFIG_STRING[DKTP_CONFIG_SIZE] = "sphincs-s5s_mceliece-s5_sha3_rcs";
#elif defined(DKTP_CONFIG_DILITHIUM_HQC)
/*! \brief ML-DSA-87/HQC-5 wire configuration identifier. */
const char DKTP_CONFIG_STRING[DKTP_CONFIG_SIZE] = "dilithium-s5_hqc-s5_sha3_rcs";
#elif defined(DKTP_CONFIG_SPHINCS_HQC)
/*! \brief SLH-DSA-SHAKE-256s/HQC-5 wire configuration identifier. */
const char DKTP_CONFIG_STRING[DKTP_CONFIG_SIZE] = "sphincs-s5s_hqc-s5_sha3_rcs";
#elif defined(DKTP_CONFIG_DILITHIUM_FRODO)
/*! \brief ML-DSA-87/FrodoKEM-1344-SHAKE wire configuration identifier. */
const char DKTP_CONFIG_STRING[DKTP_CONFIG_SIZE] = "dilithium-s5_frodo-s5_sha3_rcs";
#elif defined(DKTP_CONFIG_SPHINCS_FRODO)
/*! \brief SLH-DSA-SHAKE-256s/FrodoKEM-1344-SHAKE wire configuration identifier. */
const char DKTP_CONFIG_STRING[DKTP_CONFIG_SIZE] = "sphincs-s5s_frodo-s5_sha3_rcs";
#else
#	error "Invalid DKTP asymmetric profile"
#endif

/*! \brief Indexed protocol error descriptions. */
const char DKTP_ERROR_STRINGS[DKTP_ERROR_STRING_DEPTH][DKTP_ERROR_STRING_WIDTH] =
{
	"No error was detected",
	"The socket accept function returned an error",
	"The symmetric cipher had an authentication failure",
	"The communications channel has failed",
	"The device could not make a connection to the remote host",
	"The transmission failed at the KEX connection phase",
	"The asymmetric cipher failed to decapsulate the shared secret",
	"The decryption authentication has failed",
	"The transmission failed at the KEX establish phase",
	"The transmission failed at the KEX exchange phase",
	"The public - key hash is invalid",
	"The server has run out of socket connections",
	"The expected input was invalid",
	"The packet flag was unexpected",
	"The DKTP public key has expired",
	"The key identity is unrecognized",
	"The ratchet operation has failed",
	"The listener function failed to initialize",
	"The server has run out of memory",
	"The packet has valid time expired",
	"The packet was received out of sequence",
	"The random generator has failed",
	"The receiver failed at the network layer",
	"The transmitter failed at the network layer",
	"The protocol string was not recognized",
	"The expected data could not be verified",
	"The remote peer key identity does not match the local key",
	"The remote host has disconnected",
	"A general failure occurred"
};

/*! \brief Indexed diagnostic messages. */
const char DKTP_MESSAGE_STRINGS[DKTP_MESSAGE_STRING_DEPTH][DKTP_MESSAGE_STRING_WIDTH] =
{
	"The operation completed succesfully. ",
	"The socket server accept function failed. ",
	"The listener socket listener could not connect. ",
	"The listener socket could not bind to the address. ",
	"The listener socket could not be created. ",
	"The server is connected to remote host: ",
	"The socket receive function failed. ",
	"The server had a memory allocation failure. ",
	"The key exchange has experienced a failure. ",
	"The server has disconnected from the remote host: ",
	"The server has disconnected the client due to an error: ",
	"The server has had a socket level error: ",
	"The server has reached the maximum number of connections. ",
	"The server listener socket has failed. ",
	"The server has run out of socket connections. ",
	"The message decryption has failed. ",
	"The connection failed or was interrupted. ",
	"The function received an invalid request. ",
	"The remote peer identity does not match the local key. ",
	"The host encountered an error: ",
	"The host received an asymmetric ratchet request"
};

/*! \brief Receive channel identity constant. */
const char DKTP_RX_CHANNEL_IDENTITY[DKTP_CHANNEL_IDENTITY_LENGTH] = "DKTP:RXKEY:V1";
/*! \brief Transmit channel identity constant. */
const char DKTP_TX_CHANNEL_IDENTITY[DKTP_CHANNEL_IDENTITY_LENGTH] = "DKTP:TXKEY:V1";

/*! \brief Request connection shutdown without releasing the native socket.
 * \param cns: Borrowed connection retained until the receiver and all callbacks return.
 * \param err: Existing DKTP error value to notify the peer, if requested.
 * \param notify: True to attempt a notification under transmit synchronization; false to wake blocked I/O without waiting on the transmit mutex.
 * \return True only if the complete requested notification was sent.
 * \warning No further sends are permitted after shutdown. The owner must join workers before closing the socket or disposing state.
 */
static bool dktp_connection_shutdown_internal(dktp_connection_state* cns, dktp_errors err, bool notify)
{
	bool sent;

	DKTP_ASSERT(cns != NULL);
	sent = false;

	if (cns != NULL)
	{
		if (notify == true && qsc_socket_is_connected(&cns->target) == true)
		{
			dktp_network_packet resp = { 0U };

			/* build a disconnect message */
#if defined(DKTP_ASYMMETRIC_RATCHET)
			if (cns->txlock != NULL)
			{
				qsc_async_mutex_lock(cns->txlock);
			}

			/* A closing session must not send using an unconfirmed transmit generation. */
			if (cns->exflag == dktp_flag_session_established && (cns->txlock == NULL || qsc_memutils_zeroed(cns->enckey, sizeof(cns->enckey)) == false))
			{
				(void)qsc_socket_shut_down(&cns->target, qsc_socket_shut_down_flag_both);

				if (cns->txlock != NULL)
				{
					qsc_async_mutex_unlock(cns->txlock);
				}

				return false;
			}
#endif
			cns->txseq += 1U;
			resp.flag = dktp_flag_error_condition;
			resp.sequence = cns->txseq;
			resp.msglen = DKTP_ERROR_MESSAGE_SIZE;
			dktp_packet_set_utc_time(&resp);

			/* tunnel gets encrypted message */
			if (cns->exflag == dktp_flag_session_established)
			{
				uint8_t spct[DKTP_HEADER_SIZE + DKTP_MACTAG_SIZE + DKTP_ERROR_MESSAGE_SIZE] = { 0U };
				uint8_t pmsg[DKTP_ERROR_MESSAGE_SIZE] = { 0U };

				resp.msglen += DKTP_MACTAG_SIZE;
				resp.pmessage = spct + DKTP_HEADER_SIZE;
				dktp_packet_header_serialize(&resp, spct);
				/* the error is the message, error=none on disconnect */
				pmsg[0U] = (uint8_t)err;

				/* add the header to aad */
				qsc_rcs_set_associated(&cns->txcpr, spct, DKTP_HEADER_SIZE);
				/* encrypt the message */
				if (qsc_rcs_transform(&cns->txcpr, resp.pmessage, pmsg, sizeof(pmsg)) == true)
				{
					/* send the message */
					sent = (qsc_socket_send_all(&cns->target, spct, sizeof(spct), qsc_socket_send_flag_none) == sizeof(spct));
				}
			}
			else
			{
				/* pre-established phase */
				uint8_t spct[DKTP_HEADER_SIZE + DKTP_ERROR_MESSAGE_SIZE] = { 0U };

				dktp_packet_header_serialize(&resp, spct);
				spct[DKTP_HEADER_SIZE] = (uint8_t)err;
				/* send the message */
				sent = (qsc_socket_send_all(&cns->target, spct, sizeof(spct), qsc_socket_send_flag_none) == sizeof(spct));
			}
			(void)qsc_socket_shut_down(&cns->target, qsc_socket_shut_down_flag_both);
#if defined(DKTP_ASYMMETRIC_RATCHET)
			if (cns->txlock != NULL)
			{
				qsc_async_mutex_unlock(cns->txlock);
			}
#endif
			return sent;
		}

		/* Wake any blocking receiver before releasing the native handle. */
		(void)qsc_socket_shut_down(&cns->target, qsc_socket_shut_down_flag_both);
	}

	return sent;
}

/*! \brief Shutdown outcome for the currently executing legacy callback. */
typedef struct dktp_callback_scope
{
	dktp_connection_state* connection;	/*!< Borrowed connection, valid for this invocation only. */
	dktp_errors status;	/*!< Local status or notification failure. */
	bool requested;	/*!< True if the callback requested shutdown. */
} dktp_callback_scope;

/*! \brief Each thread observes only its own callback, including nested invocations. */
#if defined(_MSC_VER)
static __declspec(thread) dktp_callback_scope* m_callback_scope;
#else
static _Thread_local dktp_callback_scope* m_callback_scope;
#endif

/*! \brief Invoke one native callback and capture its local shutdown request.
 * \param cns: Live connection borrowed by the selected callback.
 * \param send_func: Send callback, or NULL for a receive invocation.
 * \param receive_func: Receive callback, or NULL for a send invocation.
 * \param message: Borrowed authenticated plaintext, or NULL for a send invocation.
 * \param length: Plaintext length in bytes, zero for a send invocation.
 * \param status: Writable shutdown status, valid only on a true return.
 * \return True when this callback requested shutdown of the supplied connection.
 */
bool dktp_callback_invoke(dktp_connection_state* cns, void (*send_func)(dktp_connection_state*),
	void (*receive_func)(dktp_connection_state*, const uint8_t*, size_t), const uint8_t* message, size_t length, dktp_errors* status)
{
	dktp_callback_scope scope = { 0 };
	dktp_callback_scope* previous;

	previous = m_callback_scope;
	scope.connection = cns;
	m_callback_scope = &scope;

	if (send_func != NULL)
	{
		send_func(cns);
	}
	else
	{
		receive_func(cns, message, length);
	}

	m_callback_scope = previous;
	*status = scope.status;

	return scope.requested;
}

/*! \brief Request connection shutdown without releasing the native socket.
 * \param cns: Borrowed connection retained until the receiver and all callbacks return.
 * \param err: Existing DKTP error value to notify the peer, if requested.
 * \param notify: True to attempt a notification under transmit synchronization; false to wake blocked I/O without waiting on the transmit mutex.
 * \warning No further sends are permitted after shutdown. The owner must join workers before closing the socket or disposing state.
 */
void dktp_connection_shutdown(dktp_connection_state* cns, dktp_errors err, bool notify)
{
	bool sent;

	sent = dktp_connection_shutdown_internal(cns, err, notify);

	if (m_callback_scope != NULL && m_callback_scope->connection == cns && !m_callback_scope->requested)
	{
		m_callback_scope->requested = true;
		m_callback_scope->status = err;

		if (err == dktp_error_none && !sent)
		{
			m_callback_scope->status = notify ? dktp_error_transmit_failure : dktp_error_receive_failure;
		}
	}
}

#if defined(DKTP_SDK_ENABLED)
/*! \brief Send the native authenticated closure notification and request shutdown.
 * \param cns: Borrowed established connection, transmit state protected by the native mutex.
 * \return True only when the complete notification was sent; not peer acknowledgment.
 */
bool dktp_sdk_native_disconnect_send(dktp_connection_state* cns)
{
	return dktp_connection_shutdown_internal(cns, dktp_error_none, true);
}
#endif

/*! \brief Shut down and close the native connection socket.
 * \param cns: Exclusively owned connection with no active workers or callbacks.
 * \param err: Existing DKTP error value.
 * \param notify: True to attempt a disconnect notification before closure.
 */
void dktp_connection_close(dktp_connection_state* cns, dktp_errors err, bool notify)
{
	DKTP_ASSERT(cns != NULL);

	if (cns != NULL)
	{
		dktp_connection_shutdown(cns, err, notify);
		(void)qsc_socket_close_socket(&cns->target);
	}
}

/*!
 * \brief Reset the connection state after the socket is closed and workers have returned.
 * \param cns: Exclusively owned state; release its transmit mutex before disposal.
 */
void dktp_connection_state_dispose(dktp_connection_state* cns)
{
	DKTP_ASSERT(cns != NULL);

	if (cns != NULL)
	{
		qsc_rcs_dispose(&cns->rxcpr);
		qsc_rcs_dispose(&cns->txcpr);
		qsc_memutils_clear((uint8_t*)&cns->target, sizeof(qsc_socket));
		cns->target.connection = QSC_UNINITIALIZED_SOCKET;
		cns->rxseq = 0U;
		cns->txseq = 0U;
		cns->cid = 0U;
		cns->exflag = dktp_flag_none;
		cns->receiver = false;
#if defined(DKTP_ASYMMETRIC_RATCHET)
		qsc_memutils_secure_erase(cns->deckey, DKTP_ASYMMETRIC_DECAPSULATION_KEY_SIZE);
		qsc_memutils_secure_erase(cns->enckey, DKTP_ASYMMETRIC_ENCAPSULATION_KEY_SIZE);
		qsc_memutils_secure_erase(cns->sigkey, DKTP_ASYMMETRIC_SIGNING_KEY_SIZE);
		qsc_memutils_secure_erase(cns->verkey, DKTP_ASYMMETRIC_VERIFY_KEY_SIZE);
		qsc_memutils_secure_erase(cns->pssl, DKTP_SECRET_SIZE);
		qsc_memutils_secure_erase(cns->pssr, DKTP_SECRET_SIZE);
#endif
	}
}

/*!
 * \brief Decrypt an error message.
 *
 * \param cns A pointer to the DKTP client state structure.
 * \param message [const] The serialized error packet.
 * \param merr A pointer to an \c dktp_errors error value.
 *
 * \return Returns true if the message was decrypted successfully, false on failure.
 */
bool dktp_decrypt_error_message(dktp_errors* merr, dktp_connection_state* cns, const uint8_t* message)
{
	DKTP_ASSERT(cns != NULL);
	DKTP_ASSERT(message != NULL);

	dktp_network_packet pkt = { 0U };
	uint8_t dmsg[1U] = { 0U };
	const uint8_t* emsg;
	size_t mlen;
	dktp_errors err;
	bool res;

	res = false;
	err = dktp_error_invalid_input;

	if (merr != NULL && cns != NULL && message != NULL)
	{
		dktp_packet_header_deserialize(message, &pkt);
		emsg = message + DKTP_HEADER_SIZE;

		if (cns->exflag == dktp_flag_session_established && pkt.flag == dktp_flag_error_condition &&
			pkt.msglen == DKTP_MACTAG_SIZE + DKTP_ERROR_MESSAGE_SIZE)
		{
			if (pkt.sequence == cns->rxseq + 1U)
			{
				/* anti-replay; verify the packet time */
				if (dktp_packet_time_valid(&pkt) == true)
				{
					qsc_rcs_set_associated(&cns->rxcpr, message, DKTP_HEADER_SIZE);
					mlen = pkt.msglen - DKTP_MACTAG_SIZE;

					if (mlen == 1U)
					{
						/* authenticate then decrypt the data */
						if (qsc_rcs_transform(&cns->rxcpr, dmsg, emsg, mlen) == true)
						{
							cns->rxseq += 1U;
							err = (dmsg[0U] < DKTP_ERROR_STRING_DEPTH) ? (dktp_errors)dmsg[0U] : dktp_error_general_failure;
							res = true;
						}
					}
				}
			}
		}
	}

	if (merr != NULL)
	{
		*merr = err;
	}

	return res;
}

/*!
 * \brief Return a pointer to a string description of an error code
 *
 * \param error: The error type
 *
 * \return Borrowed read-only static error description or NULL for an invalid value.
 */
const char* dktp_error_to_string(dktp_errors error)
{
	const char* dsc;

	dsc = NULL;

	if (error < DKTP_ERROR_STRING_DEPTH && error >= 0)
	{
		dsc = DKTP_ERROR_STRINGS[(size_t)error];
	}

	return dsc;
}

/*!
 * \brief Generate a local credential and a matching record for the other endpoint.
 *
 * \details Both outputs carry the same new pre-shared secret. Keep \c deckey local and
 * deliver \c enckey to the intended peer over an authenticated, confidential channel.
 * Obtain the peer's independently generated record and set the local \c peerid to its
 * key identifier before connecting or listening.
 * \warning Both records are secret-bearing. On failure, any non-null output record is erased
 * and its expiration is zero. The legacy void interface requires callers to check expiration
 * before using or saving either record. The records must be distinct, writable and exclusively owned.
 *
 * \param enckey: [dktp_remote_peer_key*] Writable remote credential, containing secret material.
 * \param deckey: [dktp_local_peer_key*] Writable local credential; peerid is retained on success.
 * \param keyid: [const uint8_t*] Readable DKTP_KEYID_SIZE-byte identity.
 */
void dktp_generate_keypair(dktp_remote_peer_key* enckey, dktp_local_peer_key* deckey, const uint8_t keyid[DKTP_KEYID_SIZE])
{
	DKTP_ASSERT(deckey != NULL);
	DKTP_ASSERT(enckey != NULL);
	DKTP_ASSERT(keyid != NULL);

	uint64_t tm;
	bool res;

	res = false;

	if (deckey != NULL && enckey != NULL && keyid != NULL)
	{
		tm = qsc_timestamp_datetime_utc();

		if (tm != 0U && tm <= UINT64_MAX - DKTP_PUBKEY_DURATION_SECONDS)
		{
			if (qsc_acp_generate(deckey->pss, DKTP_SECRET_SIZE) == true &&
				dktp_signature_generate_keypair(deckey->verkey, deckey->sigkey, qsc_acp_generate) == true)
			{
				deckey->expiration = tm + DKTP_PUBKEY_DURATION_SECONDS;
				qsc_memutils_copy(deckey->config, DKTP_CONFIG_STRING, DKTP_CONFIG_SIZE);
				qsc_memutils_copy(deckey->keyid, keyid, DKTP_KEYID_SIZE);
				enckey->expiration = deckey->expiration;
				qsc_memutils_copy(enckey->config, deckey->config, DKTP_CONFIG_SIZE);
				qsc_memutils_copy(enckey->keyid, deckey->keyid, DKTP_KEYID_SIZE);
				qsc_memutils_copy(enckey->pss, deckey->pss, DKTP_SECRET_SIZE);
				qsc_memutils_copy(enckey->verkey, deckey->verkey, DKTP_ASYMMETRIC_VERIFY_KEY_SIZE);
				res = true;
			}
		}
	}

	if (res == false)
	{
		if (deckey != NULL)
		{
			dktp_local_peer_key_erase(deckey);
		}

		if (enckey != NULL)
		{
			dktp_remote_peer_key_erase(enckey);
		}
	}
}

/*!
 * \brief Populate a packet header and set the creation time
 *
 * \param packetout: A pointer to the output packet structure
 * \param flag: The packet flag
 * \param sequence: The packet sequence number
 * \param msglen: The length of the message array
 */
void dktp_header_create(dktp_network_packet* packetout, dktp_flags flag, uint64_t sequence, uint32_t msglen)
{
	if (packetout != NULL)
	{
		packetout->flag = flag;
		packetout->sequence = sequence;
		packetout->msglen = msglen;
		/* set the packet creation time */
		dktp_packet_set_utc_time(packetout);
	}
}

/*!
 * \brief Validate a received handshake header against the current exchange step.
 *
 * \param cns: Caller-owned connection state. Requires exclusive access during validation.
 * \param packetin: Borrowed packet. An error payload must be readable for DKTP_ERROR_MESSAGE_SIZE bytes.
 * \param kexflag: Expected local exchange state before receiving this packet.
 * \param pktflag: Expected incoming packet type for this step, independent of the received flag.
 * \param sequence: Expected receive sequence number.
 * \param msglen: Expected payload length in bytes, excluding the header.
 *
 * \return The header validation result or the reported peer error for a valid error packet.
 * \note Only a successful ordinary header check increments the receive sequence.
 */
dktp_errors dktp_header_validate(dktp_connection_state* cns, const dktp_network_packet* packetin, dktp_flags kexflag, dktp_flags pktflag, uint64_t sequence, uint32_t msglen)
{
	dktp_errors merr;

	if (cns == NULL || packetin == NULL)
	{
		return dktp_error_invalid_input;
	}

	if (packetin->flag == dktp_flag_error_condition)
	{
		merr = dktp_error_invalid_request;

		if (packetin->msglen == DKTP_ERROR_MESSAGE_SIZE && packetin->pmessage != NULL &&
			packetin->pmessage[0U] > dktp_error_none && packetin->pmessage[0U] < DKTP_ERROR_STRING_DEPTH)
		{
			merr = (dktp_errors)packetin->pmessage[0U];
		}
	}
	else
	{
		if (dktp_packet_time_valid(packetin) == true)
		{
			if (packetin->msglen == msglen)
			{
				if (packetin->sequence == sequence)
				{
					if (packetin->flag == pktflag)
					{
						if (cns->exflag == kexflag)
						{
							cns->rxseq += 1U;
							merr = dktp_error_none;
						}
						else
						{
							merr = dktp_error_invalid_request;
						}
					}
					else
					{
						merr = dktp_error_invalid_request;
					}
				}
				else
				{
					merr = dktp_error_packet_unsequenced;
				}
			}
			else
			{
				merr = dktp_error_receive_failure;
			}
		}
		else
		{
			merr = dktp_error_message_time_invalid;
		}
	}

	return merr;
}

/*!
 * \brief Get the error string description
 *
 * \param message: The diagnostic message enumeration.
 * \return Borrowed read-only static diagnostic description or NULL for an invalid value.
 */
const char* dktp_get_error_description(dktp_messages message)
{
	const char* dsc;

	dsc = NULL;

	if (message < DKTP_MESSAGE_STRING_DEPTH && message >= 0)
	{
		dsc = DKTP_MESSAGE_STRINGS[(size_t)message];
	}

	return dsc;
}

/*!
 * \brief Log the message, socket error, and string description
 *
 * \param emsg: The message enumeration
 * \param err: The socket exception enumeration
 * \param msg: [const] The message string
 */
void dktp_log_error(dktp_messages emsg, qsc_socket_exceptions err, const char* msg)
{
	DKTP_ASSERT(msg != NULL);

	char mtmp[DKTP_ERROR_STRING_WIDTH * 2] = { 0 };
	const char* perr;
	const char* phdr;
	const char* pmsg;

	pmsg = dktp_get_error_description(emsg);

	if (pmsg != NULL)
	{
		if (msg != NULL)
		{
			qsc_stringutils_copy_string(mtmp, sizeof(mtmp), pmsg);
			qsc_stringutils_concat_strings(mtmp, sizeof(mtmp), msg);
			dktp_logger_write(mtmp);
		}
		else
		{
			dktp_logger_write(pmsg);
		}
	}

	phdr = dktp_get_error_description(dktp_messages_socket_message);
	perr = qsc_socket_error_to_string(err);

	if (pmsg != NULL && perr != NULL)
	{
		qsc_stringutils_clear_string(mtmp);
		qsc_stringutils_copy_string(mtmp, sizeof(mtmp), phdr);
		qsc_stringutils_concat_strings(mtmp, sizeof(mtmp), perr);
		dktp_logger_write(mtmp);
	}
}

/*!
 * \brief Log a message
 *
 * \param emsg: The message enumeration
 */
void dktp_log_message(dktp_messages emsg)
{
	const char* msg = dktp_get_error_description(emsg);

	if (msg != NULL)
	{
		dktp_logger_write(msg);
	}
}

/*!
 * \brief Log a system error message
 *
 * \param err: The system error enumerator
 */
void dktp_log_system_error(dktp_errors err)
{
	char mtmp[DKTP_ERROR_STRING_WIDTH * 2] = { 0 };
	const char* perr;
	const char* pmsg;

	pmsg = dktp_get_error_description(dktp_messages_system_message);
	perr = dktp_error_to_string(err);

	if (pmsg != NULL && perr != NULL)
	{
		qsc_stringutils_copy_string(mtmp, sizeof(mtmp), pmsg);
		qsc_stringutils_concat_strings(mtmp, sizeof(mtmp), perr);
		dktp_logger_write(mtmp);
	}
}

/*!
 * \brief Log a message and description
 *
 * \param emsg: The message enumeration
 * \param msg: [const] The message string
 */
void dktp_log_write(dktp_messages emsg, const char* msg)
{
	DKTP_ASSERT(msg != NULL);

	const char* pmsg = dktp_get_error_description(emsg);

	if (pmsg != NULL)
	{
		if (msg != NULL)
		{
			char mtmp[DKTP_ERROR_STRING_WIDTH + 1U] = { 0 };

			qsc_stringutils_copy_string(mtmp, sizeof(mtmp), pmsg);

			if ((qsc_stringutils_string_size(msg) + qsc_stringutils_string_size(mtmp)) < sizeof(mtmp))
			{
				qsc_stringutils_concat_strings(mtmp, sizeof(mtmp), msg);
				dktp_logger_write(mtmp);
			}
		}
		else
		{
			dktp_logger_write(pmsg);
		}
	}
}


/*! \brief Check a declared body length against the selected profile.
 * \param flag: Packet flag; no state authorization is performed.
 * \param msglen: Declared body byte length excluding header.
 * \return True for an admissible body length; false otherwise. Other flags retain the generic body limit; the caller must enforce flag and phase policy.
 */
bool dktp_packet_payload_valid(uint8_t flag, size_t msglen)
{
	bool res;

	res = false;

	if (msglen > UINT32_MAX - DKTP_HEADER_SIZE)
	{
		return false;
	}

	switch (flag)
	{
		case dktp_flag_encrypted_message:
		{
			res = (msglen > DKTP_MACTAG_SIZE && msglen <= DKTP_MESSAGE_MAX);
			break;
		}
		case dktp_flag_connect_request:
		{
			res = (msglen == DKTP_KEX_CONNECT_REQUEST_MESSAGE_SIZE);
			break;
		}
		case dktp_flag_connect_response:
		{
			res = (msglen == DKTP_KEX_CONNECT_RESPONSE_MESSAGE_SIZE);
			break;
		}
		case dktp_flag_exchange_request:
		{
			res = (msglen == DKTP_KEX_EXCHANGE_REQUEST_MESSAGE_SIZE);
			break;
		}
		case dktp_flag_exchange_response:
		{
			res = (msglen == DKTP_KEX_EXCHANGE_RESPONSE_MESSAGE_SIZE);
			break;
		}
		case dktp_flag_establish_request:
		{
			res = (msglen == DKTP_KEX_ESTABLISH_MESSAGE_SIZE);
			break;
		}
		case dktp_flag_establish_response:
		{
			res = (msglen == DKTP_KEX_ESTABLISH_MESSAGE_SIZE);
			break;
		}
		case dktp_flag_asymmetric_ratchet_request:
		{
#if defined(DKTP_ASYMMETRIC_RATCHET)
			res = (msglen == DKTP_ASYMMETRIC_RATCHET_REQUEST_MESSAGE_SIZE);
#endif
			break;
		}
		case dktp_flag_asymmetric_ratchet_response:
		{
#if defined(DKTP_ASYMMETRIC_RATCHET)
			res = (msglen == DKTP_ASYMMETRIC_RATCHET_RESPONSE_MESSAGE_SIZE);
#endif
			break;
		}
		case dktp_flag_error_condition:
		{
			res = (msglen == DKTP_ERROR_MESSAGE_SIZE || msglen == DKTP_ERROR_MESSAGE_SIZE + DKTP_MACTAG_SIZE);
			break;
		}
		default:
		{
			/* Preserve the existing generic limit for other flags. */
			res = (msglen <= DKTP_MESSAGE_MAX);
			break;
		}
	}

	return res;
}

/*!
 * \brief Clear a packet's state
 *
 * \param packet: A pointer to the packet structure
 */
void dktp_packet_clear(dktp_network_packet* packet)
{
	if (packet->msglen != 0U)
	{
		qsc_memutils_clear(packet->pmessage, packet->msglen);
	}

	packet->flag = (uint8_t)dktp_flag_none;
	packet->msglen = 0U;
	packet->sequence = 0U;
	packet->utctime = 0U;
}

/*!
 * \brief Decrypt a message and copy it to the message output
 *
 * \param cns: Established connection; caller owns receive processing.
 * \param message: Writable plaintext buffer, sized for the declared payload minus authentication tag.
 * \param msglen: Writable output length in bytes.
 * \param packetin: Readable packet with its complete declared payload.
 *
 * \return: Returns the function error state
 */
dktp_errors dktp_packet_decrypt(dktp_connection_state* cns, uint8_t* message, size_t* msglen, const dktp_network_packet* packetin)
{
	DKTP_ASSERT(cns != NULL);
	DKTP_ASSERT(packetin != NULL);
	DKTP_ASSERT(message != NULL);
	DKTP_ASSERT(msglen != NULL);

	uint8_t hdr[DKTP_HEADER_SIZE] = { 0U };
	dktp_errors qerr;

	qerr = dktp_error_invalid_input;
	if (msglen != NULL)
	{
		*msglen = 0U;
	}

	if (cns != NULL && message != NULL && msglen != NULL && packetin != NULL && packetin->pmessage != NULL)
	{
		if (packetin->sequence == cns->rxseq + 1U)
		{
			if (cns->exflag == dktp_flag_session_established)
			{
				if (dktp_packet_time_valid(packetin) == true)
				{
					if (packetin->msglen > DKTP_MACTAG_SIZE && packetin->msglen <= DKTP_MESSAGE_MAX)
					{
						/* serialize the header and add it to the ciphers associated data */
						dktp_packet_header_serialize(packetin, hdr);

						qsc_rcs_set_associated(&cns->rxcpr, hdr, DKTP_HEADER_SIZE);
						*msglen = (size_t)packetin->msglen - DKTP_MACTAG_SIZE;

						/* authenticate then decrypt the data */
						if (qsc_rcs_transform(&cns->rxcpr, message, packetin->pmessage, *msglen) == true)
						{
							cns->rxseq += 1U;
							qerr = dktp_error_none;
						}
						else
						{
							*msglen = 0U;
							qerr = dktp_error_authentication_failure;
						}
					}
					else
					{
						*msglen = 0U;
						qerr = dktp_error_receive_failure;
					}
				}
				else
				{
					qerr = dktp_error_message_time_invalid;
				}
			}
			else
			{
				qerr = dktp_error_channel_down;
			}
		}
		else
		{
			qerr = dktp_error_packet_unsequenced;
		}
	}

	return qerr;
}

/*! \brief Encrypt one validated application packet with exclusive transmit ownership.
 * \param cns: Established connection; caller holds the transmit mutex when ratcheting is enabled.
 * \param packetout: Output packet with at least msglen plus MAC bytes of writable payload capacity.
 * \param message: Readable plaintext of msglen bytes.
 * \param msglen: Nonzero plaintext length in bytes, within DKTP_APPLICATION_PLAINTEXT_MAX.
 * \return Existing DKTP status; keychain failure indicates a pending local ratchet and does not consume cipher state.
 */
static dktp_errors dktp_packet_encrypt_owned(dktp_connection_state* cns, dktp_network_packet* packetout, const uint8_t* message, size_t msglen)
{
	dktp_errors qerr;
	uint8_t hdr[DKTP_HEADER_SIZE] = { 0U };

	qerr = dktp_error_channel_down;

	if (cns->exflag == dktp_flag_session_established)
	{
#if defined(DKTP_ASYMMETRIC_RATCHET)
		if (qsc_memutils_zeroed(cns->enckey, sizeof(cns->enckey)) == false)
		{
			return dktp_error_keychain_fail;
		}
#endif
		dktp_header_create(packetout, dktp_flag_encrypted_message, cns->txseq + 1U, (uint32_t)msglen + DKTP_MACTAG_SIZE);
		dktp_packet_header_serialize(packetout, hdr);
		qsc_rcs_set_associated(&cns->txcpr, hdr, DKTP_HEADER_SIZE);

		if (qsc_rcs_transform(&cns->txcpr, packetout->pmessage, message, msglen) == true)
		{
			cns->txseq += 1U;
			qerr = dktp_error_none;
		}
		else
		{
			packetout->flag = dktp_flag_none;
			packetout->msglen = 0U;
		}
	}

	return qerr;
}

/*! \brief Encrypt a message and build an output packet.
 * \param cns: Caller-owned established connection; caller excludes other network writers through transmission.
 * \param packetout: Output packet with writable payload capacity of msglen plus DKTP_MACTAG_SIZE bytes.
 * \param message: Readable plaintext of msglen bytes.
 * \param msglen: Plaintext length in bytes.
 * \return Existing DKTP status; pending ratchet returns dktp_error_keychain_fail without consuming cipher state.
 * \warning Use dktp_send_message for a connected session with a concurrent receive worker. Do not transmit a failed packet.
 */
dktp_errors dktp_packet_encrypt(dktp_connection_state* cns, dktp_network_packet* packetout, const uint8_t* message, size_t msglen)
{
	dktp_errors qerr;

	DKTP_ASSERT(cns != NULL);
	DKTP_ASSERT(message != NULL);
	DKTP_ASSERT(packetout != NULL);

	qerr = dktp_error_invalid_input;

	if (cns != NULL && message != NULL && packetout != NULL && packetout->pmessage != NULL && msglen <= DKTP_APPLICATION_PLAINTEXT_MAX)
	{
		if (cns->exflag == dktp_flag_session_established && msglen != 0U)
		{
#if defined(DKTP_ASYMMETRIC_RATCHET)
			if (cns->txlock == NULL)
			{
				return dktp_error_invalid_input;
			}

			qsc_async_mutex_lock(cns->txlock);
#endif
			qerr = dktp_packet_encrypt_owned(cns, packetout, message, msglen);
#if defined(DKTP_ASYMMETRIC_RATCHET)
			qsc_async_mutex_unlock(cns->txlock);
#endif
		}
		else
		{
			qerr = dktp_error_channel_down;
		}
	}

	return qerr;
}

/*! \brief Encrypt and transmit one application message as a single ordered operation.
 * \param cns: Borrowed established connection; owner retains socket and transmit mutex through the call.
 * \param stream: Caller-owned writable frame buffer, disjoint from message.
 * \param capacity: Frame buffer capacity in bytes, including header and authentication tag.
 * \param message: Readable plaintext of msglen bytes.
 * \param msglen: Nonzero plaintext length in bytes.
 * \return Existing DKTP status. Pending ratchet or invalid capacity does not advance cipher state; transmission or cipher failure shuts down the channel.
 * \warning All live application writers must use this operation, not independent encryption and socket calls.
 */
dktp_errors dktp_send_message(dktp_connection_state* cns, uint8_t* stream, size_t capacity, const uint8_t* message, size_t msglen)
{
	dktp_network_packet pkt = { 0 };
	dktp_errors err;
	size_t plen;

	err = dktp_error_invalid_input;

	if (cns != NULL && stream != NULL && message != NULL && msglen > 0U && msglen <= DKTP_APPLICATION_PLAINTEXT_MAX &&
		capacity >= DKTP_HEADER_SIZE + DKTP_MACTAG_SIZE && msglen <= capacity - DKTP_HEADER_SIZE - DKTP_MACTAG_SIZE)
	{
#if defined(DKTP_ASYMMETRIC_RATCHET)
		if (cns->txlock == NULL)
		{
			return err;
		}

		qsc_async_mutex_lock(cns->txlock);
#endif
		pkt.pmessage = stream + DKTP_HEADER_SIZE;
		err = dktp_packet_encrypt_owned(cns, &pkt, message, msglen);

		if (err == dktp_error_none)
		{
			dktp_packet_header_serialize(&pkt, stream);
			plen = DKTP_HEADER_SIZE + (size_t)pkt.msglen;

			if (qsc_socket_send_all(&cns->target, stream, plen, qsc_socket_send_flag_none) != plen)
			{
				err = dktp_error_transmit_failure;
			}
		}

		if (err == dktp_error_transmit_failure || err == dktp_error_channel_down)
		{
			(void)qsc_socket_shut_down(&cns->target, qsc_socket_shut_down_flag_both);
		}
#if defined(DKTP_ASYMMETRIC_RATCHET)
		qsc_async_mutex_unlock(cns->txlock);
#endif
	}

	return err;
}

/*!
 * \brief Populate a packet structure with an error message.
 *
 * \param packet: Writable packet with at least DKTP_ERROR_MESSAGE_SIZE bytes of payload storage.
 * \param error: The error type
 */
void dktp_packet_error_message(dktp_network_packet* packet, dktp_errors error)
{
	DKTP_ASSERT(packet != NULL);

	if (packet != NULL && packet->pmessage != NULL)
	{
		packet->flag = dktp_flag_error_condition;
		packet->msglen = DKTP_ERROR_MESSAGE_SIZE;
		packet->sequence = DKTP_ERROR_SEQUENCE;
		packet->pmessage[0U] = (uint8_t)error;
		dktp_packet_set_utc_time(packet);
	}
}

/*!
 * \brief Deserialize a byte array to a packet header
 *
 * \param header: [const] Readable DKTP_HEADER_SIZE-byte header.
 * \param packet: Writable packet structure.
 */
void dktp_packet_header_deserialize(const uint8_t* header, dktp_network_packet* packet)
{
	DKTP_ASSERT(header != NULL);
	DKTP_ASSERT(packet != NULL);

	if (header != NULL && packet != NULL)
	{
		size_t pos;

		packet->flag = header[0U];
		pos = DKTP_FLAG_SIZE;
		packet->msglen = qsc_intutils_le8to32(header + pos);
		pos += DKTP_MSGLEN_SIZE;
		packet->sequence = qsc_intutils_le8to64(header + pos);
		pos += DKTP_SEQUENCE_SIZE;
		packet->utctime = qsc_intutils_le8to64(header + pos);
	}
}

/*!
 * \brief Serialize a packet header to a byte array
 *
 * \param packet: Readable packet header fields.
 * \param header: Writable DKTP_HEADER_SIZE-byte buffer.
 */
void dktp_packet_header_serialize(const dktp_network_packet* packet, uint8_t* header)
{
	DKTP_ASSERT(header != NULL);
	DKTP_ASSERT(packet != NULL);

	if (header != NULL && packet != NULL)
	{
		size_t pos;

		header[0U] = packet->flag;
		pos = DKTP_FLAG_SIZE;
		qsc_intutils_le32to8(header + pos, packet->msglen);
		pos += DKTP_MSGLEN_SIZE;
		qsc_intutils_le64to8(header + pos, packet->sequence);
		pos += DKTP_SEQUENCE_SIZE;
		qsc_intutils_le64to8(header + pos, packet->utctime);
	}
}

/*!
 * \brief Sets the local UTC seconds time in the packet header
 *
 * \param packet: A pointer to a network packet
 */
void dktp_packet_set_utc_time(dktp_network_packet* packet)
{
	if (packet != NULL)
	{
		packet->utctime = qsc_timestamp_datetime_utc();
	}
}

/*!
 * \brief Checks the local UTC seconds time against the packet sent time for validity within the packet time threshold
 *
 * \param packet: [const] A pointer to a network packet
 *
 * \return Returns true if the packet was received within the valid-time threshold
 */
bool dktp_packet_time_valid(const dktp_network_packet* packet)
{
	DKTP_ASSERT(packet != NULL);

	uint64_t ltime;
	bool res;

	res = false;

	if (packet != NULL)
	{
		ltime = qsc_timestamp_datetime_utc();

		/* two-way variance to account for differences in system clocks */
		if (ltime > 0U && ltime < UINT64_MAX &&
			UINT64_MAX - packet->utctime >= DKTP_PACKET_TIME_THRESHOLD &&
			packet->utctime >= DKTP_PACKET_TIME_THRESHOLD)
		{
			res = (ltime >= packet->utctime - DKTP_PACKET_TIME_THRESHOLD && ltime <= packet->utctime + DKTP_PACKET_TIME_THRESHOLD);
		}
	}

	return res;
}

/*!
 * \brief Validate existing credential metadata against the active profile and time.
 * \param config: Readable DKTP_CONFIG_SIZE-byte configuration field.
 * \param expiration: Credential expiration in UTC seconds.
 * \param now: Current UTC seconds; zero denotes unavailable time.
 * \return [dktp_errors] The existing profile, expiration or clock error, or dktp_error_none.
 */
static dktp_errors dktp_credential_metadata_validate(const uint8_t* config, uint64_t expiration, uint64_t now)
{
	dktp_errors err;

	if (qsc_memutils_are_equal(config, (const uint8_t*)DKTP_CONFIG_STRING, DKTP_CONFIG_SIZE) == false)
	{
		err = dktp_error_unknown_protocol;
	}
	else if (now == 0U)
	{
		err = dktp_error_general_failure;
	}
	else if (expiration == 0U || expiration < now)
	{
		err = dktp_error_key_expired;
	}
	else
	{
		err = dktp_error_none;
	}

	return err;
}

/*!
 * \brief Validate existing credential metadata and local-to-remote identity binding.
 * \param lpk: Borrowed local credential, readable for the duration of the call.
 * \param rpk: Borrowed remote credential, readable for the duration of the call.
 * \return [dktp_errors] dktp_error_none on success, otherwise the applicable existing error.
 * \note Does not authenticate key material or modify either record. Callers synchronize access.
 */
dktp_errors dktp_peer_keys_validate(const dktp_local_peer_key* lpk, const dktp_remote_peer_key* rpk)
{
	dktp_errors err;
	uint64_t now;

	err = dktp_error_invalid_input;

	if (lpk != NULL && rpk != NULL)
	{
		now = qsc_timestamp_datetime_utc();
		err = dktp_credential_metadata_validate(lpk->config, lpk->expiration, now);

		if (err == dktp_error_none)
		{
			err = dktp_credential_metadata_validate(rpk->config, rpk->expiration, now);
		}

		if (err == dktp_error_none && qsc_memutils_are_equal(lpk->peerid, rpk->keyid, DKTP_KEYID_SIZE) == false)
		{
			err = dktp_error_peer_key_mismatch;
		}
	}

	return err;
}

/*!
 * \brief Decode a serialized local peer credential into a structure.
 *
 * \param lpk: A pointer to the output local peer key structure
 * \param slpk: [const] The input serialized local peer key
 */
void dktp_local_peer_key_deserialize(dktp_local_peer_key* lpk, const uint8_t slpk[DKTP_LOCAL_PEER_KEY_ENCODED_SIZE])
{
	DKTP_ASSERT(lpk != NULL);

	size_t pos;

	qsc_memutils_copy(lpk->config, slpk, DKTP_CONFIG_SIZE);
	pos = DKTP_CONFIG_SIZE;
	lpk->expiration = qsc_intutils_le8to64((slpk + pos));
	pos += DKTP_TIMESTAMP_SIZE;
	qsc_memutils_copy(lpk->keyid, (slpk + pos), DKTP_KEYID_SIZE);
	pos += DKTP_KEYID_SIZE;
	qsc_memutils_copy(lpk->peerid, (slpk + pos), DKTP_KEYID_SIZE);
	pos += DKTP_KEYID_SIZE;
	qsc_memutils_copy(lpk->pss, (slpk + pos), DKTP_SECRET_SIZE);
	pos += DKTP_SECRET_SIZE;
	qsc_memutils_copy(lpk->sigkey, (slpk + pos), DKTP_ASYMMETRIC_SIGNING_KEY_SIZE);
	pos += DKTP_ASYMMETRIC_SIGNING_KEY_SIZE;
	qsc_memutils_copy(lpk->verkey, (slpk + pos), DKTP_ASYMMETRIC_VERIFY_KEY_SIZE);
}

/*!
 * \brief Import a complete local credential for the active protocol profile.
 * \param lpk: Writable caller-owned credential; erased on failure when non-null.
 * \param slpk: Borrowed, non-overlapping encoded record, readable for length bytes.
 * \param length: Exact encoded record length in bytes.
 * \return [dktp_errors] dktp_error_none on success or the applicable existing error.
 * \note Checks metadata and length only; does not authenticate the credential. The caller
 * retains ownership of the secret-bearing input and must synchronize access.
 */
dktp_errors dktp_local_peer_key_deserialize_checked(dktp_local_peer_key* lpk, const uint8_t* slpk, size_t length)
{
	dktp_errors err;

	err = dktp_error_invalid_input;

	if (lpk != NULL && slpk != NULL && length == DKTP_LOCAL_PEER_KEY_ENCODED_SIZE)
	{
		err = dktp_credential_metadata_validate(slpk, qsc_intutils_le8to64(slpk + DKTP_CONFIG_SIZE), qsc_timestamp_datetime_utc());

		if (err == dktp_error_none)
		{
			dktp_local_peer_key_erase(lpk);
			dktp_local_peer_key_deserialize(lpk, slpk);
		}
	}

	if (err != dktp_error_none && lpk != NULL)
	{
		dktp_local_peer_key_erase(lpk);
	}

	return err;
}

/*!
 * \brief Securely erase the complete local peer record.
 * \param lpk: Exclusively owned writable record, or NULL for no operation.
 */
void dktp_local_peer_key_erase(dktp_local_peer_key* lpk)
{
	if (lpk != NULL)
	{
		qsc_memutils_secure_erase(lpk, sizeof(dktp_local_peer_key));
	}
}

/*!
 * \brief Serialize a local peer key structure
 *
 * \param slpk: The output serialized local peer key
 * \param lpk: [const] A pointer to the local peer key structure
 */
void dktp_local_peer_key_serialize(uint8_t slpk[DKTP_LOCAL_PEER_KEY_ENCODED_SIZE], const dktp_local_peer_key* lpk)
{
	DKTP_ASSERT(lpk != NULL);

	size_t pos;

	qsc_memutils_copy(slpk, lpk->config, DKTP_CONFIG_SIZE);
	pos = DKTP_CONFIG_SIZE;
	qsc_intutils_le64to8((slpk + pos), lpk->expiration);
	pos += DKTP_TIMESTAMP_SIZE;
	qsc_memutils_copy((slpk + pos), lpk->keyid, DKTP_KEYID_SIZE);
	pos += DKTP_KEYID_SIZE;
	qsc_memutils_copy((slpk + pos), lpk->peerid, DKTP_KEYID_SIZE);
	pos += DKTP_KEYID_SIZE;
	qsc_memutils_copy((slpk + pos), lpk->pss, DKTP_SECRET_SIZE);
	pos += DKTP_SECRET_SIZE;
	qsc_memutils_copy((slpk + pos), lpk->sigkey, DKTP_ASYMMETRIC_SIGNING_KEY_SIZE);
	pos += DKTP_ASYMMETRIC_SIGNING_KEY_SIZE;
	qsc_memutils_copy((slpk + pos), lpk->verkey, DKTP_ASYMMETRIC_VERIFY_KEY_SIZE);
}

/*!
 * \brief Compare two complete remote peer records, including their shared secrets.
 * \param a: Borrowed first record.
 * \param b: Borrowed second record.
 * \return [bool] True if both records are non-null and their fields match.
 * \note Public metadata is compared first; callers synchronize access to both records.
 */
bool dktp_remote_peer_key_compare(const dktp_remote_peer_key* a, const dktp_remote_peer_key* b)
{
	bool res;

	res = false;

	if (a != NULL && b != NULL && a->expiration == b->expiration &&
		qsc_memutils_are_equal(a->config, b->config, DKTP_CONFIG_SIZE) == true &&
		qsc_memutils_are_equal(a->keyid, b->keyid, DKTP_KEYID_SIZE) == true &&
		qsc_memutils_are_equal(a->verkey, b->verkey, DKTP_ASYMMETRIC_VERIFY_KEY_SIZE) == true)
	{
		res = (qsc_intutils_verify(a->pss, b->pss, DKTP_SECRET_SIZE) == 0);
	}

	return res;
}

/*!
 * \brief Deserialize a remote peer key and populate a remote peer key structure
 *
 * \param rpk: A pointer to the output remote peer key
 * \param srpk: [const] The input serialized remote peer key
 */
void dktp_remote_peer_key_deserialize(dktp_remote_peer_key* rpk, const uint8_t srpk[DKTP_REMOTE_PEER_KEY_ENCODED_SIZE])
{
	DKTP_ASSERT(rpk != NULL);

	size_t pos;

	qsc_memutils_copy(rpk->config, srpk, DKTP_CONFIG_SIZE);
	pos = DKTP_CONFIG_SIZE;
	rpk->expiration = qsc_intutils_le8to64((srpk + pos));
	pos += DKTP_TIMESTAMP_SIZE;
	qsc_memutils_copy(rpk->keyid, (srpk + pos), DKTP_KEYID_SIZE);
	pos += DKTP_KEYID_SIZE;
	qsc_memutils_copy(rpk->pss, (srpk + pos), DKTP_SECRET_SIZE);
	pos += DKTP_SECRET_SIZE;
	qsc_memutils_copy(rpk->verkey, (srpk + pos), DKTP_ASYMMETRIC_VERIFY_KEY_SIZE);
}

/*!
 * \brief Import a complete remote credential for the active protocol profile.
 * \param rpk: Writable caller-owned credential; erased on failure when non-null.
 * \param srpk: Borrowed, non-overlapping encoded record, readable for length bytes.
 * \param length: Exact encoded record length in bytes.
 * \return [dktp_errors] dktp_error_none on success or the applicable existing error.
 * \note Checks metadata and length only; does not authenticate the credential. The caller
 * retains ownership of the secret-bearing input and must synchronize access.
 */
dktp_errors dktp_remote_peer_key_deserialize_checked(dktp_remote_peer_key* rpk, const uint8_t* srpk, size_t length)
{
	dktp_errors err;

	err = dktp_error_invalid_input;

	if (rpk != NULL && srpk != NULL && length == DKTP_REMOTE_PEER_KEY_ENCODED_SIZE)
	{
		err = dktp_credential_metadata_validate(srpk, qsc_intutils_le8to64(srpk + DKTP_CONFIG_SIZE), qsc_timestamp_datetime_utc());

		if (err == dktp_error_none)
		{
			dktp_remote_peer_key_erase(rpk);
			dktp_remote_peer_key_deserialize(rpk, srpk);
		}
	}

	if (err != dktp_error_none && rpk != NULL)
	{
		dktp_remote_peer_key_erase(rpk);
	}

	return err;
}

/*!
 * \brief Securely erase the complete remote peer record.
 * \param rpk: Exclusively owned writable record, or NULL for no operation.
 */
void dktp_remote_peer_key_erase(dktp_remote_peer_key* rpk)
{
	if (rpk != NULL)
	{
		qsc_memutils_secure_erase(rpk, sizeof(dktp_remote_peer_key));
	}
}

/*!
 * \brief Encode a remote peer credential into a caller-owned byte array.
 *
 * \param srpk: The output serialized remote peer key array
 * \param rpk: [const] A pointer to the remote peer key structure
 */
void dktp_remote_peer_key_serialize(uint8_t srpk[DKTP_REMOTE_PEER_KEY_ENCODED_SIZE], const dktp_remote_peer_key* rpk)
{
	DKTP_ASSERT(rpk != NULL);

	size_t pos;

	qsc_memutils_copy(srpk, rpk->config, DKTP_CONFIG_SIZE);
	pos = DKTP_CONFIG_SIZE;
	qsc_intutils_le64to8((srpk + pos), rpk->expiration);
	pos += DKTP_TIMESTAMP_SIZE;
	qsc_memutils_copy((srpk + pos), rpk->keyid, DKTP_KEYID_SIZE);
	pos += DKTP_KEYID_SIZE;
	qsc_memutils_copy((srpk + pos), rpk->pss, DKTP_SECRET_SIZE);
	pos += DKTP_SECRET_SIZE;
	qsc_memutils_copy((srpk + pos), rpk->verkey, DKTP_ASYMMETRIC_VERIFY_KEY_SIZE);
}

/*!
 * \brief Decode a complete legacy frame with at most DKTP_MESSAGE_MAX payload bytes.
 * \param pstream: Borrowed complete frame, disjoint from the output.
 * \param packet: Exclusive output with initialized, caller-owned payload storage.
 * \note Oversized bodies or missing storage for a nonempty body leave the output unchanged.
 * Use dktp_stream_to_packet_checked to validate lengths, capacity and packet class.
 */
void dktp_stream_to_packet(const uint8_t* pstream, dktp_network_packet* packet)
{
	DKTP_ASSERT(packet != NULL);
	DKTP_ASSERT(pstream != NULL);

	dktp_network_packet tmp = { 0U };

	if (packet != NULL && pstream != NULL)
	{
		dktp_packet_header_deserialize(pstream, &tmp);

		if (tmp.msglen <= DKTP_MESSAGE_MAX && (tmp.msglen == 0U || packet->pmessage != NULL))
		{
			tmp.pmessage = packet->pmessage;

			if (tmp.msglen != 0U)
			{
				qsc_memutils_copy(tmp.pmessage, pstream + DKTP_HEADER_SIZE, tmp.msglen);
			}

			*packet = tmp;
		}
	}
}

/*!
 * \brief Serialize a packet to a byte array
 *
 * \param packet: [const] The header byte array to deserialize
 * \param pstream: A pointer to the packet structure
 *
 * \return Returns the size of the byte stream
 */
size_t dktp_packet_to_stream(const dktp_network_packet* packet, uint8_t* pstream)
{
	DKTP_ASSERT(packet != NULL);
	DKTP_ASSERT(pstream != NULL);

	size_t pos;
	size_t res;

	res = 0U;

	if (packet != NULL && pstream != NULL)
	{
		pstream[0U] = packet->flag;
		pos = DKTP_FLAG_SIZE;
		qsc_intutils_le32to8(pstream + pos, packet->msglen);
		pos += DKTP_MSGLEN_SIZE;
		qsc_intutils_le64to8(pstream + pos, packet->sequence);
		pos += DKTP_SEQUENCE_SIZE;
		qsc_intutils_le64to8(pstream + pos, packet->utctime);
		pos += DKTP_TIMESTAMP_SIZE;
		qsc_memutils_copy(pstream + pos, packet->pmessage, packet->msglen);
		res = (size_t)DKTP_HEADER_SIZE + packet->msglen;
	}

	return res;
}

/*! \brief Encrypt a nonempty application message into a capacity-checked packet.
 * \param cns: Established connection, using existing transmit synchronization.
 * \param packetout: Caller-owned packet with writable pmessage storage.
 * \param capacity: Writable payload byte capacity.
 * \param message: Readable plaintext of msglen bytes; exact in-place operation is allowed, other overlap is unsupported.
 * \param msglen: Plaintext byte length, at most DKTP_APPLICATION_PLAINTEXT_MAX.
 * \return Existing DKTP status; capacity rejection does not change packet or cipher state.
 * \warning Cipher failure requires termination, not retry. Pending ratchet returns dktp_error_keychain_fail without consuming cipher state. Use dktp_send_message for concurrent live sessions.
 */
dktp_errors dktp_packet_encrypt_checked(dktp_connection_state* cns, dktp_network_packet* packetout, size_t capacity, const uint8_t* message, size_t msglen)
{
	dktp_errors err;

	err = dktp_error_invalid_input;

	if (cns != NULL && packetout != NULL && packetout->pmessage != NULL && message != NULL &&
		msglen > 0U && msglen <= DKTP_APPLICATION_PLAINTEXT_MAX &&
		capacity >= DKTP_MACTAG_SIZE && msglen <= capacity - DKTP_MACTAG_SIZE)
	{
		err = dktp_packet_encrypt(cns, packetout, message, msglen);
	}

	return err;
}

/*! \brief Authenticate and decrypt an application packet with explicit buffer lengths.
 * \param cns: Established connection; caller exclusively owns the receive operation.
 * \param message: Writable plaintext; exact in-place operation is allowed, other overlap is unsupported.
 * \param capacity: Writable plaintext byte capacity.
 * \param msglen: Output length, set to zero on failure.
 * \param packetin: Borrowed packet with readable payload.
 * \param payloadlen: Actual readable body length including MAC, equal to declared length.
 * \return Existing DKTP status; capacity rejection does not consume cipher state.
 * \warning Authentication failure requires termination.
 */
dktp_errors dktp_packet_decrypt_checked(dktp_connection_state* cns, uint8_t* message, size_t capacity, size_t* msglen, const dktp_network_packet* packetin, size_t payloadlen)
{
	dktp_errors err;

	err = dktp_error_invalid_input;

	if (msglen != NULL)
	{
		*msglen = 0U;
	}

	if (cns != NULL && message != NULL && msglen != NULL && packetin != NULL && packetin->pmessage != NULL &&
		packetin->flag == dktp_flag_encrypted_message && payloadlen == packetin->msglen &&
		dktp_packet_payload_valid(packetin->flag, payloadlen) == true && capacity >= payloadlen - DKTP_MACTAG_SIZE)
	{
		err = dktp_packet_decrypt(cns, message, msglen, packetin);
	}

	return err;
}

/*! \brief Serialize exactly one packet into bounded storage.
 * \param packet: Borrowed packet and readable payload, disjoint from destination.
 * \param payloadlen: Actual readable payload length, equal to declared length.
 * \param pstream: Writable destination.
 * \param capacity: Writable destination byte capacity.
 * \return Serialized byte count, or zero without writing on rejection.
 */
size_t dktp_packet_to_stream_checked(const dktp_network_packet* packet, size_t payloadlen, uint8_t* pstream, size_t capacity)
{
	size_t res;

	res = 0U;

	if (packet != NULL && pstream != NULL && payloadlen == packet->msglen &&
		(payloadlen == 0U || packet->pmessage != NULL) && dktp_packet_payload_valid(packet->flag, payloadlen) == true &&
		capacity >= DKTP_HEADER_SIZE && payloadlen <= capacity - DKTP_HEADER_SIZE)
	{
		dktp_packet_header_serialize(packet, pstream);

		if (payloadlen != 0U)
		{
			qsc_memutils_copy(pstream + DKTP_HEADER_SIZE, packet->pmessage, payloadlen);
		}

		res = DKTP_HEADER_SIZE + payloadlen;
	}

	return res;
}

/*! \brief Decode exactly one complete packet into bounded storage.
 * \param pstream: Readable frame, disjoint from output packet and payload.
 * \param length: Actual readable frame byte length including header.
 * \param packet: Caller-owned output packet with writable pmessage storage.
 * \param capacity: Writable payload byte capacity.
 * \return True on success; false without changing output on rejection.
 */
bool dktp_stream_to_packet_checked(const uint8_t* pstream, size_t length, dktp_network_packet* packet, size_t capacity)
{
	dktp_network_packet tmp = { 0U };
	bool res;

	res = false;

	if (pstream != NULL && packet != NULL && length >= DKTP_HEADER_SIZE)
	{
		dktp_packet_header_deserialize(pstream, &tmp);

		if (tmp.msglen == length - DKTP_HEADER_SIZE && tmp.msglen <= capacity &&
			(tmp.msglen == 0U || packet->pmessage != NULL) && dktp_packet_payload_valid(tmp.flag, tmp.msglen) == true)
		{
			tmp.pmessage = packet->pmessage;

			if (tmp.msglen != 0U)
			{
				qsc_memutils_copy(tmp.pmessage, pstream + DKTP_HEADER_SIZE, tmp.msglen);
			}

			*packet = tmp;
			res = true;
		}
	}

	return res;
}
