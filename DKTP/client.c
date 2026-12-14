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
/*! \struct client_receiver_state
 * \brief Client receive-thread context.
 */
typedef struct client_receiver_state
{
	dktp_connection_state* pcns;	/*!< Borrowed connection state owned by the enclosing connection routine. */
	void (*callback)(dktp_connection_state*, const uint8_t*, size_t);	/*!< Receive callback; connection and message are borrowed for the invocation only; length is in bytes. */
} client_receiver_state;

/*! \struct listener_receiver_state
 * \brief Listener receive-thread context.
 */
typedef struct listener_receiver_state
{
	dktp_connection_state* pcns;	/*!< Borrowed connection state owned by the enclosing connection routine. */
	void (*callback)(dktp_connection_state*, const uint8_t*, size_t);	/*!< Receive callback; connection and message are borrowed for the invocation only; length is in bytes. */
} listener_receiver_state;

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
 * \param event: Writable native event, valid only on success.
 * \param remote: Writable authenticated peer status, valid only on disconnect event.
 * \return Native status; failure requires owner shutdown and join.
 */
dktp_errors dktp_sdk_native_receive(dktp_connection_state* cns, uint8_t** frame, size_t* framecap, uint8_t* message, size_t capacity, size_t* length, dktp_sdk_native_event* event, dktp_errors* remote)
{
	dktp_network_packet pkt = { 0 };
	uint8_t header[DKTP_HEADER_SIZE] = { 0U };
	uint8_t* resized;
	size_t total;
	dktp_errors err;

	*length = 0U;
	if (qsc_socket_receive_all(&cns->target, header, sizeof(header), qsc_socket_receive_flag_none) != sizeof(header))
	{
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
	if (qsc_socket_receive_all(&cns->target, pkt.pmessage, pkt.msglen, qsc_socket_receive_flag_none) != pkt.msglen)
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

/*! \brief Run the client receive worker.
 * \param prcv: Borrowed client receiver context, retained until the worker exits.
 */
static void client_receive_loop(void* prcv)
{
	DKTP_ASSERT(prcv != NULL);

	dktp_network_packet pkt = { 0 };
	char cadd[QSC_SOCKET_ADDRESS_MAX_SIZE] = { 0 };
	client_receiver_state* pprcv;
	uint8_t* rbuf;
	size_t mlen;
	size_t plen;
	size_t slen;
	dktp_errors err;

	pprcv = (client_receiver_state*)prcv;
	qsc_memutils_copy(cadd, (const char*)pprcv->pcns->target.address, sizeof(cadd));

	rbuf = (uint8_t*)qsc_memutils_malloc(DKTP_HEADER_SIZE);

	if (rbuf != NULL)
	{
		while (pprcv->pcns->target.connection_status == qsc_socket_state_connected)
		{
			mlen = 0U;
			slen = 0U;
			qsc_memutils_clear(rbuf, DKTP_HEADER_SIZE);

			qsc_socket_set_last_error(qsc_socket_exception_success);
			plen = qsc_socket_receive_all(&pprcv->pcns->target, rbuf, DKTP_HEADER_SIZE, qsc_socket_receive_flag_none);

			if (plen == DKTP_HEADER_SIZE)
			{
				dktp_packet_header_deserialize(rbuf, &pkt);

				if (pkt.msglen > 0U && dktp_packet_payload_valid(pkt.flag, pkt.msglen) == true &&
					(pkt.msglen <= DKTP_MESSAGE_MAX || pkt.flag == dktp_flag_asymmetric_ratchet_request || pkt.flag == dktp_flag_asymmetric_ratchet_response))
				{
					uint8_t* rtmp;

					plen = (size_t)pkt.msglen + DKTP_HEADER_SIZE;
					rtmp = (uint8_t*)qsc_memutils_realloc(rbuf, plen);

					if (rtmp != NULL)
					{
						rbuf = rtmp;
						/* The header has already been consumed; receive only the bounded body. */
						qsc_memutils_clear(rbuf + DKTP_HEADER_SIZE, plen - DKTP_HEADER_SIZE);
						mlen = qsc_socket_receive_all(&pprcv->pcns->target, rbuf + DKTP_HEADER_SIZE, plen - DKTP_HEADER_SIZE, qsc_socket_receive_flag_none);
						mlen += DKTP_HEADER_SIZE;

						if (mlen == plen)
						{
							dktp_packet_header_deserialize(rbuf, &pkt);
							pkt.pmessage = rbuf + DKTP_HEADER_SIZE;

							if (pkt.msglen != mlen - DKTP_HEADER_SIZE || dktp_packet_payload_valid(pkt.flag, pkt.msglen) == false ||
								(pkt.msglen > DKTP_MESSAGE_MAX && pkt.flag != dktp_flag_asymmetric_ratchet_request && pkt.flag != dktp_flag_asymmetric_ratchet_response))
							{
								dktp_log_write(dktp_messages_receive_fail, cadd);
								break;
							}

							if (pkt.flag == dktp_flag_encrypted_message)
							{
								uint8_t* rmsg;

								rmsg = NULL;
								slen = pkt.msglen;

								if (slen > DKTP_MACTAG_SIZE)
								{
									slen -= DKTP_MACTAG_SIZE;
									rmsg = (uint8_t*)qsc_memutils_malloc(slen);
								}

								if (rmsg != NULL)
								{
									qsc_memutils_clear(rmsg, slen);
									err = dktp_packet_decrypt_checked(pprcv->pcns, rmsg, slen, &mlen, &pkt, plen - DKTP_HEADER_SIZE);

									if (err == dktp_error_none)
									{
										pprcv->callback(pprcv->pcns, rmsg, mlen);
									}
									else
									{
										/* close the connection on authentication failure */
										dktp_log_write(dktp_messages_decryption_fail, cadd);
										qsc_memutils_secure_erase(rmsg, slen);
										qsc_memutils_alloc_free(rmsg);
										break;
									}

									qsc_memutils_secure_erase(rmsg, slen);
									qsc_memutils_alloc_free(rmsg);
								}
								else
								{
									/* close the connection on memory allocation failure */
									dktp_log_write(dktp_messages_allocate_fail, cadd);
									break;
								}
							}
							else if (pkt.flag == dktp_flag_connection_terminate)
							{
								dktp_log_write(dktp_messages_disconnect, cadd);
								break;
							}
#if defined(DKTP_ASYMMETRIC_RATCHET)
							else if (pkt.flag == dktp_flag_asymmetric_ratchet_request)
							{
								if (asymmetric_ratchet_response(pprcv->pcns, &pkt) == false)
								{
									dktp_log_write(dktp_messages_asymmetric_ratchet, (const char*)pprcv->pcns->target.address);
									break;
								}
							}
							else if (pkt.flag == dktp_flag_asymmetric_ratchet_response)
							{
								if (asymmetric_ratchet_finalize(pprcv->pcns, &pkt) == false)
								{
									dktp_log_write(dktp_messages_asymmetric_ratchet, (const char*)pprcv->pcns->target.address);
									break;
								}
							}
#endif
							else
							{
								qsc_socket_exceptions serr = qsc_socket_get_last_error();

								if (serr != qsc_socket_exception_success)
								{
									dktp_log_error(dktp_messages_receive_fail, serr, cadd);

									/* fatal socket errors */
									if (serr == qsc_socket_exception_circuit_reset ||
										serr == qsc_socket_exception_circuit_terminated ||
										serr == qsc_socket_exception_circuit_timeout ||
										serr == qsc_socket_exception_dropped_connection ||
										serr == qsc_socket_exception_network_failure ||
										serr == qsc_socket_exception_shut_down)
									{
										dktp_log_write(dktp_messages_connection_fail, cadd);
										break;
									}
								}
							}
						}
						else
						{
							dktp_log_write(dktp_messages_receive_fail, cadd);
							break;
						}

						qsc_memutils_clear(rbuf, plen);
					}
					else
					{
						dktp_log_write(dktp_messages_allocate_fail, cadd);
						break;
					}
				}
				else
				{
					/* reject an invalid frame length */
					dktp_log_write(dktp_messages_receive_fail, cadd);
					break;
				}
			}
			else
			{
				dktp_log_write(dktp_messages_receive_fail, cadd);
				break;
			}
		}

		qsc_memutils_alloc_free(rbuf);
	}
	else
	{
		dktp_log_write(dktp_messages_allocate_fail, cadd);
	}

	/* Wake the sender without modifying the socket object owned by the enclosing session. */
	(void)qsc_socket_shut_down(&pprcv->pcns->target, qsc_socket_shut_down_flag_both);
}

/*! \brief Run the listener receive worker.
 * \param prcv: Borrowed listener receiver context, retained until the worker exits.
 */
static void listener_receive_loop(listener_receiver_state* prcv)
{
	DKTP_ASSERT(prcv != NULL);

	dktp_network_packet pkt = { 0 };
	char cadd[QSC_SOCKET_ADDRESS_MAX_SIZE] = { 0 };
	uint8_t* rbuf;
	size_t mlen;
	size_t plen;
	size_t slen;
	dktp_errors err;

	err = dktp_error_general_failure;
	qsc_memutils_copy(cadd, (const char*)prcv->pcns->target.address, sizeof(cadd));

	rbuf = (uint8_t*)qsc_memutils_malloc(DKTP_HEADER_SIZE);

	if (rbuf != NULL)
	{
		while (prcv->pcns->target.connection_status == qsc_socket_state_connected)
		{
			mlen = 0U;
			slen = 0U;
			qsc_memutils_clear(rbuf, DKTP_HEADER_SIZE);

			qsc_socket_set_last_error(qsc_socket_exception_success);
			plen = qsc_socket_receive_all(&prcv->pcns->target, rbuf, DKTP_HEADER_SIZE, qsc_socket_receive_flag_none);

			if (plen == DKTP_HEADER_SIZE)
			{
				dktp_packet_header_deserialize(rbuf, &pkt);

				if (pkt.msglen > 0U && dktp_packet_payload_valid(pkt.flag, pkt.msglen) == true &&
					(pkt.msglen <= DKTP_MESSAGE_MAX || pkt.flag == dktp_flag_asymmetric_ratchet_request || pkt.flag == dktp_flag_asymmetric_ratchet_response))
				{
					uint8_t* rtmp;

					plen = (size_t)pkt.msglen + DKTP_HEADER_SIZE;
					rtmp = (uint8_t*)qsc_memutils_realloc(rbuf, plen);

					if (rtmp != NULL)
					{
						rbuf = rtmp;
						/* The header has already been consumed; receive only the bounded body. */
						qsc_memutils_clear(rbuf + DKTP_HEADER_SIZE, plen - DKTP_HEADER_SIZE);
						mlen = qsc_socket_receive_all(&prcv->pcns->target, rbuf + DKTP_HEADER_SIZE, plen - DKTP_HEADER_SIZE, qsc_socket_receive_flag_none);
						mlen += DKTP_HEADER_SIZE;

						if (mlen == plen)
						{
							dktp_packet_header_deserialize(rbuf, &pkt);
							pkt.pmessage = rbuf + DKTP_HEADER_SIZE;

							if (pkt.msglen != mlen - DKTP_HEADER_SIZE || dktp_packet_payload_valid(pkt.flag, pkt.msglen) == false ||
								(pkt.msglen > DKTP_MESSAGE_MAX && pkt.flag != dktp_flag_asymmetric_ratchet_request && pkt.flag != dktp_flag_asymmetric_ratchet_response))
							{
								dktp_log_write(dktp_messages_receive_fail, cadd);
								break;
							}

							if (pkt.flag == dktp_flag_encrypted_message)
							{
								uint8_t* rmsg;

								rmsg = NULL;
								slen = pkt.msglen;

								if (slen > DKTP_MACTAG_SIZE)
								{
									slen -= DKTP_MACTAG_SIZE;
									rmsg = (uint8_t*)qsc_memutils_malloc(slen);
								}

								if (rmsg != NULL)
								{
									qsc_memutils_clear(rmsg, slen);
									err = dktp_packet_decrypt_checked(prcv->pcns, rmsg, slen, &mlen, &pkt, plen - DKTP_HEADER_SIZE);

									if (err == dktp_error_none)
									{
										prcv->callback(prcv->pcns, rmsg, mlen);
									}
									else
									{
										/* close the connection on authentication failure */
										dktp_log_write(dktp_messages_decryption_fail, cadd);
										qsc_memutils_secure_erase(rmsg, slen);
										qsc_memutils_alloc_free(rmsg);
										break;
									}

									qsc_memutils_secure_erase(rmsg, slen);
									qsc_memutils_alloc_free(rmsg);
								}
								else
								{
									/* close the connection on memory allocation failure */
									dktp_log_write(dktp_messages_allocate_fail, cadd);
									break;
								}
							}
							else if (pkt.flag == dktp_flag_error_condition)
							{
								/* anti-dos: break on error message is conditional
								   on succesful authentication/decryption */
								if (dktp_decrypt_error_message(&err, prcv->pcns, rbuf) == true)
								{
									dktp_log_system_error(err);
									break;
								}
							}
			#if defined(DKTP_ASYMMETRIC_RATCHET)
							else if (pkt.flag == dktp_flag_asymmetric_ratchet_request)
							{
								if (asymmetric_ratchet_response(prcv->pcns, &pkt) == false)
								{
									dktp_log_write(dktp_messages_asymmetric_ratchet, (const char*)prcv->pcns->target.address);
									break;
								}
							}
							else if (pkt.flag == dktp_flag_asymmetric_ratchet_response)
							{
								if (asymmetric_ratchet_finalize(prcv->pcns, &pkt) == false)
								{
									dktp_log_write(dktp_messages_asymmetric_ratchet, (const char*)prcv->pcns->target.address);
									break;
								}
							}
			#endif
							else
							{
								qsc_socket_exceptions serr = qsc_socket_get_last_error();

								if (serr != qsc_socket_exception_success)
								{
									dktp_log_error(dktp_messages_receive_fail, serr, cadd);

									/* fatal socket errors */
									if (serr == qsc_socket_exception_circuit_reset ||
										serr == qsc_socket_exception_circuit_terminated ||
										serr == qsc_socket_exception_circuit_timeout ||
										serr == qsc_socket_exception_dropped_connection ||
										serr == qsc_socket_exception_network_failure ||
										serr == qsc_socket_exception_shut_down)
									{
										dktp_log_write(dktp_messages_connection_fail, cadd);
										break;
									}
								}
							}
						}
						else
						{
							dktp_log_write(dktp_messages_receive_fail, cadd);
							break;
						}
					}
					else
					{
						dktp_log_write(dktp_messages_allocate_fail, cadd);
						break;
					}
				}
				else
				{
					/* reject an invalid frame length */
					dktp_log_write(dktp_messages_receive_fail, cadd);
					break;
				}
			}
			else
			{
				dktp_log_write(dktp_messages_receive_fail, cadd);
				break;
			}
		}

		qsc_memutils_alloc_free(rbuf);
	}
	else
	{
		dktp_log_write(dktp_messages_allocate_fail, cadd);
	}

	/* Wake the sender without modifying the socket object owned by the enclosing session. */
	(void)qsc_socket_shut_down(&prcv->pcns->target, qsc_socket_shut_down_flag_both);
}

/*! \brief Adapt the listener receive worker to the thread callback.
 * \param state: Borrowed listener_receive_loop_args retained through thread join.
 */
static void listener_receive_loop_wrapper(void* state)
{
	listener_receive_loop_args* args = (listener_receive_loop_args*)state;

	if (args != NULL)
	{
		listener_receive_loop(args->prcv);
	}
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

	listener_receive_loop_args largs = { 0 };
	dktp_kex_server_state* pkss;
	qsc_thread trcv;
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
			/* update the pre-shared keys after the exchange */
			qsc_memutils_copy(lpk->pss, pkss->pssl, DKTP_SECRET_SIZE);
			qsc_memutils_copy(rpk->pss, pkss->pssr, DKTP_SECRET_SIZE);

#if defined(DKTP_ASYMMETRIC_RATCHET)
			/* store the local signing key and the remote verify key for asymmetyric ratchet option */
			qsc_memutils_copy(prcv->pcns->sigkey, lpk->sigkey, DKTP_ASYMMETRIC_SIGNING_KEY_SIZE);
			qsc_memutils_copy(prcv->pcns->verkey, pkss->rverkey, DKTP_ASYMMETRIC_VERIFY_KEY_SIZE);
			/* copy the pre-shared secrets if ratchet enabled */
			qsc_memutils_copy(prcv->pcns->pssl, pkss->pssl, DKTP_SECRET_SIZE);
			qsc_memutils_copy(prcv->pcns->pssr, pkss->pssr, DKTP_SECRET_SIZE);
#endif
		}

		/* dispose of the kex state */
		server_kex_reset(pkss);
		qsc_memutils_alloc_free(pkss);
		pkss = NULL;

		if (err == dktp_error_none)
		{
#if defined(DKTP_ASYMMETRIC_RATCHET)
			prcv->pcns->txlock = qsc_async_mutex_create();
#endif
			/* Keep the receiver argument alive through the thread join. */
			largs.prcv = prcv;
			trcv = 0;
#if defined(DKTP_ASYMMETRIC_RATCHET)
			if (prcv->pcns->txlock != NULL)
			{
				trcv = qsc_async_thread_create(&listener_receive_loop_wrapper, &largs);
			}
#else
			trcv = qsc_async_thread_create(&listener_receive_loop_wrapper, &largs);
#endif

			if (trcv != 0)
			{
				send_func(prcv->pcns);
				(void)qsc_socket_shut_down(&prcv->pcns->target, qsc_socket_shut_down_flag_both);
				qsc_async_thread_wait(trcv);
			}
			else
			{
				err = dktp_error_memory_allocation;
				dktp_log_message(dktp_messages_allocate_fail);
			}

#if defined(DKTP_ASYMMETRIC_RATCHET)
			/* update the pre-shared secrets */
			qsc_memutils_copy(lpk->pss, prcv->pcns->pssl, DKTP_SECRET_SIZE);
			qsc_memutils_copy(rpk->pss, prcv->pcns->pssr, DKTP_SECRET_SIZE);
			qsc_memutils_secure_erase(prcv->pcns->sigkey, DKTP_ASYMMETRIC_SIGNING_KEY_SIZE);
			qsc_memutils_secure_erase(prcv->pcns->verkey, DKTP_ASYMMETRIC_VERIFY_KEY_SIZE);
			(void)qsc_async_mutex_destroy(prcv->pcns->txlock);
			prcv->pcns->txlock = NULL;
#endif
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
	qsc_thread trcv;
	qsc_socket_exceptions serr;
	dktp_errors err;
	bool logging;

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

					prcv->pcns = (dktp_connection_state*)qsc_memutils_malloc(sizeof(dktp_connection_state));

					if (prcv->pcns != NULL)
					{
						qsc_memutils_clear(prcv->pcns, sizeof(dktp_connection_state));
						prcv->callback = receive_callback;
						qsc_socket_client_initialize(&prcv->pcns->target);

						serr = qsc_socket_client_connect_ipv4(&prcv->pcns->target, address, port);

						if (serr == qsc_socket_exception_success)
						{
							/* initialize the client */
							client_state_initialize(kcs, prcv->pcns, lpk, rpk);
							/* perform the simplex key exchange */
							err = dktp_kex_client_key_exchange(kcs, prcv->pcns);
							
							if (err == dktp_error_none)
							{
								/* update the pre-shared secrets */
								qsc_memutils_copy(lpk->pss, kcs->pssl, DKTP_SECRET_SIZE);
								qsc_memutils_copy(rpk->pss, kcs->pssr, DKTP_SECRET_SIZE);
							}

							/* clear the kex state */
							client_kex_reset(kcs);
							qsc_memutils_alloc_free(kcs);
							kcs = NULL;

							if (err == dktp_error_none)
							{
#if defined(DKTP_ASYMMETRIC_RATCHET)
								/* store the local signing key and the remote verify key for asymmetyric ratchet option */
								qsc_memutils_copy(prcv->pcns->sigkey, lpk->sigkey, DKTP_ASYMMETRIC_SIGNING_KEY_SIZE);
								qsc_memutils_copy(prcv->pcns->verkey, rpk->verkey, DKTP_ASYMMETRIC_VERIFY_KEY_SIZE);
								/* load the pre-shared keys for ratchet seeds and updates */
								qsc_memutils_copy(prcv->pcns->pssl, lpk->pss, DKTP_SECRET_SIZE);
								qsc_memutils_copy(prcv->pcns->pssr, rpk->pss, DKTP_SECRET_SIZE);
								prcv->pcns->txlock = qsc_async_mutex_create();
#endif
								/* The caller owns the final socket close after the receiver exits. */
								trcv = 0;
#if defined(DKTP_ASYMMETRIC_RATCHET)
								if (prcv->pcns->txlock != NULL)
								{
									trcv = qsc_async_thread_create(&client_receive_loop, prcv);
								}
#else
								trcv = qsc_async_thread_create(&client_receive_loop, prcv);
#endif

								if (trcv != 0)
								{
									send_func(prcv->pcns);
									(void)qsc_socket_shut_down(&prcv->pcns->target, qsc_socket_shut_down_flag_both);
									qsc_async_thread_wait(trcv);
								}
								else
								{
									err = dktp_error_memory_allocation;
									dktp_log_message(dktp_messages_allocate_fail);
								}

#if defined(DKTP_ASYMMETRIC_RATCHET)
								/* update the pre-shared secrets */
								qsc_memutils_copy(lpk->pss, prcv->pcns->pssl, DKTP_SECRET_SIZE);
								qsc_memutils_copy(rpk->pss, prcv->pcns->pssr, DKTP_SECRET_SIZE);
								qsc_memutils_secure_erase(prcv->pcns->sigkey, DKTP_ASYMMETRIC_SIGNING_KEY_SIZE);
								qsc_memutils_secure_erase(prcv->pcns->verkey, DKTP_ASYMMETRIC_VERIFY_KEY_SIZE);
								(void)qsc_async_mutex_destroy(prcv->pcns->txlock);
								prcv->pcns->txlock = NULL;
#endif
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
							dktp_log_write(dktp_messages_kex_fail, (const char*)prcv->pcns->target.address);
							err = dktp_error_connection_failure;
							(void)qsc_socket_close_socket(&prcv->pcns->target);
						}

						qsc_memutils_secure_erase(prcv->pcns, sizeof(dktp_connection_state));
						qsc_memutils_alloc_free(prcv->pcns);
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
	qsc_thread trcv;
	qsc_socket_exceptions serr;
	dktp_errors err;
	bool logging;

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

					prcv->pcns = (dktp_connection_state*)qsc_memutils_malloc(sizeof(dktp_connection_state));

					if (prcv->pcns != NULL)
					{
						qsc_memutils_clear(prcv->pcns, sizeof(dktp_connection_state));
						prcv->callback = receive_callback;
						qsc_socket_client_initialize(&prcv->pcns->target);

						serr = qsc_socket_client_connect_ipv6(&prcv->pcns->target, address, port);

						if (serr == qsc_socket_exception_success)
						{
							/* initialize the client */
							client_state_initialize(kcs, prcv->pcns, lpk, rpk);
							/* perform the simplex key exchange */
							err = dktp_kex_client_key_exchange(kcs, prcv->pcns);
							
							if (err == dktp_error_none)
							{
								/* update the pre-shared secrets */
								qsc_memutils_copy(lpk->pss, kcs->pssl, DKTP_SECRET_SIZE);
								qsc_memutils_copy(rpk->pss, kcs->pssr, DKTP_SECRET_SIZE);
							}

							/* clear the kex state */
							client_kex_reset(kcs);
							qsc_memutils_alloc_free(kcs);
							kcs = NULL;

							if (err == dktp_error_none)
							{
#if defined(DKTP_ASYMMETRIC_RATCHET)
								/* store the local signing key and the remote verify key for asymmetyric ratchet option */
								qsc_memutils_copy(prcv->pcns->sigkey, lpk->sigkey, DKTP_ASYMMETRIC_SIGNING_KEY_SIZE);
								qsc_memutils_copy(prcv->pcns->verkey, rpk->verkey, DKTP_ASYMMETRIC_VERIFY_KEY_SIZE);
								/* load the pre-shared keys for ratchet seeds and updates */
								qsc_memutils_copy(prcv->pcns->pssl, lpk->pss, DKTP_SECRET_SIZE);
								qsc_memutils_copy(prcv->pcns->pssr, rpk->pss, DKTP_SECRET_SIZE);
								prcv->pcns->txlock = qsc_async_mutex_create();
#endif
								/* The caller owns the final socket close after the receiver exits. */
								trcv = 0;
#if defined(DKTP_ASYMMETRIC_RATCHET)
								if (prcv->pcns->txlock != NULL)
								{
									trcv = qsc_async_thread_create(&client_receive_loop, prcv);
								}
#else
								trcv = qsc_async_thread_create(&client_receive_loop, prcv);
#endif

								if (trcv != 0)
								{
									send_func(prcv->pcns);
									(void)qsc_socket_shut_down(&prcv->pcns->target, qsc_socket_shut_down_flag_both);
									qsc_async_thread_wait(trcv);
								}
								else
								{
									err = dktp_error_memory_allocation;
									dktp_log_message(dktp_messages_allocate_fail);
								}

#if defined(DKTP_ASYMMETRIC_RATCHET)
								/* update the pre-shared secrets */
								qsc_memutils_copy(lpk->pss, prcv->pcns->pssl, DKTP_SECRET_SIZE);
								qsc_memutils_copy(rpk->pss, prcv->pcns->pssr, DKTP_SECRET_SIZE);
								qsc_memutils_secure_erase(prcv->pcns->sigkey, DKTP_ASYMMETRIC_SIGNING_KEY_SIZE);
								qsc_memutils_secure_erase(prcv->pcns->verkey, DKTP_ASYMMETRIC_VERIFY_KEY_SIZE);
								(void)qsc_async_mutex_destroy(prcv->pcns->txlock);
								prcv->pcns->txlock = NULL;
#endif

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
							dktp_log_write(dktp_messages_kex_fail, (const char*)prcv->pcns->target.address);
							err = dktp_error_connection_failure;
							(void)qsc_socket_close_socket(&prcv->pcns->target);
						}

						qsc_memutils_secure_erase(prcv->pcns, sizeof(dktp_connection_state));
						qsc_memutils_alloc_free(prcv->pcns);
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

	qsc_ipinfo_ipv4_address addt = { 0 };
	listener_receiver_state* prcv;
	qsc_socket srvs;
	qsc_socket_exceptions serr;
	dktp_errors err;
	bool logging;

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
				prcv->pcns = (dktp_connection_state*)qsc_memutils_malloc(sizeof(dktp_connection_state));

				if (prcv->pcns != NULL)
				{
					qsc_memutils_clear((uint8_t*)prcv->pcns, sizeof(dktp_connection_state));
					prcv->callback = receive_callback;

					addt = qsc_ipinfo_ipv4_address_any();
					qsc_socket_server_initialize(&prcv->pcns->target);
					qsc_socket_server_initialize(&srvs);

					serr = qsc_socket_server_listen_ipv4(&srvs, &prcv->pcns->target, &addt, DKTP_CLIENT_PORT);

					if (serr == qsc_socket_exception_success)
					{
						err = listener_start(lpk, rpk, prcv, send_func);
					}
					else
					{
						dktp_log_message(dktp_messages_connection_fail);
						err = dktp_error_connection_failure;
					}

					/* The listener owns its accepted and listening sockets. */
					dktp_connection_close(prcv->pcns, dktp_error_none, false);
					(void)qsc_socket_close_socket(&srvs);
					qsc_memutils_secure_erase(prcv->pcns, sizeof(dktp_connection_state));
					qsc_memutils_alloc_free(prcv->pcns);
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

	qsc_ipinfo_ipv6_address addt = { 0 };
	listener_receiver_state* prcv;
	qsc_socket srvs;
	qsc_socket_exceptions serr;
	dktp_errors err;
	bool logging;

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
				prcv->pcns = (dktp_connection_state*)qsc_memutils_malloc(sizeof(dktp_connection_state));

				if (prcv->pcns != NULL)
				{
					qsc_memutils_clear((uint8_t*)prcv->pcns, sizeof(dktp_connection_state));
					prcv->callback = receive_callback;

					addt = qsc_ipinfo_ipv6_address_any();
					qsc_socket_server_initialize(&prcv->pcns->target);
					qsc_socket_server_initialize(&srvs);

					serr = qsc_socket_server_listen_ipv6(&srvs, &prcv->pcns->target, &addt, DKTP_CLIENT_PORT);

					if (serr == qsc_socket_exception_success)
					{
						err = listener_start(lpk, rpk, prcv, send_func);
					}
					else
					{
						dktp_log_message(dktp_messages_connection_fail);
						err = dktp_error_connection_failure;
					}

					/* The listener owns its accepted and listening sockets. */
					dktp_connection_close(prcv->pcns, dktp_error_none, false);
					(void)qsc_socket_close_socket(&srvs);
					qsc_memutils_secure_erase(prcv->pcns, sizeof(dktp_connection_state));
					qsc_memutils_alloc_free(prcv->pcns);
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
