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

#include "kex.h"
#include "acp.h"
#include "encoding.h"
#include "intutils.h"
#include "memutils.h"
#include "rcs.h"
#include "sha3.h"
#include "socketserver.h"
#include "stringutils.h"
#include "timestamp.h"

/*! \brief Combined sequence and timestamp field length, in bytes. */
#define DKTP_KEX_SEQTIME_SIZE 16U

#if defined(DKTP_CONFIG_DILITHIUM_MCELIECE) || defined(DKTP_CONFIG_SPHINCS_MCELIECE)
/*! \brief McEliece handshake send and receive inactivity timeout, in milliseconds.
 * \details Allows additional time for variable-duration key generation and signing.
 * This is a provisional per-socket inactivity budget, not an overall handshake deadline.
 */
#	define DKTP_KEX_RECEIVE_TIMEOUT 120000
#else
/*! \brief Handshake send and receive inactivity timeout for other profiles, in milliseconds.
 * \details This is a per-socket inactivity budget, not an overall handshake deadline.
 */
#	define DKTP_KEX_RECEIVE_TIMEOUT 30000
#endif

/*! \brief Connect request message size in bytes. */
#define KEX_CONNECT_REQUEST_MESSAGE_SIZE (DKTP_KEX_CONNECT_REQUEST_MESSAGE_SIZE)
/*! \brief Connect request packet size in bytes. */
#define KEX_CONNECT_REQUEST_PACKET_SIZE (DKTP_HEADER_SIZE + KEX_CONNECT_REQUEST_MESSAGE_SIZE)
/*! \brief Connect response message size in bytes. */
#define KEX_CONNECT_RESPONSE_MESSAGE_SIZE (DKTP_KEX_CONNECT_RESPONSE_MESSAGE_SIZE)
/*! \brief Connect response packet size in bytes. */
#define KEX_CONNECT_RESPONSE_PACKET_SIZE (DKTP_HEADER_SIZE + KEX_CONNECT_RESPONSE_MESSAGE_SIZE)

/*! \brief Exchange request message size in bytes. */
#define KEX_EXCHANGE_REQUEST_MESSAGE_SIZE (DKTP_KEX_EXCHANGE_REQUEST_MESSAGE_SIZE)
/*! \brief Exchange request packet size in bytes. */
#define KEX_EXCHANGE_REQUEST_PACKET_SIZE (DKTP_HEADER_SIZE + KEX_EXCHANGE_REQUEST_MESSAGE_SIZE)
/*! \brief Exchange response message size in bytes. */
#define KEX_EXCHANGE_RESPONSE_MESSAGE_SIZE (DKTP_KEX_EXCHANGE_RESPONSE_MESSAGE_SIZE)
/*! \brief Exchange response packet size in bytes. */
#define KEX_EXCHANGE_RESPONSE_PACKET_SIZE (DKTP_HEADER_SIZE + KEX_EXCHANGE_RESPONSE_MESSAGE_SIZE)

/*! \brief Establish request message size in bytes. */
#define KEX_ESTABLISH_REQUEST_MESSAGE_SIZE (DKTP_KEX_ESTABLISH_MESSAGE_SIZE)
/*! \brief Establish request packet size in bytes. */
#define KEX_ESTABLISH_REQUEST_PACKET_SIZE (DKTP_HEADER_SIZE + KEX_ESTABLISH_REQUEST_MESSAGE_SIZE)
/*! \brief Establish response message size in bytes. */
#define KEX_ESTABLISH_RESPONSE_MESSAGE_SIZE (DKTP_KEX_ESTABLISH_MESSAGE_SIZE)
/*! \brief Establish response packet size in bytes. */
#define KEX_ESTABLISH_RESPONSE_PACKET_SIZE (DKTP_HEADER_SIZE + KEX_ESTABLISH_RESPONSE_MESSAGE_SIZE)

/*! \brief Check both initialized directions against the RCS-512 mode selected by the QSC headers.
 * \param cns: Borrowed connection under exclusive handshake ownership.
 * \return True when the linked QSC library uses the expected RCS-512 round count in each direction.
 * \note The asymmetric profile name does not encode this build option. QSC state layouts must match.
 */
static bool kex_rcs_profile_valid(const dktp_connection_state* cns)
{
#if defined(QSC_RCS_EXTENDED_ROUND_COUNTS)
	const size_t rounds = 30U;
#else
	const size_t rounds = 21U;
#endif

	return cns->txcpr.ctype == RCS512 && cns->rxcpr.ctype == RCS512 &&
		cns->txcpr.rounds == rounds && cns->rxcpr.rounds == rounds;
}

/*! \brief Read one bounded handshake frame before validating its header and advancing the sequence.
 * \param sock: Borrowed connected socket with an exclusive reader.
 * \param packet: Caller-owned packet with writable payload storage. Discard it on failure.
 * \param capacity: Available payload bytes, excluding the header.
 * \param flag: Expected ordinary packet type for the current stage.
 * \param msglen: Fixed ordinary payload length for the active profile, in bytes.
 * \return [dktp_errors] A framing or transport error, or dktp_error_none for a complete frame.
 * \warning The caller must invoke dktp_header_validate before using the frame. A one-byte
 * peer error is an unauthenticated diagnostic and can only terminate the exchange.
 */
static dktp_errors kex_receive_packet(const qsc_socket* sock, dktp_network_packet* packet, size_t capacity, dktp_flags flag, uint32_t msglen)
{
	uint8_t header[DKTP_HEADER_SIZE] = { 0U };
	size_t length;

	if (sock == NULL || packet == NULL || packet->pmessage == NULL || msglen < DKTP_ERROR_MESSAGE_SIZE || msglen > capacity)
	{
		return dktp_error_invalid_input;
	}

	if (qsc_socket_receive_all(sock, header, sizeof(header), qsc_socket_receive_flag_none) != sizeof(header))
	{
		return dktp_error_receive_failure;
	}

	dktp_packet_header_deserialize(header, packet);

	if (packet->flag == dktp_flag_error_condition)
	{
		length = DKTP_ERROR_MESSAGE_SIZE;
	}
	else if (packet->flag == flag)
	{
		length = msglen;
	}
	else
	{
		return dktp_error_invalid_request;
	}

	if (packet->msglen != length || qsc_socket_receive_all(sock, packet->pmessage, length, qsc_socket_receive_flag_none) != length)
	{
		return dktp_error_receive_failure;
	}

	return dktp_error_none;
}

/*! \brief Send a best-effort pre-establishment error on a connected socket.
 * \param sock: Borrowed connected socket; caller retains ownership.
 * \param error: Existing DKTP error to report.
 */
static void kex_send_network_error(const qsc_socket* sock, dktp_errors error)
{
	DKTP_ASSERT(sock != NULL);

	if (qsc_socket_is_connected(sock) == true)
	{
		dktp_network_packet resp = { 0 };
		uint8_t spct[DKTP_HEADER_SIZE + DKTP_ERROR_MESSAGE_SIZE] = { 0U };

		resp.pmessage = spct + DKTP_HEADER_SIZE;
		dktp_packet_error_message(&resp, error);
		dktp_packet_header_serialize(&resp, spct);
		(void)qsc_socket_send_all(sock, spct, sizeof(spct), qsc_socket_send_flag_none);
	}
}

/*
Legend:
← ↔ →		-Assignment and direction symbols
=, !=, ?=	-Equality operators; assign, not equals, evaluate
C			-The client host, initiates the exchange
S			-The server host, listens for a connection
-Edk		-The asymmetric decapsulation function and secret key
Eek			-The asymmetric encapsulation function and key
Ek, -Ek		-The symmetric encryption and decryption functions and key
G(λ, r)		-The asymmetric cipher key generation with parameter set and random source
H			-The hash function (SHA3)
KDF			-The key expansion function (SHAKE)
Ssk			-Sign data with the secret signature key
Vvk			-Verify a signature using the signature verification key
cfg			-The protocol configuration string
cprrx		-A receive channels symmetric cipher instance
cprtx		-A transmit channels symmetric cipher instance
cpt			-The symmetric ciphers cipher-text
cpta		-The asymmetric ciphers cipher-text
kid			-The intended responder key identifier
dk, ek		-Asymmetric cipher decapsulation and encapsulation keys
pssl, pssr	-The local and remote pre-shared symmetric keys
secl, secr	-The shared secret derived from asymmetric encapsulation and decapsulation
shpk		-The signed hash of the asymmetric cipher encapsulation-key
sk, vk		-The asymmetric signature signing and verification keys
sph			-The serialized packet header.
st			-The serialized packet sequence number and timestamp.
tckl, tckr	-The tunnel channel keys for the transmit/receive symmetric cipher instances
*/

/*
Connect Request:
The client hashes the serialized packet header, the responder key identifier and the configuration string.
hm = H(sph || kid || cfg)
The client signs the hm hash.
shm = Ssk(hm)
The client starts the transcript by hashing the signature hash.
sch = H(hm)
The client sends the kid, the config, and the signed hash to the server.
C{ kid || cfg || shm }->S
*/
/*! \brief Construct the existing client connection request.
 * \param kcs: Caller-owned client exchange state.
 * \param cns: Caller-owned connection state; exclusive access required.
 * \param packetout: Caller-owned output packet with sufficient profile-specific payload space.
 * \return [dktp_errors] The operation result; on failure abort the exchange and discard the output.
 */
static dktp_errors kex_client_connect_request(dktp_kex_client_state* kcs, dktp_connection_state* cns, dktp_network_packet* packetout)
{
	DKTP_ASSERT(kcs != NULL);
	DKTP_ASSERT(packetout != NULL);

	qsc_keccak_state kstate = { 0 };
	dktp_errors qerr;
	uint64_t tm;

	if (cns == NULL || packetout == NULL || packetout->pmessage == NULL)
	{
		return dktp_error_invalid_input;
	}

	if (kcs != NULL && packetout != NULL)
	{
		tm = qsc_timestamp_datetime_utc();
		
		if (tm <= kcs->expiration)
		{
			uint8_t hm[DKTP_HASH_SIZE] = { 0U };
			uint8_t sph[DKTP_HEADER_SIZE] = { 0U };
			size_t mlen;

			/* The client signs the intended responder key identifier and configuration with the header. */
			qsc_memutils_copy(packetout->pmessage, kcs->keyid, DKTP_KEYID_SIZE);
			qsc_memutils_copy(((uint8_t*)packetout->pmessage + DKTP_KEYID_SIZE), DKTP_CONFIG_STRING, DKTP_CONFIG_SIZE);
			/* assemble the connection-request packet */
			dktp_header_create(packetout, dktp_flag_connect_request, cns->txseq, KEX_CONNECT_REQUEST_MESSAGE_SIZE);

			/* serialize header, then hash/sign the header and message */
			dktp_packet_header_serialize(packetout, sph);
			qsc_sha3_initialize(&kstate);
			qsc_sha3_update(&kstate, qsc_keccak_rate_512, sph, DKTP_HEADER_SIZE);
			qsc_sha3_update(&kstate, qsc_keccak_rate_512, packetout->pmessage, DKTP_KEYID_SIZE + DKTP_CONFIG_SIZE);
			qsc_sha3_finalize(&kstate, qsc_keccak_rate_512, hm);

			/* sign the hash and add it to the message */
			mlen = 0U;
			if (dktp_signature_sign(packetout->pmessage + DKTP_KEYID_SIZE + DKTP_CONFIG_SIZE, &mlen, hm, DKTP_HASH_SIZE, kcs->sigkey, qsc_acp_generate) == false || mlen != DKTP_ASYMMETRIC_SIGNATURE_SIZE + DKTP_HASH_SIZE)
			{
				packetout->msglen = 0U;
				cns->exflag = dktp_flag_none;
				return dktp_error_general_failure;
			}

			/* 1) transcript hash stores the hash of the keyid and configuration string hash: sch = H(hm) */
			qsc_memutils_clear(kcs->schash, DKTP_HASH_SIZE);
			qsc_sha3_compute512(kcs->schash, hm, DKTP_HASH_SIZE);

			cns->exflag = dktp_flag_connect_request;
			qerr = dktp_error_none;
		}
		else
		{
			cns->exflag = dktp_flag_none;
			qerr = dktp_error_key_expired;
		}
	}
	else
	{
		cns->exflag = dktp_flag_none;
		qerr = dktp_error_invalid_input;
	}

	return qerr;
}

/*
Exchange Request:
The client verifies the flag, sequence number, valid-time timestamp, and message size of the connect response packet.
The client verifies the signature of the hash, then generates its own hash of the encapsulation key and serialized packet header, 
and compares it with the one contained in the message. 
If the hash matches, the client uses the encapsulation key to encapsulate a shared secret. 
If the hash does not match, the key exchange is aborted.
cond = Vvk(smh) = (true ?= ek : 0)
hmc = H(sph || ek)
cond = (hmc == hm) = (true ?= 1 : 0)
The client adds the signature hash to the transcript hash.
sch = H(sch || hm)
The client encapsulates a shared secret.
cpta = Eek(secl)
The client stores the shared secret (secl), which along with a second shared secret which will be used to generate the session keys.
The client generates an asymmetric encryption key-pair, stores the decapsulation key, hashes the encapsulation key, ciphertext, 
and serialized packet header, and then signs the hash using its asymmetric signature key.
ek, dk = G(r)
hm = H(sph || cpta || ek)
shm = Ssk(hm)
The client adds the message hash to the transcript hash.
sch = H(sch || hm)
The client sends a response message containing the signed hash of its encapsulation-key and 
cipher-text and serialized header, and a copy of the cipher-text and encapsulation key.
C{ cpta || ek || shm }-> S
*/
/*! \brief Process the connection response and construct the exchange request.
 * \param kcs: Caller-owned client exchange state.
 * \param cns: Caller-owned connection state; exclusive access required.
 * \param packetin: Borrowed input packet with the validated profile-specific payload.
 * \param packetout: Caller-owned output packet with sufficient profile-specific payload space.
 * \return [dktp_errors] The operation result; on failure abort the exchange and discard the output.
 */
static dktp_errors kex_client_exchange_request(dktp_kex_client_state* kcs, dktp_connection_state* cns, const dktp_network_packet* packetin, dktp_network_packet* packetout)
{
	DKTP_ASSERT(kcs != NULL);
	DKTP_ASSERT(packetin != NULL);
	DKTP_ASSERT(packetout != NULL);

	uint8_t hm[DKTP_HASH_SIZE] = { 0U };
	size_t mlen;
	size_t slen;
	dktp_errors qerr;

	if (cns == NULL || packetin == NULL || packetin->pmessage == NULL || packetout == NULL || packetout->pmessage == NULL)
	{
		return dktp_error_invalid_input;
	}

	if (kcs != NULL && packetin != NULL && packetout != NULL)
	{
		slen = 0U;
		mlen = DKTP_ASYMMETRIC_SIGNATURE_SIZE + DKTP_HASH_SIZE;

		/* verify the asymmetric signature */
		if (dktp_signature_verify(hm, &slen, packetin->pmessage, mlen, kcs->rverkey) == true && slen == DKTP_HASH_SIZE)
		{
			qsc_keccak_state kstate = { 0 };
			uint8_t hmc[DKTP_HASH_SIZE] = { 0U };
			uint8_t sph[DKTP_HEADER_SIZE] = { 0U };
			const uint8_t* pubk = packetin->pmessage + mlen;

			/* hash the public encapsulation key and header */
			dktp_packet_header_serialize(packetin, sph);
			qsc_sha3_initialize(&kstate);
			qsc_sha3_update(&kstate, qsc_keccak_rate_512, sph, DKTP_HEADER_SIZE);
			qsc_sha3_update(&kstate, qsc_keccak_rate_512, pubk, DKTP_ASYMMETRIC_ENCAPSULATION_KEY_SIZE);
			qsc_sha3_finalize(&kstate, qsc_keccak_rate_512, hmc);

			/* verify the public key hash */
			if (qsc_memutils_are_equal(hmc, hm, DKTP_HASH_SIZE) == true)
			{
				/* 2) update the transcript hash with the signature hash of the inbound pk_kem: sch = H(sch || hm) */
				qsc_sha3_initialize(&kstate);
				qsc_sha3_update(&kstate, qsc_keccak_rate_512, kcs->schash, DKTP_HASH_SIZE);
				qsc_sha3_update(&kstate, qsc_keccak_rate_512, hm, DKTP_HASH_SIZE);
				qsc_sha3_finalize(&kstate, qsc_keccak_rate_512, kcs->schash);

				/* generate, and encapsulate the secret */

				/* store the cipher-text in the message */
				if (dktp_cipher_encapsulate(kcs->secl, packetout->pmessage, pubk, qsc_acp_generate) == false)
				{
					packetout->msglen = 0U;
					cns->exflag = dktp_flag_none;
					return dktp_error_general_failure;
				}

				/* generate the asymmetric encryption key-pair */
				if (dktp_cipher_generate_keypair(kcs->enckey, kcs->deckey, qsc_acp_generate) == false)
				{
					packetout->msglen = 0U;
					cns->exflag = dktp_flag_none;
					return dktp_error_general_failure;
				}

				/* copy the public key to the message */
				qsc_memutils_copy(packetout->pmessage + DKTP_ASYMMETRIC_CIPHER_TEXT_SIZE, kcs->enckey, DKTP_ASYMMETRIC_ENCAPSULATION_KEY_SIZE);
					
				/* assemble the exchange-request packet */
				dktp_header_create(packetout, dktp_flag_exchange_request, cns->txseq, KEX_EXCHANGE_REQUEST_MESSAGE_SIZE);

				/* hash the public encapsulation key and packet header */
				dktp_packet_header_serialize(packetout, sph);
				qsc_sha3_initialize(&kstate);
				qsc_sha3_update(&kstate, qsc_keccak_rate_512, sph, DKTP_HEADER_SIZE);
				/* hash the public encapsulation key and cipher-text */
				qsc_sha3_update(&kstate, qsc_keccak_rate_512, packetout->pmessage, DKTP_ASYMMETRIC_CIPHER_TEXT_SIZE + DKTP_ASYMMETRIC_ENCAPSULATION_KEY_SIZE);
				qsc_sha3_finalize(&kstate, qsc_keccak_rate_512, hm);

				/* 3) update the transcript hash with the signature hash of the outbound pkkem + ciphertext: sch = H(sch || hm} */
				qsc_sha3_initialize(&kstate);
				qsc_sha3_update(&kstate, qsc_keccak_rate_512, kcs->schash, DKTP_HASH_SIZE);
				qsc_sha3_update(&kstate, qsc_keccak_rate_512, hm, DKTP_HASH_SIZE);
				qsc_sha3_finalize(&kstate, qsc_keccak_rate_512, kcs->schash);

				/* sign the hash and add it to the message */
				mlen = 0U;
				if (dktp_signature_sign(packetout->pmessage + DKTP_ASYMMETRIC_CIPHER_TEXT_SIZE + DKTP_ASYMMETRIC_ENCAPSULATION_KEY_SIZE, &mlen, hm, DKTP_HASH_SIZE, kcs->sigkey, qsc_acp_generate) == false || mlen != DKTP_ASYMMETRIC_SIGNATURE_SIZE + DKTP_HASH_SIZE)
				{
					packetout->msglen = 0U;
					cns->exflag = dktp_flag_none;
					return dktp_error_general_failure;
				}

				qerr = dktp_error_none;
				cns->exflag = dktp_flag_exchange_request;
			}
			else
			{
				cns->exflag = dktp_flag_none;
				qerr = dktp_error_verify_failure;
			}
		}
		else
		{
			cns->exflag = dktp_flag_none;
			qerr = dktp_error_authentication_failure;
		}
	}
	else
	{
		cns->exflag = dktp_flag_none;
		qerr = dktp_error_invalid_input;
	}

	return qerr;
}

/*
The client verifies the flag, sequence number, valid-time timestamp, and message size of the exchange response packet.
The client verifies the signature of the hash, then generates its own hash of the cipher-text and packet header, 
and compares it with the one contained in the message. 
If the hash matches, the client decapsulates the shared secret (secb). If the hash comparison fails,
the key exchange is aborted.
cond = Vvk(hm) = (true ?= cptb : 0)
hmc = H(sph || cptb)
cond = (hmc == hm) = (true ?= 1 : 0)
The client adds the message hash to the transcript hash.
sch = H(sch || hm)
The client decrypts the asymmetric shared secret.
secb = -Edk(cptb)
The client combines the asymmetric shared secrets with the pre-shared secrets to create the transmit and receive session keys, 
and nonces, independently keying each channel of the communications stream.
kl, nl = KDF(secl, pssr)
kr, nr = KDF(secr, pssl)
The receive and transmit channel ciphers are initialized.
cprrx(kr, nr)
cprtx(kl, nl)
The client encrypts the transcript hash with the tx cipher, adding the serialized packet header 
to the additional data of the cipher MAC.
cpt = Ek(sch)
The client adds the ciphertext to the transcript hash.
sch = H(sch || cpt)
In the event of an error, the client sends an error message to the server, aborting the exchange and terminating the connection on both hosts.
C{ cpt }-> S
*/
/*! \brief Process the exchange response and construct the establishment request.
 * \param kcs: Caller-owned client exchange state.
 * \param cns: Caller-owned connection state; exclusive access required.
 * \param packetin: Borrowed input packet with the validated profile-specific payload.
 * \param packetout: Caller-owned output packet with sufficient profile-specific payload space.
 * \return [dktp_errors] The operation result; on failure abort the exchange and discard the output.
 */
static dktp_errors kex_client_establish_request(dktp_kex_client_state* kcs, dktp_connection_state* cns, const dktp_network_packet* packetin, dktp_network_packet* packetout)
{
	DKTP_ASSERT(kcs != NULL);
	DKTP_ASSERT(packetin != NULL);
	DKTP_ASSERT(packetout != NULL);

	dktp_errors qerr;
	uint8_t hm[DKTP_HASH_SIZE] = { 0U };
	size_t mlen;
	size_t slen;

	if (cns == NULL || packetin == NULL || packetin->pmessage == NULL || packetout == NULL || packetout->pmessage == NULL)
	{
		return dktp_error_invalid_input;
	}

	if (kcs != NULL && packetin != NULL && packetout != NULL)
	{
		slen = 0U;
		mlen = DKTP_ASYMMETRIC_SIGNATURE_SIZE + DKTP_HASH_SIZE;

		/* verify the asymmetric signature */
		if (dktp_signature_verify(hm, &slen, packetin->pmessage + DKTP_ASYMMETRIC_CIPHER_TEXT_SIZE, mlen, kcs->rverkey) == true && slen == DKTP_HASH_SIZE)
		{
			qsc_keccak_state kstate = { 0 };
			uint8_t hmc[DKTP_HASH_SIZE] = { 0U };
			uint8_t secr[DKTP_SECRET_SIZE] = { 0U };
			uint8_t sph[DKTP_HEADER_SIZE] = { 0U };

			/* hash the public encapsulation key and header */
			dktp_packet_header_serialize(packetin, sph);
			qsc_sha3_initialize(&kstate);
			qsc_sha3_update(&kstate, qsc_keccak_rate_512, sph, DKTP_HEADER_SIZE);
			qsc_sha3_update(&kstate, qsc_keccak_rate_512, packetin->pmessage, DKTP_ASYMMETRIC_CIPHER_TEXT_SIZE);
			qsc_sha3_finalize(&kstate, qsc_keccak_rate_512, hmc);

			/* verify the cipher-text hash */
			if (qsc_memutils_are_equal(hmc, hm, DKTP_HASH_SIZE) == true)
			{
				/* 4) update the transcript hash with the signature hash of the inbound ciphertext: sch = H(sch || hm) */
				qsc_sha3_initialize(&kstate);
				qsc_sha3_update(&kstate, qsc_keccak_rate_512, kcs->schash, DKTP_HASH_SIZE);
				qsc_sha3_update(&kstate, qsc_keccak_rate_512, hm, DKTP_HASH_SIZE);
				qsc_sha3_finalize(&kstate, qsc_keccak_rate_512, kcs->schash);

				if (dktp_cipher_decapsulate(secr, packetin->pmessage, kcs->deckey) == true)
				{
					uint8_t prnd[(QSC_KECCAK_512_RATE * 2U)] = { 0U };		

					/* initialize cSHAKE tckr = H(secl, pssr) */
					qsc_cshake_initialize(&kstate, qsc_keccak_rate_512, kcs->secl, DKTP_SECRET_SIZE, (const uint8_t*)DKTP_TX_CHANNEL_IDENTITY, DKTP_CHANNEL_IDENTITY_LENGTH - 1U, kcs->pssr, DKTP_SECRET_SIZE);
					qsc_cshake_squeezeblocks(&kstate, qsc_keccak_rate_512, prnd, 2U);
					qsc_memutils_secure_erase(&kstate, sizeof(qsc_keccak_state));

					/* initialize the symmetric cipher, and raise client channel-1 tx */
					qsc_rcs_keyparams kp = { 0 };
					kp.key = prnd;
					kp.keylen = DKTP_SYMMETRIC_KEY_SIZE;
					kp.nonce = prnd + DKTP_SYMMETRIC_KEY_SIZE;
					kp.info = NULL;
					kp.infolen = 0U;
					qsc_rcs_initialize(&cns->txcpr, &kp, true);

					/* pssl = H(pssl, tckl) */
					qsc_cshake512_compute(kcs->pssl, DKTP_SECRET_SIZE, kcs->pssl, DKTP_SECRET_SIZE, NULL, 0U, prnd, DKTP_SECRET_SIZE);

					/* initialize cSHAKE tckl = H(secr, pssl) */
					qsc_cshake_initialize(&kstate, qsc_keccak_rate_512, secr, DKTP_SECRET_SIZE, (const uint8_t*)DKTP_RX_CHANNEL_IDENTITY, DKTP_CHANNEL_IDENTITY_LENGTH - 1U, kcs->pssl, DKTP_SECRET_SIZE);
					qsc_memutils_secure_erase(secr, sizeof(secr));
					qsc_cshake_squeezeblocks(&kstate, qsc_keccak_rate_512, prnd, 2U);
					qsc_memutils_secure_erase(&kstate, sizeof(qsc_keccak_state));

					/* initialize the symmetric cipher, and raise client channel-1 rx */
					kp.key = prnd;
					kp.keylen = DKTP_SYMMETRIC_KEY_SIZE;
					kp.nonce = prnd + DKTP_SYMMETRIC_KEY_SIZE;
					kp.info = NULL;
					kp.infolen = 0U;
					qsc_rcs_initialize(&cns->rxcpr, &kp, false);
					qsc_memutils_secure_erase((uint8_t*)&kp, sizeof(qsc_rcs_keyparams));

					/* pssr = H(pssr, tckr) */
					qsc_cshake512_compute(kcs->pssr, DKTP_SECRET_SIZE, kcs->pssr, DKTP_SECRET_SIZE, NULL, 0U, prnd, DKTP_SECRET_SIZE);
					qsc_memutils_secure_erase(prnd, sizeof(prnd));

					if (!kex_rcs_profile_valid(cns))
					{
						packetout->msglen = 0U;
						cns->exflag = dktp_flag_none;
						return dktp_error_unknown_protocol;
					}

					/* assemble the establish-request packet */
					dktp_header_create(packetout, dktp_flag_establish_request, cns->txseq, KEX_ESTABLISH_REQUEST_MESSAGE_SIZE);

					/* encrypt and add schash to establish request */
					dktp_packet_header_serialize(packetout, sph);
					qsc_rcs_set_associated(&cns->txcpr, sph, DKTP_HEADER_SIZE);

					if (qsc_rcs_transform(&cns->txcpr, packetout->pmessage, kcs->schash, DKTP_HASH_SIZE) == false)
					{
						packetout->msglen = 0U;
						cns->exflag = dktp_flag_none;
						return dktp_error_establish_failure;
					}

					/* 5) hash the outbound ciphertext into the transcript hash sch = H(sch || cpt) */
					qsc_sha3_initialize(&kstate);
					qsc_sha3_update(&kstate, qsc_keccak_rate_512, kcs->schash, DKTP_HASH_SIZE);
					qsc_sha3_update(&kstate, qsc_keccak_rate_512, packetout->pmessage, packetout->msglen);
					qsc_sha3_finalize(&kstate, qsc_keccak_rate_512, kcs->schash);

					qerr = dktp_error_none;
					cns->exflag = dktp_flag_establish_request;
				}
				else
				{
					cns->exflag = dktp_flag_none;
					qerr = dktp_error_decapsulation_failure;
				}
			}
			else
			{
				cns->exflag = dktp_flag_none;
				qerr = dktp_error_verify_failure;
			}
		}
		else
		{
			cns->exflag = dktp_flag_none;
			qerr = dktp_error_authentication_failure;
		}
	}
	else
	{
		cns->exflag = dktp_flag_none;
		qerr = dktp_error_invalid_input;
	}

	return qerr;
}

/*
Establish Verify:
The client verifies the packet flag, sequence number, valid-time timestamp, and message size of the establish response packet.
The client uses the rx cipher instance, adding the serialized establish response packet header to the AD and decrypting the ciphertext.
hm = -Ek(cpt)
cond = (hm == sch) = (true ?= 1 : 0)
The session transcript is compared to the decrypted message for equivalence.
If the hashes matches, both sides have confirmed that the encrypted tunnel has been established.
Otherwise the tunnel is in an error state indicated by the message, and the tunnel is torn down on both sides. 
The client sets the operational state to session established, and is now ready to process data.
*/
/*! \brief Verify the server establishment confirmation.
 * \param kcs: Caller-owned client exchange state.
 * \param cns: Caller-owned connection state; exclusive access required.
 * \param packetin: Borrowed input packet with the validated profile-specific payload.
 * \return [dktp_errors] The operation result; on failure abort the exchange and discard the output.
 */
static dktp_errors kex_client_establish_verify(dktp_kex_client_state* kcs, dktp_connection_state* cns, const dktp_network_packet* packetin)
{
	DKTP_ASSERT(kcs != NULL);
	DKTP_ASSERT(packetin != NULL);

	dktp_errors qerr;

	if (cns == NULL || packetin == NULL || packetin->pmessage == NULL)
	{
		return dktp_error_invalid_input;
	}

	if (kcs != NULL && packetin != NULL)
	{
		uint8_t hm[DKTP_HASH_SIZE] = { 0U };
		uint8_t sph[DKTP_HEADER_SIZE] = { 0U };

		/* decrypt and verify the server schash */
		dktp_packet_header_serialize(packetin, sph);
		qsc_rcs_set_associated(&cns->rxcpr, sph, DKTP_HEADER_SIZE);

		if (qsc_rcs_transform(&cns->rxcpr, hm, packetin->pmessage, DKTP_HASH_SIZE) == true)
		{
			/* verify the server schash */
			if (qsc_memutils_are_equal(hm, kcs->schash, DKTP_HASH_SIZE) == true)
			{
				cns->exflag = dktp_flag_session_established;
				qerr = dktp_error_none;
			}
			else
			{
				qerr = dktp_error_verify_failure;
			}
		}
		else
		{
			qerr = dktp_error_decryption_failure;
		}
	}
	else
	{
		qerr = dktp_error_invalid_input;
	}

	return qerr;
}

/*
The server verifies the packet flag, sequence number, valid-time timestamp, and message size of the connect request packet.
The server responds with either an error message, or a connect response packet.
Any error during the key exchange will generate an error-packet sent to the remote host, which will trigger a tear down of the exchange, 
and the network connection on both sides.
The server first checks the packet header including the valid-time timestamp.
The server checks the configuration and verifies the signature with the client's preselected verification key.
hm = Vvk(shm)
The server compares the signed hash with the hash of the header, responder key identifier and configuration.
hm ?= H(sph || kid || cfg)
The server initializes the transcript from the verified hash.
sch = H(hm)
The server then generates an asymmetric encryption key-pair, stores the private key.
ek,sk = G(r)
The server hashes the public encapsulation key and serialized outbound packet header.
hm = H(sph || ek)
The server signs the hash of the public encapsulation key.
shm = Ssk(hm)
The server adds signature hash to the message transcript.
sch = H(sch || hm)
The server sends a connect response message containing a signed hash of the public asymmetric encapsulation-key, 
and a copy of that key.
S{ shm || ek }-> C 
*/
/*! \brief Process the connection request and construct the server response.
 * \param kss: Caller-owned server exchange state.
 * \param cns: Caller-owned connection state; exclusive access required.
 * \param packetin: Borrowed input packet with the validated profile-specific payload.
 * \param packetout: Caller-owned output packet with sufficient profile-specific payload space.
 * \return [dktp_errors] The operation result; on failure abort the exchange and discard the output.
 */
static dktp_errors kex_server_connect_response(dktp_kex_server_state* kss, dktp_connection_state* cns, const dktp_network_packet* packetin, dktp_network_packet* packetout)
{
	DKTP_ASSERT(cns != NULL);
	DKTP_ASSERT(kss != NULL);
	DKTP_ASSERT(packetin != NULL);
	DKTP_ASSERT(packetout != NULL);

	dktp_errors qerr;

	qerr = dktp_error_none;

	if (cns == NULL || packetin == NULL || packetin->pmessage == NULL || packetout == NULL || packetout->pmessage == NULL)
	{
		return dktp_error_invalid_input;
	}

	if (cns != NULL && kss != NULL && packetin != NULL && packetout != NULL)
	{
		uint64_t tm;

		tm = qsc_timestamp_datetime_utc();

		/* check the keys expiration date */
		if (tm <= kss->expiration)
		{
			char confs[DKTP_CONFIG_SIZE] = { 0 };
			size_t clen;

			clen = qsc_stringutils_string_size(DKTP_CONFIG_STRING);

			/* get a copy of the configuration string */
			qsc_memutils_copy(confs, packetin->pmessage + DKTP_KEYID_SIZE, clen);
			
			/* compare the state configuration string to the message configuration string */
			if (qsc_stringutils_compare_strings(confs, DKTP_CONFIG_STRING, clen) == true)
			{
				uint8_t hm[DKTP_HASH_SIZE] = { 0U };
				size_t mlen;
				size_t slen;

				slen = 0U;
				mlen = DKTP_ASYMMETRIC_SIGNATURE_SIZE + DKTP_HASH_SIZE;

				/* verify the asymmetric signature */
				if (dktp_signature_verify(hm, &slen, packetin->pmessage + DKTP_KEYID_SIZE + DKTP_CONFIG_SIZE, mlen, kss->rverkey) == true && slen == DKTP_HASH_SIZE)
				{
					qsc_keccak_state kstate = { 0 };
					uint8_t hmc[DKTP_HASH_SIZE] = { 0U };
					uint8_t sph[DKTP_HEADER_SIZE] = { 0U };

					/* serialize header, then hash/sign the header and message */
					dktp_packet_header_serialize(packetin, sph);
					qsc_sha3_initialize(&kstate);
					qsc_sha3_update(&kstate, qsc_keccak_rate_512, sph, DKTP_HEADER_SIZE);
					qsc_sha3_update(&kstate, qsc_keccak_rate_512, packetin->pmessage, DKTP_KEYID_SIZE + DKTP_CONFIG_SIZE);
					qsc_sha3_finalize(&kstate, qsc_keccak_rate_512, hmc);

					/* verify the message hash */
					if (qsc_memutils_are_equal(hm, hmc, DKTP_HASH_SIZE) == true)
					{
						/* 1) start the transcript hash with the keyid and configuration string hash; pkh = H(hm) */
						qsc_memutils_clear(kss->schash, DKTP_HASH_SIZE);
						qsc_sha3_compute512(kss->schash, hm, DKTP_HASH_SIZE);

						/* initialize the packet and asymmetric encryption keys */
						qsc_memutils_secure_erase(kss->enckey, DKTP_ASYMMETRIC_ENCAPSULATION_KEY_SIZE);
						qsc_memutils_secure_erase(kss->deckey, DKTP_ASYMMETRIC_DECAPSULATION_KEY_SIZE);

						/* generate the asymmetric encryption key-pair */
						if (dktp_cipher_generate_keypair(kss->enckey, kss->deckey, qsc_acp_generate) == false)
						{
							packetout->msglen = 0U;
							cns->exflag = dktp_flag_none;
							return dktp_error_general_failure;
						}

						/* assemble the connection-response packet */
						dktp_header_create(packetout, dktp_flag_connect_response, cns->txseq, KEX_CONNECT_RESPONSE_MESSAGE_SIZE);

						/* hash the public encapsulation key and header */
						dktp_packet_header_serialize(packetout, sph);
						qsc_sha3_initialize(&kstate);
						qsc_sha3_update(&kstate, qsc_keccak_rate_512, sph, DKTP_HEADER_SIZE);
						qsc_sha3_update(&kstate, qsc_keccak_rate_512, kss->enckey, DKTP_ASYMMETRIC_ENCAPSULATION_KEY_SIZE);
						qsc_sha3_finalize(&kstate, qsc_keccak_rate_512, hm);

						/* 2) update the transcript hash with the hash of the outbound pkkem: sch = H(sch || hm) */
						qsc_sha3_initialize(&kstate);
						qsc_sha3_update(&kstate, qsc_keccak_rate_512, kss->schash, DKTP_HASH_SIZE);
						qsc_sha3_update(&kstate, qsc_keccak_rate_512, hm, DKTP_HASH_SIZE);
						qsc_sha3_finalize(&kstate, qsc_keccak_rate_512, kss->schash);

						/* sign the hash and add it to the message */
						mlen = 0U;
						if (dktp_signature_sign(packetout->pmessage, &mlen, hm, DKTP_HASH_SIZE, kss->sigkey, qsc_acp_generate) == false || mlen != DKTP_ASYMMETRIC_SIGNATURE_SIZE + DKTP_HASH_SIZE)
						{
							packetout->msglen = 0U;
							cns->exflag = dktp_flag_none;
							return dktp_error_general_failure;
						}

						/* copy the public key to the message */
						qsc_memutils_copy(((uint8_t*)packetout->pmessage + mlen), kss->enckey, DKTP_ASYMMETRIC_ENCAPSULATION_KEY_SIZE);

						qerr = dktp_error_none;
						cns->exflag = dktp_flag_connect_response;
					}
					else
					{
						cns->exflag = dktp_flag_none;
						qerr = dktp_error_verify_failure;
					}
				}
				else
				{
					cns->exflag = dktp_flag_none;
					qerr = dktp_error_authentication_failure;
				}
			}
			else
			{
				cns->exflag = dktp_flag_none;
				qerr = dktp_error_unknown_protocol;
			}
		}
		else
		{
			cns->exflag = dktp_flag_none;
			qerr = dktp_error_key_expired;
		}
	}
	else
	{
		cns->exflag = dktp_flag_none;
		qerr = dktp_error_invalid_input;
	}

	return qerr;
}

/*
Exchange Response:
The server verifies the packet flag, sequence number, valid-time timestamp, and message size of the exchange request packet.
The server verifies the signature of the hash, then generates its own hash of the encapsulation key, ciphertext, and serialized header, 
and compares it with the one contained in the message.
If the hash matches, the client uses the encapsulation key to encapsulate a shared secret.
If the hash does not match, the key exchange is aborted.
cond = Vvk(smh) = (true ?= ek : 0)
hmc = H(sph || cpta || ek)
cond = (hmc == hm) = (true ?= 1 : 0)
The server adds the signature hash to the transcript hash.
sch = H(sch || hm)
The server decapsulates the second shared-secret, and stores the secret (secr).
secr = -Edk(cpta)
The server generates a ciphertext and the second shared secret (secl) using the clients public encapsulation key.
cptb = Eek(secl)
The server hashes the ciphertext and serialized packet header and signs the hash.
hm = H(sph || cptb)
shm = Ssk(hm)
The server adds the signature hash to the message transcript.
sch = H(sch || hm)
The server combines the asymmetric shared secrets with the pre-shared secrets to create the transmit and receive session keys,
and nonces, independently keying each channel of the communications stream.
kl, nl = KDF(secl, pssr)
kr, nr = KDF(secr, pssl)
The receive and transmit channel ciphers are initialized.
cprrx(kr, nr)
cprtx(kl, nl)
The server sends the signed hash of the cipher-text, and the cipher-text to the client.
S{ shm || cptb }-> C
*/
/*! \brief Process the exchange request and construct the server response.
 * \param kss: Caller-owned server exchange state.
 * \param cns: Caller-owned connection state; exclusive access required.
 * \param packetin: Borrowed input packet with the validated profile-specific payload.
 * \param packetout: Caller-owned output packet with sufficient profile-specific payload space.
 * \return [dktp_errors] The operation result; on failure abort the exchange and discard the output.
 */
static dktp_errors kex_server_exchange_response(dktp_kex_server_state* kss, dktp_connection_state* cns, const dktp_network_packet* packetin, dktp_network_packet* packetout)
{
	DKTP_ASSERT(kss != NULL);
	DKTP_ASSERT(packetin != NULL);
	DKTP_ASSERT(packetout != NULL);

	dktp_errors qerr;

	if (cns == NULL || packetin == NULL || packetin->pmessage == NULL || packetout == NULL || packetout->pmessage == NULL)
	{
		return dktp_error_invalid_input;
	}

	if (kss != NULL && packetin != NULL && packetout != NULL)
	{
		uint8_t khash[DKTP_HASH_SIZE] = { 0U };
		size_t mlen;
		size_t slen;

		slen = 0;
		mlen = DKTP_ASYMMETRIC_SIGNATURE_SIZE + DKTP_HASH_SIZE;

		/* verify the asymmetric signature */
		if (dktp_signature_verify(khash, &slen, packetin->pmessage + DKTP_ASYMMETRIC_CIPHER_TEXT_SIZE + DKTP_ASYMMETRIC_ENCAPSULATION_KEY_SIZE, mlen, kss->rverkey) == true && slen == DKTP_HASH_SIZE)
		{
			qsc_keccak_state kstate = { 0 };
			uint8_t hm[DKTP_HASH_SIZE] = { 0U };
			uint8_t sph[DKTP_HEADER_SIZE] = { 0U };

			/* hash the public encapsulation key and header */
			dktp_packet_header_serialize(packetin, sph);
			qsc_sha3_initialize(&kstate);
			qsc_sha3_update(&kstate, qsc_keccak_rate_512, sph, DKTP_HEADER_SIZE);
			qsc_sha3_update(&kstate, qsc_keccak_rate_512, packetin->pmessage, DKTP_ASYMMETRIC_CIPHER_TEXT_SIZE + DKTP_ASYMMETRIC_ENCAPSULATION_KEY_SIZE);
			qsc_sha3_finalize(&kstate, qsc_keccak_rate_512, hm);

			/* verify the public key hash */
			if (qsc_memutils_are_equal(hm, khash, DKTP_HASH_SIZE) == true)
			{
				uint8_t secl[DKTP_SECRET_SIZE] = { 0U };
				uint8_t secr[DKTP_SECRET_SIZE] = { 0U };

				/* 3) update the transcript hash with the signature hash of the inbound pkkem + ciphertext: sch = H(sch || hm) */
				qsc_sha3_initialize(&kstate);
				qsc_sha3_update(&kstate, qsc_keccak_rate_512, kss->schash, DKTP_HASH_SIZE);
				qsc_sha3_update(&kstate, qsc_keccak_rate_512, hm, DKTP_HASH_SIZE);
				qsc_sha3_finalize(&kstate, qsc_keccak_rate_512, kss->schash);

				if (dktp_cipher_decapsulate(secr, packetin->pmessage, kss->deckey) == true)
				{
					uint8_t prnd[(QSC_KECCAK_512_RATE * 2U)] = { 0U };

					/* generate, and encapsulate the secret and store the cipher-text in the message */
					if (dktp_cipher_encapsulate(secl, packetout->pmessage, packetin->pmessage + DKTP_ASYMMETRIC_CIPHER_TEXT_SIZE, qsc_acp_generate) == false)
					{
						qsc_memutils_secure_erase(secl, sizeof(secl));
						qsc_memutils_secure_erase(secr, sizeof(secr));
						packetout->msglen = 0U;
						cns->exflag = dktp_flag_none;
						return dktp_error_general_failure;
					}

					/* assemble the exchange-response packet */
					dktp_header_create(packetout, dktp_flag_exchange_response, cns->txseq, KEX_EXCHANGE_RESPONSE_MESSAGE_SIZE);
					
					/* hash the ciphertext and header */
					dktp_packet_header_serialize(packetout, sph);
					qsc_sha3_initialize(&kstate);
					qsc_sha3_update(&kstate, qsc_keccak_rate_512, sph, DKTP_HEADER_SIZE);
					qsc_sha3_update(&kstate, qsc_keccak_rate_512, packetout->pmessage, DKTP_ASYMMETRIC_CIPHER_TEXT_SIZE);
					qsc_sha3_finalize(&kstate, qsc_keccak_rate_512, hm);

					/* 4) update the transcript hash with the signature hash of the outbound ciphertext */
					qsc_sha3_initialize(&kstate);
					qsc_sha3_update(&kstate, qsc_keccak_rate_512, kss->schash, DKTP_HASH_SIZE);
					qsc_sha3_update(&kstate, qsc_keccak_rate_512, hm, DKTP_HASH_SIZE);
					qsc_sha3_finalize(&kstate, qsc_keccak_rate_512, kss->schash);

					/* sign the hash and add it to the message */
					mlen = 0U;
					if (dktp_signature_sign(packetout->pmessage + DKTP_ASYMMETRIC_CIPHER_TEXT_SIZE, &mlen, hm, DKTP_HASH_SIZE, kss->sigkey, qsc_acp_generate) == false || mlen != DKTP_ASYMMETRIC_SIGNATURE_SIZE + DKTP_HASH_SIZE)
					{
						qsc_memutils_secure_erase(secl, sizeof(secl));
						qsc_memutils_secure_erase(secr, sizeof(secr));
						packetout->msglen = 0U;
						cns->exflag = dktp_flag_none;
						return dktp_error_general_failure;
					}
					
					/* initialize cSHAKE tckl = H(secr, pssl) */
					qsc_cshake_initialize(&kstate, qsc_keccak_rate_512, secr, DKTP_SECRET_SIZE, (const uint8_t*)DKTP_TX_CHANNEL_IDENTITY, DKTP_CHANNEL_IDENTITY_LENGTH - 1U, kss->pssl, DKTP_SECRET_SIZE);
					qsc_cshake_squeezeblocks(&kstate, qsc_keccak_rate_512, prnd, 2U);
					qsc_memutils_secure_erase(secr, sizeof(secr));

					/* initialize the symmetric cipher, and raise client channel-1 tx */
					qsc_rcs_keyparams kp = { 0 };
					kp.key = prnd;
					kp.keylen = DKTP_SYMMETRIC_KEY_SIZE;
					kp.nonce = prnd + DKTP_SYMMETRIC_KEY_SIZE;
					kp.info = NULL;
					kp.infolen = 0U;
					qsc_rcs_initialize(&cns->rxcpr, &kp, false);

					/* pssr = H(pssr, tckr) */
					qsc_cshake512_compute(kss->pssr, DKTP_SECRET_SIZE, kss->pssr, DKTP_SECRET_SIZE, NULL, 0, prnd, DKTP_SECRET_SIZE);

					/* initialize cSHAKE tckr = H(secl, pssr) */
					qsc_cshake_initialize(&kstate, qsc_keccak_rate_512, secl, DKTP_SECRET_SIZE, (const uint8_t*)DKTP_RX_CHANNEL_IDENTITY, DKTP_CHANNEL_IDENTITY_LENGTH - 1U, kss->pssr, DKTP_SECRET_SIZE);
					qsc_cshake_squeezeblocks(&kstate, qsc_keccak_rate_512, prnd, 2U);
					qsc_memutils_secure_erase(secl, sizeof(secl));

					/* initialize the symmetric cipher, and raise client channel-1 rx */
					kp.key = prnd;
					kp.keylen = DKTP_SYMMETRIC_KEY_SIZE;
					kp.nonce = prnd + DKTP_SYMMETRIC_KEY_SIZE;
					kp.info = NULL;
					kp.infolen = 0U;
					qsc_rcs_initialize(&cns->txcpr, &kp, true);
					qsc_memutils_secure_erase((uint8_t*)&kp, sizeof(qsc_rcs_keyparams));

					/* pssl = H(pssl, tckl) */
					qsc_cshake512_compute(kss->pssl, DKTP_SECRET_SIZE, kss->pssl, DKTP_SECRET_SIZE, NULL, 0, prnd, DKTP_SECRET_SIZE);
					qsc_memutils_secure_erase(prnd, sizeof(prnd));
					qsc_memutils_secure_erase(&kstate, sizeof(qsc_keccak_state));

					if (!kex_rcs_profile_valid(cns))
					{
						packetout->msglen = 0U;
						cns->exflag = dktp_flag_none;
						return dktp_error_unknown_protocol;
					}

					qerr = dktp_error_none;
					cns->exflag = dktp_flag_exchange_response;
				}
				else
				{
					cns->exflag = dktp_flag_none;
					qerr = dktp_error_decapsulation_failure;
				}
			}
			else
			{
				cns->exflag = dktp_flag_none;
				qerr = dktp_error_hash_invalid;
			}
		}
		else
		{
			cns->exflag = dktp_flag_none;
			qerr = dktp_error_authentication_failure;
		}
	}
	else
	{
		cns->exflag = dktp_flag_none;
		qerr = dktp_error_invalid_input;
	}

	return qerr;
}

/*
Establish Response:
The server verifies the packet flag, sequence number, valid-time timestamp, and message size of the establish request packet.
If the flag is set to establish request, the server sends an empty message back to the client 
with the establish response flag set. 
Otherwise the tunnel is in an error state indicated in the message, and the tunnel is torn down on both sides. 
The server sets the operational state to session established, and is now ready to process data.
The server uses the rx cipher to decrypt the message, adding the serialized packet header to the additional data of the cipher MAC. 
The decrypted session transcript is compared to a hash of the local session transcript for equivalence. 
If the transcript is verified, the server hashes the session transcript and the ciphertext and encrypts it with the tx cipher,
adding the serialized establish response packet header to the AD of the tx cipher.
sch = H(sch || cpt)
cpt = Ek(sch)
S{ cpt }-> C
*/
/*! \brief Process the establishment request and construct the confirmation.
 * \param kss: Caller-owned server exchange state.
 * \param cns: Caller-owned connection state; exclusive access required.
 * \param packetin: Borrowed input packet with the validated profile-specific payload.
 * \param packetout: Caller-owned output packet with sufficient profile-specific payload space.
 * \return [dktp_errors] The operation result; on failure abort the exchange and discard the output.
 */
static dktp_errors kex_server_establish_response(dktp_kex_server_state* kss, dktp_connection_state* cns, const dktp_network_packet* packetin, dktp_network_packet* packetout)
{
	DKTP_ASSERT(kss != NULL);
	DKTP_ASSERT(cns != NULL);
	DKTP_ASSERT(packetin != NULL);
	DKTP_ASSERT(packetout != NULL);
	
	dktp_errors qerr;

	qerr = dktp_error_invalid_input;

	if (cns == NULL || packetin == NULL || packetin->pmessage == NULL || packetout == NULL || packetout->pmessage == NULL)
	{
		return dktp_error_invalid_input;
	}

	if (kss != NULL && cns != NULL && packetin != NULL && packetout != NULL)
	{
		uint8_t hm[DKTP_HASH_SIZE] = { 0U };
		uint8_t sph[DKTP_HEADER_SIZE] = { 0U };

		/* decrypt and verify the schash */
		dktp_packet_header_serialize(packetin, sph);
		qsc_rcs_set_associated(&cns->rxcpr, sph, DKTP_HEADER_SIZE);

		if (qsc_rcs_transform(&cns->rxcpr, hm, packetin->pmessage, DKTP_HASH_SIZE) == true)
		{
			qsc_keccak_state kstate = { 0 };

			/* verify the schash */
			if (qsc_memutils_are_equal(hm, kss->schash, DKTP_HASH_SIZE) == true)
			{
				/* assemble the establish-response packet */
				dktp_header_create(packetout, dktp_flag_establish_response, cns->txseq, KEX_ESTABLISH_RESPONSE_MESSAGE_SIZE);

				/* 5) add the ciphertext to the transcript hash: sch = H(sch || cpt) */
				qsc_sha3_initialize(&kstate);
				qsc_sha3_update(&kstate, qsc_keccak_rate_512, kss->schash, DKTP_HASH_SIZE);
				qsc_sha3_update(&kstate, qsc_keccak_rate_512, packetin->pmessage, packetin->msglen);
				qsc_sha3_finalize(&kstate, qsc_keccak_rate_512, kss->schash);

				dktp_packet_header_serialize(packetout, sph);
				qsc_rcs_set_associated(&cns->txcpr, sph, DKTP_HEADER_SIZE);
				if (qsc_rcs_transform(&cns->txcpr, packetout->pmessage, kss->schash, DKTP_HASH_SIZE) == false)
				{
					packetout->msglen = 0U;
					cns->exflag = dktp_flag_none;
					return dktp_error_establish_failure;
				}
				qerr = dktp_error_none;
				cns->exflag = dktp_flag_session_established;
			}
			else
			{
				cns->exflag = dktp_flag_none;
				qerr = dktp_error_verify_failure;
			}
		}
		else
		{
			cns->exflag = dktp_flag_none;
			qerr = dktp_error_decryption_failure;
		}
	}

	return qerr;
}

/*! \brief Execute the client key exchange on the supplied connected socket.
 * \param kcs: Caller-owned client exchange state.
 * \param cns: Caller-owned connection state; exclusive access required.
 * \return [dktp_errors] Operation status. Discard exchange state on failure.
 * \warning A reported peer error before establishment is an unauthenticated diagnostic.
 */
dktp_errors dktp_kex_client_key_exchange(dktp_kex_client_state* kcs, dktp_connection_state* cns)
{
	DKTP_ASSERT(kcs != NULL);
	DKTP_ASSERT(cns != NULL);

	dktp_network_packet reqt = { 0 };
	dktp_network_packet resp = { 0 };
	uint8_t* brqt;
	uint8_t* brsp;
	const size_t lrqt = (KEX_EXCHANGE_REQUEST_PACKET_SIZE > KEX_CONNECT_REQUEST_PACKET_SIZE) ? KEX_EXCHANGE_REQUEST_PACKET_SIZE : KEX_CONNECT_REQUEST_PACKET_SIZE;
	const size_t lrsp = (KEX_CONNECT_RESPONSE_PACKET_SIZE > KEX_EXCHANGE_RESPONSE_PACKET_SIZE) ? KEX_CONNECT_RESPONSE_PACKET_SIZE : KEX_EXCHANGE_RESPONSE_PACKET_SIZE;
	size_t slen;
	dktp_errors qerr;

	qerr = dktp_error_invalid_input;

	if (kcs != NULL && cns != NULL)
	{
		/* Do not enter a blocking exchange if the inactivity timeouts cannot be installed. */
		if (qsc_socket_set_option(&cns->target, qsc_socket_protocol_socket, qsc_socket_option_receive_time_out, DKTP_KEX_RECEIVE_TIMEOUT) != qsc_socket_exception_success ||
			qsc_socket_set_option(&cns->target, qsc_socket_protocol_socket, qsc_socket_option_send_time_out, DKTP_KEX_RECEIVE_TIMEOUT) != qsc_socket_exception_success)
		{
			(void)qsc_socket_shut_down(&cns->target, qsc_socket_shut_down_flag_both);
			return dktp_error_connection_failure;
		}

		brqt = (uint8_t*)qsc_memutils_malloc(lrqt);

		if (brqt != NULL)
		{
			qsc_memutils_clear(brqt, lrqt);
			reqt.pmessage = brqt + DKTP_HEADER_SIZE;

			brsp = (uint8_t*)qsc_memutils_malloc(lrsp);

			/* 1. connect stage */
			if (brsp != NULL)
			{
				qsc_memutils_clear(brsp, lrsp);
				resp.pmessage = brsp + DKTP_HEADER_SIZE;

				/* create the connection request packet */
				qerr = kex_client_connect_request(kcs, cns, &reqt);

				if (qerr == dktp_error_none)
				{
					dktp_packet_header_serialize(&reqt, brqt);

					/* send the connection request */
					slen = qsc_socket_send_all(&cns->target, brqt, KEX_CONNECT_REQUEST_PACKET_SIZE, qsc_socket_send_flag_none);

					/* check the size sent */
					if (slen == KEX_CONNECT_REQUEST_PACKET_SIZE)
					{
						/* increment the transmit sequence counter */
						cns->txseq += 1U;

						/* blocking receive waits for connect response */
						qerr = kex_receive_packet(&cns->target, &resp, lrsp - DKTP_HEADER_SIZE, dktp_flag_connect_response, KEX_CONNECT_RESPONSE_MESSAGE_SIZE);

						if (qerr == dktp_error_none)
						{
							qerr = dktp_header_validate(cns, &resp, dktp_flag_connect_request, dktp_flag_connect_response, cns->rxseq, KEX_CONNECT_RESPONSE_MESSAGE_SIZE);

							/* 2. exchange stage */
							if (qerr == dktp_error_none)
							{
								qsc_memutils_clear(brqt, lrqt);

								/* create the exchange request packet */
								qerr = kex_client_exchange_request(kcs, cns, &resp, &reqt);

								if (qerr == dktp_error_none)
								{
									/* serialize the packet header to the buffer */
									dktp_packet_header_serialize(&reqt, brqt);

									/* send exchange request */
									slen = qsc_socket_send_all(&cns->target, brqt, KEX_EXCHANGE_REQUEST_PACKET_SIZE, qsc_socket_send_flag_none);

									if (slen == KEX_EXCHANGE_REQUEST_PACKET_SIZE)
									{
										qsc_memutils_clear(brsp, lrsp);
										cns->txseq += 1U;
										
										/* wait for exchange response */
										qerr = kex_receive_packet(&cns->target, &resp, lrsp - DKTP_HEADER_SIZE, dktp_flag_exchange_response, KEX_EXCHANGE_RESPONSE_MESSAGE_SIZE);

										if (qerr == dktp_error_none)
										{
											qerr = dktp_header_validate(cns, &resp, dktp_flag_exchange_request, dktp_flag_exchange_response, cns->rxseq, KEX_EXCHANGE_RESPONSE_MESSAGE_SIZE);

											/* 3. establish stage */
											if (qerr == dktp_error_none)
											{
												qsc_memutils_clear(brqt, lrqt);

												/* create the establish request packet */
												qerr = kex_client_establish_request(kcs, cns, &resp, &reqt);

												if (qerr == dktp_error_none)
												{
													dktp_packet_header_serialize(&reqt, brqt);

													/* send the establish request packet */
													slen = qsc_socket_send_all(&cns->target, brqt, KEX_ESTABLISH_REQUEST_PACKET_SIZE, qsc_socket_send_flag_none);

													if (slen == KEX_ESTABLISH_REQUEST_PACKET_SIZE)
													{
														qsc_memutils_clear(brsp, lrsp);
														cns->txseq += 1U;

														/* wait for the establish response */
														qerr = kex_receive_packet(&cns->target, &resp, lrsp - DKTP_HEADER_SIZE, dktp_flag_establish_response, KEX_ESTABLISH_RESPONSE_MESSAGE_SIZE);

														if (qerr == dktp_error_none)
														{
															qerr = dktp_header_validate(cns, &resp, dktp_flag_establish_request, dktp_flag_establish_response, cns->rxseq, KEX_ESTABLISH_RESPONSE_MESSAGE_SIZE);

															if (qerr == dktp_error_none)
															{
																/* verify the exchange  */
																qerr = kex_client_establish_verify(kcs, cns, &resp);
															}
														}
													}
													else
													{
														qerr = dktp_error_transmit_failure;
													}
												}
											}
										}
									}
									else
									{
										qerr = dktp_error_transmit_failure;
									}
								}
							}
						}
					}
					else
					{
						qerr = dktp_error_transmit_failure;
					}
				}

				qsc_memutils_secure_erase(brsp, lrsp);
				qsc_memutils_alloc_free(brsp);
			}
			else
			{
				qerr = dktp_error_memory_allocation;
			}

			qsc_memutils_secure_erase(brqt, lrqt);
			qsc_memutils_alloc_free(brqt);
		}
		else
		{
			qerr = dktp_error_memory_allocation;
		}

		/* Restore the established-session blocking behavior after a successful exchange. */
		if (qerr == dktp_error_none)
		{
			(void)qsc_socket_set_option(&cns->target, qsc_socket_protocol_socket, qsc_socket_option_receive_time_out, 0);
			(void)qsc_socket_set_option(&cns->target, qsc_socket_protocol_socket, qsc_socket_option_send_time_out, 0);
		}

		if (qerr != dktp_error_none)
		{
			if (cns->target.connection_status == qsc_socket_state_connected)
			{
				if (resp.flag != dktp_flag_error_condition)
				{
					kex_send_network_error(&cns->target, qerr);
				}

				(void)qsc_socket_shut_down(&cns->target, qsc_socket_shut_down_flag_both);
			}

		}
	}
	else
	{
		qerr = dktp_error_invalid_input;
	}

	return qerr;
}

/*! \brief Execute the server key exchange on the supplied connected socket.
 * \param kss: Caller-owned server exchange state.
 * \param cns: Caller-owned connection state; exclusive access required.
 * \return [dktp_errors] Operation status. Discard exchange state on failure.
 * \warning A reported peer error before establishment is an unauthenticated diagnostic.
 */
dktp_errors dktp_kex_server_key_exchange(dktp_kex_server_state* kss, dktp_connection_state* cns)
{
	DKTP_ASSERT(kss != NULL);
	DKTP_ASSERT(cns != NULL);

	dktp_network_packet reqt = { 0 };
	dktp_network_packet resp = { 0 };
	uint8_t* brqt;
	uint8_t* brsp;
	const size_t lrqt = (KEX_EXCHANGE_REQUEST_PACKET_SIZE > KEX_CONNECT_REQUEST_PACKET_SIZE) ? KEX_EXCHANGE_REQUEST_PACKET_SIZE : KEX_CONNECT_REQUEST_PACKET_SIZE;
	const size_t lrsp = (KEX_CONNECT_RESPONSE_PACKET_SIZE > KEX_EXCHANGE_RESPONSE_PACKET_SIZE) ? KEX_CONNECT_RESPONSE_PACKET_SIZE : KEX_EXCHANGE_RESPONSE_PACKET_SIZE;
	size_t slen;
	dktp_errors qerr;

	qerr = dktp_error_invalid_input;

	if (kss != NULL && cns != NULL)
	{
		/* Do not enter a blocking exchange if the inactivity timeouts cannot be installed. */
		if (qsc_socket_set_option(&cns->target, qsc_socket_protocol_socket, qsc_socket_option_receive_time_out, DKTP_KEX_RECEIVE_TIMEOUT) != qsc_socket_exception_success ||
			qsc_socket_set_option(&cns->target, qsc_socket_protocol_socket, qsc_socket_option_send_time_out, DKTP_KEX_RECEIVE_TIMEOUT) != qsc_socket_exception_success)
		{
			(void)qsc_socket_shut_down(&cns->target, qsc_socket_shut_down_flag_both);
			return dktp_error_connection_failure;
		}

		brqt = (uint8_t*)qsc_memutils_malloc(lrqt);

		if (brqt != NULL)
		{
			qsc_memutils_clear(brqt, lrqt);
			reqt.pmessage = brqt + DKTP_HEADER_SIZE;

			brsp = (uint8_t*)qsc_memutils_malloc(lrsp);

			/* 1. connect stage */
			if (brsp != NULL)
			{
				qsc_memutils_clear(brsp, lrsp);
				resp.pmessage = brsp + DKTP_HEADER_SIZE;

				/* blocking receive waits for client connect request */
				qerr = kex_receive_packet(&cns->target, &reqt, lrqt - DKTP_HEADER_SIZE, dktp_flag_connect_request, KEX_CONNECT_REQUEST_MESSAGE_SIZE);

				if (qerr == dktp_error_none)
				{
					qerr = dktp_header_validate(cns, &reqt, dktp_flag_none, dktp_flag_connect_request, cns->rxseq, KEX_CONNECT_REQUEST_MESSAGE_SIZE);

					if (qerr == dktp_error_none)
					{
						/* create the connection request packet */
						qerr = kex_server_connect_response(kss, cns, &reqt, &resp);

						if (qerr == dktp_error_none)
						{
							dktp_packet_header_serialize(&resp, brsp);
							slen = qsc_socket_send_all(&cns->target, brsp, KEX_CONNECT_RESPONSE_PACKET_SIZE, qsc_socket_send_flag_none);

							if (slen == KEX_CONNECT_RESPONSE_PACKET_SIZE)
							{
								cns->txseq += 1U;

								/* 2. exchange stage */
								if (qerr == dktp_error_none)
								{
									qsc_memutils_clear(brqt, lrqt);

									/* wait for the exchange request */
									qerr = kex_receive_packet(&cns->target, &reqt, lrqt - DKTP_HEADER_SIZE, dktp_flag_exchange_request, KEX_EXCHANGE_REQUEST_MESSAGE_SIZE);

									if (qerr == dktp_error_none)
									{
										qerr = dktp_header_validate(cns, &reqt, dktp_flag_connect_response, dktp_flag_exchange_request, cns->rxseq, KEX_EXCHANGE_REQUEST_MESSAGE_SIZE);

										if (qerr == dktp_error_none)
										{
											qsc_memutils_clear(brsp, lrsp);

											/* create the exchange response packet */
											qerr = kex_server_exchange_response(kss, cns, &reqt, &resp);

											if (qerr == dktp_error_none)
											{
												dktp_packet_header_serialize(&resp, brsp);
												slen = qsc_socket_send_all(&cns->target, brsp, KEX_EXCHANGE_RESPONSE_PACKET_SIZE, qsc_socket_send_flag_none);

												if (slen == KEX_EXCHANGE_RESPONSE_PACKET_SIZE)
												{
													cns->txseq += 1U;

													/* 3. establish stage */
													if (qerr == dktp_error_none)
													{
														qsc_memutils_clear(brqt, lrqt);

														/* wait for the establish request */
														qerr = kex_receive_packet(&cns->target, &reqt, lrqt - DKTP_HEADER_SIZE, dktp_flag_establish_request, KEX_ESTABLISH_REQUEST_MESSAGE_SIZE);

														if (qerr == dktp_error_none)
														{
															qerr = dktp_header_validate(cns, &reqt, dktp_flag_exchange_response, dktp_flag_establish_request, cns->rxseq, KEX_ESTABLISH_REQUEST_MESSAGE_SIZE);

															if (qerr == dktp_error_none)
															{
																qsc_memutils_clear(brsp, lrsp);

																/* create the establish response packet */
																qerr = kex_server_establish_response(kss, cns, &reqt, &resp);

																if (qerr == dktp_error_none)
																{
																	dktp_packet_header_serialize(&resp, brsp);
																	slen = qsc_socket_send_all(&cns->target, brsp, KEX_ESTABLISH_RESPONSE_PACKET_SIZE, qsc_socket_send_flag_none);

																	if (slen == KEX_ESTABLISH_RESPONSE_PACKET_SIZE)
																	{
																		cns->txseq += 1U;
																	}
																	else
																	{
																		qerr = dktp_error_transmit_failure;
																	}
																}
															}
														}
													}
												}
												else
												{
													qerr = dktp_error_transmit_failure;
												}
											}
										}
									}
								}
							}
							else
							{
								qerr = dktp_error_transmit_failure;
							}
						}
					}
				}

				qsc_memutils_secure_erase(brsp, lrsp);
				qsc_memutils_alloc_free(brsp);
			}
			else
			{
				qerr = dktp_error_memory_allocation;
			}

			qsc_memutils_secure_erase(brqt, lrqt);
			qsc_memutils_alloc_free(brqt);
		}
		else
		{
			qerr = dktp_error_memory_allocation;
		}

		/* Restore the established-session blocking behavior after a successful exchange. */
		if (qerr == dktp_error_none)
		{
			(void)qsc_socket_set_option(&cns->target, qsc_socket_protocol_socket, qsc_socket_option_receive_time_out, 0);
			(void)qsc_socket_set_option(&cns->target, qsc_socket_protocol_socket, qsc_socket_option_send_time_out, 0);
		}

		if (qerr != dktp_error_none)
		{
			if (cns->target.connection_status == qsc_socket_state_connected)
			{
				if (reqt.flag != dktp_flag_error_condition)
				{
					kex_send_network_error(&cns->target, qerr);
				}

				(void)qsc_socket_shut_down(&cns->target, qsc_socket_shut_down_flag_both);
			}

		}
	}
	else
	{
		qerr = dktp_error_invalid_input;
	}

	return qerr;
}

#if defined(DKTP_KEX_TEST_ENABLED)
/*! \brief Run the original internal successful key exchange regression.
 * \return [bool] True when the original exchange test succeeds.
 */
bool dktp_kex_test(void)
{
	dktp_kex_client_state dkcs = { 0 };
	dktp_kex_server_state dkss = { 0 };
	dktp_connection_state cnc = { 0 };
	dktp_connection_state cns = { 0 };
	dktp_network_packet pckclt = { 0 };
	dktp_network_packet pcksrv = { 0 };
	uint8_t mclt[DKTP_HEADER_SIZE + DKTP_ASYMMETRIC_CIPHER_TEXT_SIZE + DKTP_ASYMMETRIC_ENCAPSULATION_KEY_SIZE + DKTP_HASH_SIZE + DKTP_ASYMMETRIC_SIGNATURE_SIZE] = { 0U };
	uint8_t msrv[DKTP_HEADER_SIZE + DKTP_ASYMMETRIC_CIPHER_TEXT_SIZE + DKTP_ASYMMETRIC_ENCAPSULATION_KEY_SIZE + DKTP_HASH_SIZE + DKTP_ASYMMETRIC_SIGNATURE_SIZE] = { 0U };
	dktp_errors qerr;
	bool res;

	pckclt.pmessage = mclt;
	pcksrv.pmessage = msrv;
	dktp_signature_generate_keypair(dkcs.verkey, dkcs.sigkey, qsc_acp_generate);
	dktp_signature_generate_keypair(dkss.verkey, dkss.sigkey, qsc_acp_generate);
	qsc_memutils_copy(dkcs.rverkey, dkss.verkey, DKTP_ASYMMETRIC_VERIFY_KEY_SIZE);
	qsc_memutils_copy(dkss.rverkey, dkcs.verkey, DKTP_ASYMMETRIC_VERIFY_KEY_SIZE);

	dkcs.expiration = qsc_timestamp_datetime_utc() + DKTP_PUBKEY_DURATION_SECONDS;
	dkss.expiration = dkcs.expiration;

	res = false;
	qerr = kex_client_connect_request(&dkcs, &cnc, &pckclt);

	if (qerr == dktp_error_none)
	{
		qerr = kex_server_connect_response(&dkss, &cns, &pckclt, &pcksrv);

		if (qerr == dktp_error_none)
		{
			qerr = kex_client_exchange_request(&dkcs, &cnc, &pcksrv, &pckclt);

			if (qerr == dktp_error_none)
			{
				qerr = kex_server_exchange_response(&dkss, &cns, &pckclt, &pcksrv);

				if (qerr == dktp_error_none)
				{
					qerr = kex_client_establish_request(&dkcs, &cnc, &pcksrv, &pckclt);

					if (qerr == dktp_error_none)
					{
						qerr = kex_server_establish_response(&dkss, &cns, &pckclt, &pcksrv);

						if (qerr == dktp_error_none)
						{
							qerr = kex_client_establish_verify(&dkcs, &cnc, &pcksrv);

							if (qerr == dktp_error_none)
							{
								res = true;
							}
						}
					}
				}
			}
		}
	}

	return res;
}
#endif
