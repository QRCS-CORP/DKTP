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
/*! \def DKTP_KEX_H \brief Include guard for kex.h. */
#ifndef DKTP_KEX_H
#define DKTP_KEX_H

#include "dktp.h"

/*!
 * \def DKTP_KEX_TEST_ENABLED
 * \brief Include the optional in-memory key exchange test.
 */
//#define DKTP_KEX_TEST_ENABLED

/**
 * \file kex.h
 * \brief Internal state and operations for the six-message duplex key exchange.
 *
 * \details
 * Run \c dktp_kex_client_key_exchange or \c dktp_kex_server_key_exchange on a connected TCP socket.
 * Each endpoint supplies its own credential and the credential received from the other endpoint.
 * The client signs a Connect Request (M1) that identifies the intended responder. The server verifies
 * the signed digest of the header, identifier and configuration with the preselected initiator key.
 * Both endpoints derive separate transmit and receive keys and confirm the session transcript.
 */

/**
 * \struct dktp_kex_client_state
 * \brief Client state for the duplex key exchange.
 *
 * \details
 * The client takes \c keyid and \c rverkey from the responder credential. Each endpoint's
 * local secret (\c pssl) must match the other endpoint's remote secret (\c pssr) at entry.
 * The exchange stages the updated secrets in this state for the connection owner.
 */
typedef struct dktp_kex_client_state
{
	uint8_t keyid[DKTP_KEYID_SIZE];							/*!< The remote responder key identifier sent in the Connect Request. */
	uint8_t schash[DKTP_HASH_SIZE];							/*!< The running handshake transcript hash. */
	uint8_t deckey[DKTP_ASYMMETRIC_DECAPSULATION_KEY_SIZE];	/*!< The asymmetric cipher decapsulation key */
	uint8_t enckey[DKTP_ASYMMETRIC_ENCAPSULATION_KEY_SIZE];	/*!< The asymmetric cipher encapsulation key */
	uint8_t pssl[DKTP_SECRET_SIZE];							/*!< The local pre-shared secret */
	uint8_t pssr[DKTP_SECRET_SIZE];							/*!< The remote pre-shared secret */
	uint8_t rverkey[DKTP_ASYMMETRIC_VERIFY_KEY_SIZE];		/*!< The remote asymmetric signature verification-key */
	uint8_t sigkey[DKTP_ASYMMETRIC_SIGNING_KEY_SIZE];		/*!< The asymmetric signature signing-key */
	uint8_t secl[DKTP_SECRET_SIZE];							/*!< The asymmetric shared secret */
	uint8_t verkey[DKTP_ASYMMETRIC_VERIFY_KEY_SIZE];		/*!< The local asymmetric signature verification-key */
	uint64_t expiration;									/*!< The expiration time, in seconds from epoch */
} dktp_kex_client_state;

/**
 * \struct dktp_kex_server_state
 * \brief Server state for the duplex key exchange.
 *
 * \details
 * This structure holds the state information required by a server participating in a Duplex key exchange.
 * The caller supplies the credential pair before the exchange. The server verifies the Connect Request
 * with the initiator verification key in \c rverkey. The signed key identifier names the responder.
 */
typedef struct dktp_kex_server_state
{
	uint8_t keyid[DKTP_KEYID_SIZE];							/*!< The local responder key identifier. */
	uint8_t schash[DKTP_HASH_SIZE];							/*!< The running handshake transcript hash. */
	uint8_t deckey[DKTP_ASYMMETRIC_DECAPSULATION_KEY_SIZE];	/*!< The asymmetric cipher private key */
	uint8_t enckey[DKTP_ASYMMETRIC_ENCAPSULATION_KEY_SIZE];	/*!< The asymmetric cipher public key */
	uint8_t pssl[DKTP_SECRET_SIZE];							/*!< The local pre-shared secret */
	uint8_t pssr[DKTP_SECRET_SIZE];							/*!< The remote pre-shared secret */
	uint8_t rverkey[DKTP_ASYMMETRIC_VERIFY_KEY_SIZE];		/*!< The remote asymmetric signature verification-key */
	uint8_t sigkey[DKTP_ASYMMETRIC_SIGNING_KEY_SIZE];		/*!< The asymmetric signature signing-key */
	uint8_t verkey[DKTP_ASYMMETRIC_VERIFY_KEY_SIZE];		/*!< The local asymmetric signature verification-key */
	uint64_t expiration;									/*!< The expiration time, in seconds from epoch */
} dktp_kex_server_state;

/**
 * \brief Execute the server-side key exchange.
 *
 * \details
 * This function processes an incoming key exchange request on the server side.
 * It uses the server key exchange state (\c dktp_kex_server_state) to verify client credentials,
 * exchange the necessary asymmetric keys, and update the DKTP connection state accordingly.
 *
 * \param kss A pointer to the server key exchange state structure.
 * \param cns A pointer to the current DKTP connection state.
 *
 * \return Returns a value of type \c dktp_errors indicating the outcome of the key exchange process.
 *
 * \note This is an internal non-exportable API.
 */
dktp_errors dktp_kex_server_key_exchange(dktp_kex_server_state* kss, dktp_connection_state* cns);

/**
 * \brief Execute the client-side key exchange.
 *
 * \details
 * This function initiates and completes the key exchange from the client side.
 * It processes the server's response, computes the shared secret, and updates the DKTP connection state
 * with the derived cryptographic parameters.
 *
 * \param kcs A pointer to the client key exchange state structure.
 * \param cns A pointer to the current DKTP connection state.
 *
 * \return Returns a value of type \c dktp_errors representing the result of the key exchange operation.
 *
 * \note This is an internal non-exportable API.
 */
dktp_errors dktp_kex_client_key_exchange(dktp_kex_client_state* kcs, dktp_connection_state* cns);

#if defined(DKTP_KEX_TEST_ENABLED)
/**
 * \brief Exercise one client and server key exchange in memory.
 * \return True if the exchange completes successfully, otherwise false.
 */
bool dktp_kex_test(void);
#endif

#endif
