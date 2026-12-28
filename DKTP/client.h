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

#ifndef DKTP_CLIENT_H
#define DKTP_CLIENT_H

#include "dktp.h"
#include "rcs.h"
#include "socketclient.h"

/**
 * \file client.h
 * \brief DKTP Client Functions
 *
 * \details
 * This header file defines the client-side functions for the Dual Key Tunneling Protocol (DKTP).
 * DKTP is a post-quantum secure messaging protocol that supports a Duplex key exchange
 * mechanism over IPv4 and IPv6 networks. These functions enable DKTP clients to initiate secure connections,
 * perform key exchanges, and manage cryptographic ratchet operations during an active session.
 *
 * The DKTP client functionality provided in this header includes:
 *
 * - **Key Ratchet Requests:**
 *   - **Asymmetric Key Ratchet Request:** (conditionally available when DKTP_ASYMMETRIC_RATCHET is defined)
 *     Initiates an asymmetric key ratchet to update session keys using asymmetric cryptographic operations,
 *     thereby enhancing forward secrecy.
 *
 * - **Duplex Key Exchange Connections:**
 *   - Establishes secure, bi-directional (mutually authenticated) communication channels using the DKTP protocol.
 *   - Supports connection establishment over both IPv4 and IPv6.
 *
 * - **Listener Functions:**
 *   - Functions that start a network listener (acting as a server) to accept incoming connections and perform
 *     either the DKTP key exchange.
 *
 * All connection functions accept callback functions for sending and receiving data over the DKTP connection,
 * and they return a value of type 'dktp_errors' to indicate the success or failure of the operation.
 *
 * \par Callback shutdown and credential retention
 * The send callback runs on the calling thread and the receive callback runs on the receiver.
 * Coordinate one closer. For orderly termination, call dktp_connection_shutdown(cns, dktp_error_none, true)
 * from either callback and finish the send callback. Its return wakes the receiver and ends the session.
 * The owner joins the receiver before updating either record. Both secrets are committed together only
 * after a complete local success notification or an authenticated peer success notification, with no
 * receive fault, outstanding request or unconfirmed peer ratchet. Confirm a peer ratchet with subsequent
 * authenticated traffic under the new keys before initiating local shutdown.
 *
 * \warning Local transmission does not establish peer receipt. On failure the caller's records are
 * unchanged and may be stale. Reconcile or reprovision them before reuse. Returning from the send
 * callback without an orderly close, or interrupting the connection without notification, is insufficient
 * to retain the evolved secrets.
 *
 * \note This header file does not include any internal test functions.
 */

/**
 * \def DKTP_EXPORT_API
 * \brief Macro for exporting DKTP API functions.
 *
 * This macro ensures proper symbol visibility when building or linking the DKTP library. It is used to
 * control the export and import of functions in shared library builds.
 */

#if defined(DKTP_ASYMMETRIC_RATCHET)
/**
 * \brief Send an asymmetric key-ratchet request to the remote host.
 *
 * \details
 * This function sends a request to initiate an asymmetric key ratchet in an active DKTP session.
 * The asymmetric ratchet mechanism employs asymmetric cryptographic operations to update the session keys,
 * thereby providing enhanced forward secrecy. This function is only available when the DKTP_ASYMMETRIC_RATCHET
 * macro is defined.
 *
 * \param cns A pointer to the current DKTP connection state structure.
 *
 * \warning Both peers must coordinate sequential ratchets. A successful send does not indicate completion; application sends through dktp_send_message are rejected until the response is processed. On failure, terminate the connection.
 * \note Callbacks must request shutdown with dktp_connection_shutdown; the session owner performs final socket closure after joining the receiver.
 * \note For McEliece, size the calling thread for request generation and the native receive thread
 * for response processing. Both paths use profile-dependent stack buffers.
 * \return Returns true if the ratchet request was successfully sent to the remote host, otherwise false.
 */
DKTP_EXPORT_API bool dktp_send_asymmetric_ratchet_request(dktp_connection_state* cns);
#endif

/**
 * \brief Connect to a remote host over IPv4 and perform the key exchange.
 *
 * \details
 * This function establishes a connection to a remote host using its IPv4 address and initiates the Duplex
 * key exchange protocol. The Duplex protocol enables mutual authentication and a bidirectional key exchange,
 * setting up a secure two-way communication channel. Upon successful connection, the provided callback functions
 * handle message transmission and reception.
 *
 * \note Both credentials must match the active profile, remain within their validity period,
 * and satisfy the existing local peer-id to remote key-id binding. Failure returns an existing
 * DKTP error before socket setup. Callers retain exclusive writable access throughout the call.
 *
 * \param lpk A pointer to the local peer key.
 * \param rpk A pointer to the remote peer key.
 * \param address [const] A pointer to the IPv4 address information structure of the remote server.
 * \param port The DKTP application port number (typically defined by DKTP_CLIENT_PORT).
 * \note Callbacks borrow connection state only during invocation. Use dktp_send_message for live application traffic and dktp_connection_shutdown to request termination; the enclosing routine joins the receiver and closes the socket.
 * \param send_func A pointer to the send callback function responsible for transmitting messages.
 * \param receive_callback A pointer to the receive callback function used to process incoming data.
 *
 * \return dktp_error_none after orderly completion and credential update, otherwise the connection, exchange, worker or shutdown error.
 */
DKTP_EXPORT_API dktp_errors dktp_client_connect_ipv4(dktp_local_peer_key* lpk, 
	dktp_remote_peer_key* rpk, 
	const qsc_ipinfo_ipv4_address* address, uint16_t port, 
	void (*send_func)(dktp_connection_state*), 
	void (*receive_callback)(dktp_connection_state*, const uint8_t*, size_t));

/**
 * \brief Connect to a remote host over IPv6 and perform the key exchange.
 *
 * \details
 * This function establishes a connection to a remote host using its IPv6 address and initiates the
 * key exchange protocol. The DKTP protocol provides mutual authentication and secure bidirectional communication.
 * Upon connection, the designated callback functions are invoked to manage the data transmission and reception.
 *
 * \note Both credentials must match the active profile, remain within their validity period,
 * and satisfy the existing local peer-id to remote key-id binding. Failure returns an existing
 * DKTP error before socket setup. Callers retain exclusive writable access throughout the call.
 *
 * \param lpk A pointer to the local peer key.
 * \param rpk A pointer to the remote peer key.
 * \param address [const] A pointer to the IPv6 address information structure of the remote server.
 * \param port The DKTP application port number (typically defined by DKTP_CLIENT_PORT).
 * \note Callbacks borrow connection state only during invocation. Use dktp_send_message for live application traffic and dktp_connection_shutdown to request termination; the enclosing routine joins the receiver and closes the socket.
 * \param send_func A pointer to the send callback function responsible for message transmission.
 * \param receive_callback A pointer to the receive callback function used to process incoming data.
 *
 * \return dktp_error_none after orderly completion and credential update, otherwise the connection, exchange, worker or shutdown error.
 */
DKTP_EXPORT_API dktp_errors dktp_client_connect_ipv6(dktp_local_peer_key* lpk, 
	dktp_remote_peer_key* rpk,
	const qsc_ipinfo_ipv6_address* address, uint16_t port,
	void (*send_func)(dktp_connection_state*),
	void (*receive_callback)(dktp_connection_state*, const uint8_t*, size_t));

/**
 * \brief Start the server over IPv4 and listen for a single host-to-host connection.
 *
 * \details
 * This function initiates a network listener on the IPv4 interface to accept an incoming connection for
 * the DKTP key exchange. The DKTP protocol facilitates mutual authentication and a bidirectional key exchange,
 * thereby establishing a secure communication channel. The listener uses the client verification key
 * supplied in \c rpk to verify the signed Connect Request, which carries the responder key identifier.
 *
 * \note Both credentials must match the active profile, remain within their validity period,
 * and satisfy the existing local peer-id to remote key-id binding. Failure returns an existing
 * DKTP error before socket setup. Callers retain exclusive writable access throughout the call.
 *
 * \param lpk A pointer to the DKTP local peer key.
 * \param rpk A pointer to the DKTP remote peer key.
 * \note Callbacks borrow connection state only during invocation. Use dktp_send_message for live application traffic and dktp_connection_shutdown to request termination; the enclosing routine joins the receiver and closes the socket.
 * \param send_func A pointer to the send callback function responsible for transmitting messages.
 * \param receive_callback A pointer to the receive callback function used to process incoming client data.
 *
 * \return dktp_error_none after orderly completion and credential update, otherwise the listener, exchange, worker or shutdown error.
 */
DKTP_EXPORT_API dktp_errors dktp_client_listen_ipv4(dktp_local_peer_key* lpk, 
	dktp_remote_peer_key* rpk, 
	void (*send_func)(dktp_connection_state*),
	void (*receive_callback)(dktp_connection_state*, const uint8_t*, size_t));

/**
 * \brief Start the server over IPv6 and listen for a single host-to-host connection.
 *
 * \details
 * This function sets up a network listener on the IPv6 interface to accept an incoming connection for
 * the DKTP key exchange protocol. The DKTP protocol enables secure bidirectional communication through mutual
 * authentication and key exchange. The listener uses the client verification key supplied in \c rpk
 * to verify the signed Connect Request, which carries the responder key identifier.
 *
 * \note Both credentials must match the active profile, remain within their validity period,
 * and satisfy the existing local peer-id to remote key-id binding. Failure returns an existing
 * DKTP error before socket setup. Callers retain exclusive writable access throughout the call.
 *
 * \param lpk A pointer to the DKTP server signature key used for signing messages.
 * \param rpk A pointer to the DKTP remote peer key.
 * \note Callbacks borrow connection state only during invocation. Use dktp_send_message for live application traffic and dktp_connection_shutdown to request termination; the enclosing routine joins the receiver and closes the socket.
 * \param send_func A pointer to the send callback function that handles outgoing message transmission.
 * \param receive_callback A pointer to the receive callback function used to process incoming data from the connected host.
 *
 * \return dktp_error_none after orderly completion and credential update, otherwise the listener, exchange, worker or shutdown error.
 */
DKTP_EXPORT_API dktp_errors dktp_client_listen_ipv6(dktp_local_peer_key* lpk,
	dktp_remote_peer_key* rpk,
	void (*send_func)(dktp_connection_state*),
	void (*receive_callback)(dktp_connection_state*, const uint8_t*, size_t));


#endif
