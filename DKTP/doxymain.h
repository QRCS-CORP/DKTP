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

/*! \def DKTP_DOXYMAIN_H
 * \brief Include guard for doxymain.h.
 */
#ifndef DKTP_DOXYMAIN_H
#define DKTP_DOXYMAIN_H

/*! \file doxymain.h
 * \brief DKTP library documentation entry point.
 * \mainpage Dual Key Tunneling Protocol (DKTP)
 * \section intro_sec Introduction
 * DKTP connects two provisioned peers over TCP using IPv4 or IPv6. Each peer selects a local
 * credential and a remote credential before the six-message exchange. The signed Connect Request
 * (M1) names the responder. The responder verifies it with the preselected initiator key.
 * DKTP uses cSHAKE to derive separate transmit and receive keys for RCS-512.
 * \section config_sec Configuration
 * The native profiles select ML-DSA-87/ML-KEM-1024 (default), ML-DSA-87/McEliece-6688128pc
 * or SLH-DSA-SHAKE-256s/McEliece-6688128pc, plus HQC-5 and FrodoKEM-1344-SHAKE
 * paired with either ML-DSA-87 or SLH-DSA-SHAKE-256s. The parameter-specific QSC interfaces
 * restrict DKTP to these seven Category 5-targeted profiles regardless of global QSC configuration.
 * Select the same profile and QSC_RCS_EXTENDED_ROUND_COUNTS setting at both endpoints.
 * The wire configuration identifies the profile but omits the RCS round setting. Rebuild all
 * native modules together when changing profiles or QSC options that affect structure layout.
 * HQC uses the QSC compact private seed and FrodoKEM uses the salted SHAKE variant.
 * A single application message carries up to 65,472 plaintext bytes. Its 64-byte tag brings
 * the maximum body to 65,536 bytes. The 21-byte header is separate. Control sizes depend on the profile.
 * \section api_sec Integration
 * See dktp.h for credential generation, packet capacities and checked operations. Protect both
 * credential records in transit and at rest. The application owns persistence, rollback protection
 * and recovery if the peers lose synchronization.
 * See client.h for callback lifetimes, shutdown and the conditions for retaining evolved secrets.
 * Callbacks borrow connection and receive buffers only during invocation. Send live traffic with
 * dktp_send_message and request orderly shutdown with dktp_connection_shutdown(cns, dktp_error_none, true).
 * The session owner joins the receiver and closes the socket. See logger.h for process-wide diagnostics.
 * \section library_dependencies Cryptographic dependencies
 * DKTP uses the QSC cryptographic library: <a href="https://github.com/QRCS-CORP/QSC">QSC</a>.
 * \section license_sec Licensing
 * Refer to the applicable QRCS copyright and license notice at the top of this file and the
 * authorized repository license for permitted uses. No additional rights are granted here.
 * \author John G. Underhill
 */

#endif
