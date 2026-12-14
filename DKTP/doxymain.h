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
 * DKTP provides mutually authenticated communication between provisioned peers over IPv4 or IPv6.
 * Both endpoints participate in asymmetric key establishment, using their existing peer credentials
 * and pre-shared secret state. RCS protects application messages in independent directions.
 * \section config_sec Configuration
 * The native profiles select ML-DSA-87/ML-KEM-1024 (default), ML-DSA-87/McEliece-6688128pc
 * or SLH-DSA-SHAKE-256s/McEliece-6688128pc, plus HQC-5 and FrodoKEM-1344-SHAKE
 * paired with either ML-DSA-87 or SLH-DSA-SHAKE-256s. The parameter-specific QSC interfaces
 * restrict DKTP to these seven Category 5-targeted profiles regardless of global QSC configuration.
 * Define at most one DKTP profile consistently across the library and all native consumers.
 * Native structures and wire profiles are not interchangeable across profiles. The original
 * Category 5 configuration identifiers are retained; lower-category identifiers are no longer
 * selectable. HQC uses the QSC compact private seed and FrodoKEM uses the salted SHAKE variant.
 * The active configuration determines the credential and
 * protocol-control message sizes. The application body limit is DKTP_MESSAGE_MAX bytes,
 * including the authentication tag.
 * \section api_sec Integration
 * See dktp.h for credentials, packet capacities, status values and checked packet operations;
 * client.h for connection, callback and ratchet contracts; and logger.h for internal diagnostics.
 * Both credential records contain secret material. The demonstration applications use serialized
 * files; protected transactional storage is not provided by this native core.
 * Callbacks borrow session and receive-message storage only during invocation. The enclosing
 * session owner performs final connection disposal after workers complete. Use the synchronized
 * send operation for live application traffic and request shutdown through the documented API.
 * \section library_dependencies Cryptographic dependencies
 * DKTP uses the QSC cryptographic library: <a href="https://github.com/QRCS-CORP/QSC">QSC</a>.
 * \section license_sec Licensing
 * Refer to the applicable QRCS copyright and license notice at the top of this file and the
 * authorized repository license for permitted uses. No additional rights are granted here.
 * \author John G. Underhill
 */

#endif
