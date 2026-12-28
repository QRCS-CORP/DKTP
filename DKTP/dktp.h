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

/*! \def DKTP_H
 * \brief Include guard for dktp.h.
 */
#ifndef DKTP_H
#define DKTP_H

#include "rcs.h"
#include "async.h"
#include "sha3.h"

/*! \file dktp.h
 * \brief Core DKTP types, configuration and native interfaces.
 * \details The current implementation selects one of seven asymmetric combinations at compile time:
 * ML-DSA-87/ML-KEM-1024 (default), ML-DSA-87/McEliece-6688128pc or
 * SLH-DSA-SHAKE-256s/McEliece-6688128pc, and HQC-5 or FrodoKEM-1344-SHAKE
 * paired with either ML-DSA-87 or SLH-DSA-SHAKE-256s. All seven combinations use
 * fixed Category 5-targeted parameter-specific QSC interfaces independently of global selectors.
 * Select at most one DKTP profile for every translation unit; rebuild all native consumers
 * when changing profiles. The configuration string identifies the selected combination.
 * Record the QSC build and QSC_RCS_EXTENDED_ROUND_COUNTS setting separately. The endpoints
 * must use the same RCS-512 mode. Key exchange checks the linked library against the local
 * header selection before establishment. The configuration string omits this setting.
 * Credential and connection structures depend on the selected profile. Serialized credentials contain
 * shared secret material and must be protected by their owner. The caller must synchronize access to
 * mutable credentials and observe the connection ownership contracts documented below.
 */

/* Select one profile at build time. The default is used when none is specified. */

/*!
 * \def DKTP_CONFIG_DILITHIUM_MCELIECE
 * \brief Select ML-DSA-87 and plaintext-confirmation McEliece-6688128pc.
 */
//#define DKTP_CONFIG_DILITHIUM_MCELIECE

/*!
 * \def DKTP_CONFIG_SPHINCS_MCELIECE
 * \brief Select SLH-DSA-SHAKE-256s and plaintext-confirmation McEliece-6688128pc.
 */
//#define DKTP_CONFIG_SPHINCS_MCELIECE

/*!
 * \def DKTP_CONFIG_DILITHIUM_HQC
 * \brief Select ML-DSA-87/HQC-5.
 */
//#define DKTP_CONFIG_DILITHIUM_HQC

/*!
 * \def DKTP_CONFIG_SPHINCS_HQC
 * \brief Select SLH-DSA-SHAKE-256s/HQC-5.
 */
//#define DKTP_CONFIG_SPHINCS_HQC

/*!
 * \def DKTP_CONFIG_DILITHIUM_FRODO
 * \brief Select ML-DSA-87/FrodoKEM-1344-SHAKE.
 */
//#define DKTP_CONFIG_DILITHIUM_FRODO

/*!
 * \def DKTP_CONFIG_SPHINCS_FRODO
 * \brief Select SLH-DSA-SHAKE-256s/FrodoKEM-1344-SHAKE.
 */
//#define DKTP_CONFIG_SPHINCS_FRODO

#if (defined(DKTP_CONFIG_DILITHIUM_KYBER) + \
	defined(DKTP_CONFIG_DILITHIUM_MCELIECE) + \
	defined(DKTP_CONFIG_SPHINCS_MCELIECE) + \
	defined(DKTP_CONFIG_DILITHIUM_HQC) + \
	defined(DKTP_CONFIG_SPHINCS_HQC) + \
	defined(DKTP_CONFIG_DILITHIUM_FRODO) + \
	defined(DKTP_CONFIG_SPHINCS_FRODO)) > 1
#	error "Select exactly one DKTP asymmetric profile"
#endif

#if !defined(DKTP_CONFIG_DILITHIUM_KYBER) && \
	!defined(DKTP_CONFIG_DILITHIUM_MCELIECE) && \
	!defined(DKTP_CONFIG_SPHINCS_MCELIECE) && \
	!defined(DKTP_CONFIG_DILITHIUM_HQC) && \
	!defined(DKTP_CONFIG_SPHINCS_HQC) && \
	!defined(DKTP_CONFIG_DILITHIUM_FRODO) && \
	!defined(DKTP_CONFIG_SPHINCS_FRODO)
/*!
 * \def DKTP_CONFIG_DILITHIUM_KYBER
 * \brief Select ML-DSA-87 and ML-KEM-1024; the default DKTP profile.
 */
#	define DKTP_CONFIG_DILITHIUM_KYBER
#endif

#include "dktpcommon.h"
#include "socketbase.h"

#if defined(DKTP_CONFIG_DILITHIUM_KYBER)
#	include "dilithium.h"
#	include "kyber1024.h"
#elif defined(DKTP_CONFIG_DILITHIUM_MCELIECE)
#	include "dilithium.h"
#	include "mceliece_multi.h"
#elif defined(DKTP_CONFIG_SPHINCS_MCELIECE)
#	include "sphincsplus.h"
#	include "mceliece_multi.h"
#elif defined(DKTP_CONFIG_DILITHIUM_HQC)
#	include "dilithium.h"
#	include "hqc_multi.h"
#elif defined(DKTP_CONFIG_SPHINCS_HQC)
#	include "sphincsplus.h"
#	include "hqc_multi.h"
#elif defined(DKTP_CONFIG_DILITHIUM_FRODO)
#	include "dilithium.h"
#	include "frodo_multi.h"
#elif defined(DKTP_CONFIG_SPHINCS_FRODO)
#	include "sphincsplus.h"
#	include "frodo_multi.h"
#else
#	error Invalid parameter set!
#endif

/*!
 * \def DKTP_DOMAIN_IDENTITY_SIZE
 * \brief The size of the domain identity string.
 * This string size can be modified to accomodate different length domain strings.
 */
#define DKTP_DOMAIN_IDENTITY_SIZE 16U

/*!
 * \var DKTP_DOMAIN_IDENTITY_STRING
 * \brief The default domain/device identity string.
 * This value is used as a customization input to the asymmetric ratchet.
 * Default domain string is 16 characters: Domain : Device Group : Protocol and Version.
 */
extern const char DKTP_DOMAIN_IDENTITY_STRING[DKTP_DOMAIN_IDENTITY_SIZE + sizeof(char)];

/*!
 * \def DKTP_ASYMMETRIC_RATCHET
 * \brief Enable the asymmetric ratchet option
 */
#define DKTP_ASYMMETRIC_RATCHET

/*!
 * \def DKTP_CONFIG_SIZE
 * \brief The size of the protocol configuration string
 */
#define DKTP_CONFIG_SIZE 36U

/*!
 * \def DKTP_HASH_SIZE
 * \brief The 512-bit hash function size
 */
#define DKTP_HASH_SIZE 64U

/*!
 * \def DKTP_MACKEY_SIZE
 * \brief The 512-bit mac key size
 */
#define DKTP_MACKEY_SIZE 64U

/*!
 * \def DKTP_MACTAG_SIZE
 * \brief The 512-bit authentication tag size in bytes.
 */
#define DKTP_MACTAG_SIZE 64U

/*!
 * \def DKTP_SYMMETRIC_KEY_SIZE
 * \brief The 512-bit symmetric cipher key size
 */
#define DKTP_SYMMETRIC_KEY_SIZE 64U

/*!
 * \def DKTP_SYMMETRIC_NONCE_SIZE
 * \brief The 256-bit symmetric cipher nonce size
 */
#define DKTP_SYMMETRIC_NONCE_SIZE 32U

/*!
 * \def DKTP_ASYMMETRIC_KEYCHAIN_COUNT
 * \brief The key-chain asymmetric key count
 */
#define DKTP_ASYMMETRIC_KEYCHAIN_COUNT 10U

/*!
 * \def DKTP_CLIENT_PORT
 * \brief TCP port used by the native IPv4 and IPv6 listeners.
 */
#define DKTP_CLIENT_PORT 31118U

/*!
 * \def DKTP_CONNECTIONS_MAX
 * \brief Defined connection-count constant; not a measured concurrency capacity.
 */
#define DKTP_CONNECTIONS_MAX 50U

/*!
 * \def DKTP_CONNECTION_MTU
 * \brief The DKTP packet buffer size
 */
#define DKTP_CONNECTION_MTU 1500U

/*!
 * \def DKTP_ERROR_SEQUENCE
 * \brief The packet error sequence number
 */
#define DKTP_ERROR_SEQUENCE 0xFF00000000000000ULL

/*!
 * \def DKTP_ERROR_MESSAGE_SIZE
 * \brief The packet error message size
 */
#define DKTP_ERROR_MESSAGE_SIZE 1U

/*!
 * \def DKTP_FLAG_SIZE
 * \brief The packet flag size
 */
#define DKTP_FLAG_SIZE 1U

/*!
 * \def DKTP_HEADER_SIZE
 * \brief The DKTP packet header size
 */
#define DKTP_HEADER_SIZE 21U

/*!
 * \def DKTP_KEYID_SIZE
 * \brief The DKTP key identity size
 */
#define DKTP_KEYID_SIZE 16U

/*!
 * \def DKTP_MSGLEN_SIZE
 * \brief The size of the packet message length
 */
#define DKTP_MSGLEN_SIZE 4U

/*!
 * \def DKTP_NONCE_SIZE
 * \brief The size of the symmetric cipher nonce
 */
#define DKTP_NONCE_SIZE 32U

/*!
 * \def DKTP_SERVER_PORT
 * \brief Defined server port constant; native listeners currently use DKTP_CLIENT_PORT.
 */
#define DKTP_SERVER_PORT 31119U

/*!
 * \def DKTP_PACKET_TIME_THRESHOLD
 * \brief The maximum number of seconds a packet is valid
 * Note: On interior networks with a shared (NTP) time source, this could be set at 1 second,
 * depending on network and device traffic conditions. For exterior networks, this time needs to
 * be adjusted to account for clock-time differences, between 30-100 seconds.
 */
#define DKTP_PACKET_TIME_THRESHOLD 60U

/*!
 * \def DKTP_POLLING_INTERVAL
 * \brief The polling interval in milliseconds (2 minutes)
 */
#define DKTP_POLLING_INTERVAL (120U * 1000U)

/*!
 * \def DKTP_PUBKEY_DURATION_DAYS
 * \brief The number of days a public key remains valid
 */
#define DKTP_PUBKEY_DURATION_DAYS 365U

/*!
 * \def DKTP_PUBKEY_DURATION_SECONDS
 * \brief The number of seconds a public key remains valid
 */
#define DKTP_PUBKEY_DURATION_SECONDS (DKTP_PUBKEY_DURATION_DAYS * 24U * 60U * 60U)

/*!
 * \def DKTP_PUBKEY_LINE_LENGTH
 * \brief The line length of the printed DKTP public key
 */
#define DKTP_PUBKEY_LINE_LENGTH 64U

/*!
 * \def DKTP_SECRET_SIZE
 * \brief The size of the shared secret for each channel
 */
#define DKTP_SECRET_SIZE 32U

/*!
 * \def DKTP_SEQUENCE_SIZE
 * \brief The size of the packet sequence number
 */
#define DKTP_SEQUENCE_SIZE 8U

/*!
 * \def DKTP_SEQUENCE_TERMINATOR
 * \brief The sequence number of a packet that closes a connection
 */
#define DKTP_SEQUENCE_TERMINATOR 0xFFFFFFFFUL

/*!
 * \def DKTP_TIMESTAMP_SIZE
 * \brief The key expiration timestamp size
 */
#define DKTP_TIMESTAMP_SIZE 8U

/*!
 * \def DKTP_TIMESTAMP_STRING_SIZE
 * \brief The key expiration timestamp string size
 */
#define DKTP_TIMESTAMP_STRING_SIZE 20U

/*!
 * \def DKTP_MESSAGE_MAX
 * \brief Maximum authenticated application message body, including the MAC (65,536 bytes).
 */
#define DKTP_MESSAGE_MAX 0x10000UL

/*! \brief Maximum nonempty application plaintext length in bytes. */
#define DKTP_APPLICATION_PLAINTEXT_MAX (DKTP_MESSAGE_MAX - DKTP_MACTAG_SIZE)

/*! \brief Maximum serialized application packet length, including header and MAC. */
#define DKTP_APPLICATION_PACKET_MAX (DKTP_HEADER_SIZE + DKTP_MESSAGE_MAX)

/*! \cond DOXYGEN_NO_DOCUMENT */
/*! \brief Fixed-width active wire configuration string. */
extern const char DKTP_CONFIG_STRING[DKTP_CONFIG_SIZE];
/*! \endcond DOXYGEN_NO_DOCUMENT */

#if defined(DKTP_CONFIG_DILITHIUM_KYBER)

	/*!
	 * \def dktp_cipher_generate_keypair
	 * \brief Generate an asymmetric cipher key-pair
	 */
#	define dktp_cipher_generate_keypair qsc_kyber1024_generate_keypair
	/*!
	 * \def dktp_cipher_decapsulate
	 * \brief Decapsulate a shared-secret with the asymmetric cipher
	 */
#	define dktp_cipher_decapsulate qsc_kyber1024_decapsulate
	/*!
	 * \def dktp_cipher_encapsulate
	 * \brief Encapsulate a shared-secret with the asymmetric cipher
	 */
#	define dktp_cipher_encapsulate qsc_kyber1024_encapsulate
	/*!
	 * \def dktp_signature_generate_keypair
	 * \brief Generate an asymmetric signature key-pair
	 */
#	define dktp_signature_generate_keypair qsc_dilithium87_generate_keypair
	/*!
	 * \def dktp_signature_sign
	 * \brief Sign a message with the asymmetric signature scheme
	 */
#	define dktp_signature_sign qsc_dilithium87_sign
	/*!
	 * \def dktp_signature_verify
	 * \brief Verify a message with the asymmetric signature scheme
	 */
#	define dktp_signature_verify qsc_dilithium87_verify

/*!
 * \def DKTP_ASYMMETRIC_CIPHER_TEXT_SIZE
 * \brief The byte size of the asymmetric cipher-text array
 */
#	define DKTP_ASYMMETRIC_CIPHER_TEXT_SIZE (QSC_KYBER1024_CIPHERTEXT_SIZE)

/*!
 * \def DKTP_ASYMMETRIC_DECAPSULATION_KEY_SIZE
 * \brief The byte size of the asymmetric cipher private-key array
 */
#	define DKTP_ASYMMETRIC_DECAPSULATION_KEY_SIZE (QSC_KYBER1024_PRIVATEKEY_SIZE)

/*!
 * \def DKTP_ASYMMETRIC_ENCAPSULATION_KEY_SIZE
 * \brief The byte size of the asymmetric cipher public-key array
 */
#	define DKTP_ASYMMETRIC_ENCAPSULATION_KEY_SIZE (QSC_KYBER1024_PUBLICKEY_SIZE)

/*!
 * \def DKTP_ASYMMETRIC_SIGNING_KEY_SIZE
 * \brief The byte size of the asymmetric signature signing-key array
 */
#	define DKTP_ASYMMETRIC_SIGNING_KEY_SIZE (QSC_DILITHIUM87_PRIVATEKEY_SIZE)

/*!
 * \def DKTP_ASYMMETRIC_VERIFY_KEY_SIZE
 * \brief The byte size of the asymmetric signature verification-key array
 */
#	define DKTP_ASYMMETRIC_VERIFY_KEY_SIZE (QSC_DILITHIUM87_PUBLICKEY_SIZE)

/*!
 * \def DKTP_ASYMMETRIC_SIGNATURE_SIZE
 * \brief The byte size of the asymmetric signature array
 */
#	define DKTP_ASYMMETRIC_SIGNATURE_SIZE (QSC_DILITHIUM87_SIGNATURE_SIZE)

#elif defined(DKTP_CONFIG_DILITHIUM_MCELIECE)
	/*!
	 * \def dktp_cipher_generate_keypair
	 * \brief Generate an asymmetric cipher key-pair
	 */
#	define dktp_cipher_generate_keypair qsc_mceliece_6688128pc_generate_keypair
	/*!
	 * \def dktp_cipher_decapsulate
	 * \brief Decapsulate a shared-secret with the asymmetric cipher
	 */
#	define dktp_cipher_decapsulate qsc_mceliece_6688128pc_decapsulate
	/*!
	 * \def dktp_cipher_encapsulate
	 * \brief Encapsulate a shared-secret with the asymmetric cipher
	 */
#	define dktp_cipher_encapsulate qsc_mceliece_6688128pc_encapsulate
	/*!
	 * \def dktp_signature_generate_keypair
	 * \brief Generate an asymmetric signature key-pair
	 */
#	define dktp_signature_generate_keypair qsc_dilithium87_generate_keypair
	/*!
	 * \def dktp_signature_sign
	 * \brief Sign a message with the asymmetric signature scheme
	 */
#	define dktp_signature_sign qsc_dilithium87_sign
	/*!
	 * \def dktp_signature_verify
	 * \brief Verify a message with the asymmetric signature scheme
	 */
#	define dktp_signature_verify qsc_dilithium87_verify

/*!
 * \def DKTP_ASYMMETRIC_CIPHER_TEXT_SIZE
 * \brief The byte size of the asymmetric cipher-text array
 */
#	define DKTP_ASYMMETRIC_CIPHER_TEXT_SIZE (QSC_MCELIECE_6688128PC_CIPHERTEXT_SIZE)

/*!
 * \def DKTP_ASYMMETRIC_DECAPSULATION_KEY_SIZE
 * \brief The byte size of the asymmetric cipher private-key array
 */
#	define DKTP_ASYMMETRIC_DECAPSULATION_KEY_SIZE (QSC_MCELIECE_6688128PC_PRIVATEKEY_SIZE)

/*!
 * \def DKTP_ASYMMETRIC_ENCAPSULATION_KEY_SIZE
 * \brief The byte size of the asymmetric cipher public-key array
 */
#	define DKTP_ASYMMETRIC_ENCAPSULATION_KEY_SIZE (QSC_MCELIECE_6688128PC_PUBLICKEY_SIZE)

/*!
 * \def DKTP_ASYMMETRIC_SIGNING_KEY_SIZE
 * \brief The byte size of the asymmetric signature signing-key array
 */
#	define DKTP_ASYMMETRIC_SIGNING_KEY_SIZE (QSC_DILITHIUM87_PRIVATEKEY_SIZE)

/*!
 * \def DKTP_ASYMMETRIC_VERIFY_KEY_SIZE
 * \brief The byte size of the asymmetric signature verification-key array
 */
#	define DKTP_ASYMMETRIC_VERIFY_KEY_SIZE (QSC_DILITHIUM87_PUBLICKEY_SIZE)

/*!
 * \def DKTP_ASYMMETRIC_SIGNATURE_SIZE
 * \brief The byte size of the asymmetric signature array
 */
#	define DKTP_ASYMMETRIC_SIGNATURE_SIZE (QSC_DILITHIUM87_SIGNATURE_SIZE)

#elif defined(DKTP_CONFIG_SPHINCS_MCELIECE)

	/*!
	 * \def dktp_cipher_generate_keypair
	 * \brief Generate an asymmetric cipher key-pair
	 */
#	define dktp_cipher_generate_keypair qsc_mceliece_6688128pc_generate_keypair
	/*!
	 * \def dktp_cipher_decapsulate
	 * \brief Decapsulate a shared-secret with the asymmetric cipher
	 */
#	define dktp_cipher_decapsulate qsc_mceliece_6688128pc_decapsulate
	/*!
	 * \def dktp_cipher_encapsulate
	 * \brief Encapsulate a shared-secret with the asymmetric cipher
	 */
#	define dktp_cipher_encapsulate qsc_mceliece_6688128pc_encapsulate
	/*!
	 * \def dktp_signature_generate_keypair
	 * \brief Generate an asymmetric signature key-pair
	 */
#	define dktp_signature_generate_keypair qsc_sphincsplus_shake256s_generate_keypair
	/*!
	 * \def dktp_signature_sign
	 * \brief Sign a message with the asymmetric signature scheme
	 */
#	define dktp_signature_sign qsc_sphincsplus_shake256s_sign
	/*!
	 * \def dktp_signature_verify
	 * \brief Verify a message with the asymmetric signature scheme
	 */
#	define dktp_signature_verify qsc_sphincsplus_shake256s_verify

/*!
 * \def DKTP_ASYMMETRIC_CIPHER_TEXT_SIZE
 * \brief The byte size of the cipher-text array
 */
#	define DKTP_ASYMMETRIC_CIPHER_TEXT_SIZE (QSC_MCELIECE_6688128PC_CIPHERTEXT_SIZE)

/*!
 * \def DKTP_ASYMMETRIC_DECAPSULATION_KEY_SIZE
 * \brief The byte size of the asymmetric cipher private-key array
 */
#	define DKTP_ASYMMETRIC_DECAPSULATION_KEY_SIZE (QSC_MCELIECE_6688128PC_PRIVATEKEY_SIZE)

/*!
 * \def DKTP_ASYMMETRIC_ENCAPSULATION_KEY_SIZE
 * \brief The byte size of the asymmetric cipher public-key array
 */
#	define DKTP_ASYMMETRIC_ENCAPSULATION_KEY_SIZE (QSC_MCELIECE_6688128PC_PUBLICKEY_SIZE)

/*!
 * \def DKTP_ASYMMETRIC_SIGNING_KEY_SIZE
 * \brief The byte size of the asymmetric signature signing-key array
 */
#	define DKTP_ASYMMETRIC_SIGNING_KEY_SIZE (QSC_SPHINCSPLUS_SHAKE256S_PRIVATEKEY_SIZE)

/*!
 * \def DKTP_ASYMMETRIC_VERIFY_KEY_SIZE
 * \brief The byte size of the asymmetric signature verification-key array
 */
#	define DKTP_ASYMMETRIC_VERIFY_KEY_SIZE (QSC_SPHINCSPLUS_SHAKE256S_PUBLICKEY_SIZE)

/*!
 * \def DKTP_ASYMMETRIC_SIGNATURE_SIZE
 * \brief The byte size of the asymmetric signature array
 */
#	define DKTP_ASYMMETRIC_SIGNATURE_SIZE (QSC_SPHINCSPLUS_SHAKE256S_SIGNATURE_SIZE)

#elif defined(DKTP_CONFIG_DILITHIUM_HQC)
	/*!
	 * \def dktp_cipher_generate_keypair
	 * \brief Generate an asymmetric cipher key-pair
	 */
#	define dktp_cipher_generate_keypair qsc_hqc5_generate_keypair
	/*!
	 * \def dktp_cipher_decapsulate
	 * \brief Decapsulate a shared-secret with the asymmetric cipher
	 */
#	define dktp_cipher_decapsulate qsc_hqc5_decapsulate
	/*!
	 * \def dktp_cipher_encapsulate
	 * \brief Encapsulate a shared-secret with the asymmetric cipher
	 */
#	define dktp_cipher_encapsulate qsc_hqc5_encapsulate
	/*!
	 * \def dktp_signature_generate_keypair
	 * \brief Generate an asymmetric signature key-pair
	 */
#	define dktp_signature_generate_keypair qsc_dilithium87_generate_keypair
	/*!
	 * \def dktp_signature_sign
	 * \brief Sign a message with the asymmetric signature scheme
	 */
#	define dktp_signature_sign qsc_dilithium87_sign
	/*!
	 * \def dktp_signature_verify
	 * \brief Verify a message with the asymmetric signature scheme
	 */
#	define dktp_signature_verify qsc_dilithium87_verify

/*!
 * \def DKTP_ASYMMETRIC_CIPHER_TEXT_SIZE
 * \brief The byte size of the asymmetric cipher-text array
 */
#	define DKTP_ASYMMETRIC_CIPHER_TEXT_SIZE (QSC_HQC5_CIPHERTEXT_SIZE)

/*!
 * \def DKTP_ASYMMETRIC_DECAPSULATION_KEY_SIZE
 * \brief The byte size of the QSC HQC compact private seed
 */
#	define DKTP_ASYMMETRIC_DECAPSULATION_KEY_SIZE (QSC_HQC_PRIVATEKEY_SEED_SIZE)

/*!
 * \def DKTP_ASYMMETRIC_ENCAPSULATION_KEY_SIZE
 * \brief The byte size of the asymmetric cipher public-key array
 */
#	define DKTP_ASYMMETRIC_ENCAPSULATION_KEY_SIZE (QSC_HQC5_PUBLICKEY_SIZE)

/*!
 * \def DKTP_ASYMMETRIC_SIGNING_KEY_SIZE
 * \brief The byte size of the asymmetric signature signing-key array
 */
#	define DKTP_ASYMMETRIC_SIGNING_KEY_SIZE (QSC_DILITHIUM87_PRIVATEKEY_SIZE)

/*!
 * \def DKTP_ASYMMETRIC_VERIFY_KEY_SIZE
 * \brief The byte size of the asymmetric signature verification-key array
 */
#	define DKTP_ASYMMETRIC_VERIFY_KEY_SIZE (QSC_DILITHIUM87_PUBLICKEY_SIZE)

/*!
 * \def DKTP_ASYMMETRIC_SIGNATURE_SIZE
 * \brief The byte size of the asymmetric signature array
 */
#	define DKTP_ASYMMETRIC_SIGNATURE_SIZE (QSC_DILITHIUM87_SIGNATURE_SIZE)

#elif defined(DKTP_CONFIG_SPHINCS_HQC)

	/*!
	 * \def dktp_cipher_generate_keypair
	 * \brief Generate an asymmetric cipher key-pair
	 */
#	define dktp_cipher_generate_keypair qsc_hqc5_generate_keypair
	/*!
	 * \def dktp_cipher_decapsulate
	 * \brief Decapsulate a shared-secret with the asymmetric cipher
	 */
#	define dktp_cipher_decapsulate qsc_hqc5_decapsulate
	/*!
	 * \def dktp_cipher_encapsulate
	 * \brief Encapsulate a shared-secret with the asymmetric cipher
	 */
#	define dktp_cipher_encapsulate qsc_hqc5_encapsulate
	/*!
	 * \def dktp_signature_generate_keypair
	 * \brief Generate an asymmetric signature key-pair
	 */
#	define dktp_signature_generate_keypair qsc_sphincsplus_shake256s_generate_keypair
	/*!
	 * \def dktp_signature_sign
	 * \brief Sign a message with the asymmetric signature scheme
	 */
#	define dktp_signature_sign qsc_sphincsplus_shake256s_sign
	/*!
	 * \def dktp_signature_verify
	 * \brief Verify a message with the asymmetric signature scheme
	 */
#	define dktp_signature_verify qsc_sphincsplus_shake256s_verify

/*!
 * \def DKTP_ASYMMETRIC_CIPHER_TEXT_SIZE
 * \brief The byte size of the cipher-text array
 */
#	define DKTP_ASYMMETRIC_CIPHER_TEXT_SIZE (QSC_HQC5_CIPHERTEXT_SIZE)

/*!
 * \def DKTP_ASYMMETRIC_DECAPSULATION_KEY_SIZE
 * \brief The byte size of the QSC HQC compact private seed
 */
#	define DKTP_ASYMMETRIC_DECAPSULATION_KEY_SIZE (QSC_HQC_PRIVATEKEY_SEED_SIZE)

/*!
 * \def DKTP_ASYMMETRIC_ENCAPSULATION_KEY_SIZE
 * \brief The byte size of the asymmetric cipher public-key array
 */
#	define DKTP_ASYMMETRIC_ENCAPSULATION_KEY_SIZE (QSC_HQC5_PUBLICKEY_SIZE)

/*!
 * \def DKTP_ASYMMETRIC_SIGNING_KEY_SIZE
 * \brief The byte size of the asymmetric signature signing-key array
 */
#	define DKTP_ASYMMETRIC_SIGNING_KEY_SIZE (QSC_SPHINCSPLUS_SHAKE256S_PRIVATEKEY_SIZE)

/*!
 * \def DKTP_ASYMMETRIC_VERIFY_KEY_SIZE
 * \brief The byte size of the asymmetric signature verification-key array
 */
#	define DKTP_ASYMMETRIC_VERIFY_KEY_SIZE (QSC_SPHINCSPLUS_SHAKE256S_PUBLICKEY_SIZE)

/*!
 * \def DKTP_ASYMMETRIC_SIGNATURE_SIZE
 * \brief The byte size of the asymmetric signature array
 */
#	define DKTP_ASYMMETRIC_SIGNATURE_SIZE (QSC_SPHINCSPLUS_SHAKE256S_SIGNATURE_SIZE)

#elif defined(DKTP_CONFIG_DILITHIUM_FRODO)
	/*!
	 * \def dktp_cipher_generate_keypair
	 * \brief Generate an asymmetric cipher key-pair
	 */
#	define dktp_cipher_generate_keypair qsc_frodo1344_generate_keypair
	/*!
	 * \def dktp_cipher_decapsulate
	 * \brief Decapsulate a shared-secret with the asymmetric cipher
	 */
#	define dktp_cipher_decapsulate qsc_frodo1344_decapsulate
	/*!
	 * \def dktp_cipher_encapsulate
	 * \brief Encapsulate a shared-secret with the asymmetric cipher
	 */
#	define dktp_cipher_encapsulate qsc_frodo1344_encapsulate
	/*!
	 * \def dktp_signature_generate_keypair
	 * \brief Generate an asymmetric signature key-pair
	 */
#	define dktp_signature_generate_keypair qsc_dilithium87_generate_keypair
	/*!
	 * \def dktp_signature_sign
	 * \brief Sign a message with the asymmetric signature scheme
	 */
#	define dktp_signature_sign qsc_dilithium87_sign
	/*!
	 * \def dktp_signature_verify
	 * \brief Verify a message with the asymmetric signature scheme
	 */
#	define dktp_signature_verify qsc_dilithium87_verify

/*!
 * \def DKTP_ASYMMETRIC_CIPHER_TEXT_SIZE
 * \brief The byte size of the asymmetric cipher-text array
 */
#	define DKTP_ASYMMETRIC_CIPHER_TEXT_SIZE (QSC_FRODO1344_CIPHERTEXT_SIZE)

/*!
 * \def DKTP_ASYMMETRIC_DECAPSULATION_KEY_SIZE
 * \brief The byte size of the asymmetric cipher private-key array
 */
#	define DKTP_ASYMMETRIC_DECAPSULATION_KEY_SIZE (QSC_FRODO1344_PRIVATEKEY_SIZE)

/*!
 * \def DKTP_ASYMMETRIC_ENCAPSULATION_KEY_SIZE
 * \brief The byte size of the asymmetric cipher public-key array
 */
#	define DKTP_ASYMMETRIC_ENCAPSULATION_KEY_SIZE (QSC_FRODO1344_PUBLICKEY_SIZE)

/*!
 * \def DKTP_ASYMMETRIC_SIGNING_KEY_SIZE
 * \brief The byte size of the asymmetric signature signing-key array
 */
#	define DKTP_ASYMMETRIC_SIGNING_KEY_SIZE (QSC_DILITHIUM87_PRIVATEKEY_SIZE)

/*!
 * \def DKTP_ASYMMETRIC_VERIFY_KEY_SIZE
 * \brief The byte size of the asymmetric signature verification-key array
 */
#	define DKTP_ASYMMETRIC_VERIFY_KEY_SIZE (QSC_DILITHIUM87_PUBLICKEY_SIZE)

/*!
 * \def DKTP_ASYMMETRIC_SIGNATURE_SIZE
 * \brief The byte size of the asymmetric signature array
 */
#	define DKTP_ASYMMETRIC_SIGNATURE_SIZE (QSC_DILITHIUM87_SIGNATURE_SIZE)

#elif defined(DKTP_CONFIG_SPHINCS_FRODO)

	/*!
	 * \def dktp_cipher_generate_keypair
	 * \brief Generate an asymmetric cipher key-pair
	 */
#	define dktp_cipher_generate_keypair qsc_frodo1344_generate_keypair
	/*!
	 * \def dktp_cipher_decapsulate
	 * \brief Decapsulate a shared-secret with the asymmetric cipher
	 */
#	define dktp_cipher_decapsulate qsc_frodo1344_decapsulate
	/*!
	 * \def dktp_cipher_encapsulate
	 * \brief Encapsulate a shared-secret with the asymmetric cipher
	 */
#	define dktp_cipher_encapsulate qsc_frodo1344_encapsulate
	/*!
	 * \def dktp_signature_generate_keypair
	 * \brief Generate an asymmetric signature key-pair
	 */
#	define dktp_signature_generate_keypair qsc_sphincsplus_shake256s_generate_keypair
	/*!
	 * \def dktp_signature_sign
	 * \brief Sign a message with the asymmetric signature scheme
	 */
#	define dktp_signature_sign qsc_sphincsplus_shake256s_sign
	/*!
	 * \def dktp_signature_verify
	 * \brief Verify a message with the asymmetric signature scheme
	 */
#	define dktp_signature_verify qsc_sphincsplus_shake256s_verify

/*!
 * \def DKTP_ASYMMETRIC_CIPHER_TEXT_SIZE
 * \brief The byte size of the cipher-text array
 */
#	define DKTP_ASYMMETRIC_CIPHER_TEXT_SIZE (QSC_FRODO1344_CIPHERTEXT_SIZE)

/*!
 * \def DKTP_ASYMMETRIC_DECAPSULATION_KEY_SIZE
 * \brief The byte size of the asymmetric cipher private-key array
 */
#	define DKTP_ASYMMETRIC_DECAPSULATION_KEY_SIZE (QSC_FRODO1344_PRIVATEKEY_SIZE)

/*!
 * \def DKTP_ASYMMETRIC_ENCAPSULATION_KEY_SIZE
 * \brief The byte size of the asymmetric cipher public-key array
 */
#	define DKTP_ASYMMETRIC_ENCAPSULATION_KEY_SIZE (QSC_FRODO1344_PUBLICKEY_SIZE)

/*!
 * \def DKTP_ASYMMETRIC_SIGNING_KEY_SIZE
 * \brief The byte size of the asymmetric signature signing-key array
 */
#	define DKTP_ASYMMETRIC_SIGNING_KEY_SIZE (QSC_SPHINCSPLUS_SHAKE256S_PRIVATEKEY_SIZE)

/*!
 * \def DKTP_ASYMMETRIC_VERIFY_KEY_SIZE
 * \brief The byte size of the asymmetric signature verification-key array
 */
#	define DKTP_ASYMMETRIC_VERIFY_KEY_SIZE (QSC_SPHINCSPLUS_SHAKE256S_PUBLICKEY_SIZE)

/*!
 * \def DKTP_ASYMMETRIC_SIGNATURE_SIZE
 * \brief The byte size of the asymmetric signature array
 */
#	define DKTP_ASYMMETRIC_SIGNATURE_SIZE (QSC_SPHINCSPLUS_SHAKE256S_SIGNATURE_SIZE)

#else
#	error invalid parameter set!
#endif

/*! \brief Profile-specific KEX connect request body length in bytes. */
#define DKTP_KEX_CONNECT_REQUEST_MESSAGE_SIZE (DKTP_KEYID_SIZE + DKTP_CONFIG_SIZE + DKTP_HASH_SIZE + DKTP_ASYMMETRIC_SIGNATURE_SIZE)

/*! \brief Profile-specific KEX connect response body length in bytes. */
#define DKTP_KEX_CONNECT_RESPONSE_MESSAGE_SIZE (DKTP_ASYMMETRIC_ENCAPSULATION_KEY_SIZE + DKTP_HASH_SIZE + DKTP_ASYMMETRIC_SIGNATURE_SIZE)

/*! \brief Profile-specific KEX exchange request body length in bytes. */
#define DKTP_KEX_EXCHANGE_REQUEST_MESSAGE_SIZE (DKTP_ASYMMETRIC_CIPHER_TEXT_SIZE + DKTP_ASYMMETRIC_ENCAPSULATION_KEY_SIZE + DKTP_HASH_SIZE + DKTP_ASYMMETRIC_SIGNATURE_SIZE)

/*! \brief Profile-specific KEX exchange response body length in bytes. */
#define DKTP_KEX_EXCHANGE_RESPONSE_MESSAGE_SIZE (DKTP_ASYMMETRIC_CIPHER_TEXT_SIZE + DKTP_HASH_SIZE + DKTP_ASYMMETRIC_SIGNATURE_SIZE)

/*! \brief Profile-specific KEX establish body length in bytes. */
#define DKTP_KEX_ESTABLISH_MESSAGE_SIZE (DKTP_HASH_SIZE + DKTP_MACTAG_SIZE)

/*! \brief Profile-specific asymmetric ratchet request body length in bytes. */
#define DKTP_ASYMMETRIC_RATCHET_REQUEST_MESSAGE_SIZE (DKTP_ASYMMETRIC_ENCAPSULATION_KEY_SIZE + DKTP_ASYMMETRIC_SIGNATURE_SIZE + DKTP_HASH_SIZE + DKTP_MACTAG_SIZE)

/*! \brief Profile-specific asymmetric ratchet response body length in bytes. */
#define DKTP_ASYMMETRIC_RATCHET_RESPONSE_MESSAGE_SIZE (DKTP_ASYMMETRIC_CIPHER_TEXT_SIZE + DKTP_ASYMMETRIC_SIGNATURE_SIZE + DKTP_HASH_SIZE + DKTP_MACTAG_SIZE)

/* public key encoding constants */

/*!
 * \def DKTP_REMOTE_PEER_KEY_ENCODED_SIZE
 * \brief The peer key size
 */
#define DKTP_REMOTE_PEER_KEY_ENCODED_SIZE (DKTP_KEYID_SIZE + DKTP_TIMESTAMP_SIZE + DKTP_CONFIG_SIZE + DKTP_SECRET_SIZE + DKTP_ASYMMETRIC_VERIFY_KEY_SIZE)

/*!
 * \def DKTP_LOCAL_PEER_KEY_ENCODED_SIZE
 * \brief The secret signature key size
 */
#define DKTP_LOCAL_PEER_KEY_ENCODED_SIZE (DKTP_KEYID_SIZE + DKTP_KEYID_SIZE + DKTP_TIMESTAMP_SIZE + DKTP_CONFIG_SIZE + DKTP_SECRET_SIZE + DKTP_ASYMMETRIC_SIGNING_KEY_SIZE + DKTP_ASYMMETRIC_VERIFY_KEY_SIZE)

/* error code strings */

/*!
 * \def DKTP_ERROR_STRING_DEPTH
 * \brief The depth of the DKTP error string array
 */
#define DKTP_ERROR_STRING_DEPTH 29U

/*!
 * \def DKTP_ERROR_STRING_WIDTH
 * \brief The width of each DKTP error string
 */
#define DKTP_ERROR_STRING_WIDTH 128U

/*! \cond DOXYGEN_NO_DOCUMENT */
/*! \brief Read-only indexed protocol error descriptions. */
extern const char DKTP_ERROR_STRINGS[DKTP_ERROR_STRING_DEPTH][DKTP_ERROR_STRING_WIDTH];
/*! \endcond DOXYGEN_NO_DOCUMENT */

/*!
 * \def DKTP_MESSAGE_STRING_DEPTH
 * \brief The depth of the DKTP message string array
 */
#define DKTP_MESSAGE_STRING_DEPTH 21U

/*!
 * \def DKTP_MESSAGE_STRING_WIDTH
 * \brief The width of each DKTP message string
 */
#define DKTP_MESSAGE_STRING_WIDTH 128U

/*! \cond DOXYGEN_NO_DOCUMENT */
/*! \brief Read-only indexed diagnostic messages. */
extern const char DKTP_MESSAGE_STRINGS[DKTP_MESSAGE_STRING_DEPTH][DKTP_MESSAGE_STRING_WIDTH];
/*! \endcond DOXYGEN_NO_DOCUMENT */


/*!
 * \def DKTP_CHANNEL_IDENTITY_LENGTH
 * \brief Channel identity array capacity in bytes.
 */
#define DKTP_CHANNEL_IDENTITY_LENGTH 14U

/*! \cond DOXYGEN_NO_DOCUMENT */
/*! \brief Receive channel identity constant. */
extern const char DKTP_RX_CHANNEL_IDENTITY[DKTP_CHANNEL_IDENTITY_LENGTH];
/*! \brief Transmit channel identity constant. */
extern const char DKTP_TX_CHANNEL_IDENTITY[DKTP_CHANNEL_IDENTITY_LENGTH];
/*! \endcond DOXYGEN_NO_DOCUMENT */

/*!
 * \enum dktp_configuration
 * \brief Native configuration identifiers.
 * \details Select the active profile with a DKTP_CONFIG_* macro at build time.
 * The NTRU and Falcon identifiers remain in the enumeration for compatibility only.
 */
DKTP_EXPORT_API typedef enum dktp_configuration
{
	dktp_configuration_none = 0x00U,				/*!< No configuration was specified */
	dktp_configuration_sphincs_mceliece = 0x01U,	/*!< SLH-DSA-SHAKE-256s/McEliece-6688128pc configuration. */
	dktp_configuration_dilithium_kyber = 0x02U,		/*!< ML-DSA-87/ML-KEM-1024 configuration. */
	dktp_configuration_dilithium_mceliece = 0x03U,	/*!< ML-DSA-87/McEliece-6688128pc configuration. */
	dktp_configuration_dilithium_ntru = 0x04U,		/*!< The Dilithium and NTRU configuration */
	dktp_configuration_falcon_kyber = 0x05U,		/*!< The Falcon and Kyber configuration */
	dktp_configuration_falcon_mceliece = 0x06U,		/*!< The Falcon and McEliece configuration */
	dktp_configuration_falcon_ntru = 0x07U,			/*!< The Falcon and NTRU configuration */
	dktp_configuration_dilithium_hqc = 0x08U,	/*!< ML-DSA-87/HQC-5 configuration. */
	dktp_configuration_sphincs_hqc = 0x09U,	/*!< SLH-DSA-SHAKE-256s/HQC-5 configuration. */
	dktp_configuration_dilithium_frodo = 0x0AU,	/*!< ML-DSA-87/FrodoKEM-1344-SHAKE configuration. */
	dktp_configuration_sphincs_frodo = 0x0BU,	/*!< SLH-DSA-SHAKE-256s/FrodoKEM-1344-SHAKE configuration. */
} dktp_configuration;

/*!
 * \enum dktp_messages
 * \brief The logging message enumeration
 */
DKTP_EXPORT_API typedef enum dktp_messages
{
	dktp_messages_none = 0x00U,						/*!< No configuration was specified */
	dktp_messages_accept_fail = 0x01U,				/*!< The socket accept failed */
	dktp_messages_listen_fail = 0x02U,				/*!< The listener socket could not connect */
	dktp_messages_bind_fail = 0x03U,				/*!< The listener socket could not bind to the address */
	dktp_messages_create_fail = 0x04U,				/*!< The listener socket could not be created */
	dktp_messages_connect_success = 0x05U,			/*!< The server connected to a host */
	dktp_messages_receive_fail = 0x06U,				/*!< The socket receive function failed */
	dktp_messages_allocate_fail = 0x07U,			/*!< The server memory allocation request has failed */
	dktp_messages_kex_fail = 0x08U,					/*!< The key exchange has experienced a failure */
	dktp_messages_disconnect = 0x09U,				/*!< The server has disconnected the client */
	dktp_messages_disconnect_fail = 0x0AU,			/*!< The server has disconnected the client due to an error */
	dktp_messages_socket_message = 0x0BU,			/*!< The server has had a socket level error */
	dktp_messages_queue_empty = 0x0CU,				/*!< The server has reached the maximum number of connections */
	dktp_messages_listener_fail = 0x0DU,			/*!< The server listener socket has failed */
	dktp_messages_sockalloc_fail = 0x0EU,			/*!< The server has run out of socket connections */
	dktp_messages_decryption_fail = 0x0FU,			/*!< The message decryption has failed */
	dktp_messages_connection_fail = 0x10U,			/*!< The connection failed or was interrupted */
	dktp_messages_invalid_request = 0x11U,			/*!< The function received an invalid request */
	dktp_messages_peer_key_mismatch = 0x12U,		/*!< The remote peer identity does not match the local key */
	dktp_messages_system_message = 0x13U,			/*!< The host encountered an error */
	dktp_messages_asymmetric_ratchet = 0x14U,		/*!< The host received an asymmetric ratchet request */
} dktp_messages;

/*!
 * \enum dktp_errors
 * \brief The DKTP error values
 */
DKTP_EXPORT_API typedef enum dktp_errors
{
	dktp_error_none = 0x00U,						/*!< No error was detected */
	dktp_error_accept_fail = 0x01U,					/*!< The socket accept function returned an error */
	dktp_error_authentication_failure = 0x02U,		/*!< The symmetric cipher had an authentication failure */
	dktp_error_channel_down = 0x03U,				/*!< The communications channel has failed */
	dktp_error_connection_failure = 0x04U,			/*!< The device could not make a connection to the remote host */
	dktp_error_connect_failure = 0x05U,				/*!< The transmission failed at the KEX connection phase */
	dktp_error_decapsulation_failure = 0x06U,		/*!< The asymmetric cipher failed to decapsulate the shared secret */
	dktp_error_decryption_failure = 0x07U,			/*!< The decryption authentication has failed */
	dktp_error_establish_failure = 0x08U,			/*!< The transmission failed at the KEX establish phase */
	dktp_error_exchange_failure = 0x09U,			/*!< The transmission failed at the KEX exchange phase */
	dktp_error_hash_invalid = 0x0AU,				/*!< The public-key hash is invalid */
	dktp_error_hosts_exceeded = 0x0BU,				/*!< The server has run out of socket connections */
	dktp_error_invalid_input = 0x0CU,				/*!< The expected input was invalid */
	dktp_error_invalid_request = 0x0DU,				/*!< The packet flag was unexpected */
	dktp_error_key_expired = 0x0EU,					/*!< The DKTP public key has expired  */
	dktp_error_key_unrecognized = 0x0FU,			/*!< The key identity is unrecognized */
	dktp_error_keychain_fail = 0x10U,				/*!< The ratchet operation has failed */
	dktp_error_listener_fail = 0x11U,				/*!< The listener function failed to initialize */
	dktp_error_memory_allocation = 0x12U,			/*!< The server has run out of memory */
	dktp_error_message_time_invalid = 0x13U,		/*!< The packet has valid time expired */
	dktp_error_packet_unsequenced = 0x14U,			/*!< The packet was received out of sequence */
	dktp_error_random_failure = 0x15U,				/*!< The random generator has failed */
	dktp_error_receive_failure = 0x16U,				/*!< The receiver failed at the network layer */
	dktp_error_transmit_failure = 0x17U,			/*!< The transmitter failed at the network layer */
	dktp_error_unknown_protocol = 0x18U,			/*!< The protocol string was not recognized */
	dktp_error_verify_failure = 0x19U,				/*!< The expected data could not be verified */
	dktp_error_peer_key_mismatch = 0x1AU,			/*!< The remote peer key identity does not match the local key */
	dktp_error_disconnect_request = 0x1BU,			/*!< The remote host has disconnected */
	dktp_error_general_failure = 0x1CU				/*!< A general failure occurred */
} dktp_errors;

/*!
 * \enum dktp_flags
 * \brief The DKTP packet flags
 */
DKTP_EXPORT_API typedef enum dktp_flags
{
	dktp_flag_none = 0x00U,							/*!< No flag was specified */
	dktp_flag_connect_request = 0x01U,				/*!< The DKTP key-exchange client connection request flag  */
	dktp_flag_connect_response = 0x02U,				/*!< The DKTP key-exchange server connection response flag */
	dktp_flag_connection_terminate = 0x03U,			/*!< The connection is to be terminated */
	dktp_flag_encrypted_message = 0x04U,			/*!< The message has been encrypted flag */
	dktp_flag_exchange_request = 0x05U,				/*!< The DKTP key-exchange client exchange request flag */
	dktp_flag_exchange_response = 0x06U,			/*!< The DKTP key-exchange server exchange response flag */
	dktp_flag_establish_request = 0x07U,			/*!< The DKTP key-exchange client establish request flag */
	dktp_flag_establish_response = 0x08U,			/*!< The DKTP key-exchange server establish response flag */
	dktp_flag_remote_connected = 0x09U,				/*!< The remote host is connected flag */
	dktp_flag_remote_terminated = 0x0AU,			/*!< The remote host has terminated the connection */
	dktp_flag_session_established = 0x0BU,			/*!< The exchange is in the established state */
	dktp_flag_session_establish_verify = 0x0CU,		/*!< The exchange is in the established verify state */
	dktp_flag_unrecognized_protocol = 0x0DU,		/*!< The protocol string is not recognized */
	dktp_flag_asymmetric_ratchet_request = 0x0EU,	/*!< The host has received a asymmetric key ratchet request */
	dktp_flag_asymmetric_ratchet_response = 0xFU,	/*!< Asymmetric ratchet response flag. */
	dktp_flag_symmetric_ratchet_request = 0x10U,	/*!< The host has received a symmetric key ratchet request */
	dktp_flag_transfer_request = 0x11U,				/*!< Reserved - The host has received a transfer request */
	dktp_flag_error_condition = 0x12U,				/*!< The connection experienced an error */
} dktp_flags;

/*!
 * \struct dktp_asymmetric_cipher_keypair
 * \brief The DKTP asymmetric cipher key container
 */
DKTP_EXPORT_API typedef struct dktp_asymmetric_cipher_keypair
{
	uint8_t* deckey;	/*!< Decapsulation-key buffer pointer; container does not allocate storage. */
	uint8_t* enckey;	/*!< Encapsulation-key buffer pointer; container does not allocate storage. */
} dktp_asymmetric_cipher_keypair;

/*!
 * \struct dktp_asymmetric_signature_keypair
 * \brief The DKTP asymmetric signature key container
 */
DKTP_EXPORT_API typedef struct dktp_asymmetric_signature_keypair
{
	uint8_t* sigkey;	/*!< Signing-key buffer pointer; container does not allocate storage. */
	uint8_t* verkey;	/*!< Verification-key buffer pointer; container does not allocate storage. */
} dktp_asymmetric_signature_keypair;

/*!
 * \struct dktp_network_packet
 * \brief Native packet fields and caller-owned payload storage.
 * \details The 21-byte wire header contains a one-byte flag, four-byte body length,
 * eight-byte sequence number and eight-byte UTC timestamp. Multibyte fields use
 * little-endian encoding. The caller supplies the payload capacity separately.
 */
DKTP_EXPORT_API typedef struct dktp_network_packet
{
	uint8_t flag;									/*!< The packet flag */
	uint32_t msglen;								/*!< Body length in bytes, excluding the header. */
	uint64_t sequence;								/*!< The packet sequence number */
	uint64_t utctime;								/*!< The UTC time the packet was created in seconds */
	uint8_t* pmessage;								/*!< Caller-supplied payload buffer; capacity is not encoded in this structure. */
} dktp_network_packet;

/*!
 * \struct dktp_remote_peer_key
 * \brief Remote peer credential, including secret material.
 */
DKTP_EXPORT_API typedef struct dktp_remote_peer_key
{
	uint64_t expiration;							/*!< The expiration time, in seconds from epoch */
	uint8_t config[DKTP_CONFIG_SIZE];				/*!< The primitive configuration string */
	uint8_t keyid[DKTP_KEYID_SIZE];					/*!< The fixed-width binary key identifier. */
	uint8_t pss[DKTP_SECRET_SIZE];		/*!< The pre-shared secret array */
	uint8_t verkey[DKTP_ASYMMETRIC_VERIFY_KEY_SIZE];/*!< The remote signature verification key. */
} dktp_remote_peer_key;

/*!
 * \struct dktp_local_peer_key
 * \brief Local peer credential, including private and shared secret material.
 */
DKTP_EXPORT_API typedef struct dktp_local_peer_key
{
	uint64_t expiration;							/*!< The expiration time, in seconds from epoch */
	uint8_t config[DKTP_CONFIG_SIZE];				/*!< The primitive configuration string */
	uint8_t keyid[DKTP_KEYID_SIZE];					/*!< The fixed-width binary key identifier. */
	uint8_t peerid[DKTP_KEYID_SIZE];				/*!< The expected remote key identifier. */
	uint8_t pss[DKTP_SECRET_SIZE];					/*!< The pre-shared secret copy array */
	uint8_t sigkey[DKTP_ASYMMETRIC_SIGNING_KEY_SIZE];/*!< The asymmetric signature signing-key */
	uint8_t verkey[DKTP_ASYMMETRIC_VERIFY_KEY_SIZE]; /*!< The asymmetric signature verification-key */
} dktp_local_peer_key;

/*!
 * \struct dktp_connection_state
 * \brief Native connection state with embedded receive and transmit ciphers.
 * \warning All modules must use matching QSC headers, profile and instruction-set settings.
 * Heap storage must satisfy the alignment of dktp_connection_state, including the 64-byte
 * requirement of a VAES512 build. Pair qsc_memutils_aligned_alloc with qsc_memutils_aligned_free.
 */
DKTP_EXPORT_API typedef struct dktp_connection_state
{
	qsc_socket target;								/*!< The target socket structure */
	qsc_rcs_state rxcpr;							/*!< The receive channel cipher state */
	qsc_rcs_state txcpr;							/*!< The transmit channel cipher state */
#if defined(DKTP_ASYMMETRIC_RATCHET)
	uint8_t deckey[DKTP_ASYMMETRIC_DECAPSULATION_KEY_SIZE]; /*!< Ephemeral private key for an outstanding local ratchet, protected by txlock. */
	uint8_t enckey[DKTP_ASYMMETRIC_ENCAPSULATION_KEY_SIZE]; /*!< Ephemeral public key; all-zero storage indicates no outstanding local ratchet; protected by txlock. */
	uint8_t pssl[DKTP_SECRET_SIZE];					/*!< The local pre-shared secret */
	uint8_t pssr[DKTP_SECRET_SIZE];					/*!< The remote pre-shared secret */
	uint8_t sigkey[DKTP_ASYMMETRIC_SIGNING_KEY_SIZE]; /*!< The local signing key */
	uint8_t verkey[DKTP_ASYMMETRIC_VERIFY_KEY_SIZE];  /*!< The remote signature verification key */
	qsc_mutex txlock;								/*!< The transmit channel lock */
#endif
	uint64_t rxseq;									/*!< The receive channels packet sequence number  */
	uint64_t txseq;									/*!< The transmit channels packet sequence number  */
	uint32_t cid;									/*!< The connections instance count */
	dktp_flags exflag;								/*!< The KEX position flag */
	bool receiver;									/*!< The instance was initialized in listener mode */
} dktp_connection_state;

/*!
 * \brief Close the network connection between hosts after all workers and callbacks return.
 *
 * \param cns: Exclusively owned connection; use dktp_connection_shutdown while workers are active.
 * \param err: The error message
 * \param notify: Notify the remote host connection is closing
 */
DKTP_EXPORT_API void dktp_connection_close(dktp_connection_state* cns, dktp_errors err, bool notify);

/*! \brief Request connection shutdown without releasing the native handle.
 * \param cns: Borrowed live connection retained by its owner until all workers return.
 * \param err: Existing DKTP error value.
 * \param notify: True to attempt a protected notification; false to wake blocked I/O without waiting for the transmit mutex.
 * \warning No further sends after shutdown. The session owner closes the socket and disposes state after worker completion.
 */
DKTP_EXPORT_API void dktp_connection_shutdown(dktp_connection_state* cns, dktp_errors err, bool notify);

/*!
 * \brief Reset the connection state after socket closure and worker completion.
 *
 * \param cns: Exclusively owned state; its owner must release the transmit mutex before disposal.
 */
DKTP_EXPORT_API void dktp_connection_state_dispose(dktp_connection_state* cns);

/*!
 * \brief Decrypt an error message.
 *
 * \param cns: Established connection with exclusive receive ownership.
 * \param message: Readable complete protected error packet (header, error byte and authentication tag); caller verifies actual frame length before calling.
 * \param merr A pointer to an \c dktp_errors error value.
 *
 * \return Returns true if the message was decrypted successfully, false on failure.
 */
DKTP_EXPORT_API bool dktp_decrypt_error_message(dktp_errors* merr, dktp_connection_state* cns, const uint8_t* message);

/*!
 * \brief Return a pointer to a string description of an error code
 *
 * \param error: The error type
 *
 * \return Borrowed read-only static error description, or NULL for an invalid value.
 */
DKTP_EXPORT_API const char* dktp_error_to_string(dktp_errors error);

/*!
 * \brief Populate a packet header and set the creation time
 *
 * \param packetout: A pointer to the output packet structure
 * \param flag: The packet flag
 * \param sequence: The packet sequence number
 * \param msglen: The length of the message array
 */
DKTP_EXPORT_API void dktp_header_create(dktp_network_packet* packetout, dktp_flags flag, uint64_t sequence, uint32_t msglen);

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
DKTP_EXPORT_API dktp_errors dktp_header_validate(dktp_connection_state* cns, const dktp_network_packet* packetin, dktp_flags kexflag, dktp_flags pktflag, uint64_t sequence, uint32_t msglen);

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
DKTP_EXPORT_API void dktp_generate_keypair(dktp_remote_peer_key* enckey, dktp_local_peer_key* deckey, const uint8_t keyid[DKTP_KEYID_SIZE]);

/*!
 * \brief Get the error string description
 *
 * \param emsg: The message enumeration.
 * \return Borrowed read-only static description or NULL for an invalid value.
 */
DKTP_EXPORT_API const char* dktp_get_error_description(dktp_messages emsg);

/*!
 * \brief Log the message, socket error, and string description
 *
 * \param emsg: The message enumeration
 * \param err: The socket exception enumeration
 * \param msg: [const] The message string
 */
DKTP_EXPORT_API void dktp_log_error(dktp_messages emsg, qsc_socket_exceptions err, const char* msg);

/*!
 * \brief Log a message
 *
 * \param emsg: The message enumeration
 */
DKTP_EXPORT_API void dktp_log_message(dktp_messages emsg);

/*!
 * \brief Log a message and description
 *
 * \param emsg: The message enumeration
 * \param msg: [const] The message string
 */
DKTP_EXPORT_API void dktp_log_write(dktp_messages emsg, const char* msg);

/*!
 * \brief Log a system error message
 *
 * \param err: The system error enumerator
 */
DKTP_EXPORT_API void dktp_log_system_error(dktp_errors err);

/*!
 * \brief Clear a packet's state
 *
 * \param packet: A pointer to the packet structure
 */
DKTP_EXPORT_API void dktp_packet_clear(dktp_network_packet* packet);

/*! \brief Validate a declared body length against its flag-specific size limits.
 * \param flag: Packet flag; does not authorize a protocol state transition.
 * \param msglen: Body length excluding header, in bytes.
 * \return True for an admissible body length; false otherwise. Other flags retain the generic body limit; the caller must enforce flag and phase policy.
 */
DKTP_EXPORT_API bool dktp_packet_payload_valid(uint8_t flag, size_t msglen);

/*! \brief Encrypt a nonempty application message into a capacity-checked packet.
 * \param cns: Established connection, using existing transmit synchronization.
 * \param packetout: Caller-owned packet with writable pmessage storage.
 * \param capacity: Writable payload byte capacity.
 * \param message: Readable plaintext of msglen bytes; exact in-place operation is allowed, other overlap is unsupported.
 * \param msglen: Plaintext byte length, at most DKTP_APPLICATION_PLAINTEXT_MAX.
 * \return Existing DKTP status; capacity rejection does not change packet or cipher state.
 * \warning Cipher failure requires termination, not retry. A pending ratchet returns dktp_error_keychain_fail without consuming cipher state. Use dktp_send_message for concurrent live sessions.
 */
DKTP_EXPORT_API dktp_errors dktp_packet_encrypt_checked(dktp_connection_state* cns, dktp_network_packet* packetout, size_t capacity, const uint8_t* message, size_t msglen);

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
DKTP_EXPORT_API dktp_errors dktp_packet_decrypt_checked(dktp_connection_state* cns, uint8_t* message, size_t capacity, size_t* msglen, const dktp_network_packet* packetin, size_t payloadlen);

/*! \brief Serialize exactly one packet into bounded storage.
 * \param packet: Borrowed packet and readable payload, disjoint from destination.
 * \param payloadlen: Actual readable payload length, equal to declared length.
 * \param pstream: Writable destination.
 * \param capacity: Writable destination byte capacity.
 * \return Serialized byte count, or zero without writing on rejection.
 */
DKTP_EXPORT_API size_t dktp_packet_to_stream_checked(const dktp_network_packet* packet, size_t payloadlen, uint8_t* pstream, size_t capacity);

/*! \brief Decode exactly one complete packet into bounded storage.
 * \param pstream: Readable frame, disjoint from output packet and payload.
 * \param length: Actual readable frame byte length including header.
 * \param packet: Caller-owned output packet with writable pmessage storage.
 * \param capacity: Writable payload byte capacity.
 * \return True on success; false without changing output on rejection.
 */
DKTP_EXPORT_API bool dktp_stream_to_packet_checked(const uint8_t* pstream, size_t length, dktp_network_packet* packet, size_t capacity);

/*!
 * \brief Decrypt a message and copy it to the message output
 * \warning Legacy interface: caller guarantees readable and writable buffer sizes. Prefer dktp_packet_decrypt_checked for new code.
 *
 * \param cns: Established connection; caller owns receive processing.
 * \param message: Writable plaintext buffer, sized for the declared payload minus authentication tag.
 * \param msglen: Writable output length in bytes.
 * \param packetin: Readable packet with its complete declared payload.
 *
 * \return: Returns the function error state
 */
DKTP_EXPORT_API dktp_errors dktp_packet_decrypt(dktp_connection_state* cns, uint8_t* message, size_t* msglen, const dktp_network_packet* packetin);

/*!
 * \brief Encrypt a message and build an output packet.
 * \warning Legacy interface: caller guarantees readable and writable buffer sizes. For live sessions use dktp_send_message to synchronize encryption and transmission.
 * \warning The caller must not serialize or transmit the packet on any non-success result.
 * A cipher failure requires connection termination, not a retry on the same cipher state.
 * \param cns: Caller-owned established connection state.
 * \param packetout: Output packet with writable payload capacity of msglen + DKTP_MACTAG_SIZE bytes.
 * \param message: [const] Readable plaintext of msglen bytes.
 * \param msglen: Plaintext length in bytes.
 * \return [dktp_errors] dktp_error_none only when encryption succeeds; dktp_error_keychain_fail indicates a pending local ratchet and leaves cipher state unchanged.
 */
DKTP_EXPORT_API dktp_errors dktp_packet_encrypt(dktp_connection_state* cns, dktp_network_packet* packetout, const uint8_t* message, size_t msglen);

/*! \brief Encrypt and send a complete application frame under exclusive transmit ownership.
 * \param cns: Borrowed established connection; socket and mutex remain live through the call.
 * \param stream: Caller-owned writable frame buffer, disjoint from the plaintext.
 * \param capacity: Writable byte capacity, including header and authentication tag.
 * \param message: Readable plaintext of msglen bytes.
 * \param msglen: Nonzero plaintext byte length, within DKTP_APPLICATION_PLAINTEXT_MAX.
 * \return Existing DKTP status; dktp_error_keychain_fail means a local ratchet is pending and no application frame was sent.
 * Invalid input and pending ratchet leave cipher state unchanged. Cipher or transmission failure shuts down the channel.
 * \warning All live application writers must use this operation. When ratcheting is disabled, the caller must serialize writes.
 */
DKTP_EXPORT_API dktp_errors dktp_send_message(dktp_connection_state* cns, uint8_t* stream, size_t capacity, const uint8_t* message, size_t msglen);

/*!
 * \brief Populate a packet structure with an error message.
 *
 * \param packet: Writable packet with at least DKTP_ERROR_MESSAGE_SIZE bytes of payload storage.
 * \param error: The error type
 */
DKTP_EXPORT_API void dktp_packet_error_message(dktp_network_packet* packet, dktp_errors error);

/*!
 * \brief Deserialize a byte array to a packet header
 *
 * \param header: [const] Readable DKTP_HEADER_SIZE-byte header.
 * \param packet: Writable packet structure.
 */
DKTP_EXPORT_API void dktp_packet_header_deserialize(const uint8_t* header, dktp_network_packet* packet);

/*!
 * \brief Serialize a packet header to a byte array
 *
 * \param packet: Readable packet header fields.
 * \param header: Writable DKTP_HEADER_SIZE-byte buffer.
 */
DKTP_EXPORT_API void dktp_packet_header_serialize(const dktp_network_packet* packet, uint8_t* header);

/*!
 * \brief Sets the local UTC seconds time in the packet header
 *
 * \param packet: A pointer to a network packet
 */
DKTP_EXPORT_API void dktp_packet_set_utc_time(dktp_network_packet* packet);

/*!
 * \brief Checks the local UTC seconds time against the packet sent time for validity within the packet time threshold
 *
 * \param packet: [const] A pointer to a network packet
 *
 * \return Returns true if the packet was received within the valid-time threshold
 */
DKTP_EXPORT_API bool dktp_packet_time_valid(const dktp_network_packet* packet);

/*!
 * \brief Serialize a packet to a byte array
 * \warning Legacy interface: caller guarantees readable and writable buffer sizes. Prefer dktp_packet_to_stream_checked for new code.
 *
 * \param packet: Readable packet and declared payload.
 * \param pstream: Writable disjoint buffer of at least DKTP_HEADER_SIZE plus packet->msglen bytes.
 *
 * \return Returns the size of the byte stream
 */
DKTP_EXPORT_API size_t dktp_packet_to_stream(const dktp_network_packet* packet, uint8_t* pstream);

/*!
 * \brief Validate existing credential metadata and local-to-remote identity binding.
 * \param lpk: Borrowed local credential, readable for the duration of the call.
 * \param rpk: Borrowed remote credential, readable for the duration of the call.
 * \return [dktp_errors] dktp_error_none on success, otherwise the applicable existing error.
 * \note Does not authenticate key material or modify either record. Callers synchronize access.
 */
DKTP_EXPORT_API dktp_errors dktp_peer_keys_validate(const dktp_local_peer_key* lpk, const dktp_remote_peer_key* rpk);

/*!
 * \brief Decode a serialized local peer credential into a structure.
 * \warning Legacy codec: caller provides an exact DKTP_LOCAL_PEER_KEY_ENCODED_SIZE-byte non-overlapping input; no validation.
 * Prefer the checked import for operational credentials.
 *
 * \param lpk: A pointer to the output local peer key structure
 * \param slpk: [const] The input serialized local peer key
 */
DKTP_EXPORT_API void dktp_local_peer_key_deserialize(dktp_local_peer_key* lpk, const uint8_t slpk[DKTP_LOCAL_PEER_KEY_ENCODED_SIZE]);

/*!
 * \brief Import a complete local credential for the active protocol profile.
 * \param lpk: Writable caller-owned credential; erased on failure when non-null.
 * \param slpk: Borrowed, non-overlapping encoded record, readable for length bytes.
 * \param length: Exact encoded record length in bytes.
 * \return [dktp_errors] dktp_error_none on success or the applicable existing error.
 * \note Checks metadata and length only; does not authenticate the credential. The caller
 * retains ownership of the secret-bearing input and must synchronize access.
 */
DKTP_EXPORT_API dktp_errors dktp_local_peer_key_deserialize_checked(dktp_local_peer_key* lpk, const uint8_t* slpk, size_t length);

/*!
 * \brief Securely erase the complete local peer record.
 * \param lpk: Exclusively owned writable record, or NULL for no operation.
 */
DKTP_EXPORT_API void dktp_local_peer_key_erase(dktp_local_peer_key* lpk);

/*!
 * \brief Serialize a local peer key structure
 *
 * \param slpk: Writable disjoint DKTP_LOCAL_PEER_KEY_ENCODED_SIZE-byte buffer; output contains secrets.
 * \param lpk: [const] A pointer to the local peer key structure
 */
DKTP_EXPORT_API void dktp_local_peer_key_serialize(uint8_t slpk[DKTP_LOCAL_PEER_KEY_ENCODED_SIZE], const dktp_local_peer_key* lpk);

/*!
 * \brief Securely erase the complete remote peer record.
 * \param rpk: Exclusively owned writable record, or NULL for no operation.
 */
DKTP_EXPORT_API void dktp_remote_peer_key_erase(dktp_remote_peer_key* rpk);

/*!
 * \brief Compare two complete remote peer records, including their shared secrets.
 * \param a: Borrowed first record.
 * \param b: Borrowed second record.
 * \return [bool] True if both records are non-null and their fields match.
 * \note Public metadata is compared first; callers synchronize access to both records.
 */
DKTP_EXPORT_API bool dktp_remote_peer_key_compare(const dktp_remote_peer_key* a, const dktp_remote_peer_key* b);

/*!
 * \brief Deserialize a remote peer key and populate a remote peer key structure
 * \warning Legacy codec: caller provides an exact DKTP_REMOTE_PEER_KEY_ENCODED_SIZE-byte non-overlapping input; no validation.
 * Prefer the checked import for operational credentials.
 *
 * \param rpk: A pointer to the output remote peer key
 * \param srpk: [const] The input serialized remote peer key
 */
DKTP_EXPORT_API void dktp_remote_peer_key_deserialize(dktp_remote_peer_key* rpk, const uint8_t srpk[DKTP_REMOTE_PEER_KEY_ENCODED_SIZE]);

/*!
 * \brief Import a complete remote credential for the active protocol profile.
 * \param rpk: Writable caller-owned credential; erased on failure when non-null.
 * \param srpk: Borrowed, non-overlapping encoded record, readable for length bytes.
 * \param length: Exact encoded record length in bytes.
 * \return [dktp_errors] dktp_error_none on success or the applicable existing error.
 * \note Checks metadata and length only; does not authenticate the credential. The caller
 * retains ownership of the secret-bearing input and must synchronize access.
 */
DKTP_EXPORT_API dktp_errors dktp_remote_peer_key_deserialize_checked(dktp_remote_peer_key* rpk, const uint8_t* srpk, size_t length);

/*!
 * \brief Encode a remote peer credential into a caller-owned byte array.
 *
 * \param srpk: Writable disjoint DKTP_REMOTE_PEER_KEY_ENCODED_SIZE-byte buffer; output contains secrets.
 * \param rpk: [const] A pointer to the remote peer key structure
 */
DKTP_EXPORT_API void dktp_remote_peer_key_serialize(uint8_t srpk[DKTP_REMOTE_PEER_KEY_ENCODED_SIZE], const dktp_remote_peer_key* rpk);

/*!
 * \brief Decode a complete legacy frame with at most DKTP_MESSAGE_MAX payload bytes.
 * \warning The caller guarantees buffer sizes. This interface cannot report a decoding error.
 * Use dktp_stream_to_packet_checked for new code, untrusted lengths or larger control records,
 * including McEliece key exchange and ratchet records.
 * \note The packet and payload remain unchanged for an oversized body or missing storage for a nonempty body.
 *
 * \param pstream: Readable complete frame of DKTP_HEADER_SIZE plus the declared payload length.
 * \param packet: Exclusively owned output with initialized, disjoint payload storage sufficient for the declared length.
 */
DKTP_EXPORT_API void dktp_stream_to_packet(const uint8_t* pstream, dktp_network_packet* packet);

#endif
