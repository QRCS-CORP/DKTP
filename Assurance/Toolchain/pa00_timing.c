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
/*! \file pa00_timing.c
 * \brief Synthetic timing detector control; no cryptographic operations.
 */
#define DUDECT_IMPLEMENTATION
#include "dudect.h"

/*! \brief Populate randomized binary classes and one-byte inputs.
 * \param c: Measurement configuration.
 * \param input_data: Writable array of c->number_measurements bytes.
 * \param classes: Writable array of c->number_measurements bytes.
 */
void prepare_inputs(dudect_config_t* c, uint8_t* input_data, uint8_t* classes)
{
	for (size_t i = 0U; i < c->number_measurements; ++i)
	{
		classes[i] = randombit();
		input_data[i] = classes[i];
	}
}

/*! \brief Execute fixed or class-dependent synthetic work.
 * \param data: One input byte.
 * \return Accumulator value.
 */
uint8_t do_one_computation(uint8_t* data)
{
	volatile uint32_t value = 0U;
	size_t count = 32U;
#if defined(PA00_LEAK)
	count += (size_t)data[0] * 1024U;
#else
	(void)data;
#endif
	for (size_t i = 0U; i < count; ++i)
	{
		value += (uint32_t)i;
	}
	return (uint8_t)value;
}

/*! \brief Run bounded measurements and report detector outcome.
 * \return Zero on expected outcome; one otherwise.
 */
int main(void)
{
	dudect_ctx_t ctx;
	dudect_config_t conf = { .chunk_size = 1U, .number_measurements = 100000U };
	dudect_state_t state = DUDECT_NO_LEAKAGE_EVIDENCE_YET;
	dudect_init(&ctx, &conf);
	for (size_t i = 0U; i < 20U && state != DUDECT_LEAKAGE_FOUND; ++i)
	{
		state = dudect_main(&ctx);
	}
	dudect_free(&ctx);
#if defined(PA00_LEAK)
	return state == DUDECT_LEAKAGE_FOUND ? 0 : 1;
#else
	return state == DUDECT_NO_LEAKAGE_EVIDENCE_YET ? 0 : 1;
#endif
}
