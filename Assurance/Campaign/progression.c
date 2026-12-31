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

/*! \file progression.c
 * \brief Check the valid single-record progression contract against siap_increment_device_key.
 * \details Compile only in a separate proof unit with the pinned siap.c. The three QSC
 * contracts observe calls on a synthetic object. No primitive implementation is linked.
 * This model makes no claim about physical erasure, concurrency, or persisted state.
 */

#if !defined(__CPROVER__)
#	error This file is restricted to the isolated SIAP progression proof.
#endif

#include "siap.h"
#include "intutils.h"
#include "memutils.h"

/*! \brief Sole caller-owned synthetic plaintext record for this single-threaded proof. */
static siap_device_key siaptest_record;

/*! \brief Starting index supplied by the abstract big-endian load. */
static uint32_t siaptest_start;

/*! \brief Last logical index of the modeled caller record. */
static uint32_t siaptest_current;

/*! \brief Number of counter reads in this transition. */
static size_t siaptest_reads;

/*! \brief Number of selected leaf erasures in this transition. */
static size_t siaptest_erasures;

/*! \brief Number of counter writes in this transition. */
static size_t siaptest_writes;

/*! \brief Provide a symbolic word for one independent transition.
 * \return An unconstrained 32-bit value supplied by the proof engine.
 */
extern uint32_t nondet_uint32_t(void);

/*! \brief Model a counter load without requalifying the QSC integer implementation.
 * \param input: Borrowed SIAP_KEY_ID_SIZE-byte counter within the sole record.
 * \return The current abstract index.
 * \note Single-threaded proof only. A different address or call order fails the contract.
 */
uint32_t qsc_intutils_be8to32(const uint8_t* input)
{
	__CPROVER_assert(input == siaptest_record.kid + SIAP_DID_SIZE, "SR-03 counter owner");
	__CPROVER_assert(siaptest_reads == 0U && siaptest_writes == 0U, "SR-08 initial read");
	++siaptest_reads;

	return siaptest_current;
}

/*! \brief Observe the requested erase interval under the QSC erase contract.
 * \param block: Borrowed start of the selected leaf of the caller's plaintext tree.
 * \param length: Requested interval length in bytes.
 * \note Single-threaded proof only. The model records the request without modeling bytes.
 */
void qsc_memutils_secure_erase(void* block, size_t length)
{
	size_t offset;

	offset = (size_t)siaptest_start * SIAP_AUTHENTICATION_TOKEN_SIZE;
	__CPROVER_assert(siaptest_reads == 1U && siaptest_writes == 0U, "SR-08 erase order");
	__CPROVER_assert(siaptest_start < SIAP_KTREE_COUNT, "SR-02 active index");
	__CPROVER_assert(block == (void*)(siaptest_record.ktree + offset), "SR-03 selected leaf owner");
	__CPROVER_assert(length == SIAP_AUTHENTICATION_TOKEN_SIZE, "SR-01 single leaf width");
	__CPROVER_assert(offset <= SIAP_KTREE_SIZE - SIAP_AUTHENTICATION_TOKEN_SIZE, "SR-02 final leaf offset");
	++siaptest_erasures;
}

/*! \brief Model a counter store following one leaf erase.
 * \param output: Borrowed SIAP_KEY_ID_SIZE-byte counter within the caller record.
 * \param value: The requested next index, including the exhaustion sentinel.
 * \note Single-threaded proof only. Only the abstract index is updated.
 */
void qsc_intutils_be32to8(uint8_t* output, uint32_t value)
{
	__CPROVER_assert(output == siaptest_record.kid + SIAP_DID_SIZE, "SR-03 counter destination");
	__CPROVER_assert(siaptest_erasures == 1U && siaptest_writes == 0U, "SR-08 commit order");
	__CPROVER_assert(value == siaptest_start + 1U && value <= SIAP_KTREE_COUNT, "SR-02 successor");
	siaptest_current = value;
	++siaptest_writes;
}

/*! \brief Check one step for every live index and the terminal state in one profile.
 * \return Zero after all proof obligations have been presented to the engine.
 * \note All 1,025 valid states are represented. There are no proof loops or input assumptions.
 * The caller owns the record exclusively. The QSC load, store and erase contracts are premises.
 */
int main(void)
{
	_Static_assert(SIAP_KTREE_COUNT == 1024U, "SIAP progression domain");
	_Static_assert(SIAP_KID_SIZE == SIAP_DID_SIZE + sizeof(uint32_t), "SIAP counter extent");
	_Static_assert(SIAP_KTREE_COUNT <= SIZE_MAX / SIAP_AUTHENTICATION_TOKEN_SIZE, "SIAP offset capacity");

	siaptest_start = nondet_uint32_t() % (SIAP_KTREE_COUNT + 1U);
	siaptest_current = siaptest_start;
	siap_increment_device_key(&siaptest_record);
	__CPROVER_assert(siaptest_reads == 1U, "SR-08 one initial read");

	if (siaptest_start < SIAP_KTREE_COUNT)
	{
		__CPROVER_assert(siaptest_erasures == 1U && siaptest_writes == 1U, "SR-08 one advance");
		__CPROVER_assert(siaptest_current == siaptest_start + 1U, "FP-16 active successor");
	}
	else
	{
		__CPROVER_assert(siaptest_erasures == 0U && siaptest_writes == 0U, "SR-08 terminal frame");
		__CPROVER_assert(siaptest_current == SIAP_KTREE_COUNT, "FP-16 terminal index");
	}

	return 0;
}
