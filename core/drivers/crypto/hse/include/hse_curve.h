/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * Copyright 2024 NXP
 */

#ifndef HSE_CURVE_H
#define HSE_CURVE_H

#include <tee_api_types.h>
#include <hse_interface.h>

uint32_t get_tee_curve(uint32_t bitlen);
TEE_Result get_hse_curve(uint32_t tee_curve, hseEccCurveId_t *hse_curve,
			 hseKeyBits_t *bitlen);
TEE_Result hse_set_curve(hseEccCurveId_t curve);

#endif /* HSE_CUREVE_H */
