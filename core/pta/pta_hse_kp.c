// SPDX-License-Identifier: BSD-3-Clause
/*
 * Copyright 2023-2024 NXP
 */

#include <crypto/crypto_hse.h>
#include <kernel/pseudo_ta.h>
#include <malloc.h>
#include <pta_hse_kp.h>

#define PTA_NAME "pta.hse_kp"

static TEE_Result hse_auth_symkey_provision(uint32_t ptypes,
					    TEE_Param params[TEE_NUM_PARAMS])
{
	if (ptypes != TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT,
				      TEE_PARAM_TYPE_VALUE_INPUT,
				      TEE_PARAM_TYPE_NONE,
				      TEE_PARAM_TYPE_NONE)) {
		EMSG("Bad parameters types: 0x%" PRIx32, ptypes);

		return TEE_ERROR_BAD_PARAMETERS;
	}

	if (!(params[0].memref.buffer) && params[0].memref.size > 0)
		return TEE_ERROR_BAD_PARAMETERS;

	if (params[1].value.a > UINT8_MAX || params[1].value.b > UINT8_MAX)
		return TEE_ERROR_BAD_PARAMETERS;

	return hse_provision_auth_symkey(params[0].memref.buffer,
					 params[1].value.a,
					 params[1].value.b);
}

static TEE_Result hse_key_provision(uint32_t ptypes,
				    TEE_Param params[TEE_NUM_PARAMS])
{
	size_t i;
	struct hse_kp_info *kp_info;
	uint8_t *key[3];
	uint16_t key_len[3];

	if (ptypes != TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT,
				      TEE_PARAM_TYPE_MEMREF_INPUT,
				      TEE_PARAM_TYPE_MEMREF_INPUT,
				      TEE_PARAM_TYPE_MEMREF_INPUT)) {
		EMSG("Bad parameters types: 0x%" PRIx32, ptypes);

		return TEE_ERROR_BAD_PARAMETERS;
	}

	for (i = 0; i < TEE_NUM_PARAMS; i++)
		if (!(params[i].memref.buffer) && params[i].memref.size > 0)
			return TEE_ERROR_BAD_PARAMETERS;

	if (params[0].memref.size != sizeof(kp_info))
		return TEE_ERROR_BAD_PARAMETERS;

	kp_info = (struct hse_kp_info *)params[0].memref.buffer;

	for (i = 1; i < TEE_NUM_PARAMS; i++) {
		if (params[i].memref.size > UINT16_MAX)
			return TEE_ERROR_BAD_PARAMETERS;

		key[i - 1] = params[i].memref.buffer;
		key_len[i - 1] = params[i].memref.size;
	}

	return hse_provision_key(kp_info->key_handle, kp_info->key_type,
				 kp_info->key_flags, key, key_len);
}

static TEE_Result hse_key_erase(uint32_t ptypes,
				TEE_Param params[TEE_NUM_PARAMS])
{
	uint32_t key_handle;

	if (ptypes != TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INPUT,
				      TEE_PARAM_TYPE_NONE,
				      TEE_PARAM_TYPE_NONE,
				      TEE_PARAM_TYPE_NONE)) {
		DMSG("Bad parameters types: 0x%" PRIx32, ptypes);
	}
	key_handle = params[0].value.a;
	return hse_erase_provisioned_key(key_handle);
}
static TEE_Result invoke_command(void *session_ctx __maybe_unused,
				 uint32_t cmd, uint32_t ptypes,
				 TEE_Param params[TEE_NUM_PARAMS])
{
	TEE_Result res;

	switch (cmd) {
	case PTA_CMD_AUTH_SYM_KEY_PROVISION:
		res = hse_auth_symkey_provision(ptypes, params);
		break;
	case PTA_CMD_KEY_PROVISION:
		res = hse_key_provision(ptypes, params);
		break;
	case PTA_CMD_KEY_ERASE:
		res = hse_key_erase(ptypes, params);
		break;

	default:
		res = TEE_ERROR_BAD_PARAMETERS;
		break;
	}

	return res;
}

pseudo_ta_register(.uuid = PTA_HSE_KP_UUID, .name = PTA_NAME,
		   .flags = PTA_DEFAULT_FLAGS,
		   .invoke_command_entry_point = invoke_command);
