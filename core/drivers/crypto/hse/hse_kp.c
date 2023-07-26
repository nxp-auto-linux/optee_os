// SPDX-License-Identifier: BSD-3-Clause
/*
 * Copyright 2023-2024 NXP
 */

#include <crypto/crypto_hse.h>
#include <hse_core.h>
#include <hse_curve.h>
#include <hse_interface.h>
#include <hse_kp.h>
#include <stdlib.h>
#include <string.h>
#include <trace.h>
#include <tee/cache.h>
#include <utee_defines.h>
#include <util.h>

static inline TEE_Result hse_check_rsa_common(uint16_t n_bit_len,
					      uint16_t e_bit_len)
{
	if (n_bit_len < HSE_MIN_RSA_KEY_BITS_LEN ||
	    n_bit_len > HSE_MAX_RSA_KEY_BITS_LEN)
		return TEE_ERROR_BAD_PARAMETERS;

	if (e_bit_len > HSE_BYTES_TO_BITS(HSE_MAX_RSA_PUB_EXP_SIZE))
		return TEE_ERROR_BAD_PARAMETERS;

	return TEE_SUCCESS;
}

static TEE_Result hse_check_key_len(hseKeyType_t key_type, uint16_t key_len[3])
{
	TEE_Result ret = TEE_SUCCESS;
	uint16_t key_bit_len[3];
	uint16_t aes_bits_lens[] = HSE_AES_KEY_BITS_LENS;
	bool found = false;
	hseKeyBits_t bitlen;
	hseEccCurveId_t curve;
	size_t i;

	for (i = 0; i < 3; i++)
		key_bit_len[i] = HSE_BYTES_TO_BITS(key_len[i]);

	switch (key_type) {
	case HSE_KEY_TYPE_AES:
		for (i = 0; i < ARRAY_SIZE(aes_bits_lens); i++)
			if (key_bit_len[2] == aes_bits_lens[i]) {
				found = true;
				break;
			}

		if (!found)
			ret = TEE_ERROR_BAD_PARAMETERS;
		break;

	case HSE_KEY_TYPE_HMAC:
		if (key_bit_len[2] < HSE_MIN_HMAC_KEY_BITS_LEN ||
		    key_bit_len[2] > HSE_MAX_HMAC_KEY_BITS_LEN)
			ret = TEE_ERROR_BAD_PARAMETERS;
		break;

	case HSE_KEY_TYPE_RSA_PUB:
		ret = hse_check_rsa_common(key_bit_len[0], key_bit_len[1]);
		break;

	case HSE_KEY_TYPE_RSA_PAIR:
		if (key_bit_len[2] < HSE_MIN_RSA_KEY_BITS_LEN ||
		    key_bit_len[2] > HSE_MAX_RSA_KEY_BITS_LEN) {
			ret = TEE_ERROR_BAD_PARAMETERS;
			break;
		}

		ret = hse_check_rsa_common(key_bit_len[0], key_bit_len[1]);
		break;

	case HSE_KEY_TYPE_ECC_PUB:
		ret = get_hse_curve(get_tee_curve(key_bit_len[0] / 2),
				    &curve, &bitlen);
		break;

	case HSE_KEY_TYPE_ECC_PAIR:
		if (key_bit_len[2] < HSE_MIN_ECC_KEY_BITS_LEN ||
		    key_bit_len[2] > HSE_MAX_ECC_KEY_BITS_LEN) {
			ret = TEE_ERROR_BAD_PARAMETERS;
			break;
		}

		ret = get_hse_curve(get_tee_curve(key_bit_len[2]), &curve,
				    &bitlen);
		break;

	default:
		ret = TEE_ERROR_BAD_PARAMETERS;
	}

	return ret;
}

static hseKeyInfo_t hse_init_key_info(hseKeyType_t type, hseKeyFlags_t flags,
				      uint16_t key_len[3])
{
	hseKeyInfo_t key_info = {0};

	key_info.keyType = type;
	key_info.keyFlags = flags;

	switch (type) {
	case HSE_KEY_TYPE_AES:
	case HSE_KEY_TYPE_HMAC:
		key_info.keyBitLen = HSE_BYTES_TO_BITS(key_len[2]);
		break;

	case HSE_KEY_TYPE_RSA_PUB:
	case HSE_KEY_TYPE_RSA_PAIR:
		key_info.keyBitLen = HSE_BYTES_TO_BITS(key_len[0]);
		key_info.specific.pubExponentSize = key_len[1];

		break;

	case HSE_KEY_TYPE_ECC_PUB:
		get_hse_curve(get_tee_curve(HSE_BYTES_TO_BITS(key_len[0] / 2)),
			      &key_info.specific.eccCurveId,
				  &key_info.keyBitLen);
		if (key_info.specific.eccCurveId == HSE_EC_USER_CURVE1 ||
		    key_info.specific.eccCurveId == HSE_EC_USER_CURVE2)
			hse_set_curve(key_info.specific.eccCurveId);
		break;

	case HSE_KEY_TYPE_ECC_PAIR:
		get_hse_curve(get_tee_curve(HSE_BYTES_TO_BITS(key_len[2])),
			      &key_info.specific.eccCurveId,
				  &key_info.keyBitLen);
		if (key_info.specific.eccCurveId == HSE_EC_USER_CURVE1 ||
		    key_info.specific.eccCurveId == HSE_EC_USER_CURVE2)
			hse_set_curve(key_info.specific.eccCurveId);
		break;
	default:
		break;
	}

	return key_info;
}

TEE_Result hse_provision_auth_symkey(void *payload,
				     uint8_t key_group,
				     uint8_t key_slot)
{
	HSE_SRV_DESC_INIT(srv_desc);
	hseImportKeySrv_t *import_key_req = &srv_desc.hseSrv.importKeyReq;
	hseCipherScheme_t *cipher_scheme = &import_key_req->cipher.cipherScheme;
	TEE_Result ret = TEE_SUCCESS;
	struct hse_buf *keyinfo_buff, *tag = NULL, *iv = NULL, *enckey = NULL;
	hseKeyHandle_t key_handle;
	hseKeyInfo_t key_info;
	uint16_t keylen[3] = {0, 0, 0};
	struct hse_kp_payload *kp_buff = (struct hse_kp_payload *)payload;
	uint32_t enckey_size;

	key_info = kp_buff->key_info;
	key_handle = GET_KEY_HANDLE(HSE_KEY_CATALOG_ID_NVM, key_group,
				    key_slot);

	if (MUL_OVERFLOW(kp_buff->enckey_size, 8, &enckey_size) ||
	    enckey_size > UINT16_MAX)
		return TEE_ERROR_BAD_PARAMETERS;

	/* Check if size has been altered in the payload */
	if (key_info.keyBitLen != enckey_size)
		return TEE_ERROR_BAD_PARAMETERS;

	keylen[2] = kp_buff->enckey_size;
	ret = hse_check_key_len(key_info.keyType, keylen);
	if (ret != TEE_SUCCESS)
		return ret;

	keyinfo_buff = hse_buf_init((uint8_t *)&key_info, sizeof(key_info));
	if (!keyinfo_buff) {
		ret = TEE_ERROR_OUT_OF_MEMORY;
		goto out;
	}

	tag = hse_buf_init(kp_buff->tag, HSE_GCM_TAG_SIZE);
	if (!tag) {
		ret = TEE_ERROR_OUT_OF_MEMORY;
		goto out;
	}

	iv = hse_buf_init(kp_buff->iv, HSE_GCM_IV_SIZE);
	if (!iv) {
		ret = TEE_ERROR_OUT_OF_MEMORY;
		goto out;
	}

	enckey = hse_buf_init(kp_buff->enckey, kp_buff->enckey_size);
	if (!enckey) {
		ret = TEE_ERROR_OUT_OF_MEMORY;
		goto out;
	}

	srv_desc.srvId = HSE_SRV_ID_IMPORT_KEY;

	import_key_req->targetKeyHandle = key_handle;
	import_key_req->pKeyInfo = hse_buf_get_paddr(keyinfo_buff);
	import_key_req->pKey[2] = hse_buf_get_paddr(enckey);
	import_key_req->keyLen[2] = hse_buf_get_size(enckey);
	import_key_req->cipher.cipherKeyHandle = HSE_NVM_KEK_HANDLE;
	import_key_req->keyContainer.authKeyHandle = HSE_INVALID_KEY_HANDLE;

	cipher_scheme->aeadCipher.authCipherMode = HSE_AUTH_CIPHER_MODE_GCM;
	cipher_scheme->aeadCipher.tagLength = HSE_GCM_TAG_SIZE;
	cipher_scheme->aeadCipher.pTag = hse_buf_get_paddr(tag);
	cipher_scheme->aeadCipher.ivLength = HSE_GCM_IV_SIZE;
	cipher_scheme->aeadCipher.pIV = hse_buf_get_paddr(iv);
	cipher_scheme->aeadCipher.aadLength = hse_buf_get_size(keyinfo_buff);
	cipher_scheme->aeadCipher.pAAD = hse_buf_get_paddr(keyinfo_buff);

	ret = hse_srv_req_sync(HSE_CHANNEL_ANY, &srv_desc);
	if (ret != TEE_SUCCESS)
		EMSG("Key provision service request failed with err 0x%x", ret);

out:
	hse_buf_free(keyinfo_buff);
	hse_buf_free(tag);
	hse_buf_free(iv);
	hse_buf_free(enckey);

	return ret;
}

TEE_Result hse_provision_key(uint32_t handle, uint8_t type, uint16_t flags,
			     uint8_t *key[3], uint16_t key_len[3])
{
	TEE_Result ret;
	size_t i;
	hseKeyInfo_t key_info;
	struct hse_buf *key_buff[3];

	if (hse_keyslot_is_used(handle))
		return TEE_ERROR_BAD_PARAMETERS;

	key_info = hse_init_key_info(type, flags, key_len);

	ret = hse_check_key_len(type, key_len);
	if (ret != TEE_SUCCESS)
		return ret;

	for (i = 0; i < 3; i++)
		key_buff[i] = hse_buf_init(key[i], key_len[i]);

	ret = hse_import_key(handle, &key_info, key_buff[0], key_buff[1],
			     key_buff[2]);

	for (i = 0; i < 3; i++)
		hse_buf_free(key_buff[i]);

	if (ret != TEE_SUCCESS)
		EMSG("Plain key provision failed with err 0x%x", ret);

	return ret;
}

TEE_Result hse_erase_provisioned_key(uint32_t handle)
{
	TEE_Result ret;
	hseEraseKeySrv_t *erase_key_srv;

	HSE_SRV_DESC_INIT(srv_desc);

	if (hse_keyslot_is_used(handle))
		return TEE_ERROR_BAD_PARAMETERS;

	erase_key_srv = &srv_desc.hseSrv.eraseKeyReq;

	srv_desc.srvId = HSE_SRV_ID_ERASE_KEY;
	erase_key_srv->keyHandle = handle;
	erase_key_srv->eraseKeyOptions = HSE_ERASE_NOT_USED;

	ret = hse_srv_req_sync(HSE_CHANNEL_ANY, &srv_desc);

	if (ret != TEE_SUCCESS)
		EMSG("Release key operation failed with err 0x%x", ret);

	return ret;
}
