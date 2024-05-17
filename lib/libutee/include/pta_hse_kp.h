/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * Copyright 2023-2024 NXP
 */

#ifndef __PTA_HSE_KP_H
#define __PTA_HSE_KP_H

#include <tee_api_types.h>

#define PTA_HSE_KP_UUID \
		{ 0xcbc3d171, 0x0e92, 0x436d, \
		{ 0x83, 0xbc, 0x33, 0xcb, 0x3a, 0x8f, 0xcc, 0x99} }

/**
 * All keys used in cryptographic operations are referenced by a unique
 * key handle. The key handle is a 32-bit integer: the key catalog(byte2),
 * group index in catalog (byte1) and key slot index (byte0). It can be
 * retrieved  based on the catalog ID, the group index and its slot index
 * within the group. The group index is between 0 and (n-1), where n is the
 * maximum number of groups defined in the catalog The slot index is between 0
 * and (p-1), where p is the maximum number of keys defined in the group
 */
#define GET_KEY_HANDLE(catalogId, groupIdx, slotIdx) \
		      ((((uint32_t)((uint8_t)(catalogId))) << 16U) | \
		       (((uint32_t)((uint8_t)(groupIdx))) << 8U) | \
		       (((uint32_t)((uint8_t)(slotIdx)))))

#define HSE_KEY_CATALOG_ID_NVM		((uint8_t)1U)
#define HSE_KEY_CATALOG_ID_RAM		((uint8_t)2U)

#define HSE_INVALID_KEY_HANDLE		((uint32_t)0xFFFFFFFFUL)
#define HSE_INVALID_GROUP_IDX		((uint8_t)0xFFU)
#define HSE_INVALID_SLOT_IDX		((uint8_t)0xFFU)

/* HSE KEY TYPES */

#define HSE_KEY_TYPE_AES		((uint8_t)0x12U)
#define HSE_KEY_TYPE_HMAC		((uint8_t)0x20U)
#define HSE_KEY_TYPE_ECC_PAIR		((uint8_t)0x87U)
#define HSE_KEY_TYPE_ECC_PUB		((uint8_t)0x88U)
#define HSE_KEY_TYPE_RSA_PAIR		((uint8_t)0x97U)
#define HSE_KEY_TYPE_RSA_PUB		((uint8_t)0x98U)

/* HSE KEY FLAGS */

/* Key is used to encrypt data (including keys if HSE_KF_USAGE_KEY_PROVISION
 * is set).
 */
#define HSE_KF_USAGE_ENCRYPT		((uint16_t)1U << 0U)

/* Key is used to decrypt data (including keys if HSE_KF_USAGE_KEY_PROVISION
 * is set).
 */
#define HSE_KF_USAGE_DECRYPT		((uint16_t)1U << 1U)

/* Key is used to generate digital signatures or MACs of any data
 * (including keys if HSE_KF_USAGE_KEY_PROVISION is set).
 */
#define HSE_KF_USAGE_SIGN		((uint16_t)1U << 2U)

/* Key is used to verify digital signatures or MACs of any data
 * (including keys if HSE_KF_USAGE_KEY_PROVISION is set).
 */
#define HSE_KF_USAGE_VERIFY		((uint16_t)1U << 3U)

/* Key is used for key exchange protocol (e.g. ECDH).*/
#define HSE_KF_USAGE_EXCHANGE		((uint16_t)1U << 4U)

/* Key may be used as a base key for deriving other keys. */
#define HSE_KF_USAGE_DERIVE		((uint16_t)1U << 5U)

/* Key used for key provisioning operation. The provision keys can only be
 * NVM keys. This bit (if it is set) along with the encrypt/decrypt/sign/verify
 * flags specifies which operations can be performed on a key using this key
 * (provisioning key).
 */
#define HSE_KF_USAGE_KEY_PROVISION	((uint16_t)1U << 6U)

/* The key is write protected and cannot change anymore. For RAM keys,
 * this flag is forced to zero.
 */
#define HSE_KF_ACCESS_WRITE_PROT	((uint16_t)1U << 9U)

/* The key can be exported or not in any format. Ignored when used in
 * combination with HSE_KF_USAGE_KEY_PROVISION (provision keys are NOT
 * exportable).
 */
#define HSE_KF_ACCESS_EXPORTABLE	((uint16_t)1U << 11U)

/**
 * struct hse_kp_info - HSE Key Provisioning Information
 * @key_handle: unique ID of a key, computed using catalog id, group id & slot
 * @key_type: HSE key type
 * @key_flags: HSE key flags
 */
struct hse_kp_info {
	uint32_t key_handle;
	uint8_t key_type;
	uint16_t key_flags;
};

/*
 * PTA_CMD_AUTH_SYM_KEY_PROVISION - Imports a ciphetext symmetric key into
 *                                  HSE's NVM Key Catalog. The key is
 *                                  decrypted & authenticated using HSE's KEK
 *			            (Key Encryption Key) with AES-GCM algo.
 *
 * [in]     memref[0]        HSE Payload containing cipthertext key & meta-data
 * [in]     value[1].a       Key group
 * [in]     value[2].b       Key slot
 *
 * Return codes:
 * TEE_SUCCESS - Invoke command success
 * TEE_ERROR_BAD_PARAMETERS - Incorrect input parameters
 * TEE_ERROR_OUT_OF_MEMORY - No memory left for allocations
 */
#define PTA_CMD_AUTH_SYM_KEY_PROVISION	0x0

/*
 * PTA_CMD_KEY_PROVISION - Imports a plain key into HSE's RAM/NVM Key Catalog.
 *
 * [in]     memref[0]        HSE Key Provisioning Info (struct hse_kp_info)
 * [in]     memref[1]        Key 0 (RSA public modulus n / ECC public key(X || Y))
 * [in]     memref[2]        Key 1 (RSA public exponent)
 * [in]     memref[3]        Key 2 (RSA private exponent / symmetric AES or HMAC key / ECC private scalar)
 *
 * Return codes:
 * TEE_SUCCESS - Invoke command success
 * TEE_ERROR_BAD_PARAMETERS - Incorrect input parameters
 * TEE_ERROR_OUT_OF_MEMORY - No memory left for allocations
 */
#define PTA_CMD_KEY_PROVISION		0x1

/*
 * PTA_CMD_KEY_ERASE - Erases a key from the HSE Key Catalog.
 *
 * [in]	  value[0].a		HSE Key Handle
 *
 * Return codes:
 * TEE_SUCCESS- Invke command success
 * TEE_ERROR_BAD_PARAMETERS - Invalid key handle
 */
#define PTA_CMD_KEY_ERASE		0x2

#endif /* __PTA_HSE_KP_H */
