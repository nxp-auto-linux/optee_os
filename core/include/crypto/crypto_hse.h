/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * Copyright (C) 2023-2024 NXP
 */

#include <tee_api_types.h>

/**
 * hse_provision_auth_symkey - Provisions an encrypted symmetric key into HSE's
 *                             NVM Key Catalog.
 * @payload: data containing: key info, ciphertext key, tag, and iv
 * @key_group: group of NVM Catalog where the key is imported
 * @key_slot: slot of the group where the key's imported
 *
 * Imports an encrypted symmetric key into HSE's NVM Key Catalog. The
 * ciphertext key is decrypted & authenticated using AES-GCM with
 * HSE's KEK. No other key can be used to decrypt the ciphertext key.
 *
 * Return: TEE_SUCCESS on success, error code based on HSE's service response
 */
TEE_Result hse_provision_auth_symkey(void *payload,
				     uint8_t key_group,
				     uint8_t key_slot);

/**
 * hse_provision_key - Provisions a plain key in HSE's NVM Key Catalog.
 *
 * @handle: unique id of a key slot
 * @type: type of key
 * @flags: how the key is used (e.g. for encryption/decryption)
 * @key[3]: contains pointers to key buffers
 * @key_len[3]: contains the lengths of the key buffers
 *
 * Return: TEE_SUCCESS on success, error code based on HSE's service response
 */
TEE_Result hse_provision_key(uint32_t handle, uint8_t type, uint16_t flags,
			     uint8_t *key[3], uint16_t key_len[3]);

/**
 * hse_erase_provisioned_key - Erases a key from the HSE NVM Catalog.
 * @handle: unique id of a key slot
 */
TEE_Result hse_erase_provisioned_key(uint32_t handle);
