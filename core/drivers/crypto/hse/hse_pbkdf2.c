// SPDX-License-Identifier: BSD-3-Clause
/*
 * Copyright 2023-2024 NXP
 */
#include <kernel/tee_common_otp.h>
#include <tee/cache.h>
#include <tee/tee_cryp_pbkdf2.h>
#include <mm/core_memprot.h>
#include <hse_srv_key_derive.h>
#include <hse_core.h>
#include <hse_interface.h>
#include <crypto/crypto_hse.h>


#if defined(CFG_HSE_EMBED_KEYHANDLES)
struct pbkdf2_in_metadata {
	hseKeyHandle_t key_handle;
	hseKeyType_t key_type;
};

struct pbkdf2_password_buf {
	struct pbkdf2_in_metadata metadata;
	/* allocated of size:
	 *   password_len - sizeof(struct pbkd2_in_metadata)
	 */
	uint8_t password[];
} __packed;

/* Despite it wrapping only the key handle (which is expectedly shorter than
 * a derived password), the entire buffer must be allocated (at least)
 * derived_key_len bytes, since that is the size OP-TEE will copy back
 * to the TA.
 */
struct pbkdf2_derived_key_buf {
	hseKeyHandle_t key_handle;
	/* allocated of size:
	 *   derived_key_len - sizeof(hseKeyHandle_t)
	 */
	uint8_t reserved[];
} __packed;
#endif /* CFG_HSE_EMBED_KEYHANDLES */

#ifdef CFG_HSE_PBKDF2_EXPORT_DERIVED_KEY_DBG
#define HSE_IV_LENGTH	16

/* Create and import a dummy KEK in the indicated key slot.
 * The KEK will be an AES key memset with 0.
 *
 * NOTE: This will _not_ work with devices in lifecycle phase IN_FIELD.
 */
static TEE_Result import_dummy_kek(hseKeyHandle_t dummy_kek, size_t kek_size)
{
	TEE_Result ret = TEE_SUCCESS;
	hseKeyInfo_t dummy_kek_info = {0};
	struct hse_buf *dummy_kek_buf = NULL;

	if (dummy_kek == HSE_INVALID_KEY_HANDLE) {
		EMSG("Invalid key handle received");
		return TEE_ERROR_BAD_PARAMETERS;
	}

	if (GET_CATALOG_ID(dummy_kek) != HSE_KEY_CATALOG_ID_NVM) {
		EMSG("You must provide a keyhandle from NVM Catalog");
		return TEE_ERROR_BAD_PARAMETERS;
	}

	/* hse_buf_alloc() also memsets the buffer to 0 */
	dummy_kek_buf = hse_buf_alloc(kek_size);
	if (!dummy_kek_buf) {
		EMSG("Buffset allocation/memset error");
		return TEE_ERROR_OUT_OF_MEMORY;
	}

	dummy_kek_info.keyFlags = HSE_KF_USAGE_ENCRYPT |
				  HSE_KF_USAGE_KEY_PROVISION;
	dummy_kek_info.keyBitLen = (uint16_t)HSE_BYTES_TO_BITS(kek_size);
	dummy_kek_info.keyType = HSE_KEY_TYPE_AES;

	ret = hse_import_key(dummy_kek, &dummy_kek_info, NULL, NULL,
			     dummy_kek_buf);
	if (ret != TEE_SUCCESS)
		EMSG("Error importing dummy KEK");

	hse_buf_free(dummy_kek_buf);
	return ret;
}

/* Given the output of a key derivation operation (key_handle) stored in
 * RAM catalog, make it exportable by encryption with a dummy AES-CTR key,
 * so that the calling TA (typically an Xtest case from optee_test repo) can
 * at least have some key material to compare against
 * precalculated test vectors.
 *
 * The standard implementation of Xtest cases inputs plain-text material (keys,
 * passwords) and equally expects plain-text at output (derived keys,
 * crypto-text, etc.). However, HSE offloads cannot simply fulfill that
 * API requirement, because the HSE hardware will not allow export of
 * symmetric/secret key material, unless it is encrypted.
 * So while we won't be trying to waste code decrypting the @key_handle after
 * export, we will instead modify the Xtest test vectors.
 */
static TEE_Result hse_derivecopy_and_export_dbg(hseKeyHandle_t key_handle,
						hseKeyHandle_t dummy_kek_handle,
						uint8_t *exported_buf,
						size_t exported_buf_len)
{
	hseKeyHandle_t copied_key_handle;
	TEE_Result ret = TEE_SUCCESS;
	hseExportKeySrv_t *export_req = NULL;
	struct hse_buf *exported_key_inf, *exported_key_buf, *exported_key_size,
		       *iv;
	HSE_SRV_DESC_INIT(srv_desc);
	HSE_SRV_TYPE_INIT(hseSymCipherScheme_t, sym_cipher);

	if (!exported_buf || !exported_buf_len)
		return TEE_ERROR_BAD_PARAMETERS;

	/* Make a copy into a key of type other than HSE_KEY_TYPE_SHARED_SECRET.
	 * HMAC is a good choice because it does not restrict the ley length.
	 */

	copied_key_handle = hse_keyslot_acquire(HSE_KEY_TYPE_HMAC);
	if (copied_key_handle == HSE_INVALID_KEY_HANDLE) {
		EMSG("Error acquiring key slot for DeriveCopy");
		ret = TEE_ERROR_STORAGE_NOT_AVAILABLE;
		goto out;
	}

	ret = hse_derivecopy(key_handle, copied_key_handle, HSE_KEY_TYPE_HMAC,
			     exported_buf_len);
	if (ret != TEE_SUCCESS) {
		EMSG("DeriveCopy error");
		goto err_derive_copy;
	}
	DMSG("DeriveCopy success");

	/* Export the new key */

	exported_key_inf = hse_buf_alloc(sizeof(hseKeyInfo_t));
	if (!exported_key_inf) {
		EMSG("Error allocating exported keyInfo");
		goto err_alloc_exported_key_inf;
	}

	exported_key_buf = hse_buf_alloc(exported_buf_len);
	if (!exported_key_buf) {
		EMSG("Error allocating exported buf data");
		goto err_alloc_exported_key_buf;
	}

	/* pKeyLen[2] is an INPUT/OUTPUT field to hseExportKeySrv_t;
	 * this here is the INPUT part
	 */
	exported_key_size = hse_buf_init(&exported_buf_len,
					 sizeof(exported_buf_len));
	if (!exported_key_size) {
		EMSG("Error allocating exported key size");
		goto err_alloc_exported_key_size;
	}

	iv = hse_buf_alloc(HSE_IV_LENGTH);
	if (!iv) {
		EMSG("Error allocating IV");
		goto err_alloc_iv;
	}

	memset(&srv_desc, 0, sizeof(srv_desc));
	export_req = &srv_desc.hseSrv.exportKeyReq;

	srv_desc.srvId = HSE_SRV_ID_EXPORT_KEY;

	sym_cipher.cipherAlgo = HSE_CIPHER_ALGO_AES;
	sym_cipher.cipherBlockMode = HSE_CIPHER_BLOCK_MODE_CTR;
	sym_cipher.ivLength = HSE_IV_LENGTH;
	sym_cipher.pIV = hse_buf_get_paddr(iv);

	export_req->targetKeyHandle = copied_key_handle;
	export_req->pKeyInfo = hse_buf_get_paddr(exported_key_inf);
	export_req->pKey[2] = hse_buf_get_paddr(exported_key_buf);
	export_req->pKeyLen[2] = hse_buf_get_paddr(exported_key_size);
	export_req->cipher.cipherKeyHandle = dummy_kek_handle;
	export_req->cipher.cipherScheme.symCipher = sym_cipher;
	export_req->keyContainer.authKeyHandle = HSE_INVALID_KEY_HANDLE;

	DMSG("Executing key export...");
	ret = hse_srv_req_sync(HSE_CHANNEL_ANY, &srv_desc);
	if (ret != TEE_SUCCESS) {
		EMSG("HSE export failed");
		goto err_key_export;
	}

	/* if successful, retrieve the exported (and encrypted!) key */
	hse_buf_get_data(exported_key_buf, exported_buf, exported_buf_len, 0);

	DMSG("Successfully copied exported key on %ld bytes", exported_buf_len);

err_key_export:
	hse_buf_free(iv);
err_alloc_iv:
	hse_buf_free(exported_key_size);
err_alloc_exported_key_size:
	hse_buf_free(exported_key_buf);
err_alloc_exported_key_buf:
	hse_buf_free(exported_key_inf);
err_alloc_exported_key_inf:
err_derive_copy:
	hse_release_and_erase_key(copied_key_handle);
out:
	return ret;
}
#endif /* CFG_HSE_PBKDF2_EXPORT_DERIVED_KEY_DBG */

static TEE_Result import_pbkdf2_password(hseKeyHandle_t *passwd_key_handle,
					 const uint8_t *password,
					 size_t password_len)
{
	TEE_Result ret = TEE_SUCCESS;
	hseKeyInfo_t key_info = {0};
	struct hse_buf *key_buf = NULL;

	/* Make up HSE keys from the plain text secret material
	 *
	 * Note: firmware documentation suggests the keyslot that stores the
	 * input password argument to PBKDF2 should be a
	 * HSE_KEY_TYPE_SHARED_SECRET, but in fact it can also be a symmetric
	 * key type (HMAC or AES). Those types in particular would also
	 * allow one to import the password in the NVM catalog.
	 */
	key_info.keyFlags = HSE_KF_USAGE_DERIVE;
	key_info.keyBitLen = (uint16_t)HSE_BYTES_TO_BITS(password_len);
	key_info.keyType = HSE_KEY_TYPE_SHARED_SECRET;

	key_buf = hse_buf_init(password, password_len);
	if (!key_buf) {
		EMSG("Buffer allocation/copy error");
		*passwd_key_handle = HSE_INVALID_KEY_HANDLE;
		goto out;
	}

	/* Import the password in the RAM catalog. */
	ret = hse_acquire_and_import_key(passwd_key_handle, &key_info,
					 NULL, NULL, key_buf);
	if (ret != TEE_SUCCESS) {
		EMSG("Error importing password");
		*passwd_key_handle = HSE_INVALID_KEY_HANDLE;
		goto free_key_buf;
	}
	DMSG("Password imported as HSE_KEY_TYPE_SHARED_SECRET, key handle is 0x%08x",
	     *passwd_key_handle);

free_key_buf:
	hse_buf_free(key_buf);
out:
	return ret;
}

/*
 * Helper function to keep tee_cryp_pbkdf2() easier to read.
 */
static hseKdfHashAlgo_t tee_hmac_to_hse_alg(uint32_t hash_id)
{
	hseKdfHashAlgo_t ret;

	switch (TEE_ALG_HMAC_ALGO(hash_id)) {
#ifdef HSE_KDF_SHA_1 /* In newer firmware variants, this is obsolete */
	case TEE_ALG_HMAC_SHA1:
		DMSG("TEE_ALG_PBKDF2_HMAC_SHA1_DERIVE_KEY --> HSE_KDF_SHA_1");
		ret = HSE_KDF_SHA_1;
		break;
#endif
	case TEE_ALG_HMAC_SHA224:
		DMSG("TEE_ALG_PBKDF2_HMAC_SHA224_DERIVE_KEY --> HSE_KDF_SHA2_224");
		ret = HSE_KDF_SHA2_224;
		break;
	case TEE_ALG_HMAC_SHA256:
		DMSG("TEE_ALG_PBKDF2_HMAC_SHA256_DERIVE_KEY --> HSE_KDF_SHA2_256");
		ret = HSE_KDF_SHA2_256;
		break;
	case TEE_ALG_HMAC_SHA384:
		DMSG("TEE_ALG_PBKDF2_HMAC_SHA384_DERIVE_KEY --> HSE_KDF_SHA2_384");
		ret = HSE_KDF_SHA2_384;
		break;
	case TEE_ALG_HMAC_SHA512:
		DMSG("TEE_ALG_PBKDF2_HMAC_SHA512_DERIVE_KEY --> HSE_KDF_SHA2_512");
		ret = HSE_KDF_SHA2_512;
		break;
	case TEE_ALG_HMAC_SHA512_224:
		DMSG("TEE_ALG_PBKDF2_HMAC_SHA512_224_DERIVE_KEY --> HSE_KDF_SHA2_512_224");
		ret = HSE_KDF_SHA2_512_224;
		break;
	case TEE_ALG_HMAC_SHA512_256:
		DMSG("TEE_ALG_PBKDF2_HMAC_SHA512_256_DERIVE_KEY --> HSE_KDF_SHA2_512_256");
		ret = HSE_KDF_SHA2_512_256;
		break;
	default:
		EMSG("Unsupported main hash id: 0x%08x\n", hash_id);
		/* Use it as an error return code */
		ret = HSE_HASH_ALGO_NULL;
	}

	return ret;
}

TEE_Result tee_cryp_pbkdf2(uint32_t hash_id, const uint8_t *password,
			   size_t password_len, const uint8_t *salt,
			   size_t salt_len, uint32_t iteration_count,
			   uint8_t *derived_key, size_t derived_key_len)
{
	hseKeyHandle_t passwd_key_handle;
	struct hse_buf *salt_buf = NULL;
#ifdef CFG_HSE_PBKDF2_EXPORT_DERIVED_KEY_DBG
	hseKeyHandle_t dummy_kek_handle;
#endif
	hseKeyHandle_t derived_key_handle;
	TEE_Result ret = TEE_SUCCESS;
	hsePBKDF2Scheme_t *pbkdf2_sch;
#if defined(CFG_HSE_EMBED_KEYHANDLES)
	struct pbkdf2_password_buf *embed_password = (void *)password;
	struct pbkdf2_derived_key_buf *embed_derived_key = (void *)derived_key;
	/* Key type and handle passed from the user/TA as part of the embedded
	 * buffer metadata.
	 */
	hseKeyType_t req_key_type;
	hseKeyHandle_t req_key_handle;
#endif
	HSE_SRV_DESC_INIT(srv_desc);
	HSE_SRV_TYPE_INIT(hseKeyDeriveSrv_t, pbkdf2_req);

#if defined(CFG_HSE_EMBED_KEYHANDLES)
	/* At least the key catalog should be valid. In no case should the key
	 * handle be invalid.
	 */
	if (embed_password->metadata.key_handle == HSE_INVALID_KEY_HANDLE)
		return TEE_ERROR_BAD_PARAMETERS;
	/* derived_key_len still represents the expected length of the actually
	 * derived (albeit inaccessible) key; we just reasonably assume it
	 * should be longer than the size we need to send back a key handle
	 */
	if (derived_key_len <= sizeof(hseKeyHandle_t))
		return TEE_ERROR_SHORT_BUFFER;
	if (password_len <= sizeof(struct pbkdf2_in_metadata))
		return TEE_ERROR_SHORT_BUFFER;

	/* Account for the metadata in the incoming "password" buf */
	password_len -= sizeof(struct pbkdf2_in_metadata);
	password = embed_password->password;
#endif
	DMSG("password_len=%ld, iteration_count=%d, derived_key_len=%lu",
	     password_len, iteration_count, derived_key_len);

	ret = import_pbkdf2_password(&passwd_key_handle, password,
				     password_len);
	if (ret != TEE_SUCCESS) {
		EMSG("Error importing pbkdf2 password");
		goto out;
	}

	/* fill in HSE descriptors */

	pbkdf2_req.kdfAlgo = HSE_KDF_ALGO_PBKDF2HMAC;
	pbkdf2_sch = &pbkdf2_req.sch.PBKDF2;
	pbkdf2_sch->hmacHash = tee_hmac_to_hse_alg(hash_id);
	if (pbkdf2_sch->hmacHash == HSE_HASH_ALGO_NULL)
		goto release_passwd_keyslot;
	/* The target keyslot is the same as the source keyslot */
	pbkdf2_sch->srcKeyHandle = passwd_key_handle;
	pbkdf2_sch->targetKeyHandle = passwd_key_handle;
	pbkdf2_sch->keyMatLen = derived_key_len;
	pbkdf2_sch->iterations = iteration_count;
	pbkdf2_sch->saltLength = salt_len;
	salt_buf = hse_buf_init(salt, salt_len);
	if (!salt_buf) {
		EMSG("Error filling in salt hse buf");
		goto err_salt_buf;
	}
	pbkdf2_sch->pSalt = hse_buf_get_paddr(salt_buf);

	srv_desc.srvId = HSE_SRV_ID_KEY_DERIVE;
	srv_desc.hseSrv.keyDeriveReq = pbkdf2_req;

	/* Send descriptors over for execution */
	ret = hse_srv_req_sync(HSE_CHANNEL_ANY, &srv_desc);
	if (ret != TEE_SUCCESS) {
		EMSG("hse_srv_req_sync failed with code 0x%x", ret);
		goto err_key_derive_req;
	}
	DMSG("HSE PBKDF2 service request succeeded");

	derived_key_handle = passwd_key_handle;

#if defined(CFG_HSE_EMBED_KEYHANDLES)
	/* Figure out the key type and storage that the user/TA is requesting */
	req_key_type = embed_password->metadata.key_type;

	switch (GET_CATALOG_ID(embed_password->metadata.key_handle)) {
	case HSE_KEY_CATALOG_ID_NVM:
		/* In this case, we expect the user/TA to fully manage
		 * the key storage for the derived key, and the target
		 * key handle to already be a valid one. No need for
		 * the driver to allocate it.
		 */
		req_key_handle = embed_password->metadata.key_handle;
		break;
	case HSE_KEY_CATALOG_ID_RAM:
		/* In this case, the driver will try to allocate
		 * the key handle and return it to the user/TA.
		 *
		 * TODO at the moment, there is no straightforward way
		 * for the user/TA to dynamically erase an acquired
		 * RAM key slot.
		 */
		req_key_handle = hse_keyslot_acquire(req_key_type);
		if (req_key_handle == HSE_INVALID_KEY_HANDLE) {
			ret = TEE_ERROR_STORAGE_NOT_AVAILABLE;
			goto err_hse_keyslot_acquire;
		}
		break;
	default:
		EMSG("Unsupported catalog ID");
		goto err_unsupported_catalog_id;
	}

	/* Convert derived_key_handle to type req_key_type
	 * and store it in the location of req_key_handle
	 */
	ret = hse_derivecopy(derived_key_handle, req_key_handle, req_key_type,
			     derived_key_len);
	if (ret != TEE_SUCCESS) {
		EMSG("hse_derivecopy() failed");
		/* Release the RAM acquired key slot.
		 * If it was in fact an NVM slot (user-managed), this function
		 * would bail out without actually changing the NVM catalog.
		 */
		hse_keyslot_release(req_key_handle);
		goto err_hse_derivecopy;
	}

	/* Return the converted key handle to the user/TA */
	embed_derived_key->key_handle = req_key_handle;
#else
#ifdef CFG_HSE_PBKDF2_EXPORT_DERIVED_KEY_DBG
#define DUMMY_AES_KEK_SIZE	32
	/* Symmetric/secret keys cannot be exported unencrypted. So, even for
	 * unit-testing purposes, we cannot extract the plain-text derived key
	 * from the derived_key_handle.
	 * Import a dummy kek with known plain-text value that we will then use
	 * for exporting the derived key.
	 */
	dummy_kek_handle = GET_KEY_HANDLE(HSE_KEY_CATALOG_ID_NVM,
					  CFG_HSE_PBKDF2_DUMMY_KEK_GROUP_ID,
					  CFG_HSE_PBKDF2_DUMMY_KEK_SLOT_ID);
	ret = import_dummy_kek(dummy_kek_handle, DUMMY_AES_KEK_SIZE);
	if (ret != TEE_SUCCESS) {
		EMSG("Error importing dummy kek");
		goto err_import_dummy_kek;
	}

	ret = hse_derivecopy_and_export_dbg(derived_key_handle,
					    dummy_kek_handle, derived_key,
					    derived_key_len);
	if (ret != TEE_SUCCESS) {
		EMSG("Error derive, copy & exporting");
		goto erase_dummy_kek;
	}

	DMSG("Dumping exported (encrypted) key...");
	DHEXDUMP(derived_key, derived_key_len);
#else
	/* Shouldn't be here. */
#error No method for returning the PBKDF2 derived key (or handle) back \
to the user / TA. Bailing out...
#endif /* CFG_HSE_PBKDF2_EXPORT_DERIVED_KEY_DBG */
#endif /* CFG_HSE_EMBED_KEYHANDLES */

#if defined(CFG_HSE_EMBED_KEYHANDLES)
err_hse_derivecopy:
err_unsupported_catalog_id:
err_hse_keyslot_acquire:
#endif
#ifdef CFG_HSE_PBKDF2_EXPORT_DERIVED_KEY_DBG
erase_dummy_kek:
	hse_erase_provisioned_key(dummy_kek_handle);
err_import_dummy_kek:
#endif
err_key_derive_req:
	hse_buf_free(salt_buf);
err_salt_buf:
release_passwd_keyslot:
	hse_release_and_erase_key(passwd_key_handle);
out:
	if (ret != TEE_SUCCESS)
		EMSG("HSE PBKDF2 service request failed with err 0x%x", ret);

	return ret;
}
