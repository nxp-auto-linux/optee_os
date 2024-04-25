// SPDX-License-Identifier: BSD-3-Clause
/*
 * Copyright 2022-2024 NXP
 */

#include <arm.h>
#include <atomic.h>
#include <hse_core.h>
#include <hse_mu.h>
#include <hse_services.h>
#include <initcall.h>
#include <kernel/interrupt.h>
#include <kernel/spinlock.h>
#include <malloc.h>
#include <string.h>
#include <tee_api_types.h>
#include <trace.h>

/**
 * struct hse_key - HSE key slot
 * @handle: key handle
 * @acquired: a key slot has two states: acquired/free
 */
struct hse_key {
	hseKeyHandle_t handle;
	bool acquired;
};

/**
 * struct hse_keygroup - key slot management struct
 * @slots: pointer to an array of key slots
 * @type: a group has only one key type
 * @size: number of total key slots
 * @catalog: the catalog of this keygroup (RAM/NVM)
 * @id: id of the group
 * @lock: used for key slot acquisition
 * @next: link to next group
 */
struct hse_keygroup {
	struct hse_key *slots;
	hseKeyType_t type;
	hseKeySlotIdx_t size;
	hseKeyCatalogId_t catalog;
	hseKeyGroupIdx_t id;
	unsigned int lock;

	SLIST_ENTRY(hse_keygroup) next;
};

/**
 * struct hse_drvdata - HSE driver private data
 * @srv_desc[n].ptr: service descriptor virtual address for channel n
 * @srv_desc[n].paddr: service descriptor physical address for channel n
 * @srv_desc[n].id: current service request ID for channel n
 * @mu: MU instance handle returned by lower abstraction layer
 * @type[n]: designated type of service channel n
 * @tx_lock: lock used for service request transmission
 * @rx_cbk: callback functions; used when performing async requests
 * @firmware_version: firmware version
 */
struct hse_drvdata {
	struct {
		void  *ptr;
		paddr_t paddr;
		uint32_t id;
	} srv_desc[HSE_NUM_OF_CHANNELS_PER_MU];
	void *mu;
	bool channel_busy[HSE_NUM_OF_CHANNELS_PER_MU];
	enum hse_ch_type type[HSE_NUM_OF_CHANNELS_PER_MU];
	unsigned int tx_lock;
	SLIST_HEAD(, hse_keygroup) keygroup_list;
	bool stream_busy[HSE_STREAM_COUNT];
	unsigned int stream_lock;
	struct {
		void (*fn)(TEE_Result err, void *ctx);
		void *ctx;
	} rx_cbk[HSE_NUM_OF_CHANNELS_PER_MU];
	hseAttrFwVersion_t firmware_version;
};

static struct hse_drvdata *drv;

/**
 * hse_err_decode - HSE error code translation
 * @srv_rsp: HSE service response
 *
 * Return: 0 on service request success, error code otherwise
 */
static TEE_Result hse_err_decode(uint32_t srv_rsp)
{
	switch (srv_rsp) {
	case HSE_SRV_RSP_OK:
		return TEE_SUCCESS;
	case HSE_SRV_RSP_VERIFY_FAILED:
		return TEE_ERROR_SECURITY;
	case HSE_SRV_RSP_INVALID_ADDR:
	case HSE_SRV_RSP_INVALID_PARAM:
		return TEE_ERROR_BAD_PARAMETERS;
	case HSE_SRV_RSP_NOT_SUPPORTED:
		return TEE_ERROR_NOT_SUPPORTED;
	case HSE_SRV_RSP_NOT_ALLOWED:
		return TEE_ERROR_ACCESS_DENIED;
	case HSE_SRV_RSP_NOT_ENOUGH_SPACE:
		return TEE_ERROR_OUT_OF_MEMORY;
	case HSE_SRV_RSP_CANCELED:
		return TEE_ERROR_CANCEL;
	case HSE_SRV_RSP_KEY_NOT_AVAILABLE:
	case HSE_SRV_RSP_KEY_EMPTY:
	case HSE_SRV_RSP_KEY_INVALID:
	case HSE_SRV_RSP_KEY_WRITE_PROTECTED:
	case HSE_SRV_RSP_KEY_UPDATE_ERROR:
		return TEE_ERROR_BAD_STATE;
	default:
		return TEE_ERROR_GENERIC;
	}
}

/**
 * hse_sync_srv_desc - sync service descriptor
 * @channel: service channel
 * @desc: service descriptor address
 *
 * Copy descriptor to the dedicated space and cache service ID internally.
 */
static inline void hse_sync_srv_desc(uint8_t channel,
				     const hseSrvDescriptor_t *srv_desc)
{
	if (channel >= HSE_NUM_OF_CHANNELS_PER_MU || !srv_desc)
		return;

	memset(drv->srv_desc[channel].ptr, 0, HSE_MAX_DESCR_SIZE);
	memcpy(drv->srv_desc[channel].ptr, srv_desc, sizeof(*srv_desc));
	drv->srv_desc[channel].id = srv_desc->srvId;
}

/**
 * hse_next_free_channel - find the next available shared channel
 * @type: channel type
 *
 * Return: channel index, HSE_CHANNEL_INV if none available
 */
static uint8_t hse_next_free_channel(void)
{
	uint8_t channel;

	for (channel = ARRAY_SIZE(drv->type) - 1; channel > 0; channel--)
		if (drv->type[channel] == HSE_CH_TYPE_SHARED &&
		    !drv->channel_busy[channel])
			return channel;

	return HSE_CHANNEL_INV;
}

/**
 * hse_srv_req_sync - initiate service request and wait for response
 * @channel: selects channel for the service request
 * @srv_desc: address of service descriptor
 *
 * Return: TEE_SUCCESS on succes, specific err code on error
 */
TEE_Result hse_srv_req_sync(uint8_t channel, const void *srv_desc)
{
	TEE_Result ret;
	uint32_t srv_rsp, exceptions;
	void *mu = drv->mu;

	if (!srv_desc)
		return TEE_ERROR_BAD_PARAMETERS;

	if (channel != HSE_CHANNEL_ANY &&
	    channel >= HSE_NUM_OF_CHANNELS_PER_MU)
		return TEE_ERROR_BAD_PARAMETERS;

	exceptions = cpu_spin_lock_xsave(&drv->tx_lock);

	if (channel == HSE_CHANNEL_ANY) {
		channel = hse_next_free_channel();
		if (channel == HSE_CHANNEL_INV) {
			cpu_spin_unlock_xrestore(&drv->tx_lock, exceptions);
			DMSG("No channel available\n");
			return TEE_ERROR_BUSY;
		}
	} else if (drv->channel_busy[channel]) {
		cpu_spin_unlock_xrestore(&drv->tx_lock, exceptions);
		DMSG("channel %d busy\n", channel);
		return TEE_ERROR_BUSY;
	}

	drv->channel_busy[channel] = true;

	cpu_spin_unlock_xrestore(&drv->tx_lock, exceptions);

	hse_sync_srv_desc(channel, srv_desc);

	/* HSE MU interface can only send 32 bit messages */
	if (drv->srv_desc[channel].paddr > UINT32_MAX) {
		ret = TEE_ERROR_BAD_FORMAT;
		goto out;
	}

	ret = hse_mu_msg_send(mu, channel, drv->srv_desc[channel].paddr);
	if (ret != TEE_SUCCESS)
		goto out;

	while (!hse_mu_msg_pending(mu, channel))
		;

	ret = hse_mu_msg_recv(mu, channel, &srv_rsp);
	if (ret != TEE_SUCCESS)
		goto out;

	ret = hse_err_decode(srv_rsp);

out:
	drv->channel_busy[channel] = false;
	return ret;
}

/**
 * hse_get_keygroup_by_type - returns the keygroup for a specific type
 * @type: type of key slot
 *
 * Return: true if it was allocated, false otherwise
 */
static struct hse_keygroup *hse_get_keygroup_by_type(hseKeyType_t type)
{
	struct hse_keygroup *keygroup;

	SLIST_FOREACH(keygroup, &drv->keygroup_list, next) {
		if (keygroup->type == type)
			return keygroup;
	}

	return NULL;
}

/**
 * hse_get_keygroup_by_id - returns the keygroup based on its id
 * @id: keygroup id
 *
 * Return: true if it was allocated, false otherwise
 */
static struct hse_keygroup *hse_get_keygroup_by_id(hseKeyCatalogId_t catalog,
						   hseKeyGroupIdx_t id)
{
	struct hse_keygroup *keygroup;

	SLIST_FOREACH(keygroup, &drv->keygroup_list, next) {
		if (keygroup->catalog == catalog && keygroup->id == id)
			return keygroup;
	}

	return NULL;
}

/**
 * hse_srv_req_async - initiate service request and return
 * @channel: selects channel for the service request
 * @srv_desc: address of service descriptor
 * @ctx: data that will be used in the callback function; can be NULL
 * @rx_cbk: callback function
 *
 * The service request is initiated and the response is received
 * asynchronously. Upon initiating the request, a callback function
 * is registered which is executed upon the arrival of the response.
 *
 * Return: TEE_SUCCESS on succes, specific err code on error
 */
TEE_Result hse_srv_req_async(uint8_t channel, const void *srv_desc,
			     void *ctx,
			     void (*rx_cbk)(TEE_Result err, void *ctx))
{
	TEE_Result ret;
	uint32_t exceptions;
	void *mu = drv->mu;

	if (channel != HSE_CHANNEL_ANY &&
	    channel >= HSE_NUM_OF_CHANNELS_PER_MU)
		return TEE_ERROR_BAD_PARAMETERS;

	if (!srv_desc || !rx_cbk)
		return TEE_ERROR_BAD_PARAMETERS;

	exceptions = cpu_spin_lock_xsave(&drv->tx_lock);

	if (channel == HSE_CHANNEL_ANY) {
		channel = hse_next_free_channel();
		if (channel == HSE_CHANNEL_INV) {
			cpu_spin_unlock_xrestore(&drv->tx_lock, exceptions);
			DMSG("No channel available\n");
			return TEE_ERROR_BUSY;
		}
	} else if (drv->channel_busy[channel]) {
		cpu_spin_unlock_xrestore(&drv->tx_lock, exceptions);
		DMSG("channel %d busy\n", channel);
		return TEE_ERROR_BUSY;
	}

	drv->channel_busy[channel] = true;

	cpu_spin_unlock_xrestore(&drv->tx_lock, exceptions);

	hse_mu_irq_enable(mu, HSE_INT_RESPONSE, BIT(channel));
	drv->rx_cbk[channel].ctx = ctx;
	drv->rx_cbk[channel].fn = rx_cbk;

	hse_sync_srv_desc(channel, srv_desc);

	/* Descriptor must reside in the 32-bit address range */
	if (drv->srv_desc[channel].paddr > UINT32_MAX) {
		ret = TEE_ERROR_BAD_FORMAT;
		goto out;
	}

	ret = hse_mu_msg_send(mu, channel, drv->srv_desc[channel].paddr);
	if (ret != TEE_SUCCESS)
		goto out;

	return TEE_SUCCESS;
out:
	drv->channel_busy[channel] = false;
	return ret;
}

/**
 * hse_srv_rsp_dispatch - handle service response on selected channel
 * @dev: HSE device
 * @channel: service channel index
 *
 * For a pending service response, execute the callback function registered
 * by the asynchronous service request
 */
static void hse_srv_rsp_dispatch(uint8_t channel)
{
	TEE_Result err;
	uint32_t srv_rsp;
	void *ctx;
	void (*rx_cbk)(TEE_Result err, void *ctx);

	err = hse_mu_msg_recv(drv->mu, channel, &srv_rsp);
	if (err) {
		EMSG("Failed to read response on channel %d\n", channel);
		return;
	}

	err = hse_err_decode(srv_rsp);
	if (err)
		DMSG("Request id 0x%x failed with error code %x, channel %d\n",
		     drv->srv_desc[channel].id, srv_rsp, channel);

	rx_cbk = drv->rx_cbk[channel].fn;
	ctx = drv->rx_cbk[channel].ctx;

	drv->rx_cbk[channel].fn = NULL;
	drv->rx_cbk[channel].ctx = NULL;

	drv->channel_busy[channel] = false;

	rx_cbk(err, ctx); /* upper layer RX callback */
}

/**
 * hse_rx_dispatcher - deferred handler for HSE_INT_RESPONSE type interrupts
 * @irq: interrupt line
 * @dev: HSE device
 *
 * Filters channels which have a pending message and interrupts enabled
 * and calls the dispatcher
 *
 * Return: ITRR_HANDLED
 */
static enum itr_return hse_rx_dispatcher(struct itr_handler *h __unused)
{
	uint8_t channel;
	bool pending_msg, irq_enabled;

	for (channel = 0; channel < HSE_NUM_OF_CHANNELS_PER_MU; channel++) {
		pending_msg = hse_mu_msg_pending(drv->mu, channel);
		irq_enabled = hse_mu_is_irq_enabled(drv->mu, HSE_INT_RESPONSE,
						    channel);

		if (pending_msg && irq_enabled) {
			hse_mu_irq_disable(drv->mu, HSE_INT_RESPONSE,
					   BIT(channel));
			hse_srv_rsp_dispatch(channel);
		}
	}

	return ITRR_HANDLED;
}

/**
 * hse_keygroup_alloc - alloc all key slots in a specific key group
 * @type: type of key slot
 * @catalog_id: RAM/NVM Catalog of the key group
 * @group_id: key group ID
 * @group_size: key group size
 *
 * Return: TEE_SUCCESS or error code for failed key group initialization
 */
static TEE_Result hse_keygroup_alloc(hseKeyType_t type,
				     hseKeyCatalogId_t catalog_id,
				     hseKeyGroupIdx_t group_id,
				     hseKeySlotIdx_t group_size)
{
	struct hse_key *slots = NULL;
	hseKeySlotIdx_t i;
	struct hse_keygroup *group = NULL, *new_group = NULL;

	if (hse_get_keygroup_by_type(type))
		return TEE_SUCCESS;

	if (catalog_id != HSE_KEY_CATALOG_ID_NVM &&
	    catalog_id != HSE_KEY_CATALOG_ID_RAM)
		return TEE_ERROR_BAD_PARAMETERS;

	if (!group_size)
		return TEE_ERROR_BAD_PARAMETERS;

	slots = malloc(group_size * sizeof(*slots));
	if (!slots)
		return TEE_ERROR_OUT_OF_MEMORY;

	for (i = 0; i < group_size; i++) {
		slots[i].handle = GET_KEY_HANDLE(catalog_id, group_id, i);
		slots[i].acquired = false;
	}

	new_group = calloc(1, sizeof(*new_group));
	if (!new_group) {
		free(slots);
		return TEE_ERROR_OUT_OF_MEMORY;
	}

	new_group->slots = slots;
	new_group->type = type;
	new_group->size = group_size;
	new_group->catalog = catalog_id;
	new_group->id = group_id;
	new_group->lock = SPINLOCK_UNLOCK;

	group = SLIST_FIRST(&drv->keygroup_list);
	if (group) {
		while (SLIST_NEXT(group, next))
			group = SLIST_NEXT(group, next);

		SLIST_INSERT_AFTER(group, new_group, next);
	} else {
		SLIST_INSERT_HEAD(&drv->keygroup_list, new_group, next);
	}

	DMSG("key group id %d, size %d\n", group_id, group_size);

	return TEE_SUCCESS;
}

/**
 * hse_keygroup_free - remove all keys in a specific key group
 * @keygroup: input key group
 */
static inline void hse_keygroup_free(struct hse_keygroup *keygroup)
{
	if (!keygroup)
		return;

	if (keygroup->slots)
		free(keygroup->slots);

	free(keygroup);
}

/**
 * hse_keygroups_destroy - free all key groups and remove them
 *                        from the driver's list
 */
static void hse_keygroups_destroy(void)
{
	struct hse_keygroup *group = NULL;

	while (!SLIST_EMPTY(&drv->keygroup_list)) {
		group = SLIST_FIRST(&drv->keygroup_list);

		SLIST_REMOVE(&drv->keygroup_list, group, hse_keygroup, next);
		hse_keygroup_free(group);
	}
}

/**
 * hse_keyslot_acquire - acquire a HSE key slot
 * @type: key type
 *
 * Return: The key handle (unique ID of the key slot),
 *         HSE_INVALID_KEY_HANDLE in case of error or
 *         no slot currently available
 */
hseKeyHandle_t hse_keyslot_acquire(hseKeyType_t type)
{
	struct hse_keygroup *keygroup;
	struct hse_key *slots;
	hseKeySlotIdx_t i;
	hseKeyHandle_t handle = HSE_INVALID_KEY_HANDLE;
	uint32_t exceptions;

	keygroup = hse_get_keygroup_by_type(type);
	if (!keygroup)
		return HSE_INVALID_KEY_HANDLE;

	slots = keygroup->slots;

	exceptions = cpu_spin_lock_xsave(&keygroup->lock);
	for (i = 0; i < keygroup->size;  i++) {
		if (!slots[i].acquired) {
			slots[i].acquired = true;
			handle = slots[i].handle;
			break;
		}
	}
	cpu_spin_unlock_xrestore(&keygroup->lock, exceptions);

	return handle;
}

/**
 * hse_keyslot_release - release a HSE key slot
 * @slot: key slot
 */
void hse_keyslot_release(hseKeyHandle_t handle)
{
	struct hse_keygroup *keygroup = NULL;
	struct hse_key *slots;
	hseKeySlotIdx_t slot_id = GET_SLOT_IDX(handle);
	hseKeyCatalogId_t catalog_id = GET_CATALOG_ID(handle);
	hseKeyGroupIdx_t group_id = GET_GROUP_IDX(handle);
	uint32_t exceptions;

	keygroup = hse_get_keygroup_by_id(catalog_id, group_id);
	if (!keygroup)
		return;

	if (slot_id >= keygroup->size)
		return;

	slots = keygroup->slots;

	exceptions = cpu_spin_lock_xsave(&keygroup->lock);
	slots[slot_id].acquired = false;
	cpu_spin_unlock_xrestore(&keygroup->lock, exceptions);
}

/**
 * hse_keyslot_is_used - checks if a keyslot is part of a keygroup registered
 *                       by the driver; it DOES NOT check if that keyslot is
 *                       acquired or not.
 * @handle: key handle
 *
 * Returns true if the slot's keygroup is in use by the driver or false
 * otherwise
 */
bool hse_keyslot_is_used(hseKeyHandle_t handle)
{
	hseKeyCatalogId_t catalog = GET_CATALOG_ID(handle);
	hseKeyCatalogId_t group = GET_GROUP_IDX(handle);

	if (hse_get_keygroup_by_id(catalog, group))
		return true;

	return false;
}

/**
 * hse_keygroups_init - allocates all keygroups
 *
 * Returns TEE_SUCCESS if the keygroups have been successfully allocated or
 * TEE_ERROR_* otherwise
 */
static TEE_Result hse_keygroups_init(void)
{
	TEE_Result err;

	if (IS_ENABLED(CFG_NXP_HSE_CIPHER_DRV) ||
	    IS_ENABLED(CFG_NXP_HSE_MAC_DRV) ||
	    IS_ENABLED(CFG_NXP_HSE_AUTHENC_DRV)) {
		err =  hse_keygroup_alloc(HSE_KEY_TYPE_AES,
					  CFG_NXP_HSE_AES_KEYGROUP_CTLG,
					  CFG_NXP_HSE_AES_KEYGROUP_ID,
					  CFG_NXP_HSE_AES_KEYGROUP_SIZE);
		if (err != TEE_SUCCESS)
			goto free_keygroups;
	}

	if (IS_ENABLED(CFG_NXP_HSE_MAC_DRV) ||
	    IS_ENABLED(CFG_NXP_HSE_ECDH_DRV) ||
	    IS_ENABLED(CFG_NXP_HSE_HUK_DRV)) {
		err =  hse_keygroup_alloc(HSE_KEY_TYPE_HMAC,
					  CFG_NXP_HSE_HMAC_KEYGROUP_CTLG,
					  CFG_NXP_HSE_HMAC_KEYGROUP_ID,
					  CFG_NXP_HSE_HMAC_KEYGROUP_SIZE);
		if (err != TEE_SUCCESS)
			goto free_keygroups;
	}

	if (IS_ENABLED(CFG_NXP_HSE_ECDH_DRV) ||
	    IS_ENABLED(CFG_NXP_HSE_HUK_DRV)) {
		err = hse_keygroup_alloc
		      (HSE_KEY_TYPE_SHARED_SECRET,
		       CFG_NXP_HSE_SHARED_SECRET_KEYGROUP_CTLG,
		       CFG_NXP_HSE_SHARED_SECRET_KEYGROUP_ID,
		       CFG_NXP_HSE_SHARED_SECRET_KEYGROUP_SIZE);

		if (err != TEE_SUCCESS)
			goto free_keygroups;
	}

	if (IS_ENABLED(CFG_NXP_HSE_ECC_DRV)) {
		err = hse_keygroup_alloc(HSE_KEY_TYPE_ECC_PAIR,
					 CFG_NXP_HSE_ECCPAIR_KEYGROUP_CTLG,
					 CFG_NXP_HSE_ECCPAIR_KEYGROUP_ID,
					 CFG_NXP_HSE_ECCPAIR_KEYGROUP_SIZE);
		if (err != TEE_SUCCESS)
			goto free_keygroups;

		err = hse_keygroup_alloc(HSE_KEY_TYPE_ECC_PUB,
					 CFG_NXP_HSE_ECCPUB_KEYGROUP_CTLG,
					 CFG_NXP_HSE_ECCPUB_KEYGROUP_ID,
					 CFG_NXP_HSE_ECCPUB_KEYGROUP_SIZE);
		if (err != TEE_SUCCESS)
			goto free_keygroups;
	}

	if (IS_ENABLED(CFG_NXP_HSE_RSA_DRV)) {
		err = hse_keygroup_alloc(HSE_KEY_TYPE_RSA_PAIR,
					 CFG_NXP_HSE_RSAPAIR_KEYGROUP_CTLG,
					 CFG_NXP_HSE_RSAPAIR_KEYGROUP_ID,
					 CFG_NXP_HSE_RSAPAIR_KEYGROUP_SIZE);
		if (err != TEE_SUCCESS)
			goto free_keygroups;

		err = hse_keygroup_alloc(HSE_KEY_TYPE_RSA_PUB,
					 CFG_NXP_HSE_RSAPUB_KEYGROUP_CTLG,
					 CFG_NXP_HSE_RSAPUB_KEYGROUP_ID,
					 CFG_NXP_HSE_RSAPUB_KEYGROUP_SIZE);
		if (err != TEE_SUCCESS)
			goto free_keygroups;
	}

	return TEE_SUCCESS;

free_keygroups:
	hse_keygroups_destroy();
	return err;
}

#if defined(CFG_HSE_EMBED_KEYHANDLES)

static const uint8_t hse_magic[] = {
	0xCA, 0xBF, 0x00, 0x1C, 0xCA, 0xBF, 0x54, 0x1C,
	0x39, 0x78, 0x04, 0xA3, 0x5A, 0x11, 0x24, 0x9F,
	0x64, 0xEE, 0x89, 0x23, 0x90, 0x8C, 0xF5, 0x64,
	0x9A, 0x8C, 0x7E, 0x35
};

#define HSE_MAGIC_SIZE		ARRAY_SIZE(hse_magic)

struct hse_embed_keyhandle {
	uint8_t magic[HSE_MAGIC_SIZE];
	uint32_t handle;
} __packed;

static inline bool has_hse_magic(uint8_t *data)
{
	return (memcmp(data, hse_magic, HSE_MAGIC_SIZE) == 0);
}

/**
 * hse_get_embedded_handle - checks if there's an embedded handle in the
 *                           buffer; the handle can only be part of a group
 *                           from the NVM Catalog that's not used dynamically
 *                           by the driver (see hse's crypto.mk); the flags
 *                           and key type provided by the caller must match with
 *                           the slot's key info.
 * @type: HSE key type
 * @flags: HSE key flags
 * @buf: buffer holding the embedded key, i.e. a struct hse_embed_keyhandle
 * @size: size of the buffer
 *
 * Returns the key handle on success, or HSE_INVALID_KEY_HANDLE otherwise
 */
hseKeyHandle_t hse_get_embedded_handle(hseKeyType_t type, hseKeyFlags_t flags,
				       uint8_t *buf, size_t size)

{
	HSE_SRV_DESC_INIT(srv_desc);
	TEE_Result ret;
	hseGetKeyInfoSrv_t *key_info_req;
	hseKeyHandle_t handle;
	hseKeyCatalogId_t catalog_id;
	hseKeyGroupIdx_t group_id;
	struct hse_keygroup *keygroup;
	struct hse_buf *key_info_buf = NULL;
	hseKeyInfo_t key_info;
	struct hse_embed_keyhandle embed_keyhandle = {0};

	if (!buf || size < sizeof(struct hse_embed_keyhandle))
		return HSE_INVALID_KEY_HANDLE;

	if (!has_hse_magic(buf))
		return HSE_INVALID_KEY_HANDLE;

	memcpy(&embed_keyhandle, buf, sizeof(embed_keyhandle));
	handle = embed_keyhandle.handle;
	DMSG("Found HSE embedded handle: 0x%x", handle);

	catalog_id = GET_CATALOG_ID(handle);
	group_id = GET_GROUP_IDX(handle);

	/* Only NVM Catalog is used for static key handles */
	if (catalog_id != HSE_KEY_CATALOG_ID_NVM)
		return HSE_INVALID_KEY_HANDLE;

	/* Do not use a keygroup that's dynamically used by the driver */
	keygroup = hse_get_keygroup_by_id(catalog_id, group_id);
	if (keygroup)
		return HSE_INVALID_KEY_HANDLE;

	key_info_buf = hse_buf_alloc(sizeof(hseKeyInfo_t));
	if (!key_info_buf)
		return HSE_INVALID_KEY_HANDLE;

	srv_desc.srvId = HSE_SRV_ID_GET_KEY_INFO;
	key_info_req = &srv_desc.hseSrv.getKeyInfoReq;

	key_info_req->keyHandle = handle;
	key_info_req->pKeyInfo = hse_buf_get_paddr(key_info_buf);

	ret = hse_srv_req_sync(HSE_CHANNEL_ANY, &srv_desc);
	if (ret != TEE_SUCCESS) {
		handle = HSE_INVALID_KEY_HANDLE;
		goto out;
	}

	ret = hse_buf_get_data(key_info_buf, &key_info,
			       sizeof(hseKeyInfo_t), 0);
	if (ret != TEE_SUCCESS) {
		handle = HSE_INVALID_KEY_HANDLE;
		goto out;
	}

	if (key_info.keyType != type) {
		handle = HSE_INVALID_KEY_HANDLE;
		goto out;
	}

	if ((key_info.keyFlags & flags) != flags)
		handle = HSE_INVALID_KEY_HANDLE;

out:
	hse_buf_free(key_info_buf);
	return handle;
}

#else

hseKeyHandle_t hse_get_embedded_handle(hseKeyType_t type __unused,
				       hseKeyFlags_t flags __unused,
				       uint8_t *buf __unused,
				       size_t size __unused)
{
	return HSE_INVALID_KEY_HANDLE;
}

#endif /* CFG_HSE_EMBED_KEYHANDLES */

/**
 * hse_check_keylen - checks the lengths of hse_buf buffers so that they would
 *                    fit in an uint16_t (the size of keylen for an import key
 *                    request)
 * @key0: hse_buf buffer for first key
 * @key1: hse_buf buffer for second key
 * @key2: hse_buf buffer for third key
 *
 * Return: TEE_SUCCESS if lenghts of the keys are smaller than UINT16_MAX,
 *         TEE_ERROR_BAD_PARAMETERS otherwise
 */
static inline TEE_Result hse_check_keylen(struct hse_buf *key0,
					  struct hse_buf *key1,
					  struct hse_buf *key2)
{
	if ((key0 && hse_buf_get_size(key0) > UINT16_MAX) ||
	    (key1 && hse_buf_get_size(key1) > UINT16_MAX) ||
	    (key2 && hse_buf_get_size(key2) > UINT16_MAX))
		return TEE_ERROR_BAD_PARAMETERS;

	return TEE_SUCCESS;
}

/**
 * hse_fill_key - fills the key fields of an HSE Import Key request
 *                with the physical address and key length of a hse_buf;
 *                in case of a NULL pointer to a hse_buf struct, it fills
 *                the fields with zeros.
 * @key_buf: pointer to a struct hse_buf
 * @key_paddr: pointer to the paddr field of a key (part of import key request)
 * @key_len: pointer to the length field of a key (part of import key request)
 */
static inline void hse_fill_key(struct hse_buf *key_buf, paddr_t *key_paddr,
				uint16_t *key_len)
{
	*key_paddr = hse_buf_get_paddr(key_buf);
	*key_len = hse_buf_get_size(key_buf);
}

/**
 * hse_import_key - imports a key into the slot pointed to by the handle;
 *                  the key* arguments which are not in use for the type of key
 *                  that is imported must be set to NULL;
 * @handle: the key handle of a slot
 * @key_info: pointer to hseKeyInfo; will be put in the key import request
 * @key0: RSA public modulus n / ECC Curve keys / DH prime modulus p
 * @key1: RSA public exponent / Classic DH public key
 * @key2: RSA private exponent d / ECC/ED25519 private scalar (big-endian) /
 *	  symmetric key (e.g AES, HMAC) / Classic DH private key
 *
 * Return: TEE_SUCCESS if the key was successfully imported.
 *         TEE_ERROR_* in case of error.
 */
TEE_Result hse_import_key(hseKeyHandle_t handle, hseKeyInfo_t *key_info,
			  struct hse_buf *key0, struct hse_buf *key1,
			  struct hse_buf *key2)
{
	HSE_SRV_DESC_INIT(srv_desc);
	hseImportKeySrv_t *import_key_req = &srv_desc.hseSrv.importKeyReq;
	TEE_Result ret;
	struct hse_buf *keyinfo_buf = NULL;

	if (handle == HSE_INVALID_KEY_HANDLE || !key_info)
		return TEE_ERROR_BAD_PARAMETERS;

	ret = hse_check_keylen(key0, key1, key2);
	if (ret != TEE_SUCCESS)
		return ret;

	keyinfo_buf = hse_buf_init(key_info, sizeof(*key_info));
	if (!keyinfo_buf)
		return TEE_ERROR_OUT_OF_MEMORY;

	import_key_req->targetKeyHandle = handle;
	import_key_req->pKeyInfo = hse_buf_get_paddr(keyinfo_buf);

	hse_fill_key(key0, &import_key_req->pKey[0],
		     &import_key_req->keyLen[0]);
	hse_fill_key(key1, &import_key_req->pKey[1],
		     &import_key_req->keyLen[1]);
	hse_fill_key(key2, &import_key_req->pKey[2],
		     &import_key_req->keyLen[2]);

	import_key_req->cipher.cipherKeyHandle = HSE_INVALID_KEY_HANDLE;
	import_key_req->keyContainer.authKeyHandle = HSE_INVALID_KEY_HANDLE;

	srv_desc.srvId = HSE_SRV_ID_IMPORT_KEY;

	ret = hse_srv_req_sync(HSE_CHANNEL_ANY, &srv_desc);
	if (ret != TEE_SUCCESS)
		DMSG("Key import of type 0x%x failed with err 0x%x",
		     key_info->keyType, ret);

	hse_buf_free(keyinfo_buf);

	return ret;
}

/**
 * hse_acquire_and_import_key - wrapper over hse_import_key(); besides importing
 *                              the key it will also acquire a keyslot
 *                              beforehand
 *
 * @handle: pointer to hseKeyHandle_t; the key handle of the acquired slot
 *          will be stored at this address
 * @key_info: pointer to hseKeyInfo; will be put in the key import request
 * @key0: RSA public modulus n / ECC Curve keys / DH prime modulus p
 * @key1: RSA public exponent / Classic DH public key
 * @key2: RSA private exponent d / ECC/ED25519 private scalar (big-endian) /
 *	  symmetric key (e.g AES, HMAC) / Classic DH private key
 *
 * Return: TEE_SUCCESS if the key was successfully imported and the key handle
 *         of the acquired key slot will be stored in *handle.
 *         TEE_ERROR_* in case of error and *handle is asigned the value
 *         HSE_INVALID_KEY_HANDLE
 */
TEE_Result hse_acquire_and_import_key(hseKeyHandle_t *handle,
				      hseKeyInfo_t *key_info,
				      struct hse_buf *key0,
				      struct hse_buf *key1,
				      struct hse_buf *key2)
{
	TEE_Result ret;

	*handle = hse_keyslot_acquire(key_info->keyType);
	if (*handle == HSE_INVALID_KEY_HANDLE)
		return TEE_ERROR_BUSY;

	ret = hse_import_key(*handle, key_info, key0, key1, key2);
	if (ret != TEE_SUCCESS) {
		hse_keyslot_release(*handle);
		*handle = HSE_INVALID_KEY_HANDLE;
	}

	return ret;
}

/**
 * hse_erase_key - in case of a NVM key slot, erases the key from that
 *                 slot; in case of a RAM key slot, the key does not need to be
 *                 erased: it will simply be overwritten in the next import.
 * @handle: the key handle
 */
void hse_erase_key(hseKeyHandle_t handle)
{
	HSE_SRV_DESC_INIT(srv_desc);
	TEE_Result ret;
	hseKeyCatalogId_t catalog_id = GET_CATALOG_ID(handle);
	hseEraseKeySrv_t *erase_key_req = &srv_desc.hseSrv.eraseKeyReq;

	if (handle == HSE_INVALID_KEY_HANDLE ||
	    catalog_id != HSE_KEY_CATALOG_ID_NVM)
		return;

	if (!hse_get_keygroup_by_id(catalog_id, GET_GROUP_IDX(handle)))
		return;

	srv_desc.srvId = HSE_SRV_ID_ERASE_KEY;
	erase_key_req->keyHandle = handle;
	erase_key_req->eraseKeyOptions = HSE_ERASE_NOT_USED;

	ret = hse_srv_req_sync(HSE_CHANNEL_ANY, &srv_desc);
	if (ret != TEE_SUCCESS)
		DMSG("HSE Erase Key request failed with err 0x%x", ret);
}

/**
 * hse_release_and_erase_key - wrapper over hse_erase_key(); besides erasing
 *                             the key it will also release the keyslot
 *                             afterward
 * @handle: the key handle
 */
void hse_release_and_erase_key(hseKeyHandle_t handle)
{
	hse_erase_key(handle);
	hse_keyslot_release(handle);
}

/**
 * hse_derivecopy - Given a key described by its ('from') handle, perform an
 *                  HSE DeriveCopy operation to transform it into a key of the
 *                  indicated type and stored in the indicated ('to') handle.
 *
 *                  The derived key's flags are set automatically based on the
 *                  key type.
 *
 * @from_handle: source key handle to derive-copy
 * @to_handle: pre-allocated key handle to store the derived key
 * @to_type: type of the derived key
 *
 * Return: TEE_SUCCESS or an error propagated from hse_srv_req_sync().
 */
TEE_Result hse_derivecopy(hseKeyHandle_t from_handle, hseKeyHandle_t to_handle,
			  hseKeyType_t to_type, size_t key_len)
{
	hseKeyFlags_t flags = 0;
	TEE_Result ret = TEE_SUCCESS;
	hseKeyDeriveCopyKeySrv_t *copy_req = NULL;

	HSE_SRV_DESC_INIT(srv_desc);

	switch (to_type) {
	case HSE_KEY_TYPE_AES:
		flags |= (HSE_KF_USAGE_ENCRYPT | HSE_KF_USAGE_DECRYPT);
		break;
	case HSE_KEY_TYPE_HMAC:
		flags |= (HSE_KF_USAGE_SIGN | HSE_KF_USAGE_VERIFY);
		break;
	default:
		EMSG("Unsupported derive-copy key type");
		return TEE_ERROR_BAD_PARAMETERS;
	}
#ifdef CFG_HSE_PBKDF2_EXPORT_DERIVED_KEY_DBG
	/* The unit-test configuration relies on the derive-copied key to be
	 * eventually exported to host memory.
	 */
	flags |= HSE_KF_ACCESS_EXPORTABLE;
#endif

	srv_desc.srvId = HSE_SRV_ID_KEY_DERIVE_COPY;
	copy_req = &srv_desc.hseSrv.keyDeriveCopyKeyReq;
	memset(&copy_req->keyInfo, 0, sizeof(copy_req->keyInfo));
	copy_req->keyHandle = from_handle;
	copy_req->startOffset = 0;
	copy_req->targetKeyHandle = to_handle;
	copy_req->keyInfo.keyFlags = flags;
	copy_req->keyInfo.keyType = to_type;
	copy_req->keyInfo.keyBitLen = (uint16_t)HSE_BYTES_TO_BITS(key_len);

	ret = hse_srv_req_sync(HSE_CHANNEL_ANY, &srv_desc);
	if (ret != TEE_SUCCESS) {
		EMSG("DeriveCopy error");
		goto out;
	}
	DMSG("DeriveCopy success");

out:
	return ret;
}

/**
 * hse_config_channels - configure channels and manage descriptor space
 *
 * HSE firmware restricts channel zero to administrative services, all the rest
 * are usable for crypto operations. Driver reserves the last HSE_STREAM_COUNT
 * channels for streaming mode use and marks the remaining as shared channels.
 */
static inline void hse_config_channels(void)
{
	unsigned int offset;
	uint8_t channel;
	vaddr_t ch_addr;

	drv->type[0] = HSE_CH_TYPE_ADMIN;
	drv->srv_desc[0].ptr = hse_mu_desc_base_ptr(drv->mu);
	drv->srv_desc[0].paddr = hse_mu_desc_base_paddr(drv->mu);
	drv->channel_busy[0] = false;

	for (channel = 1; channel < HSE_NUM_OF_CHANNELS_PER_MU; channel++) {
		if (channel >= HSE_NUM_OF_CHANNELS_PER_MU - HSE_STREAM_COUNT)
			drv->type[channel] = HSE_CH_TYPE_STREAM;
		else
			drv->type[channel] = HSE_CH_TYPE_SHARED;

		offset = channel * HSE_MAX_DESCR_SIZE;
		ch_addr = (vaddr_t)drv->srv_desc[0].ptr + offset;

		drv->srv_desc[channel].ptr = (void *)ch_addr;
		drv->srv_desc[channel].paddr = drv->srv_desc[0].paddr + offset;

		drv->channel_busy[channel] = false;
	}
}

/**
 * hse_stream_channel_acquire - acquires a channel which will be used for
 *                              streaming mode operations
 * @channel: used when transmitting the service request [out]
 * @stream_id: id of the stream (up to HSE_STREAM_COUNT); must be used only
 *             with the associated channel [out]
 *
 * Return: TEE_SUCCESS, on success
 *         TEE_ERROR_BAD_PARAMETERS, if the parameters are invalid
 *         TEE_ERROR_BUSY, if there is no stream channel avaialable
 */
TEE_Result hse_stream_channel_acquire(uint8_t *channel, uint8_t *stream_id)
{
	uint32_t exceptions;
	size_t i;

	if (!channel || !stream_id)
		return TEE_ERROR_BAD_PARAMETERS;

	*channel = HSE_CHANNEL_INV;

	exceptions = cpu_spin_lock_xsave(&drv->stream_lock);

	for (i = 0; i < HSE_STREAM_COUNT; i++)
		if (!drv->stream_busy[i]) {
			drv->stream_busy[i] = true;
			break;
		}

	cpu_spin_unlock_xrestore(&drv->stream_lock, exceptions);

	if (i >= HSE_STREAM_COUNT)
		return TEE_ERROR_BUSY;

	*stream_id = i;
	*channel = HSE_NUM_OF_CHANNELS_PER_MU - HSE_STREAM_COUNT + i;

	return TEE_SUCCESS;
}

/**
 * hse_stream_channel_release - releases a previously acquired stream channel
 * @stream_id: if of the acquired stream
 */
void hse_stream_channel_release(uint8_t stream_id)
{
	uint32_t exceptions;

	if (stream_id >= HSE_STREAM_COUNT)
		return;

	exceptions = cpu_spin_lock_xsave(&drv->stream_lock);

	assert(drv->stream_busy[stream_id]);
	drv->stream_busy[stream_id] = false;

	cpu_spin_unlock_xrestore(&drv->stream_lock, exceptions);
}

/**
 * hse_stream_ctx_copy - copies the streaming context from a source stream
 *                       to a destination stream; both streams must have been
 *                       acquiered previous to this operation
 * @src_stream: source stream
 * @dst_stream: destination stream
 *
 * Return: TEE_SUCCESS, on success
 *         TEE_ERROR_BAD_PARAMETERS, if the parameters are invalid
 *         other errors, depending on the service request outcome
 */
TEE_Result hse_stream_ctx_copy(uint8_t src_stream, uint8_t dst_stream)
{
	HSE_SRV_DESC_INIT(srv_desc);
	hseImportExportStreamCtxSrv_t *stream_srv =
		&srv_desc.hseSrv.importExportStreamCtx;
	struct hse_buf *io_buf = NULL;
	TEE_Result ret;

	if (src_stream >= HSE_STREAM_COUNT || dst_stream >= HSE_STREAM_COUNT)
		return TEE_ERROR_BAD_PARAMETERS;

	if (!drv->stream_busy[src_stream] || !drv->stream_busy[dst_stream])
		return TEE_ERROR_BAD_PARAMETERS;

	io_buf = hse_buf_alloc(MAX_STREAMING_CONTEXT_SIZE);
	if (!io_buf)
		return TEE_ERROR_OUT_OF_MEMORY;

	/* Export the context from the source stream in the buffer */
	srv_desc.srvId = HSE_SRV_ID_IMPORT_EXPORT_STREAM_CTX;
	stream_srv->pStreamContext = hse_buf_get_paddr(io_buf);
	stream_srv->operation = HSE_EXPORT_STREAMING_CONTEXT;
	stream_srv->streamId = src_stream;

	ret = hse_srv_req_sync(HSE_CHANNEL_ADM, &srv_desc);
	if (ret != TEE_SUCCESS)
		goto out;

	/* Import the context in the destination stream from the buffer */
	stream_srv->operation = HSE_IMPORT_STREAMING_CONTEXT;
	stream_srv->streamId = dst_stream;

	ret = hse_srv_req_sync(HSE_CHANNEL_ADM, &srv_desc);

out:
	hse_buf_free(io_buf);

	if (ret != TEE_SUCCESS)
		EMSG("Stream Context Copy failed with err 0x%x", ret);
	return ret;
}

/**
 * hse_check_fw_version - retrieve firmware version
 *
 * Issues a service request for retrieving the HSE Firmware version
 */
static TEE_Result hse_check_fw_version(void)
{
	HSE_SRV_DESC_INIT(srv_desc);
	TEE_Result err;
	struct hse_buf *buf = NULL;
	uint32_t attr_size = sizeof(hseAttrFwVersion_t);

	buf = hse_buf_alloc(attr_size);
	if (!buf) {
		DMSG("failed to allocate fw_version buffer");
		return TEE_ERROR_OUT_OF_MEMORY;
	}

	srv_desc.srvId = HSE_SRV_ID_GET_ATTR;
	srv_desc.hseSrv.getAttrReq.attrId = HSE_FW_VERSION_ATTR_ID;
	srv_desc.hseSrv.getAttrReq.attrLen = attr_size;
	srv_desc.hseSrv.getAttrReq.pAttr = hse_buf_get_paddr(buf);

	err = hse_srv_req_sync(HSE_CHANNEL_ADM, &srv_desc);
	if (err) {
		DMSG("request failed: %d", err);
		hse_buf_free(buf);
		return err;
	}

	hse_buf_get_data(buf, &drv->firmware_version, attr_size, 0);
	hse_buf_free(buf);

	return TEE_SUCCESS;
}

/**
 * is_hse_status_ok() - check if HSE
 * has been successfully initialised
 */
bool is_hse_status_ok(void)
{
	if (!drv || !drv->mu)
		return false;

	return (hse_mu_check_status(drv->mu) & HSE_STATUS_INIT_OK);
}

static TEE_Result crypto_driver_init(void)
{
	TEE_Result err;
	uint16_t status;

	drv = calloc(1, sizeof(*drv));
	if (!drv) {
		EMSG("Could not malloc drv instance");
		err = TEE_ERROR_OUT_OF_MEMORY;
		goto out_err;
	}

	drv->mu = hse_mu_init(drv, hse_rx_dispatcher);
	if (!drv->mu) {
		EMSG("Could not get MU Instance");
		err = TEE_ERROR_BAD_STATE;
		goto out_err;
	}

	status = hse_mu_check_status(drv->mu);
	if (!(status & HSE_STATUS_INIT_OK)) {
		EMSG("Firmware not initialised");
		err = TEE_ERROR_BAD_STATE;
		goto out_err;
	}

	hse_config_channels();

	drv->tx_lock = SPINLOCK_UNLOCK;
	drv->stream_lock = SPINLOCK_UNLOCK;

	err = hse_check_fw_version();
	if (err != TEE_SUCCESS)
		goto out_err;

	DMSG("%s firmware, version %d.%d.%d\n",
	     drv->firmware_version.fwTypeId == 0 ? "standard" :
	     (drv->firmware_version.fwTypeId == 1 ? "premium" : "custom"),
	     drv->firmware_version.majorVersion,
	     drv->firmware_version.minorVersion,
	     drv->firmware_version.patchVersion);

	err = hse_keygroups_init();
	if (err != TEE_SUCCESS)
		goto out_err;

	if (!(status & HSE_STATUS_RNG_INIT_OK)) {
		EMSG("HSE RNG bad state");
		return TEE_ERROR_BAD_STATE;
	}

	if (IS_ENABLED(CFG_NXP_HSE_RNG_DRV)) {
		err = hse_rng_initialize();
		if (err != TEE_SUCCESS) {
			EMSG("HSE RNG Initialization failed with err 0x%x",
			     err);
			goto out_err;
		}
	}

	if (!(status & HSE_STATUS_INSTALL_OK)) {
		EMSG("HSE Key Catalog not formatted");
		err = TEE_ERROR_BAD_STATE;
		goto out_err;
	}

	if (IS_ENABLED(CFG_NXP_HSE_CIPHER_DRV)) {
		err = hse_cipher_register();
		if (err != TEE_SUCCESS) {
			EMSG("HSE Cipher register failed with err 0x%x", err);
			goto out_err;
		}
	}

	if (IS_ENABLED(CFG_NXP_HSE_AUTHENC_DRV)) {
		err = hse_authenc_register();
		if (err != TEE_SUCCESS) {
			EMSG("HSE Authenc register failed with err 0x%x", err);
			goto out_err;
		}
	}

	if (IS_ENABLED(CFG_NXP_HSE_MAC_DRV)) {
		err = hse_mac_register();
		if (err != TEE_SUCCESS) {
			EMSG("HSE Cipher register failed with err 0x%x", err);
			goto out_err;
		}
	}

	if (IS_ENABLED(CFG_NXP_HSE_HASH_DRV)) {
		err = hse_hash_register();
		if (err != TEE_SUCCESS) {
			EMSG("HSE Hash register failed with err 0x%x", err);
			goto out_err;
		}
	}

	if (IS_ENABLED(CFG_NXP_HSE_ECC_DRV)) {
		err = hse_ecc_register();
		if (err != TEE_SUCCESS) {
			EMSG("HSE ECC register failed with err 0x%x", err);
			goto out_err;
		}
	}

	if (IS_ENABLED(CFG_NXP_HSE_RSA_DRV)) {
		err = hse_rsa_register();
		if (err != TEE_SUCCESS) {
			EMSG("HSE RSA register failed with err 0x%x", err);
			goto out_err;
		}
	}

	if (IS_ENABLED(CFG_NXP_HSE_HUK_DRV)) {
		err = hse_retrieve_huk();
		if (err != TEE_SUCCESS)
			IMSG("Could not retrieve HSE HUK. Using default HUK");
	}

	IMSG("HSE is successfully initialized");

	return TEE_SUCCESS;

out_err:
	if (drv) {
		hse_keygroups_destroy();
		if (drv->mu)
			hse_mu_free(drv->mu);
		free(drv);
		drv = NULL;
	}

	EMSG("HSE Crypto Driver init failed with err 0x%x", err);
	return err;
}

early_init(crypto_driver_init);
