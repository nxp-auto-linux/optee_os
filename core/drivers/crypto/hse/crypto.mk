ifeq ($(CFG_NXP_HSE), y)

# Enable the crypto driver
$(call force,CFG_CRYPTO_DRIVER,y)
CFG_CRYPTO_DRIVER_DEBUG ?= 0

ifeq ($(CFG_NXP_HSE_FWDIR),)
$(error Path to HSE Firmware Package not set. Please use the \
HSE Firmware Package corresponding to PLATFORM_FLAVOR=$(PLATFORM_FLAVOR))
endif

# Enable BestFit algorithm for memory alignment
CFG_CORE_BGET_BESTFIT=y

HSE_TARGET_HEADER=$(CFG_NXP_HSE_FWDIR)/interface/config/hse_target.h

# Determine if the HSE Firmware Version is Premium or Standard
HSE_FWTYPE_STR=$(shell grep -r '\#define HSE_FWTYPE' $(HSE_TARGET_HEADER) \
		| sed 's/.*\(PREMIUM\|STANDARD\).*/\1/')
ifeq ($(HSE_FWTYPE_STR), PREMIUM)
$(call force,CFG_HSE_PREMIUM_FW,1)
else
$(call force,CFG_HSE_PREMIUM_FW,0)
endif

HSE_FW_MAJORVER=$(shell sed -n 's/\s*\([0-9]\+\)U.*majorVersion.*/\1/p' <$(HSE_TARGET_HEADER))

hse-one-enabled = $(call cfg-one-enabled, \
                        $(foreach v,$(1), CFG_NXP_HSE_$(v)_DRV))

# HSE Crypto Drivers

# Enable HSE Cipher Driver
CFG_NXP_HSE_CIPHER_DRV ?= y
ifeq ($(CFG_NXP_HSE_CIPHER_DRV),y)
$(call force,CFG_CRYPTO_DRV_CIPHER,y)
endif

# Enable HSE Authenc Driver
CFG_NXP_HSE_AUTHENC_DRV ?= y
ifeq ($(CFG_NXP_HSE_AUTHENC_DRV),y)
$(call force,CFG_CRYPTO_DRV_AUTHENC,y)
endif

# Enable HSE MAC Driver
CFG_NXP_HSE_MAC_DRV ?= y
ifeq ($(CFG_NXP_HSE_MAC_DRV),y)
$(call force,CFG_CRYPTO_DRV_MAC,y)
endif

# Enable HSE Hash Driver
CFG_NXP_HSE_HASH_DRV ?= y
ifeq ($(CFG_NXP_HSE_HASH_DRV),y)
$(call force,CFG_CRYPTO_DRV_HASH,y)

# This size has been empirically determined with the hash benchmark tests.
# It can be further shrunk or increased to get a smaller memory footprint
# or a better performance. Nevertheless, it should always be greater than the
# greatest blocksize of the hse supported hash algorithms.
CFG_HSE_MAX_HASH_BLK_SIZE ?= 6400
endif

# HSE ECC Driver is disabled by default, to use it set
# CFG_NXP_HSE_ECC_DRV to y. The default implementation
# does not use the ECDH driver, but it can also be
# enabled manually by setting CFG_NXP_HSE_ECDH_DRV=y
CFG_NXP_HSE_ECC_DRV ?= n
CFG_NXP_HSE_ECDH_DRV ?= n
ifeq ($(CFG_NXP_HSE_ECC_DRV),y)
$(call force,CFG_CRYPTO_DRV_ECC,y)
ifeq ($(CFG_NXP_HSE_ECDH_DRV),y)

ECDH_COMP_FW_VERSION=2
ifeq ($(shell test $(HSE_FW_MAJORVER) -lt $(ECDH_COMP_FW_VERSION); echo $$?), 0)
$(error HSE ECDH can be enabled only for HSE Firmware versions greater than \
or equal to major version $(ECDH_COMP_FW_VERSION))
endif

# Last keyslot from 8th group (AES) in NVM catalog
CFG_HSE_ECC_DUMMY_KEK_GROUP_ID ?= 8
CFG_HSE_ECC_DUMMY_KEK_SLOT_ID ?= 4
endif
endif

ifeq ($(CFG_NXP_HSE_ECC_DRV),n)
ifeq ($(CFG_NXP_HSE_ECDH_DRV),y)
$(error Can't set CFG_NXP_HSE_ECDH=y without setting CFG_NXP_HSE_ECC_DRV=y)
endif
endif

# Enable HSE RSA Driver
CFG_NXP_HSE_RSA_DRV ?= y
ifeq ($(CFG_NXP_HSE_RSA_DRV),y)
$(call force,CFG_CRYPTO_DRV_RSA,y)

# HSE is using only standard PKCS #1 encoding with ASN.1
$(call force,CFG_CRYPTO_RSASSA_NA1,n)
endif

ifeq ($(call hse-one-enabled,RSA ECC),y)
$(call force,CFG_CRYPTO_DRV_ACIPHER,y)
endif

# Other features provided by HSE

# Enable HSE True Random Generation Driver
CFG_NXP_HSE_RNG_DRV ?= y
ifeq ($(CFG_NXP_HSE_RNG_DRV),y)
CFG_WITH_SOFTWARE_PRNG = n
endif

# Enable Hardware Unique Key retrieval from HSE
# This key is derived from HSE's hardware root of trust
CFG_NXP_HSE_HUK_DRV ?= y

# Enable the Key Provisioning Pseudo-Trusted Application
CFG_HSE_KP_PTA ?= y

# The HSE Driver can operate with key handles embedded in the
# key buffers besides using just plain key material.
CFG_HSE_EMBED_KEYHANDLES ?= y

$(call force,HSE_NVM_CATALOG,1)
$(call force,HSE_RAM_CATALOG,2)

# Define a keygroup for a certain key type (e.g AES, HMAC etc.)
# A keygroup has 3 attributes: Catalog (NVM or RAM) ID and
# Size (number of slots in the group)
# These keygroups are a reflection of the keygroups of HSE's Key Catalog which is
# currently defined in pkcs11-hse repository: examples/hse-secboot/keys-config.h
# Therefore, the current values and names must be kept in sync with pkcs11-hse's
#
# This will generate three config variables for Catalog, ID and Size in this particular order:
# CFG_NXP_HSE_*_KEYGROUP_CTLG
# CFG_NXP_HSE_*_KEYGROUP_ID
# CFG_NXP_HSE_*_KEYGROUP_SIZE
#
# Example: Define an AES keygroup in the RAM Catalog with ID 2 and 7 slots
#     $(eval $(call hse-keygroup-define, $(HSE_RAM_CATALOG) AES, 2, 7))
define hse-keygroup-define
_type := $(strip $(1))
_catalog := $(strip $(2))
_id := $(strip $(3))
_size := $(strip $(4))
CFG_NXP_HSE_$$(_type)_KEYGROUP_CTLG := $$(_catalog)
CFG_NXP_HSE_$$(_type)_KEYGROUP_ID := $$(_id)
CFG_NXP_HSE_$$(_type)_KEYGROUP_SIZE := $$(_size)
endef

# Define the keygorups. RAM Catalog keygroups should be generally used because the crypto
# drivers do not need to use persistent keys. RSA/ECC keygroups can only reside in the
# NVM catalog (HSE Firmware limitation)

$(eval $(call hse-keygroup-define, AES, $(HSE_RAM_CATALOG), 2, 7))
$(eval $(call hse-keygroup-define, HMAC, $(HSE_RAM_CATALOG), 4, 3))
$(eval $(call hse-keygroup-define, SHARED_SECRET, $(HSE_RAM_CATALOG), 3, 1))
$(eval $(call hse-keygroup-define, ECCPAIR, $(HSE_NVM_CATALOG), 10, 1))
$(eval $(call hse-keygroup-define, ECCPUB, $(HSE_NVM_CATALOG), 11, 1))
$(eval $(call hse-keygroup-define, RSAPAIR, $(HSE_NVM_CATALOG), 12, 2))
$(eval $(call hse-keygroup-define, RSAPUB, $(HSE_NVM_CATALOG), 13, 2))

endif # CFG_NXP_HSE