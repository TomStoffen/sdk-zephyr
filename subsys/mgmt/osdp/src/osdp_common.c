/*
 * Copyright (c) 2020 Siddharth Chandrasekaran <siddharth@embedjournal.com>
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <ctype.h>
#include <stdbool.h>

#include <zephyr/device.h>
#include <zephyr/sys/crc.h>
#include <zephyr/logging/log.h>

#ifdef CONFIG_OSDP_SC_ENABLED
#if defined(CONFIG_OSDP_PSA_BACKEND)
#include <psa/crypto.h>
#elif defined(CONFIG_CRYPTO)
#include <zephyr/crypto/crypto.h>
#else
#error "OSDP secure channel requires CONFIG_CRYPTO or PSA backend"
#endif
#include <zephyr/random/random.h>
#endif

#include "osdp_common.h"

LOG_MODULE_DECLARE(osdp, CONFIG_OSDP_LOG_LEVEL);

void osdp_dump(const char *head, uint8_t *buf, int len)
{
	LOG_HEXDUMP_DBG(buf, len, head);
}

uint16_t osdp_compute_crc16(const uint8_t *buf, size_t len)
{
	return crc16_itu_t(0x1D0F, buf, len);
}

int64_t osdp_millis_now(void)
{
	return (int64_t) k_uptime_get();
}

int64_t osdp_millis_since(int64_t last)
{
	int64_t tmp = last;

	return (int64_t) k_uptime_delta(&tmp);
}

void osdp_keyset_complete(struct osdp_pd *pd)
{
	cp_keyset_complete(pd);
}

#ifdef CONFIG_OSDP_SC_ENABLED

#if defined(CONFIG_OSDP_PSA_BACKEND)

static void osdp_psa_cipher(uint8_t *key, uint8_t *iv, uint8_t *data, int len,
			       bool encrypt)
{
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
	psa_cipher_operation_t operation = PSA_CIPHER_OPERATION_INIT;
	psa_key_id_t key_id = PSA_KEY_ID_NULL;
	psa_algorithm_t alg = iv ? PSA_ALG_CBC_NO_PADDING : PSA_ALG_ECB_NO_PADDING;
	psa_status_t status;
	uint8_t tmp[OSDP_PACKET_BUF_SIZE];
	size_t out_len = 0;
	size_t finish_len = 0;
	bool ready = false;

	if (len <= 0 || len > OSDP_PACKET_BUF_SIZE) {
		LOG_ERR("Invalid cipher length %d", len);
		return;
	}

	psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
	psa_set_key_bits(&attr, 128);
	psa_set_key_usage_flags(&attr,
				 encrypt ? PSA_KEY_USAGE_ENCRYPT :
				 PSA_KEY_USAGE_DECRYPT);
	psa_set_key_algorithm(&attr, alg);

	status = psa_import_key(&attr, key, 16, &key_id);
	if (status != PSA_SUCCESS) {
		LOG_ERR("psa_import_key failed (%d)", status);
		goto out;
	}

	status = encrypt ?
		 psa_cipher_encrypt_setup(&operation, key_id, alg) :
		 psa_cipher_decrypt_setup(&operation, key_id, alg);
	if (status != PSA_SUCCESS) {
		LOG_ERR("psa_cipher_setup failed (%d)", status);
		goto out;
	}
	ready = true;

	if (iv != NULL) {
		status = psa_cipher_set_iv(&operation, iv, 16);
		if (status != PSA_SUCCESS) {
			LOG_ERR("psa_cipher_set_iv failed (%d)", status);
			goto out;
		}
	}

	status = psa_cipher_update(&operation, data, len, tmp, sizeof(tmp), &out_len);
	if (status != PSA_SUCCESS) {
		LOG_ERR("psa_cipher_update failed (%d)", status);
		goto out;
	}

	status = psa_cipher_finish(&operation, tmp + out_len,
				      sizeof(tmp) - out_len, &finish_len);
	if (status != PSA_SUCCESS) {
		LOG_ERR("psa_cipher_finish failed (%d)", status);
		goto out;
	}

	if ((out_len + finish_len) != (size_t)len) {
		LOG_ERR("Unexpected cipher output (%u vs %d)",
			out_len + finish_len, len);
		goto out;
	}

	memcpy(data, tmp, len);

out:
	if (ready) {
		psa_cipher_abort(&operation);
	}
	if (key_id != PSA_KEY_ID_NULL) {
		psa_destroy_key(key_id);
	}
	psa_reset_key_attributes(&attr);
}

void osdp_encrypt(uint8_t *key, uint8_t *iv, uint8_t *data, int len)
{
	osdp_psa_cipher(key, iv, data, len, true);
}

void osdp_decrypt(uint8_t *key, uint8_t *iv, uint8_t *data, int len)
{
	osdp_psa_cipher(key, iv, data, len, false);
}

#else /* CONFIG_OSDP_PSA_BACKEND */

void osdp_encrypt(uint8_t *key, uint8_t *iv, uint8_t *data, int len)
{
	const struct device *dev;
	struct cipher_ctx ctx = {
		.keylen = 16,
		.key.bit_stream = key,
		.flags = CAP_NO_IV_PREFIX
	};
	struct cipher_pkt encrypt = {
		.in_buf = data,
		.in_len = len,
		.out_buf = data,
		.out_len = len
	};

	dev = device_get_binding(CONFIG_OSDP_CRYPTO_DRV_NAME);
	if (dev == NULL) {
		LOG_ERR("Failed to get crypto dev binding!");
		return;
	}

	if (iv != NULL) {
		if (cipher_begin_session(dev, &ctx,
					 CRYPTO_CIPHER_ALGO_AES,
					 CRYPTO_CIPHER_MODE_CBC,
					 CRYPTO_CIPHER_OP_ENCRYPT)) {
			LOG_ERR("Failed at cipher_begin_session");
			return;
		}
		if (cipher_cbc_op(&ctx, &encrypt, iv)) {
			LOG_ERR("CBC ENCRYPT - Failed");
		}
	} else {
		if (cipher_begin_session(dev, &ctx,
					 CRYPTO_CIPHER_ALGO_AES,
					 CRYPTO_CIPHER_MODE_ECB,
					 CRYPTO_CIPHER_OP_ENCRYPT)) {
			LOG_ERR("Failed at cipher_begin_session");
			return;
		}
		if (cipher_block_op(&ctx, &encrypt)) {
			LOG_ERR("ECB ENCRYPT - Failed");
		}
	}
	cipher_free_session(dev, &ctx);
}

void osdp_decrypt(uint8_t *key, uint8_t *iv, uint8_t *data, int len)
{
	const struct device *dev;
	struct cipher_ctx ctx = {
		.keylen = 16,
		.key.bit_stream = key,
		.flags = CAP_NO_IV_PREFIX
	};
	struct cipher_pkt decrypt = {
		.in_buf = data,
		.in_len = len,
		.out_buf = data,
		.out_len = len
	};

	dev = device_get_binding(CONFIG_OSDP_CRYPTO_DRV_NAME);
	if (dev == NULL) {
		LOG_ERR("Failed to get crypto dev binding!");
		return;
	}

	if (iv != NULL) {
		if (cipher_begin_session(dev, &ctx,
					 CRYPTO_CIPHER_ALGO_AES,
					 CRYPTO_CIPHER_MODE_CBC,
					 CRYPTO_CIPHER_OP_DECRYPT)) {
			LOG_ERR("Failed at cipher_begin_session");
			return;
		}
		if (cipher_cbc_op(&ctx, &decrypt, iv)) {
			LOG_ERR("CBC DECRYPT - Failed");
		}
	} else {
		if (cipher_begin_session(dev, &ctx,
					 CRYPTO_CIPHER_ALGO_AES,
					 CRYPTO_CIPHER_MODE_ECB,
					 CRYPTO_CIPHER_OP_DECRYPT)) {
			LOG_ERR("Failed at cipher_begin_session");
			return;
		}
		if (cipher_block_op(&ctx, &decrypt)) {
			LOG_ERR("ECB DECRYPT - Failed");
		}
	}
	cipher_free_session(dev, &ctx);
}

#endif /* CONFIG_OSDP_PSA_BACKEND */

void osdp_fill_random(uint8_t *buf, int len)
{
	sys_csrand_get(buf, len);
}

uint32_t osdp_get_sc_status_mask(void)
{
	int i;
	uint32_t mask = 0;
	struct osdp_pd *pd;
	struct osdp *ctx = osdp_get_ctx();

	for (i = 0; i < NUM_PD(ctx); i++) {
		pd = osdp_to_pd(ctx, i);
		if (ISSET_FLAG(pd, PD_FLAG_SC_ACTIVE)) {
			mask |= 1 << i;
		}
	}
	return mask;
}

#endif /* CONFIG_OSDP_SC_ENABLED */
