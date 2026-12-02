/*
 * OpenConnect (SSL + DTLS) VPN client
 *
 * Copyright © 2008-2015 Intel Corporation.
 * Copyright © 2026 Microchip Technology.
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public License
 * version 2.1, as published by the Free Software Foundation.
 *
 * mbedTLS implementation of ESP (Encapsulating Security Payload) encryption.
 * Follows the API established in openssl-esp.c
 */

#include <config.h>

#if defined(OPENCONNECT_MBEDTLS) && defined(HAVE_ESP)

#include "openconnect-internal.h"

#include <mbedtls/cipher.h>
#include <mbedtls/md.h>
#include <mbedtls/error.h>

#include <string.h>
#include <stdlib.h>
#include <errno.h>

/*
 * Destroy ESP cipher/HMAC contexts
 */
void destroy_esp_ciphers(struct esp *esp)
{
	if (!esp)
		return;

	mbedtls_cipher_free(&esp->cipher);
	mbedtls_md_free(&esp->hmac);
}

/*
 * Initialize ESP ciphers for encryption and decryption
 *
 * This follows the existing openconnect API:
 * - esp_out: outgoing (encryption) context
 * - esp_in: incoming (decryption) context
 */
int init_esp_ciphers(struct openconnect_info *vpninfo,
		     struct esp *esp_out, struct esp *esp_in)
{
	const mbedtls_cipher_info_t *cipher_info;
	const mbedtls_md_info_t *md_info;
	int ret;
	int enc_keylen = 0;
	int hmac_keylen = 0;
	mbedtls_cipher_type_t cipher_type;
	mbedtls_md_type_t md_type;

	/* Determine cipher based on vpninfo settings */
	switch (vpninfo->esp_enc) {
	case ENC_AES_128_CBC:
		cipher_type = MBEDTLS_CIPHER_AES_128_CBC;
		enc_keylen = 16;
		break;
	case ENC_AES_256_CBC:
		cipher_type = MBEDTLS_CIPHER_AES_256_CBC;
		enc_keylen = 32;
		break;
	default:
		vpn_progress(vpninfo, PRG_ERR,
			     _("Unsupported ESP cipher %d\n"), vpninfo->esp_enc);
		return -EINVAL;
	}

	/* Determine HMAC based on vpninfo settings */
	switch (vpninfo->esp_hmac) {
	case HMAC_MD5:
		md_type = MBEDTLS_MD_MD5;
		hmac_keylen = 16;
		break;
	case HMAC_SHA1:
		md_type = MBEDTLS_MD_SHA1;
		hmac_keylen = 20;
		break;
	case HMAC_SHA256:
		md_type = MBEDTLS_MD_SHA256;
		hmac_keylen = 32;
		break;
	default:
		vpn_progress(vpninfo, PRG_ERR,
			     _("Unsupported ESP HMAC %d\n"), vpninfo->esp_hmac);
		return -EINVAL;
	}

	cipher_info = mbedtls_cipher_info_from_type(cipher_type);
	md_info = mbedtls_md_info_from_type(md_type);

	if (!cipher_info || !md_info) {
		vpn_progress(vpninfo, PRG_ERR,
			     _("Failed to get ESP cipher/HMAC info\n"));
		return -EINVAL;
	}

	/* Initialize outgoing (encryption) context */
	mbedtls_cipher_init(&esp_out->cipher);
	ret = mbedtls_cipher_setup(&esp_out->cipher, cipher_info);
	if (ret) {
		vpn_progress(vpninfo, PRG_ERR,
			     _("Failed to setup ESP cipher: %d\n"), ret);
		goto err_out_cipher;
	}

	ret = mbedtls_cipher_setkey(&esp_out->cipher, esp_out->enc_key,
				    enc_keylen * 8, MBEDTLS_ENCRYPT);
	if (ret) {
		vpn_progress(vpninfo, PRG_ERR,
			     _("Failed to set ESP encryption key: %d\n"), ret);
		goto err_out_cipher;
	}

	mbedtls_cipher_set_padding_mode(&esp_out->cipher, MBEDTLS_PADDING_NONE);

	mbedtls_md_init(&esp_out->hmac);
	ret = mbedtls_md_setup(&esp_out->hmac, md_info, 1);
	if (ret) {
		vpn_progress(vpninfo, PRG_ERR,
			     _("Failed to setup ESP HMAC: %d\n"), ret);
		goto err_out_hmac;
	}

	ret = mbedtls_md_hmac_starts(&esp_out->hmac, esp_out->hmac_key, hmac_keylen);
	if (ret) {
		vpn_progress(vpninfo, PRG_ERR,
			     _("Failed to set ESP HMAC key: %d\n"), ret);
		goto err_out_hmac;
	}

	/* Initialize incoming (decryption) context */
	mbedtls_cipher_init(&esp_in->cipher);
	ret = mbedtls_cipher_setup(&esp_in->cipher, cipher_info);
	if (ret) {
		vpn_progress(vpninfo, PRG_ERR,
			     _("Failed to setup ESP cipher: %d\n"), ret);
		goto err_in_cipher;
	}

	ret = mbedtls_cipher_setkey(&esp_in->cipher, esp_in->enc_key,
				    enc_keylen * 8, MBEDTLS_DECRYPT);
	if (ret) {
		vpn_progress(vpninfo, PRG_ERR,
			     _("Failed to set ESP decryption key: %d\n"), ret);
		goto err_in_cipher;
	}

	mbedtls_cipher_set_padding_mode(&esp_in->cipher, MBEDTLS_PADDING_NONE);

	mbedtls_md_init(&esp_in->hmac);
	ret = mbedtls_md_setup(&esp_in->hmac, md_info, 1);
	if (ret) {
		vpn_progress(vpninfo, PRG_ERR,
			     _("Failed to setup ESP HMAC: %d\n"), ret);
		goto err_in_hmac;
	}

	ret = mbedtls_md_hmac_starts(&esp_in->hmac, esp_in->hmac_key, hmac_keylen);
	if (ret) {
		vpn_progress(vpninfo, PRG_ERR,
			     _("Failed to set ESP HMAC key: %d\n"), ret);
		goto err_in_hmac;
	}

	vpn_progress(vpninfo, PRG_DEBUG,
		     _("Initialized ESP ciphers for mbedTLS\n"));

	return 0;

err_in_hmac:
	mbedtls_md_free(&esp_in->hmac);
err_in_cipher:
	mbedtls_cipher_free(&esp_in->cipher);
	mbedtls_md_free(&esp_out->hmac);
err_out_hmac:
	mbedtls_md_free(&esp_out->hmac);
err_out_cipher:
	mbedtls_cipher_free(&esp_out->cipher);
	return -EIO;
}

/*
 * Decrypt ESP packet (incoming)
 */
int decrypt_esp_packet(struct openconnect_info *vpninfo,
		       struct esp *esp, struct pkt *pkt)
{
	unsigned char hmac_buf[64];  /* Max HMAC size */
	size_t hmac_len;
	size_t olen;
	int ret;
	unsigned char *iv;
	int plen, padlen;
	unsigned char *data;

	hmac_len = mbedtls_md_get_size(mbedtls_md_info_from_ctx(&esp->hmac));

	/* Minimum packet size check */
	if (pkt->len < 8 + 16 + 1 + (int)hmac_len)
		return -EINVAL;

	/* Verify HMAC over SPI + Seq + IV + encrypted data (not including HMAC) */
	plen = pkt->len - hmac_len;

	ret = mbedtls_md_hmac_reset(&esp->hmac);
	if (ret)
		return -EIO;

	ret = mbedtls_md_hmac_update(&esp->hmac, pkt->data, plen);
	if (ret)
		return -EIO;

	ret = mbedtls_md_hmac_finish(&esp->hmac, hmac_buf);
	if (ret)
		return -EIO;

	/* Compare HMAC (truncated to 12 bytes as per RFC 4303) */
	if (memcmp(hmac_buf, pkt->data + plen, 12) != 0) {
		vpn_progress(vpninfo, PRG_DEBUG,
			     _("ESP HMAC verification failed\n"));
		return -EBADMSG;
	}

	/* IV is after SPI(4) + Seq(4) */
	iv = pkt->data + 8;

	/* Set IV for decryption */
	ret = mbedtls_cipher_set_iv(&esp->cipher, iv, 16);
	if (ret)
		return -EIO;

	ret = mbedtls_cipher_reset(&esp->cipher);
	if (ret)
		return -EIO;

	/* Decrypt data after SPI(4) + Seq(4) + IV(16) */
	data = pkt->data + 24;
	int ciphertext_len = plen - 24;

	ret = mbedtls_cipher_update(&esp->cipher, data, ciphertext_len, data, &olen);
	if (ret)
		return -EIO;

	ret = mbedtls_cipher_finish(&esp->cipher, data + olen, &olen);
	if (ret)
		return -EIO;

	/* Check padding */
	padlen = data[ciphertext_len - 2];
	if (padlen + 2 > ciphertext_len)
		return -EINVAL;

	/* Verify padding bytes */
	for (int i = 0; i < padlen; i++) {
		if (data[ciphertext_len - 2 - padlen + i] != i + 1)
			return -EBADMSG;
	}

	/* Set new packet length (remove padding, padlen, nexthdr) */
	pkt->len = ciphertext_len - padlen - 2;

	/* Move decrypted data to start of packet data area */
	memmove(pkt->data, data, pkt->len);

	/* Return next protocol */
	return data[ciphertext_len - 1];
}

/*
 * Encrypt ESP packet (outgoing)
 *
 * The caller has already reserved space for the ESP header (8 bytes),
 * IV (16 bytes for AES-CBC), and HMAC (12 bytes).
 */
int encrypt_esp_packet(struct openconnect_info *vpninfo,
		       struct pkt *pkt, int crypt_len)
{
	struct esp *esp = &vpninfo->esp_out;
	unsigned char iv[16];
	unsigned char hmac_buf[64];
	size_t olen;
	int ret;
	int esp_len;

	if (!esp)
		return -EINVAL;

	/* Generate random IV */
	ret = openconnect_random(iv, sizeof(iv));
	if (ret)
		return ret;

	/* Copy IV to packet (after SPI and Seq) */
	memcpy(pkt->data + 8, iv, 16);

	/* Set IV for encryption */
	ret = mbedtls_cipher_set_iv(&esp->cipher, iv, 16);
	if (ret)
		return -EIO;

	ret = mbedtls_cipher_reset(&esp->cipher);
	if (ret)
		return -EIO;

	/* Encrypt payload (starts at offset 24: SPI(4) + Seq(4) + IV(16)) */
	ret = mbedtls_cipher_update(&esp->cipher,
				    pkt->data + 24, crypt_len,
				    pkt->data + 24, &olen);
	if (ret)
		return -EIO;

	ret = mbedtls_cipher_finish(&esp->cipher, pkt->data + 24 + olen, &olen);
	if (ret)
		return -EIO;

	/* ESP length for HMAC: SPI(4) + Seq(4) + IV(16) + encrypted(crypt_len) */
	esp_len = 24 + crypt_len;

	/* Calculate HMAC over ESP header + IV + ciphertext */
	ret = mbedtls_md_hmac_reset(&esp->hmac);
	if (ret)
		return -EIO;

	ret = mbedtls_md_hmac_update(&esp->hmac, pkt->data, esp_len);
	if (ret)
		return -EIO;

	ret = mbedtls_md_hmac_finish(&esp->hmac, hmac_buf);
	if (ret)
		return -EIO;

	/* Append truncated HMAC (12 bytes) */
	memcpy(pkt->data + esp_len, hmac_buf, 12);

	pkt->len = esp_len + 12;

	return 0;
}

#endif /* OPENCONNECT_MBEDTLS && HAVE_ESP */
