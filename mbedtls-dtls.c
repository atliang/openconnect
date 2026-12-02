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
 * mbedTLS DTLS implementation - stub version for embedded systems
 * DTLS support is optional and can be disabled for smaller footprint
 */

#include <config.h>

#if defined(OPENCONNECT_MBEDTLS) && defined(HAVE_DTLS)

#include "openconnect-internal.h"

#include <mbedtls/ssl.h>
#include <mbedtls/ssl_cookie.h>
#include <mbedtls/timing.h>
#include <mbedtls/entropy.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/error.h>

#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <unistd.h>
#include <sys/socket.h>

/*
 * Cisco-style DTLS is authenticated by the secret negotiated over CSTP
 * (vpninfo->dtls_secret, used as a PSK by the other backends). The mbedTLS
 * handshake below does not use it and disables server certificate
 * verification, so it must not be run. Set to 1 once PSK authentication
 * is implemented.
 */
#define	MBEDTLS_DTLS_USABLE	0

/*
 * DTLS context for mbedTLS
 */
struct mbedtls_dtls_ctx {
	mbedtls_ssl_context ssl;
	mbedtls_ssl_config conf;
	mbedtls_entropy_context entropy;
	mbedtls_ctr_drbg_context ctr_drbg;
	mbedtls_ssl_cookie_ctx cookie_ctx;
	mbedtls_timing_delay_context timer;
	int initialized;
};

/*
 * I/O callbacks for DTLS
 */
static int dtls_send_cb(void *ctx, const unsigned char *buf, size_t len)
{
	struct openconnect_info *vpninfo = ctx;
	int ret;

	ret = send(vpninfo->dtls_fd, buf, len, 0);
	if (ret < 0) {
		if (errno == EAGAIN || errno == EWOULDBLOCK)
			return MBEDTLS_ERR_SSL_WANT_WRITE;
		return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
	}
	return ret;
}

static int dtls_recv_cb(void *ctx, unsigned char *buf, size_t len)
{
	struct openconnect_info *vpninfo = ctx;
	int ret;

	ret = recv(vpninfo->dtls_fd, buf, len, 0);
	if (ret < 0) {
		if (errno == EAGAIN || errno == EWOULDBLOCK)
			return MBEDTLS_ERR_SSL_WANT_READ;
		return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
	}
	return ret;
}

static int dtls_recv_timeout_cb(void *ctx, unsigned char *buf, size_t len,
				uint32_t timeout)
{
	struct openconnect_info *vpninfo = ctx;
	struct timeval tv;
	fd_set fds;
	int ret;

	FD_ZERO(&fds);
	FD_SET(vpninfo->dtls_fd, &fds);

	tv.tv_sec = timeout / 1000;
	tv.tv_usec = (timeout % 1000) * 1000;

	ret = select(vpninfo->dtls_fd + 1, &fds, NULL, NULL, timeout ? &tv : NULL);
	if (ret == 0)
		return MBEDTLS_ERR_SSL_TIMEOUT;
	if (ret < 0)
		return MBEDTLS_ERR_SSL_INTERNAL_ERROR;

	return dtls_recv_cb(ctx, buf, len);
}

/*
 * Set DTLS MTU
 */
unsigned dtls_set_mtu(struct openconnect_info *vpninfo, unsigned mtu)
{
	/* For DTLS, we need to account for the DTLS overhead */
	/* DTLS 1.2 overhead: ~13 bytes header + MAC (varies) + padding */

	if (vpninfo->dtls_ssl) {
		/* mbedTLS doesn't have a direct MTU setter for established connections
		 * We just return what was requested minus typical overhead */
		unsigned overhead = 13 + 20 + 16; /* header + SHA1 + AES padding */
		if (mtu > overhead)
			return mtu - overhead;
	}

	return mtu;
}

/*
 * Start DTLS handshake
 */
int start_dtls_handshake(struct openconnect_info *vpninfo, int dtls_fd)
{
	struct mbedtls_dtls_ctx *ctx;
	int ret;

	if (!MBEDTLS_DTLS_USABLE) {
		vpn_progress(vpninfo, PRG_INFO,
			     _("DTLS is not supported by the mbedTLS backend yet; using TLS\n"));
		vpninfo->dtls_attempt_period = 0;
		vpninfo->dtls_state = DTLS_DISABLED;
		return -EOPNOTSUPP;
	}
	vpninfo->dtls_fd = dtls_fd;

	ctx = calloc(1, sizeof(*ctx));
	if (!ctx)
		return -ENOMEM;

	mbedtls_ssl_init(&ctx->ssl);
	mbedtls_ssl_config_init(&ctx->conf);
	mbedtls_entropy_init(&ctx->entropy);
	mbedtls_ctr_drbg_init(&ctx->ctr_drbg);
	mbedtls_ssl_cookie_init(&ctx->cookie_ctx);

	ret = mbedtls_ctr_drbg_seed(&ctx->ctr_drbg, mbedtls_entropy_func,
				    &ctx->entropy,
				    (const unsigned char *)"openconnect_dtls",
				    strlen("openconnect_dtls"));
	if (ret) {
		vpn_progress(vpninfo, PRG_ERR,
			     _("Failed to seed DTLS random generator\n"));
		goto err;
	}

	ret = mbedtls_ssl_config_defaults(&ctx->conf,
					  MBEDTLS_SSL_IS_CLIENT,
					  MBEDTLS_SSL_TRANSPORT_DATAGRAM,
					  MBEDTLS_SSL_PRESET_DEFAULT);
	if (ret) {
		vpn_progress(vpninfo, PRG_ERR,
			     _("Failed to set DTLS config defaults\n"));
		goto err;
	}

	mbedtls_ssl_conf_rng(&ctx->conf, mbedtls_ctr_drbg_random, &ctx->ctr_drbg);

	/* Set minimum DTLS version to 1.2 */
	mbedtls_ssl_conf_min_tls_version(&ctx->conf, MBEDTLS_SSL_VERSION_TLS1_2);
	mbedtls_ssl_conf_max_tls_version(&ctx->conf, MBEDTLS_SSL_VERSION_TLS1_2);

	/* Disable certificate verification for DTLS session resumption */
	mbedtls_ssl_conf_authmode(&ctx->conf, MBEDTLS_SSL_VERIFY_NONE);

	ret = mbedtls_ssl_setup(&ctx->ssl, &ctx->conf);
	if (ret) {
		vpn_progress(vpninfo, PRG_ERR,
			     _("Failed to set up DTLS context\n"));
		goto err;
	}

	/* Set I/O callbacks */
	mbedtls_ssl_set_bio(&ctx->ssl, vpninfo, dtls_send_cb, dtls_recv_cb,
			    dtls_recv_timeout_cb);

	/* Set timer callbacks for DTLS */
	mbedtls_ssl_set_timer_cb(&ctx->ssl, &ctx->timer,
				 mbedtls_timing_set_delay,
				 mbedtls_timing_get_delay);

	ctx->initialized = 1;
	vpninfo->dtls_ssl = &ctx->ssl;

	/* Store context for later cleanup */
	vpninfo->dtls_ctx = ctx;

	vpn_progress(vpninfo, PRG_DEBUG,
		     _("Starting DTLS handshake with mbedTLS\n"));

	return 0;

err:
	mbedtls_ssl_free(&ctx->ssl);
	mbedtls_ssl_config_free(&ctx->conf);
	mbedtls_ctr_drbg_free(&ctx->ctr_drbg);
	mbedtls_entropy_free(&ctx->entropy);
	mbedtls_ssl_cookie_free(&ctx->cookie_ctx);
	free(ctx);
	return -EIO;
}

/*
 * Continue DTLS handshake
 */
int dtls_try_handshake(struct openconnect_info *vpninfo, int *timeout)
{
	int ret;

	if (!vpninfo->dtls_ssl)
		return -EINVAL;

	ret = mbedtls_ssl_handshake(vpninfo->dtls_ssl);

	if (ret == 0) {
		/* Handshake complete */
		vpn_progress(vpninfo, PRG_INFO,
			     _("DTLS handshake complete\n"));

		vpninfo->dtls_state = DTLS_CONNECTED;
		vpninfo->dtls_cipher_desc = strdup(
			mbedtls_ssl_get_ciphersuite(vpninfo->dtls_ssl));

		return 0;
	}

	if (ret == MBEDTLS_ERR_SSL_WANT_READ ||
	    ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
		/* Handshake in progress */
		if (timeout && *timeout > 100)
			*timeout = 100;
		return 0;
	}

	/* Handshake failed */
	char errbuf[128];
	mbedtls_strerror(ret, errbuf, sizeof(errbuf));
	vpn_progress(vpninfo, PRG_ERR,
		     _("DTLS handshake failed: %s\n"), errbuf);

	dtls_ssl_free(vpninfo);
	vpninfo->dtls_state = DTLS_SLEEPING;

	return -EIO;
}

/*
 * Shutdown DTLS connection
 */
void dtls_shutdown(struct openconnect_info *vpninfo)
{
	if (vpninfo->dtls_ssl) {
		mbedtls_ssl_close_notify(vpninfo->dtls_ssl);
	}
}

/*
 * Free DTLS resources
 */
void dtls_ssl_free(struct openconnect_info *vpninfo)
{
	struct mbedtls_dtls_ctx *ctx = vpninfo->dtls_ctx;

	if (ctx) {
		if (ctx->initialized) {
			mbedtls_ssl_free(&ctx->ssl);
			mbedtls_ssl_config_free(&ctx->conf);
			mbedtls_ctr_drbg_free(&ctx->ctr_drbg);
			mbedtls_entropy_free(&ctx->entropy);
			mbedtls_ssl_cookie_free(&ctx->cookie_ctx);
		}
		free(ctx);
		vpninfo->dtls_ctx = NULL;
	}

	vpninfo->dtls_ssl = NULL;
}

/*
 * Gather supported DTLS cipher suites for Cisco AnyConnect
 */
void gather_dtls_ciphers(struct openconnect_info *vpninfo,
			 struct oc_text_buf *buf,
			 struct oc_text_buf *buf12)
{
	/* For Cisco AnyConnect, we report supported cipher suites
	 * mbedTLS supports AES-GCM and AES-CBC cipher suites for DTLS */

	/* DTLS 1.2 ciphers */
	if (buf12) {
		/* AES-256-GCM-SHA384 */
		buf_append(buf12, "OC-DTLS1_2-AES256-GCM:OC-DTLS1_2-AES128-GCM:");
	}

	/* Legacy DTLS ciphers (for compatibility) */
	if (buf) {
		buf_append(buf, "AES256-SHA:AES128-SHA:");
	}
}

#endif /* OPENCONNECT_MBEDTLS && HAVE_DTLS */
