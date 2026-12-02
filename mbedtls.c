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
 * mbedTLS implementation for embedded systems with constrained resources.
 * Target: 128M RAM, 8M flash
 *
 * This file parallels openssl.c and provides the same TLS functions using
 * mbedTLS instead of OpenSSL.
 */

#include <config.h>

#ifdef OPENCONNECT_MBEDTLS

/* Allow access to private mbedTLS structure members for TLS 1.2 channel binding fallback */
#define MBEDTLS_ALLOW_PRIVATE_ACCESS

#include "openconnect-internal.h"

#include <mbedtls/ssl.h>
#include <mbedtls/ssl_ciphersuites.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/entropy.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/x509.h>
#include <mbedtls/x509_crt.h>
#include <mbedtls/pk.h>
#include <mbedtls/error.h>
#include <mbedtls/md.h>
#include <mbedtls/sha1.h>
#include <mbedtls/sha256.h>
#include <mbedtls/md5.h>
#include <mbedtls/gcm.h>
#include <mbedtls/hkdf.h>
#include <mbedtls/ecdh.h>
#include <mbedtls/ecp.h>
#include <mbedtls/base64.h>
#include <mbedtls/version.h>
#include <mbedtls/debug.h>

#ifdef HAVE_DTLS
#include <mbedtls/ssl_cookie.h>
#include <mbedtls/timing.h>
#endif

#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include <stdlib.h>

/*
 * mbedTLS context structure - allocated per vpninfo
 */
struct mbedtls_ctx {
	mbedtls_ssl_context ssl;
	mbedtls_ssl_config conf;
	mbedtls_x509_crt cacert;
	mbedtls_x509_crt clicert;
	mbedtls_pk_context pkey;
	mbedtls_entropy_context entropy;
	mbedtls_ctr_drbg_context ctr_drbg;
	uint32_t chain_flags;	/* verify failures seen on depth > 0 certs */
	int *ciphersuites;	/* zero-terminated IDs; mbedTLS keeps the pointer */
#ifdef HAVE_DTLS
	mbedtls_ssl_context dtls_ssl;
	mbedtls_ssl_config dtls_conf;
	mbedtls_ssl_cookie_ctx cookie_ctx;
	mbedtls_timing_delay_context timer;
#endif
	int initialized;
};

/* Certificate info structure for mbedTLS */
struct mbedtls_cert_info {
	mbedtls_x509_crt cert;
	mbedtls_pk_context pkey;
	int loaded;
};

/* Global entropy and DRBG - initialized once */
static mbedtls_entropy_context g_entropy;
static mbedtls_ctr_drbg_context g_ctr_drbg;
static int g_initialized = 0;

static char tls_library_version[64] = "";

const char *openconnect_get_tls_library_version(void)
{
	if (!*tls_library_version) {
		char version[32];
		mbedtls_version_get_string(version);
		snprintf(tls_library_version, sizeof(tls_library_version),
			 "mbedTLS %s", version);
	}
	return tls_library_version;
}

int can_enable_insecure_crypto(void)
{
	/* mbedTLS can support 3DES/RC4 if compiled in, but not recommended */
#if defined(MBEDTLS_DES_C) && defined(MBEDTLS_ARC4_C)
	return 0;
#else
	return -ENOENT;
#endif
}

int openconnect_init_ssl(void)
{
	const char *pers = "openconnect_ssl";
	int ret;

	if (g_initialized)
		return 0;
#ifdef _WIN32
	ret = openconnect__win32_sock_init();
	if (ret)
		return ret;
#endif
	mbedtls_entropy_init(&g_entropy);
	mbedtls_ctr_drbg_init(&g_ctr_drbg);

	ret = mbedtls_ctr_drbg_seed(&g_ctr_drbg, mbedtls_entropy_func, &g_entropy,
				    (const unsigned char *)pers, strlen(pers));
	if (ret != 0) {
		mbedtls_ctr_drbg_free(&g_ctr_drbg);
		mbedtls_entropy_free(&g_entropy);
		return -EIO;
	}
	g_initialized = 1;
	return 0;
}

int openconnect_sha1(unsigned char *result, void *data, int len)
{
	int ret = mbedtls_sha1((const unsigned char *)data, len, result);
	return ret ? -EIO : 0;
}

int openconnect_sha256(unsigned char *result, void *data, int len)
{
	int ret = mbedtls_sha256((const unsigned char *)data, len, result, 0);
	return ret ? -EIO : 0;
}

int openconnect_md5(unsigned char *result, void *data, int len)
{
	int ret = mbedtls_md5((const unsigned char *)data, len, result);
	return ret ? -EIO : 0;
}

int openconnect_random(void *bytes, int len)
{
	if (!g_initialized) {
		if (openconnect_init_ssl())
			return -EIO;
	}
	return mbedtls_ctr_drbg_random(&g_ctr_drbg, bytes, len) ? -EIO : 0;
}

int openconnect_get_peer_cert_DER(struct openconnect_info *vpninfo,
				  unsigned char **buf)
{
	mbedtls_x509_crt *cert = vpninfo->peer_cert;

	if (!cert || !cert->raw.p)
		return -EIO;

	*buf = malloc(cert->raw.len);
	if (!*buf)
		return -ENOMEM;

	memcpy(*buf, cert->raw.p, cert->raw.len);
	return cert->raw.len;
}

int get_cert_md5_fingerprint(struct openconnect_info *vpninfo,
			     void *cert, char *buf)
{
	mbedtls_x509_crt *crt = cert;
	unsigned char md5[16];
	int i;

	if (openconnect_md5(md5, crt->raw.p, crt->raw.len))
		return -EIO;

	for (i = 0; i < 16; i++)
		sprintf(&buf[i * 2], "%02X", md5[i]);

	return 0;
}

static int set_peer_cert_hash(struct openconnect_info *vpninfo,
			      mbedtls_x509_crt *cert)
{
	unsigned char pubkey_der[512];
	int pubkey_len;

	/*
	 * For pin-sha256, we need to hash the SubjectPublicKeyInfo (SPKI),
	 * not the full certificate. Extract the public key in DER format.
	 */
	pubkey_len = mbedtls_pk_write_pubkey_der(&cert->pk, pubkey_der, sizeof(pubkey_der));
	if (pubkey_len < 0) {
		/* Fallback to full cert hash if we can't extract pubkey */
		openconnect_sha256(vpninfo->peer_cert_sha256_raw,
				   cert->raw.p, cert->raw.len);
		openconnect_sha1(vpninfo->peer_cert_sha1_raw,
				 cert->raw.p, cert->raw.len);
		return 0;
	}
	/* mbedtls_pk_write_pubkey_der writes from end of buffer, so adjust pointer */
	openconnect_sha256(vpninfo->peer_cert_sha256_raw,
			   pubkey_der + sizeof(pubkey_der) - pubkey_len, pubkey_len);
	openconnect_sha1(vpninfo->peer_cert_sha1_raw,
			 pubkey_der + sizeof(pubkey_der) - pubkey_len, pubkey_len);
	return 0;
}

static int ssl_send_cb(void *ctx, const unsigned char *buf, size_t len)
{
	struct openconnect_info *vpninfo = ctx;
	int ret;

	ret = send(vpninfo->ssl_fd, buf, len, 0);
	if (ret < 0) {
		if (errno == EAGAIN || errno == EWOULDBLOCK)
			return MBEDTLS_ERR_SSL_WANT_WRITE;
		return MBEDTLS_ERR_NET_SEND_FAILED;
	}
	return ret;
}

static int ssl_recv_cb(void *ctx, unsigned char *buf, size_t len)
{
	struct openconnect_info *vpninfo = ctx;
	int ret;

	ret = recv(vpninfo->ssl_fd, buf, len, 0);
	if (ret < 0) {
		if (errno == EAGAIN || errno == EWOULDBLOCK)
			return MBEDTLS_ERR_SSL_WANT_READ;
		return MBEDTLS_ERR_NET_RECV_FAILED;
	}
	if (ret == 0)
		return MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY;
	return ret;
}

static int mbedtls_write_all(struct openconnect_info *vpninfo,
			     mbedtls_ssl_context *ssl, int fd,
			     char *buf, size_t len)
{
	size_t orig_len = len;
	int ret;

	while (len > 0) {
		ret = mbedtls_ssl_write(ssl, (unsigned char *)buf, len);
		if (ret > 0) {
			buf += ret;
			len -= ret;
		} else if (ret == MBEDTLS_ERR_SSL_WANT_READ ||
			   ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
			fd_set rd_set, wr_set;
			int maxfd = fd;

			FD_ZERO(&rd_set);
			FD_ZERO(&wr_set);

			if (ret == MBEDTLS_ERR_SSL_WANT_READ)
				FD_SET(fd, &rd_set);
			else
				FD_SET(fd, &wr_set);

			cmd_fd_set(vpninfo, &rd_set, &maxfd);
			while (select(maxfd + 1, &rd_set, &wr_set, NULL, NULL) < 0) {
				if (errno != EINTR) {
					vpn_perror(vpninfo, _("Failed select() for TLS"));
					return -EIO;
				}
			}
			if (is_cancel_pending(vpninfo, &rd_set)) {
				vpn_progress(vpninfo, PRG_ERR, _("TLS write cancelled\n"));
				return -EINTR;
			}
		} else {
			char errbuf[128];
			mbedtls_strerror(ret, errbuf, sizeof(errbuf));
			vpn_progress(vpninfo, PRG_ERR,
				     _("Failed to write to TLS socket: %s\n"), errbuf);
			return -EIO;
		}
	}
	return orig_len;
}

static int openconnect_mbedtls_write(struct openconnect_info *vpninfo,
				     char *buf, size_t len)
{
	struct mbedtls_ctx *ctx = vpninfo->https_ctx;
	if (!ctx) {
		vpn_progress(vpninfo, PRG_ERR, _("mbedTLS context is NULL in mbedtls_write\n"));
		return -EIO;
	}
	return mbedtls_write_all(vpninfo, &ctx->ssl, vpninfo->ssl_fd, buf, len);
}

int openconnect_dtls_write(struct openconnect_info *vpninfo, void *buf, size_t len)
{
#ifdef HAVE_DTLS
	struct mbedtls_ctx *ctx = vpninfo->https_ctx;
	if (!ctx || !vpninfo->dtls_ssl)
		return -EINVAL;
	return mbedtls_write_all(vpninfo, vpninfo->dtls_ssl, vpninfo->dtls_fd, buf, len);
#else
	vpn_progress(vpninfo, PRG_DEBUG, _("openconnect_dtls_write is not implemented\n"));
	return -EOPNOTSUPP;
#endif
}

static int mbedtls_read_timeout(struct openconnect_info *vpninfo,
				mbedtls_ssl_context *ssl, int fd,
				char *buf, size_t len, unsigned ms)
{
	int ret;
	struct timeval timeout, *tv = NULL;

	if (ms) {
		timeout.tv_sec = ms / 1000;
		timeout.tv_usec = (ms % 1000) * 1000;
		tv = &timeout;
	}
	while ((ret = mbedtls_ssl_read(ssl, (unsigned char *)buf, len)) < 0) {
		if (ret == MBEDTLS_ERR_SSL_WANT_READ ||
		    ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
			fd_set rd_set, wr_set;
			int maxfd = fd;
			int sret;

			FD_ZERO(&rd_set);
			FD_ZERO(&wr_set);

			if (ret == MBEDTLS_ERR_SSL_WANT_READ)
				FD_SET(fd, &rd_set);
			else
				FD_SET(fd, &wr_set);

			cmd_fd_set(vpninfo, &rd_set, &maxfd);
			while ((sret = select(maxfd + 1, &rd_set, &wr_set, NULL, tv)) < 0) {
				if (errno != EINTR) {
					vpn_perror(vpninfo, _("Failed select() for TLS"));
					return -EIO;
				}
			}
			if (sret == 0)
				return -ETIMEDOUT;

			if (is_cancel_pending(vpninfo, &rd_set)) {
				vpn_progress(vpninfo, PRG_ERR, _("TLS read cancelled\n"));
				return -EINTR;
			}
		} else if (ret == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
			return 0;
		} else {
			char errbuf[128];
			mbedtls_strerror(ret, errbuf, sizeof(errbuf));
			vpn_progress(vpninfo, PRG_ERR,
				     _("Failed to read from TLS socket: %s\n"), errbuf);
			return -EIO;
		}
	}
	return ret;
}

static int openconnect_mbedtls_read(struct openconnect_info *vpninfo,
				    char *buf, size_t len)
{
	struct mbedtls_ctx *ctx = vpninfo->https_ctx;
	if (!ctx) {
		vpn_progress(vpninfo, PRG_ERR, _("mbedTLS context is NULL in mbedtls_read\n"));
		return -EIO;
	}
	return mbedtls_read_timeout(vpninfo, &ctx->ssl, vpninfo->ssl_fd, buf, len, 0);
}

int openconnect_dtls_read(struct openconnect_info *vpninfo, void *buf,
			  size_t len, unsigned ms)
{
#ifdef HAVE_DTLS
	if (!vpninfo->dtls_ssl)
		return -EINVAL;
	return mbedtls_read_timeout(vpninfo, vpninfo->dtls_ssl, vpninfo->dtls_fd, buf, len, ms);
#else
	vpn_progress(vpninfo, PRG_DEBUG, _("openconnect_dtls_read is not implemented\n"));
	return -EOPNOTSUPP;
#endif
}

static int openconnect_mbedtls_gets(struct openconnect_info *vpninfo,
				    char *buf, size_t len)
{
	struct mbedtls_ctx *ctx = vpninfo->https_ctx;
	int i = 0;
	int ret;

	if (len < 2)
		return -EINVAL;

	if (!ctx) {
		vpn_progress(vpninfo, PRG_ERR, _("mbedTLS context is NULL in mbedtls_gets\n"));
		return -EIO;
	}
	while (1) {
		ret = mbedtls_ssl_read(&ctx->ssl, (unsigned char *)buf + i, 1);
		if (ret == 1) {
			if (buf[i] == '\n') {
				buf[i] = 0;
				if (i && buf[i - 1] == '\r') {
					buf[i - 1] = 0;
					i--;
				}
				vpn_progress(vpninfo, PRG_DEBUG, _("mbedtls_gets: '%s'\n"), buf);
				return i;
			}
			i++;
			if (i >= len - 1) {
				buf[i] = 0;
				vpn_progress(vpninfo, PRG_DEBUG, _("mbedtls_gets (truncated): '%s'\n"), buf);
				return i;
			}
		} else if (ret == MBEDTLS_ERR_SSL_WANT_READ ||
			   ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
			fd_set rd_set, wr_set;
			int maxfd = vpninfo->ssl_fd;

			FD_ZERO(&rd_set);
			FD_ZERO(&wr_set);

			if (ret == MBEDTLS_ERR_SSL_WANT_READ)
				FD_SET(vpninfo->ssl_fd, &rd_set);
			else
				FD_SET(vpninfo->ssl_fd, &wr_set);

			cmd_fd_set(vpninfo, &rd_set, &maxfd);
			while (select(maxfd + 1, &rd_set, &wr_set, NULL, NULL) < 0) {
				if (errno != EINTR) {
					vpn_perror(vpninfo, _("Failed select() for TLS"));
					ret = -EIO;
					break;
				}
			}
			if (is_cancel_pending(vpninfo, &rd_set)) {
				vpn_progress(vpninfo, PRG_ERR, _("TLS read cancelled\n"));
				ret = -EINTR;
				break;
			}
		} else {
			char errbuf[128];
			mbedtls_strerror(ret, errbuf, sizeof(errbuf));
			vpn_progress(vpninfo, PRG_ERR,
				     _("Failed to read from TLS socket: %s\n"), errbuf);
			ret = -EIO;
			break;
		}
	}
	buf[i] = 0;
	return i ? i : ret;
}

int ssl_nonblock_read(struct openconnect_info *vpninfo, int dtls,
		      void *buf, int maxlen)
{
	struct mbedtls_ctx *ctx = vpninfo->https_ctx;
	mbedtls_ssl_context *ssl;
	int ret;

	if (!ctx) {
		vpn_progress(vpninfo, PRG_ERR,
			     _("Attempted to read from non-existent %s session\n"),
			     dtls ? "DTLS" : "TLS");
		return -1;
	}
#ifdef HAVE_DTLS
	ssl = dtls ? vpninfo->dtls_ssl : &ctx->ssl;
#else
	if (dtls)
		return -1;
	ssl = &ctx->ssl;
#endif
	ret = mbedtls_ssl_read(ssl, buf, maxlen);
	if (ret > 0)
		return ret;

	if (ret == MBEDTLS_ERR_SSL_WANT_READ ||
	    ret == MBEDTLS_ERR_SSL_WANT_WRITE)
		return 0;

	vpn_progress(vpninfo, PRG_ERR, _("Read error on %s session: %d\n"),
		     dtls ? "DTLS" : "TLS", ret);
	return -EIO;
}

int ssl_nonblock_write(struct openconnect_info *vpninfo, int dtls,
		       void *buf, int buflen)
{
	struct mbedtls_ctx *ctx = vpninfo->https_ctx;
	mbedtls_ssl_context *ssl;
	int ret;

	if (!ctx) {
		vpn_progress(vpninfo, PRG_ERR,
			     _("Attempted to write to non-existent %s session\n"),
			     dtls ? "DTLS" : "TLS");
		return -1;
	}
#ifdef HAVE_DTLS
	ssl = dtls ? vpninfo->dtls_ssl : &ctx->ssl;
#else
	if (dtls)
		return -1;
	ssl = &ctx->ssl;
#endif
	ret = mbedtls_ssl_write(ssl, buf, buflen);
	if (ret > 0)
		return ret;

	if (ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
		if (dtls)
			monitor_write_fd(vpninfo, dtls);
		else
			monitor_write_fd(vpninfo, ssl);
		return 0;
	}
	if (ret == MBEDTLS_ERR_SSL_WANT_READ)
		return 0;

	vpn_progress(vpninfo, PRG_ERR, _("Write error on %s session: %d\n"),
		     dtls ? "DTLS" : "TLS", ret);
	return -1;
}

static int cert_verify_cb(void *data, mbedtls_x509_crt *crt,
			  int depth, uint32_t *flags)
{
	struct openconnect_info *vpninfo = data;
	struct mbedtls_ctx *ctx = vpninfo->https_ctx;
	uint32_t all;
	char buf[1024];

	mbedtls_x509_crt_info(buf, sizeof(buf) - 1, "  ", crt);
	vpn_progress(vpninfo, PRG_DEBUG, _("Certificate[%d]:\n%s"), depth, buf);

	if (*flags != 0) {
		char errbuf[512];
		mbedtls_x509_crt_verify_info(errbuf, sizeof(errbuf), "  ! ", *flags);
		vpn_progress(vpninfo, PRG_DEBUG, _("Certificate verification issues:\n%s"), errbuf);
	}
	if (depth > 0) {
		/*
		 * mbedTLS calls us from the trust anchor down to the leaf, and
		 * the final result is the OR of all the flags. Remember any
		 * problem here but let the leaf (depth 0) decide, so that the
		 * whole chain goes through validate_peer_cert() (--servercert
		 * pinning / interactive prompt) just as with the other backends.
		 */
		if (ctx) {
			ctx->chain_flags |= *flags;
			*flags = 0;
		}
		return 0;
	}
	/* Store peer cert for later use - free any previous one first */
	if (vpninfo->peer_cert) {
		mbedtls_x509_crt_free(vpninfo->peer_cert);
		free(vpninfo->peer_cert);
		vpninfo->peer_cert = NULL;
	}
	mbedtls_x509_crt *peer = malloc(sizeof(*peer));
	if (peer) {
		mbedtls_x509_crt_init(peer);
		if (mbedtls_x509_crt_parse_der(peer, crt->raw.p, crt->raw.len) == 0) {
			vpninfo->peer_cert = peer;
			set_peer_cert_hash(vpninfo, peer);
		} else {
			mbedtls_x509_crt_free(peer);
			free(peer);
		}
	}
	/*
	 * Combine the leaf's own flags with anything found further up
	 * the chain. If there is any failure, ask validate_peer_cert()
	 * (--servercert fingerprint check / user prompt). If it does
	 * not accept the certificate, keep the flags set so that the
	 * handshake is aborted.
	 */
	all = *flags | (ctx ? ctx->chain_flags : 0);
	if (ctx)
		ctx->chain_flags = 0;
	if (all) {
		char errbuf[256];
		size_t i;

		mbedtls_x509_crt_verify_info(errbuf, sizeof(errbuf), "", all);
		i = strlen(errbuf);
		while (i && (errbuf[i - 1] == '\n' || errbuf[i - 1] == '\r'))
			errbuf[--i] = 0;
		vpn_progress(vpninfo, PRG_INFO,
			     _("Server certificate verify failed: %s\n"), errbuf);
		if (vpninfo->validate_peer_cert &&
		    vpninfo->validate_peer_cert(vpninfo->cbdata, errbuf) == 0)
			*flags = 0;	/* User accepted (e.g. --servercert matched) */
		else
			*flags = all;	/* keep failure so the handshake aborts */
	}
	return 0;
}

int load_certificate(struct openconnect_info *vpninfo,
		     struct cert_info *certinfo, int flags)
{
	struct mbedtls_cert_info *oci;
	int ret;

	(void)flags;

	oci = calloc(1, sizeof(*oci));
	if (!oci)
		return -ENOMEM;

	mbedtls_x509_crt_init(&oci->cert);
	mbedtls_pk_init(&oci->pkey);

	if (certinfo->cert) {
		ret = mbedtls_x509_crt_parse_file(&oci->cert, certinfo->cert);
		if (ret < 0) {
			char errbuf[128];
			mbedtls_strerror(ret, errbuf, sizeof(errbuf));
			vpn_progress(vpninfo, PRG_ERR,
				     _("Failed to load certificate %s: %s\n"),
				     certinfo->cert, errbuf);
			goto err;
		}
		vpn_progress(vpninfo, PRG_INFO,
			     _("Using client certificate '%s'\n"), certinfo->cert);
	}
	if (certinfo->key) {
#if MBEDTLS_VERSION_MAJOR >= 3
		ret = mbedtls_pk_parse_keyfile(&oci->pkey, certinfo->key,
					       certinfo->password,
					       mbedtls_ctr_drbg_random, &g_ctr_drbg);
#else
		ret = mbedtls_pk_parse_keyfile(&oci->pkey, certinfo->key,
					       certinfo->password);
#endif
		if (ret < 0) {
			char errbuf[128];
			mbedtls_strerror(ret, errbuf, sizeof(errbuf));
			vpn_progress(vpninfo, PRG_ERR,
				     _("Failed to load private key %s: %s\n"),
				     certinfo->key, errbuf);
			goto err;
		}
	}
	oci->loaded = 1;
	certinfo->priv_info = oci;
	certinfo->vpninfo = vpninfo;
	return 0;
err:
	mbedtls_x509_crt_free(&oci->cert);
	mbedtls_pk_free(&oci->pkey);
	free(oci);
	return -EINVAL;
}

void unload_certificate(struct cert_info *certinfo, int final)
{
	struct mbedtls_cert_info *oci;

	(void)final;

	if (!certinfo || !certinfo->priv_info)
		return;

	oci = certinfo->priv_info;
	if (oci->loaded) {
		mbedtls_x509_crt_free(&oci->cert);
		mbedtls_pk_free(&oci->pkey);
	}
	free(oci);
	certinfo->priv_info = NULL;
}

static int install_ctx_verify(struct openconnect_info *vpninfo,
			      struct mbedtls_ctx *ctx,
			      mbedtls_ssl_config *conf)
{
	int ret;

	mbedtls_x509_crt_init(&ctx->cacert);

	if (vpninfo->cafile) {
		ret = mbedtls_x509_crt_parse_file(&ctx->cacert, vpninfo->cafile);
		if (ret < 0) {
			char errbuf[128];
			mbedtls_strerror(ret, errbuf, sizeof(errbuf));
			vpn_progress(vpninfo, PRG_ERR,
				     _("Failed to load CA file '%s': %s\n"),
				     vpninfo->cafile, errbuf);
			return -EINVAL;
		}
	}
	if (!vpninfo->no_system_trust) {
#if defined(__linux__)
		const char *ca_paths[] = {
			"/etc/ssl/certs/ca-certificates.crt",
			"/etc/pki/tls/certs/ca-bundle.crt",
			"/etc/ssl/ca-bundle.pem",
			"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
			NULL
		};
		for (int i = 0; ca_paths[i]; i++) {
			if (mbedtls_x509_crt_parse_file(&ctx->cacert, ca_paths[i]) >= 0)
				break;
		}
#endif
	}
	mbedtls_ssl_conf_ca_chain(conf, &ctx->cacert, NULL);
	mbedtls_ssl_conf_authmode(conf, MBEDTLS_SSL_VERIFY_REQUIRED);
	mbedtls_ssl_conf_verify(conf, cert_verify_cb, vpninfo);

	return 0;
}

/*
 * Parse --mbedtls-ciphers (a list of mbedTLS ciphersuite names separated by
 * ':', e.g. "TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384:TLS1-3-AES-256-GCM-SHA384")
 * into the zero-terminated ID array wanted by mbedtls_ssl_conf_ciphersuites().
 * mbedTLS does not copy the array, so it is kept in the context and freed
 * together with it.
 */
static int set_ciphersuites(struct openconnect_info *vpninfo,
			    struct mbedtls_ctx *ctx)
{
	char *cs, *t, *save = NULL;
	size_t max, n = 0;
	int *ids;

	/* A name plus its delimiter is at least 2 bytes, so this is enough */
	max = strlen(vpninfo->ciphersuite_config) / 2 + 1;
	ids = calloc(max + 1, sizeof(*ids));
	cs = strdup(vpninfo->ciphersuite_config);
	if (!ids || !cs) {
		free(ids);
		free(cs);
		return -ENOMEM;
	}
	for (t = strtok_r(cs, ": \t", &save); t != NULL;
	     t = strtok_r(NULL, ": \t", &save)) {
		int id = mbedtls_ssl_get_ciphersuite_id(t);

		if (id == 0) {
			vpn_progress(vpninfo, PRG_ERR,
				     _("Unknown or not compiled-in mbedTLS ciphersuite '%s'\n"),
				     t);
			free(ids);
			free(cs);
			return -EINVAL;
		}
		vpn_progress(vpninfo, PRG_DEBUG, _("Ciphersuite: %s\n"),
			     mbedtls_ssl_get_ciphersuite_name(id));
		ids[n++] = id;
	}
	free(cs);

	if (n == 0) {
		vpn_progress(vpninfo, PRG_ERR,
			     _("No ciphersuites in --mbedtls-ciphers\n"));
		free(ids);
		return -EINVAL;
	}
	ids[n] = 0;
	ctx->ciphersuites = ids;
	mbedtls_ssl_conf_ciphersuites(&ctx->conf, ids);
	return 0;
}

int openconnect_open_https(struct openconnect_info *vpninfo)
{
	struct mbedtls_ctx *ctx;
	struct mbedtls_cert_info *oci = NULL;
	int ret;
	int ssl_sock;

	if (vpninfo->https_ssl)
		return 0;

	if (vpninfo->peer_cert) {
		mbedtls_x509_crt_free(vpninfo->peer_cert);
		free(vpninfo->peer_cert);
		vpninfo->peer_cert = NULL;
	}
	free(vpninfo->peer_cert_hash);
	vpninfo->peer_cert_hash = NULL;
	free(vpninfo->cstp_cipher);
	vpninfo->cstp_cipher = NULL;

	ssl_sock = connect_https_socket(vpninfo);
	if (ssl_sock < 0)
		return ssl_sock;

	/* Initialize mbedTLS context */
	if (!vpninfo->https_ctx) {
		ctx = calloc(1, sizeof(*ctx));
		if (!ctx) {
			closesocket(ssl_sock);
			return -ENOMEM;
		}
		vpninfo->https_ctx = ctx;

		mbedtls_ssl_init(&ctx->ssl);
		mbedtls_ssl_config_init(&ctx->conf);
		mbedtls_entropy_init(&ctx->entropy);
		mbedtls_ctr_drbg_init(&ctx->ctr_drbg);

		ret = mbedtls_ctr_drbg_seed(&ctx->ctr_drbg, mbedtls_entropy_func,
					    &ctx->entropy,
					    (const unsigned char *)"openconnect",
					    strlen("openconnect"));
		if (ret != 0) {
			vpn_progress(vpninfo, PRG_ERR,
				     _("Failed to seed random generator\n"));
			goto err;
		}
		ret = mbedtls_ssl_config_defaults(&ctx->conf,
						  MBEDTLS_SSL_IS_CLIENT,
						  MBEDTLS_SSL_TRANSPORT_STREAM,
						  MBEDTLS_SSL_PRESET_DEFAULT);
		if (ret != 0) {
			vpn_progress(vpninfo, PRG_ERR,
				     _("Failed to set SSL defaults\n"));
			goto err;
		}
		mbedtls_ssl_conf_rng(&ctx->conf, mbedtls_ctr_drbg_random,
				     &ctx->ctr_drbg);
		if (vpninfo->ciphersuite_config) {
			ret = set_ciphersuites(vpninfo, ctx);
			if (ret)
				goto err;
		}
		if (vpninfo->certinfo[0].cert) {
			ret = load_certificate(vpninfo, &vpninfo->certinfo[0], 0);
			if (ret) {
				vpn_progress(vpninfo, PRG_ERR,
					     _("Loading certificate failed. Aborting.\n"));
				goto err;
			}
			oci = vpninfo->certinfo[0].priv_info;
			mbedtls_ssl_conf_own_cert(&ctx->conf, &oci->cert, &oci->pkey);
		}
		ret = install_ctx_verify(vpninfo, ctx, &ctx->conf);
		if (ret)
			goto err;
		ctx->initialized = 1;
	} else {
		ctx = vpninfo->https_ctx;
		mbedtls_ssl_session_reset(&ctx->ssl);
	}
	ret = mbedtls_ssl_setup(&ctx->ssl, &ctx->conf);
	if (ret != 0) {
		vpn_progress(vpninfo, PRG_ERR,
			     _("Failed to set up SSL context\n"));
		goto err;
	}
	if (vpninfo->sni)
		mbedtls_ssl_set_hostname(&ctx->ssl, vpninfo->sni);
	else if (string_is_hostname(vpninfo->hostname))
		mbedtls_ssl_set_hostname(&ctx->ssl, vpninfo->hostname);

	mbedtls_ssl_set_bio(&ctx->ssl, vpninfo, ssl_send_cb, ssl_recv_cb, NULL);

	vpninfo->ssl_fd = ssl_sock;

	vpn_progress(vpninfo, PRG_INFO, _("SSL negotiation with %s\n"),
		     vpninfo->hostname);

	ctx->chain_flags = 0;
	while ((ret = mbedtls_ssl_handshake(&ctx->ssl)) != 0) {
		if (ret != MBEDTLS_ERR_SSL_WANT_READ &&
		    ret != MBEDTLS_ERR_SSL_WANT_WRITE) {
			char errbuf[128];
			mbedtls_strerror(ret, errbuf, sizeof(errbuf));
			vpn_progress(vpninfo, PRG_ERR,
				     _("SSL connection failure: %s\n"), errbuf);
			goto err;
		}
		fd_set rd_set, wr_set;
		int maxfd = ssl_sock;

		FD_ZERO(&rd_set);
		FD_ZERO(&wr_set);

		if (ret == MBEDTLS_ERR_SSL_WANT_READ)
			FD_SET(ssl_sock, &rd_set);
		else
			FD_SET(ssl_sock, &wr_set);

		cmd_fd_set(vpninfo, &rd_set, &maxfd);
		select(maxfd + 1, &rd_set, &wr_set, NULL, NULL);
		if (is_cancel_pending(vpninfo, &rd_set)) {
			vpn_progress(vpninfo, PRG_ERR, _("SSL connection cancelled\n"));
			goto err;
		}
	}
	vpninfo->cstp_cipher = strdup(mbedtls_ssl_get_ciphersuite(&ctx->ssl));
	vpninfo->https_ssl = &ctx->ssl;

	vpninfo->ssl_read = openconnect_mbedtls_read;
	vpninfo->ssl_write = openconnect_mbedtls_write;
	vpninfo->ssl_gets = openconnect_mbedtls_gets;

	vpn_progress(vpninfo, PRG_INFO,
		     _("Connected to HTTPS on %s with ciphersuite %s\n"),
		     vpninfo->hostname, vpninfo->cstp_cipher);
	return 0;
err:
	closesocket(ssl_sock);
	vpninfo->ssl_fd = -1;
	if (ctx && !ctx->initialized) {
		mbedtls_ssl_free(&ctx->ssl);
		mbedtls_ssl_config_free(&ctx->conf);
		mbedtls_ctr_drbg_free(&ctx->ctr_drbg);
		mbedtls_entropy_free(&ctx->entropy);
		mbedtls_x509_crt_free(&ctx->cacert);
		mbedtls_x509_crt_free(&ctx->clicert);
		mbedtls_pk_free(&ctx->pkey);
		free(ctx->ciphersuites);
		free(ctx);
		vpninfo->https_ctx = NULL;
	}
	return -EINVAL;
}

void openconnect_close_https(struct openconnect_info *vpninfo, int final)
{
	struct mbedtls_ctx *ctx = vpninfo->https_ctx;

	if (ctx && vpninfo->https_ssl) {
		mbedtls_ssl_close_notify(&ctx->ssl);
	}
	vpninfo->https_ssl = NULL;

	if (vpninfo->ssl_fd != -1) {
		unmonitor_fd(vpninfo, ssl);
		closesocket(vpninfo->ssl_fd);
		vpninfo->ssl_fd = -1;
	}
	if (final && ctx) {
		mbedtls_ssl_free(&ctx->ssl);
		mbedtls_ssl_config_free(&ctx->conf);
		mbedtls_ctr_drbg_free(&ctx->ctr_drbg);
		mbedtls_entropy_free(&ctx->entropy);
		mbedtls_x509_crt_free(&ctx->cacert);
		mbedtls_x509_crt_free(&ctx->clicert);
		mbedtls_pk_free(&ctx->pkey);
		free(ctx->ciphersuites);
#ifdef HAVE_DTLS
		if (vpninfo->dtls_ssl) {
			mbedtls_ssl_free(vpninfo->dtls_ssl);
			vpninfo->dtls_ssl = NULL;
		}
		mbedtls_ssl_config_free(&ctx->dtls_conf);
		mbedtls_ssl_cookie_free(&ctx->cookie_ctx);
#endif
		free(ctx);
		vpninfo->https_ctx = NULL;
	}
}

int cstp_handshake(struct openconnect_info *vpninfo, unsigned init)
{
	(void)vpninfo;
	(void)init;
	vpn_progress(vpninfo, PRG_DEBUG, _("cstp_handshake is not implemented\n"));
	return -EOPNOTSUPP;
}

/*****************************************************************************
 * Certificate details and info
 *****************************************************************************/

char *openconnect_get_peer_cert_details(struct openconnect_info *vpninfo)
{
	mbedtls_x509_crt *cert = vpninfo->peer_cert;
	char *buf;

	if (!cert)
		return NULL;

	buf = malloc(4096);
	if (!buf)
		return NULL;

	mbedtls_x509_crt_info(buf, 4096 - 1, "", cert);
	return buf;
}

void openconnect_free_cert_info(struct openconnect_info *vpninfo, void *buf)
{
	(void)vpninfo;
	free(buf);
}

int openconnect_local_cert_md5(struct openconnect_info *vpninfo, char *buf)
{
	struct mbedtls_cert_info *oci;

	buf[0] = 0;
	if (!vpninfo->certinfo[0].priv_info)
		return -EIO;

	oci = vpninfo->certinfo[0].priv_info;
	if (!oci->loaded)
		return -EIO;

	return get_cert_md5_fingerprint(vpninfo, &oci->cert, buf);
}

/*****************************************************************************
 * HOTP/OATH support
 *****************************************************************************/

int hotp_hmac(struct openconnect_info *vpninfo, const void *challenge)
{
	const mbedtls_md_info_t *md_info;
	unsigned char hash[64];
	int hashlen;

	switch (vpninfo->oath_hmac_alg) {
	case OATH_ALG_HMAC_SHA1:
		md_info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA1);
		hashlen = 20;
		break;
	case OATH_ALG_HMAC_SHA256:
		md_info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
		hashlen = 32;
		break;
	case OATH_ALG_HMAC_SHA512:
		md_info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA512);
		hashlen = 64;
		break;
	default:
		vpn_progress(vpninfo, PRG_ERR,
			     _("Unsupported OATH HMAC algorithm\n"));
		return -EINVAL;
	}
	if (mbedtls_md_hmac(md_info,
			    (const unsigned char *)vpninfo->oath_secret,
			    vpninfo->oath_secret_len,
			    challenge, 8, hash)) {
		vpn_progress(vpninfo, PRG_ERR,
			     _("Failed to compute OATH HMAC\n"));
		return -EINVAL;
	}
	hashlen = hash[hashlen - 1] & 15;
	return load_be32(&hash[hashlen]) & 0x7fffffff;
}

#ifdef HAVE_LIBPCSCLITE
int openconnect_hash_yubikey_password(struct openconnect_info *vpninfo,
				      const char *password, int pwlen,
				      const void *ident, int id_len)
{
	mbedtls_md_context_t ctx;
	const mbedtls_md_info_t *md_info;
	int ret;

	mbedtls_md_init(&ctx);
	md_info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA1);

	ret = mbedtls_md_setup(&ctx, md_info, 1);
	if (ret)
		goto out;

	ret = mbedtls_pkcs5_pbkdf2_hmac(&ctx,
					(const unsigned char *)password, pwlen,
					ident, id_len,
					1000, 16, vpninfo->yubikey_pwhash);
out:
	mbedtls_md_free(&ctx);
	return ret ? -EIO : 0;
}

int openconnect_yubikey_chalresp(struct openconnect_info *vpninfo,
				 const void *challenge, int chall_len,
				 void *result)
{
	const mbedtls_md_info_t *md_info;

	md_info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA1);
	if (mbedtls_md_hmac(md_info, vpninfo->yubikey_pwhash, 16,
			    challenge, chall_len, result))
		return -EIO;

	return 0;
}
#endif /* HAVE_LIBPCSCLITE */

#ifdef HAVE_HPKE_SUPPORT
/* Helper to generate an EC keypair and return base64-encoded public key */
static int generate_strap_key(mbedtls_pk_context **pkey, char **pubkey_b64)
{
	mbedtls_pk_context *key;
	unsigned char der[256];
	unsigned char b64[512];
	size_t der_len, b64_len;
	int ret;

	key = calloc(1, sizeof(*key));
	if (!key)
		return -ENOMEM;

	mbedtls_pk_init(key);

	/* Generate P-256 (secp256r1) keypair */
	ret = mbedtls_pk_setup(key, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY));
	if (ret) {
		mbedtls_pk_free(key);
		free(key);
		return -EIO;
	}
	ret = mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1,
				  mbedtls_pk_ec(*key),
				  mbedtls_ctr_drbg_random, &g_ctr_drbg);
	if (ret) {
		mbedtls_pk_free(key);
		free(key);
		return -EIO;
	}
	/* Export public key in SubjectPublicKeyInfo DER format */
	ret = mbedtls_pk_write_pubkey_der(key, der, sizeof(der));
	if (ret < 0) {
		mbedtls_pk_free(key);
		free(key);
		return -EIO;
	}
	/* mbedtls_pk_write_pubkey_der writes from end of buffer */
	der_len = ret;
	ret = mbedtls_base64_encode(b64, sizeof(b64), &b64_len,
				    der + sizeof(der) - der_len, der_len);
	if (ret) {
		mbedtls_pk_free(key);
		free(key);
		return -EIO;
	}
	*pubkey_b64 = strdup((char *)b64);
	if (!*pubkey_b64) {
		mbedtls_pk_free(key);
		free(key);
		return -ENOMEM;
	}

	*pkey = key;
	return 0;
}

int generate_strap_keys(struct openconnect_info *vpninfo)
{
	int err;

	err = generate_strap_key((mbedtls_pk_context **)&vpninfo->strap_key,
				 &vpninfo->strap_pubkey);
	if (err) {
		vpn_progress(vpninfo, PRG_ERR,
			     _("Failed to generate STRAP key\n"));
		free_strap_keys(vpninfo);
		return -EIO;
	}
	err = generate_strap_key((mbedtls_pk_context **)&vpninfo->strap_dh_key,
				 &vpninfo->strap_dh_pubkey);
	if (err) {
		vpn_progress(vpninfo, PRG_ERR,
			     _("Failed to generate STRAP DH key\n"));
		free_strap_keys(vpninfo);
		return -EIO;
	}
	return 0;
}

void free_strap_keys(struct openconnect_info *vpninfo)
{
	if (vpninfo->strap_key) {
		mbedtls_pk_context *key = vpninfo->strap_key;
		mbedtls_pk_free(key);
		free(key);
		vpninfo->strap_key = NULL;
	}
	if (vpninfo->strap_dh_key) {
		mbedtls_pk_context *key = vpninfo->strap_dh_key;
		mbedtls_pk_free(key);
		free(key);
		vpninfo->strap_dh_key = NULL;
	}
	free(vpninfo->strap_pubkey);
	vpninfo->strap_pubkey = NULL;
	free(vpninfo->strap_dh_pubkey);
	vpninfo->strap_dh_pubkey = NULL;
}

int ingest_strap_privkey(struct openconnect_info *vpninfo,
			 unsigned char *der, int len)
{
	mbedtls_pk_context *key;
	unsigned char pubder[256];
	unsigned char b64[512];
	size_t pubder_len, b64_len;
	int ret;

	key = calloc(1, sizeof(*key));
	if (!key)
		return -ENOMEM;

	mbedtls_pk_init(key);

	ret = mbedtls_pk_parse_key(key, der, len, NULL, 0,
				   mbedtls_ctr_drbg_random, &g_ctr_drbg);
	if (ret) {
		vpn_progress(vpninfo, PRG_ERR,
			     _("Failed to parse STRAP private key\n"));
		mbedtls_pk_free(key);
		free(key);
		return -EIO;
	}
	ret = mbedtls_pk_write_pubkey_der(key, pubder, sizeof(pubder));
	if (ret < 0) {
		mbedtls_pk_free(key);
		free(key);
		return -EIO;
	}
	pubder_len = ret;

	ret = mbedtls_base64_encode(b64, sizeof(b64), &b64_len,
				    pubder + sizeof(pubder) - pubder_len, pubder_len);
	if (ret) {
		mbedtls_pk_free(key);
		free(key);
		return -EIO;
	}
	char *new_pubkey = strdup((char *)b64);

	if (!new_pubkey) {
		mbedtls_pk_free(key);
		free(key);
		return -ENOMEM;
	}
	if (vpninfo->strap_key) {
		mbedtls_pk_context *old = vpninfo->strap_key;
		mbedtls_pk_free(old);
		free(old);
	}
	free(vpninfo->strap_pubkey);

	vpninfo->strap_key = key;
	vpninfo->strap_pubkey = new_pubkey;

	return 0;
}

void append_strap_privkey(struct openconnect_info *vpninfo,
			  struct oc_text_buf *buf)
{
	mbedtls_pk_context *key = vpninfo->strap_key;
	unsigned char der[256];
	int ret;

	if (!key)
		return;

	ret = mbedtls_pk_write_key_der(key, der, sizeof(der));
	if (ret > 0) {
		/* mbedtls writes from end of buffer */
		buf_append_base64(buf, der + sizeof(der) - ret, ret, 0);
	}
}

int ecdh_compute_secp256r1(struct openconnect_info *vpninfo,
			   const unsigned char *pubkey_der, int pubkey_len,
			   unsigned char *secret)
{
	mbedtls_pk_context peer_pk;
	mbedtls_pk_context *our_key = vpninfo->strap_dh_key;
	mbedtls_ecp_keypair *our_ec, *peer_ec;
	mbedtls_mpi shared_secret;
	int ret = -EIO;

	if (!our_key) {
		vpn_progress(vpninfo, PRG_ERR, _("No STRAP DH key available\n"));
		return -EIO;
	}
	mbedtls_pk_init(&peer_pk);
	mbedtls_mpi_init(&shared_secret);

	ret = mbedtls_pk_parse_public_key(&peer_pk, pubkey_der, pubkey_len);
	if (ret) {
		vpn_progress(vpninfo, PRG_ERR,
			     _("Failed to parse server DH public key: %d\n"), ret);
		goto out;
	}
	if (!mbedtls_pk_can_do(&peer_pk, MBEDTLS_PK_ECKEY)) {
		vpn_progress(vpninfo, PRG_ERR,
			     _("Server DH key is not an EC key\n"));
		ret = -EINVAL;
		goto out;
	}
	our_ec = mbedtls_pk_ec(*our_key);
	peer_ec = mbedtls_pk_ec(peer_pk);

	/* Compute ECDH shared secret: secret = our_private * peer_public */
	ret = mbedtls_ecdh_compute_shared(&our_ec->grp, &shared_secret,
					  &peer_ec->Q, &our_ec->d,
					  mbedtls_ctr_drbg_random, &g_ctr_drbg);
	if (ret) {
		vpn_progress(vpninfo, PRG_ERR,
			     _("Failed to compute ECDH shared secret: %d\n"), ret);
		goto out;
	}
	ret = mbedtls_mpi_write_binary(&shared_secret, secret, 32);
	if (ret) {
		vpn_progress(vpninfo, PRG_ERR,
			     _("Failed to export shared secret: %d\n"), ret);
		goto out;
	}
	ret = 0;
out:
	mbedtls_mpi_free(&shared_secret);
	mbedtls_pk_free(&peer_pk);
	return ret;
}

int hkdf_sha256_extract_expand(struct openconnect_info *vpninfo,
			       unsigned char *buf,
			       const unsigned char *info, int infolen)
{
	const mbedtls_md_info_t *md_info;

	md_info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
	return mbedtls_hkdf(md_info, NULL, 0, buf, 32, info, infolen, buf, 32) ? -EINVAL : 0;
}

int aes_256_gcm_decrypt(struct openconnect_info *vpninfo, unsigned char *key,
			unsigned char *data, int len,
			unsigned char *iv, unsigned char *tag)
{
	mbedtls_gcm_context gcm;
	int ret;

	mbedtls_gcm_init(&gcm);
	ret = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 256);
	if (ret)
		goto out;

	ret = mbedtls_gcm_auth_decrypt(&gcm, len, iv, 12, NULL, 0,
				       tag, 12, data, data);
out:
	mbedtls_gcm_free(&gcm);
	return ret ? -EINVAL : 0;
}

/* TLS exporter label for channel binding (RFC9266) */
#define TLS_EXPORTER_LABEL "EXPORTER-Channel-Binding"
#define TLS_EXPORTER_LABEL_SIZE (sizeof(TLS_EXPORTER_LABEL) - 1)
#define TLS_EXPORTER_KEY_SIZE 32

void append_strap_verify(struct openconnect_info *vpninfo,
			 struct oc_text_buf *buf, int rekey)
{
	struct mbedtls_ctx *ctx = vpninfo->https_ctx;
	mbedtls_pk_context *sign_key = vpninfo->strap_key;
	unsigned char finished[64];
	size_t flen = 0;
	unsigned char *pubkey_der = NULL;
	int pubkey_derlen = 0;
	unsigned char hash[32];
	unsigned char signature[256];
	size_t sig_len = sizeof(signature);
	int ret;

	if (!ctx || !sign_key) {
		vpn_progress(vpninfo, PRG_ERR,
			     _("No SSL context or STRAP key for verification\n"));
		if (!buf_error(buf))
			buf->error = -EIO;
		return;
	}

	/* Get TLS channel binding using exported keying material (TLS 1.3 style)
	 * mbedTLS 3.x supports mbedtls_ssl_export_keying_material() */
#if MBEDTLS_VERSION_MAJOR >= 3
	ret = mbedtls_ssl_export_keying_material(&ctx->ssl,
						 finished, TLS_EXPORTER_KEY_SIZE,
						 TLS_EXPORTER_LABEL, TLS_EXPORTER_LABEL_SIZE,
						 NULL, 0, 0);
	if (ret == 0) {
		flen = TLS_EXPORTER_KEY_SIZE;
	} else {
		/* Fallback: For TLS 1.2, use the verify_data from Finished message
		 * mbedTLS doesn't expose this directly, so we use a workaround */
		vpn_progress(vpninfo, PRG_DEBUG,
			     _("TLS exporter not available (ret=%d), using session ID fallback\n"), ret);
		/* Use session ID as channel binding approximation */
		mbedtls_ssl_session session;
		mbedtls_ssl_session_init(&session);
		ret = mbedtls_ssl_get_session(&ctx->ssl, &session);
		if (ret == 0) {
			/* In mbedTLS 3.x, use MBEDTLS_PRIVATE() to access private members */
			size_t id_len = session.MBEDTLS_PRIVATE(id_len);
			if (id_len > 32)
				id_len = 32;
			memcpy(finished, session.MBEDTLS_PRIVATE(id), id_len);
			flen = id_len;
		}
		mbedtls_ssl_session_free(&session);
	}
#else
	/* For older mbedTLS, use session ID as approximation */
	mbedtls_ssl_session session;
	mbedtls_ssl_session_init(&session);
	ret = mbedtls_ssl_get_session(&ctx->ssl, &session);
	if (ret == 0) {
		size_t id_len = session.id_len;
		if (id_len > 32)
			id_len = 32;
		memcpy(finished, session.id, id_len);
		flen = id_len;
	}
	mbedtls_ssl_session_free(&session);
#endif

	if (flen == 0) {
		vpn_progress(vpninfo, PRG_ERR,
			     _("Failed to get TLS channel binding\n"));
		if (!buf_error(buf))
			buf->error = -EIO;
		return;
	}

	/* If rekeying, generate new STRAP key but keep old key for signing */
	mbedtls_pk_context *new_key = NULL;
	char *new_pubkey = NULL;
	mbedtls_pk_context *old_key_to_free = NULL;
	char *old_pubkey_to_free = NULL;

	if (rekey) {
		ret = generate_strap_key(&new_key, &new_pubkey);
		if (ret) {
			vpn_progress(vpninfo, PRG_ERR,
				     _("Failed to regenerate STRAP key\n"));
			if (!buf_error(buf))
				buf->error = -EIO;
			return;
		}

		/* Get DER of NEW public key (this goes in the signature) */
		unsigned char der_buf[256];
		ret = mbedtls_pk_write_pubkey_der(new_key, der_buf, sizeof(der_buf));
		if (ret > 0) {
			pubkey_derlen = ret;
			pubkey_der = malloc(pubkey_derlen);
			if (pubkey_der)
				memcpy(pubkey_der, der_buf + sizeof(der_buf) - ret, ret);
		}

		/* Save old key for freeing AFTER signing */
		old_key_to_free = vpninfo->strap_key;
		old_pubkey_to_free = vpninfo->strap_pubkey;

		/* sign_key still points to old key - don't change vpninfo yet */
	} else {
		/* Decode existing public key */
		pubkey_der = openconnect_base64_decode(&pubkey_derlen, vpninfo->strap_pubkey);
	}

	if (!pubkey_der) {
		vpn_progress(vpninfo, PRG_ERR,
			     _("Failed to get STRAP public key DER\n"));
		if (!buf_error(buf))
			buf->error = -EIO;
		if (new_key) {
			mbedtls_pk_free(new_key);
			free(new_key);
			free(new_pubkey);
		}
		return;
	}

	/* Hash: SHA256(finished || pubkey_der) */
	mbedtls_sha256_context sha_ctx;
	mbedtls_sha256_init(&sha_ctx);
	mbedtls_sha256_starts(&sha_ctx, 0);
	mbedtls_sha256_update(&sha_ctx, finished, flen);
	mbedtls_sha256_update(&sha_ctx, pubkey_der, pubkey_derlen);
	mbedtls_sha256_finish(&sha_ctx, hash);
	mbedtls_sha256_free(&sha_ctx);

	/* Sign the hash with ECDSA using the OLD key */
	ret = mbedtls_pk_sign(sign_key, MBEDTLS_MD_SHA256,
			      hash, sizeof(hash),
			      signature, sizeof(signature), &sig_len,
			      mbedtls_ctr_drbg_random, &g_ctr_drbg);

	free(pubkey_der);

	/* NOW replace old key with new (after signing is complete) */
	if (rekey && ret == 0) {
		vpninfo->strap_key = new_key;
		vpninfo->strap_pubkey = new_pubkey;
		if (old_key_to_free) {
			mbedtls_pk_free(old_key_to_free);
			free(old_key_to_free);
		}
		free(old_pubkey_to_free);
	} else if (rekey) {
		/* Signing failed, clean up new key */
		mbedtls_pk_free(new_key);
		free(new_key);
		free(new_pubkey);
	}

	if (ret) {
		vpn_progress(vpninfo, PRG_ERR,
			     _("STRAP signature failed: %d\n"), ret);
		if (!buf_error(buf))
			buf->error = -EIO;
		return;
	}

	buf_append_base64(buf, signature, sig_len, 0);
}
#endif /* HAVE_HPKE_SUPPORT */

/*****************************************************************************
 * Multi-cert and PKCS#7 support - stub implementations for embedded
 *****************************************************************************/

int export_certificate_pkcs7(struct openconnect_info *vpninfo,
			     struct cert_info *certinfo,
			     cert_format_t format,
			     struct oc_text_buf **pp7b)
{
	(void)vpninfo;
	(void)certinfo;
	(void)format;
	(void)pp7b;
	return -EOPNOTSUPP;
}

int multicert_sign_data(struct openconnect_info *vpninfo,
			struct cert_info *certinfo,
			unsigned int hashes,
			const void *chdata, size_t chdata_len,
			struct oc_text_buf **psignature)
{
	struct mbedtls_cert_info *oci;
	struct oc_text_buf *signature;
	const mbedtls_md_info_t *md_info;
	mbedtls_md_type_t md_type;
	unsigned char hash[64];
	size_t hash_len;
	unsigned char sig[512];
	size_t sig_len = sizeof(sig);
	int ret;

	if (!certinfo || !certinfo->priv_info || !psignature)
		return -EINVAL;

	oci = certinfo->priv_info;
	*psignature = NULL;

	/* Select hash algorithm */
	if (hashes & MULTICERT_HASH_FLAG(OPENCONNECT_HASH_SHA512)) {
		md_type = MBEDTLS_MD_SHA512;
		hash_len = 64;
	} else if (hashes & MULTICERT_HASH_FLAG(OPENCONNECT_HASH_SHA384)) {
		md_type = MBEDTLS_MD_SHA384;
		hash_len = 48;
	} else if (hashes & MULTICERT_HASH_FLAG(OPENCONNECT_HASH_SHA256)) {
		md_type = MBEDTLS_MD_SHA256;
		hash_len = 32;
	} else {
		return -EINVAL;
	}

	md_info = mbedtls_md_info_from_type(md_type);
	if (!md_info)
		return -EINVAL;

	ret = mbedtls_md(md_info, chdata, chdata_len, hash);
	if (ret)
		return -EIO;

#if MBEDTLS_VERSION_MAJOR >= 3
	ret = mbedtls_pk_sign(&oci->pkey, md_type, hash, hash_len,
			      sig, sizeof(sig), &sig_len,
			      mbedtls_ctr_drbg_random, &g_ctr_drbg);
#else
	ret = mbedtls_pk_sign(&oci->pkey, md_type, hash, hash_len,
			      sig, &sig_len,
			      mbedtls_ctr_drbg_random, &g_ctr_drbg);
#endif
	if (ret) {
		vpn_progress(vpninfo, PRG_ERR,
			     _("Failed to sign data\n"));
		return -EIO;
	}

	signature = buf_alloc();
	if (!signature)
		return -ENOMEM;

	buf_append_bytes(signature, sig, sig_len);
	*psignature = signature;

	if (md_type == MBEDTLS_MD_SHA512)
		return OPENCONNECT_HASH_SHA512;
	else if (md_type == MBEDTLS_MD_SHA384)
		return OPENCONNECT_HASH_SHA384;
	return OPENCONNECT_HASH_SHA256;
}

/*****************************************************************************
 * EAP-TTLS support - stub for embedded (used by Pulse)
 *****************************************************************************/

void *establish_eap_ttls(struct openconnect_info *vpninfo)
{
	(void)vpninfo;
	return NULL;
}

void destroy_eap_ttls(struct openconnect_info *vpninfo, void *ttls)
{
	(void)vpninfo;
	(void)ttls;
}

#endif /* OPENCONNECT_MBEDTLS */
