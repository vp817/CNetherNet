/*
 * MIT License
 *
 * Copyright (c) 2026 vp817
 * Copyright (c) 2026 Laith98Dev
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

#pragma once

#include "check.h"
#include "nethernet/nn_http.h"
#include "nethernet/nn_thread.h"
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509v3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct
{
	NnHttpServer http;
	nn_mutex_t mtx;
	nn_thread_t thread;
	atomic_bool stop;
	void (*tick)(NnHttpServer *http);
} TestServer;

static bool accept_all(NnHttpServer *http, const nn_addr *peer, void *arg)
{
	(void)http, (void)peer, (void)arg;
	return true;
}

static NN_THREAD_RETURN test_server_thread(void *arg)
{
	TestServer *s = (TestServer *)arg;
	while (!atomic_load(&s->stop)) {
		nn_mutex_lock(&s->mtx);
		nn_http_server_poll(&s->http);
		if (s->tick) {
			s->tick(&s->http);
		}
		nn_mutex_unlock(&s->mtx);
		nn_thread_sleep_ms(1);
	}
	return 0;
}

static bool test_server_start(TestServer *s, void (*on_request)(NnHttpConn *, const NnHttpRequest *, void *), void *arg, uint16_t http_port, uint16_t https_port, const char *cert, const char *key)
{
	nn_addr a = {0};
	a.ip[0] = 127;
	a.ip[3] = 1;
	nn_mutex_init(&s->mtx);
	if (!nn_http_server_init(&s->http)) {
		return false;
	}
	s->http.on_accept = accept_all;
	s->http.on_request = on_request;
	s->http.arg = arg;
	s->http.max_body = 65536;
	s->http.lifetime_ms = 5000;
	a.port = http_port;
	if (http_port && nn_http_server_listen(&s->http, &a, false) != NN_HTTP_LISTEN_OK) {
		return false;
	}
	a.port = https_port;
	if (https_port && (!nn_http_server_tls(&s->http, cert, key) || nn_http_server_listen(&s->http, &a, true) != NN_HTTP_LISTEN_OK)) {
		return false;
	}
	return !nn_thread_create(&s->thread, test_server_thread, s);
}

static void test_server_stop(TestServer *s)
{
	atomic_store(&s->stop, true);
	nn_thread_join(s->thread);
	nn_http_server_free(&s->http);
	nn_mutex_destroy(&s->mtx);
}

static bool make_cert(const char *cert_path, const char *key_path, const char *names, bool expired, X509_STORE *store)
{
	EVP_PKEY *key = EVP_EC_gen("P-256");
	X509 *cert = X509_new();
	X509_EXTENSION *san = X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name, names);
	BIO *c = BIO_new_file(cert_path, "wb"), *k = BIO_new_file(key_path, "wb");
	bool ok = key && cert && san && c && k
		&& X509_set_version(cert, 2) == 1
		&& ASN1_INTEGER_set(X509_get_serialNumber(cert), 1) == 1
		&& X509_gmtime_adj(X509_getm_notBefore(cert), expired ? -172800 : -3600)
		&& X509_gmtime_adj(X509_getm_notAfter(cert), expired ? -86400 : 86400)
		&& X509_set_pubkey(cert, key) == 1
		&& X509_add_ext(cert, san, -1) == 1;
	if (ok) {
		X509_NAME *name = X509_NAME_new();
		ok = name && X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)cert_path, -1, -1, 0) == 1
			&& X509_set_subject_name(cert, name) == 1
			&& X509_set_issuer_name(cert, name) == 1
			&& X509_sign(cert, key, EVP_sha256()) > 0
			&& PEM_write_bio_X509(c, cert) == 1
			&& PEM_write_bio_PrivateKey(k, key, NULL, NULL, 0, NULL, NULL) == 1
			&& X509_STORE_add_cert(store, cert) == 1;
		X509_NAME_free(name);
	}
	BIO_free(c);
	BIO_free(k);
	X509_EXTENSION_free(san);
	X509_free(cert);
	EVP_PKEY_free(key);
	return ok;
}

static char *call(const char *method, const char *url, const char *body, X509_STORE *store, int timeout_ms, int *status)
{
	NnHttpCall c = {0};
	c.method = method;
	c.url = url;
	c.content_type = "text/plain";
	c.body = body;
	c.body_len = body ? strlen(body) : 0;
	c.max_response = 256 * 1024;
	c.ca_store = store;
	c.timeout_ms = timeout_ms;
	*status = 0;
	return nn_http_call(&c, status, NULL);
}
