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

#include "nn_crypto.h"
#include "nn_internal.h"
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/param_build.h>
#include <openssl/ecdsa.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <math.h>
#include <stdio.h>
#include <time.h>
#include <stdatomic.h>
#if !defined(_WIN32) && !defined(__WIN32__) && !defined(_WIN64)
#include <fcntl.h>
#include <unistd.h>
#endif

static TrustedIssuer g_issuers[MAX_ISSUERS_NUM] = {0};
static int g_num_approved_issuers = 0;
static atomic_flag g_issuers_lock = ATOMIC_FLAG_INIT;

static void issuers_lock(void)
{
	while (atomic_flag_test_and_set_explicit(&g_issuers_lock, memory_order_acquire)) {
		nn_thread_sleep_ms(0);
	}
}

static void issuers_unlock(void)
{
	atomic_flag_clear_explicit(&g_issuers_lock, memory_order_release);
}

static bool exp_valid(double exp)
{
	return isfinite(exp) && exp + NN_TOKEN_CLOCK_LEEWAY_SEC > (double)time(NULL);
}

static TrustedIssuer *find_issuer_locked(const char *issuer)
{
	for (int i = 0; i < g_num_approved_issuers; ++i) {
		if (!strcmp(g_issuers[i].issuer, issuer)) {
			return g_issuers + i;
		}
	}
	return NULL;
}

static void free_keys(JwkEntry *keys, int count)
{
	for (int i = 0; i < count; ++i) {
		EVP_PKEY_free(keys[i].key);
		keys[i].key = NULL;
	}
}

static bool fetch_issuer_keys(NetherNet *nn, const char *issuer, JwkEntry *keys, int *key_count)
{
	char oid_cfg_url[300];
	snprintf(oid_cfg_url, sizeof(oid_cfg_url), "%s.well-known/openid-configuration", issuer);
	char *cfg = nn_http_get(nn, oid_cfg_url);
	if (!cfg) {
		nn_trace("trust issuer failure: was not able to get config");
		return false;
	}
	nn_str config = nn_str_c(cfg);
	char *iss = nn_json_str(config, "$.issuer");
	char *juri = nn_json_str(config, "$.jwks_uri");
	free(cfg);
	if (!iss || !juri || strcmp(iss, issuer) != 0 || strncmp(juri, "https://", 8) != 0) {
		nn_trace("trust issuer failure: bad openid configuration");
		free(iss);
		free(juri);
		return false;
	}
	free(iss);

	char *jwks = nn_http_get(nn, juri);
	free(juri);
	if (!jwks) {
		nn_trace("trust issuer failure: unable to get jwks");
		return false;
	}

	JwkEntry fetched[16] = {0};
	int count = 0;
	for (int i = 0; count < 16; ++i) {
		char path[32];
		snprintf(path, sizeof(path), "$.keys[%d].kid", i);
		char *kid = nn_json_str(nn_str_c(jwks), path);
		if (!kid) {
			break;
		}
		snprintf(path, sizeof(path), "$.keys[%d].n", i);
		char *n = nn_json_str(nn_str_c(jwks), path);
		snprintf(path, sizeof(path), "$.keys[%d].e", i);
		char *e = nn_json_str(nn_str_c(jwks), path);
		EVP_PKEY *key = n && e ? nn_rsa_from_jwk(n, e) : NULL;
		if (key) {
			snprintf(fetched[count].kid, sizeof(fetched[count].kid), "%s", kid);
			fetched[count++].key = key;
		}
		free(kid);
		free(n);
		free(e);
	}
	free(jwks);

	if (!count) {
		return false;
	}
	memcpy(keys, fetched, sizeof(fetched));
	*key_count = count;
	return true;
}

bool nn_trust_issuer(NetherNet *nn, const char *issuer)
{
	issuers_lock();
	bool known = find_issuer_locked(issuer) != NULL;
	issuers_unlock();
	if (known) {
		return true;
	}
	if (!nn) {
		return false;
	}

	JwkEntry keys[16] = {0};
	int key_count = 0;
	if (!fetch_issuer_keys(nn, issuer, keys, &key_count)) {
		return false;
	}

	issuers_lock();
	bool ok = true;
	if (!find_issuer_locked(issuer)) {
		if (g_num_approved_issuers < MAX_ISSUERS_NUM) {
			TrustedIssuer *ptr = g_issuers + g_num_approved_issuers++;
			snprintf(ptr->issuer, sizeof(ptr->issuer), "%s", issuer);
			memcpy(ptr->keys, keys, sizeof(keys));
			ptr->key_count = key_count;
			key_count = 0;
		} else {
			ok = false;
		}
	}
	issuers_unlock();
	free_keys(keys, key_count);
	return ok;
}

bool nn_refresh_issuer(NetherNet *nn, const char *issuer)
{
	JwkEntry keys[16] = {0};
	int key_count = 0;
	if (!nn || !fetch_issuer_keys(nn, issuer, keys, &key_count)) {
		return false;
	}

	JwkEntry old[16] = {0};
	int old_count = 0;
	issuers_lock();
	TrustedIssuer *ptr = find_issuer_locked(issuer);
	if (ptr) {
		memcpy(old, ptr->keys, sizeof(old));
		old_count = ptr->key_count;
		memcpy(ptr->keys, keys, sizeof(keys));
		ptr->key_count = key_count;
		key_count = 0;
	}
	issuers_unlock();
	free_keys(old, old_count);
	if (!ptr) {
		free_keys(keys, key_count);
		return nn_trust_issuer(nn, issuer);
	}
	free_keys(keys, key_count);
	return true;
}

bool nn_issuer_trusted(const char *issuer)
{
	issuers_lock();
	bool known = find_issuer_locked(issuer) != NULL;
	issuers_unlock();
	return known;
}

EVP_PKEY *nn_find_key(const char *iss, const char *kid)
{
	EVP_PKEY *key = NULL;
	issuers_lock();
	TrustedIssuer *ptr = find_issuer_locked(iss);
	for (int k = 0; ptr && k < ptr->key_count && !key; ++k) {
		if (!strcmp(ptr->keys[k].kid, kid) && EVP_PKEY_up_ref(ptr->keys[k].key) == 1) {
			key = ptr->keys[k].key;
		}
	}
	issuers_unlock();
	return key;
}

EVP_PKEY *nn_rsa_from_jwk(const char *raw_n, const char *raw_e)
{
	unsigned char n[1024], e[16];
	size_t nl = nn_base64url_decode(raw_n, strlen(raw_n), n, sizeof(n));
	size_t el = nn_base64url_decode(raw_e, strlen(raw_e), e, sizeof(e));
	if (!nl || !el) {
		return NULL;
	}

	BIGNUM *bn = BN_bin2bn(n, (int)nl, NULL), *be = BN_bin2bn(e, (int)el, NULL);
	OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
	OSSL_PARAM *params = NULL;
	EVP_PKEY *pkey = NULL;

	if (bn && be && bld && ctx
		&& OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N, bn)
		&& OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E, be)
		&& (params = OSSL_PARAM_BLD_to_param(bld))
		&& EVP_PKEY_fromdata_init(ctx) == 1
	) {
		EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_PUBLIC_KEY, params);
	}

	OSSL_PARAM_free(params);
	OSSL_PARAM_BLD_free(bld);
	EVP_PKEY_CTX_free(ctx);
	BN_free(bn);
	BN_free(be);
	return pkey;
}

static NnIdentityError nn_extract_jwt_raw(nn_str token, nn_str *header, nn_str *payload, nn_str *signature)
{
	if (!nn_str_split(token, '.', header, &token)) {
		return NN_IDENTITY_WRONG_PARTS;
	}
	if (!nn_str_split(token, '.', payload, signature)) {
		return NN_IDENTITY_WRONG_PARTS;
	}
	return NN_IDENTITY_OK;
}

NnIdentityError nn_extract_jwt(nn_str token, nn_str *header, nn_str *payload, nn_str *signature)
{
	NnIdentityError error = nn_extract_jwt_raw(token, header, payload, signature);
	if (error) {
		return error;
	}
	if (!header->len || !payload->len || !signature->len) {
		return NN_IDENTITY_WRONG_PARTS;
	}
	return error;
}

NnIdentityError nn_extract_jws(nn_str token, nn_str *header, nn_str *payload, nn_str *signature)
{
	NnIdentityError error = nn_extract_jwt_raw(token, header, payload, signature);
	if (error) {
		return error;
	}
	if (!header->len || payload->len || !signature->len) {
		return NN_IDENTITY_WRONG_PARTS;
	}
	return error;
}

EVP_PKEY *nn_cpk_from_jwk(nn_str tkn_payload)
{
	EVP_PKEY *cpk = NULL;
	EVP_PKEY_CTX *vctx = NULL;
	unsigned char der[256];

	char *b64 = nn_json_str(tkn_payload, "$.cpk");
	if (!b64) {
		return NULL;
	}

	size_t der_len = nn_base64_decode(b64, strlen(b64), der, sizeof(der));
	free(b64);
	if (!der_len) {
		return NULL;
	}

	const unsigned char *p = der;
	cpk = d2i_PUBKEY(NULL, &p, (long)der_len);
	if (!cpk) {
		return NULL;
	}

	char group[64] = {0};
	vctx = EVP_PKEY_CTX_new_from_pkey(NULL, cpk, NULL);
	if (!vctx
		|| EVP_PKEY_get_base_id(cpk) != EVP_PKEY_EC
		|| !EVP_PKEY_get_group_name(cpk, group, sizeof(group), NULL)
		|| strcmp(group, "secp384r1") || EVP_PKEY_public_check(vctx) != 1
	) {
		EVP_PKEY_free(cpk);
		cpk = NULL;
	}

	EVP_PKEY_CTX_free(vctx);
	return cpk;
}

NnIdentityError nn_validate_game_server_token(nn_str tkn, nn_str tkn_header, nn_str tkn_payload, nn_str tkn_signature, PlayerIdentity *identity, EVP_PKEY **cpk_out)
{
	*cpk_out = NULL;
	NnIdentityError error;
	char hdr_buf[1024], pld_buf[8192], sig_buf[1024];
	char *xid = NULL, *xname = NULL;
	nn_str decoded_hdr = { hdr_buf, sizeof(hdr_buf) };
	nn_str decoded_pld = { pld_buf, sizeof(pld_buf) };
	nn_str decoded_sig = { sig_buf, sizeof(sig_buf) };
	size_t decoded_sig_len;
	EVP_MD_CTX *md = NULL;
	EVP_PKEY *cpk = NULL;
	EVP_PKEY *key = NULL;

	size_t decoded_hdr_len = nn_base64url_decode(tkn_header.buf, tkn_header.len, decoded_hdr.buf, decoded_hdr.len);
	if (!decoded_hdr_len) {
		return NN_IDENTITY_BAD_ENCODING;
	}
	decoded_hdr.len = decoded_hdr_len;

	size_t decoded_pld_len = nn_base64url_decode(tkn_payload.buf, tkn_payload.len, decoded_pld.buf, decoded_pld.len);
	if (!decoded_pld_len) {
		return NN_IDENTITY_BAD_ENCODING;
	}
	decoded_pld.len = decoded_pld_len;
	if (!(decoded_sig_len = nn_base64url_decode(tkn_signature.buf, tkn_signature.len, decoded_sig.buf, decoded_sig.len))) {
		return NN_IDENTITY_BAD_ENCODING;
	}

	char *alg = nn_json_str(decoded_hdr, "$.alg");
	char *kid = nn_json_str(decoded_hdr, "$.kid");
	char *iss = nn_json_str(decoded_pld, "$.iss");
	char *aud = nn_json_str(decoded_pld, "$.aud");
	double exp = 0;
	if (alg && strcmp(alg, "RS256")) {
		error = NN_IDENTITY_WRONG_ALGORITHM;
		goto done;
	}
	if (!alg || !kid || !iss || !aud) {
		error = NN_IDENTITY_MISSING_FIELD;
		goto done;
	}
	if (!nn_json_num(decoded_pld, "$.exp", &exp) || !exp_valid(exp)) {
		error = NN_IDENTITY_EXPIRED;
		goto done;
	}
	if (strcmp(aud, "api://auth-minecraft-services/multiplayer")) {
		error = NN_IDENTITY_WRONG_AUDIENCE;
		goto done;
	}

	key = nn_find_key(iss, kid);
	if (!key) {
		error = NN_IDENTITY_UNKNOWN_KEY;
		goto done;
	}

	size_t signed_len = tkn_header.len + 1 + tkn_payload.len;
	md = EVP_MD_CTX_new();
	if (!md || EVP_DigestVerifyInit(md, NULL, EVP_sha256(), NULL, key) != 1) {
		error = NN_IDENTITY_OPENSSL_FAIL;
		goto done;
	}

	if (EVP_DigestVerify(md, (const unsigned char *)decoded_sig.buf, decoded_sig_len, (unsigned char *)tkn.buf, signed_len) != 1) {
		error = NN_IDENTITY_BAD_SIGNATURE;
		goto done;
	}

	cpk = nn_cpk_from_jwk(decoded_pld);
	if (!cpk) {
		error = NN_IDENTITY_BAD_CPK;
		goto done;
	}

	xid = nn_json_str(decoded_pld, "$.xid");
	xname = nn_json_str(decoded_pld, "$.xname");
	if (!xid || !xname || strlen(xid) >= sizeof(identity->xid) || strlen(xname) >= sizeof(identity->xname)) {
		error = NN_IDENTITY_BAD_PLAYER;
		goto done;
	}
	snprintf(identity->xid, sizeof(identity->xid), "%s", xid);
	snprintf(identity->xname, sizeof(identity->xname), "%s", xname);

	*cpk_out = cpk;
	cpk = NULL;

	error = NN_IDENTITY_OK;

done:
	EVP_MD_CTX_free(md);
	EVP_PKEY_free(key);
	free(alg);
	free(kid);
	free(iss);
	free(aud);
	EVP_PKEY_free(cpk);
	free(xid);
	free(xname);
	return error;
}

NnIdentityError nn_verify_fingerprints_jws(nn_str hdr_b64, nn_str sig_b64, const char *payload, size_t payload_len, EVP_PKEY *cpk)
{
	NnIdentityError error = NN_IDENTITY_OK;
	int der_len = 0;
	char hdr_json[256] = {0}, *alg = NULL, *input = NULL;
	unsigned char raw[128] = {0}, *der = NULL, *p = NULL;
	ECDSA_SIG *es = NULL;
	BIGNUM *r = NULL, *s = NULL;
	EVP_MD_CTX *md = NULL;
	size_t hdr_len = 0, enc_cap = 0, enc_len = 0, input_len = 0;

	if (hdr_b64.len == 0 || hdr_b64.len > sizeof(hdr_json) || sig_b64.len != 128 || !cpk) {
		return NN_IDENTITY_INVALID_ARGS;
	}

	hdr_len = nn_base64url_decode(hdr_b64.buf, hdr_b64.len, hdr_json, sizeof(hdr_json));
	if (hdr_len == 0) {
		return NN_IDENTITY_BAD_ENCODING;
	}
	alg = nn_json_str(nn_str_n(hdr_json, hdr_len), "$.alg");
	if (!alg || strcmp(alg, "ES384") != 0) {
		error = NN_IDENTITY_WRONG_ALGORITHM;
		goto done;
	}

	enc_cap = ((payload_len / 3) + (payload_len % 3 ? 1 : 0)) * 4 + 1;
	input = (char *) malloc(hdr_b64.len + 1 + enc_cap);
	if (!input) {
		error = NN_IDENTITY_OUT_OF_MEMORY;
		goto done;
	}
	memcpy(input, hdr_b64.buf, hdr_b64.len);
	input[hdr_b64.len] = '.';
	enc_len = nn_base64url_encode(payload, payload_len, input + hdr_b64.len + 1, enc_cap);
	if (enc_len == 0) {
		error = NN_IDENTITY_BAD_ENCODING;
		goto done;
	}

	input_len = hdr_b64.len + 1 + enc_len;
	if (nn_base64url_decode(sig_b64.buf, sig_b64.len, raw, sizeof(raw)) != 96) {
		error = NN_IDENTITY_BAD_ENCODING;
		goto done;
	}

	es = ECDSA_SIG_new();
	r = BN_bin2bn(raw, 48, NULL);
	s = BN_bin2bn(raw + 48, 48, NULL);
	if (!es || !r || !s || ECDSA_SIG_set0(es, r, s) != 1) {
		error = NN_IDENTITY_OPENSSL_FAIL;
		goto done;
	}
	r = s = NULL;

	der_len = i2d_ECDSA_SIG(es, NULL);
	if (der_len <= 0) {
		error = NN_IDENTITY_OPENSSL_FAIL;
		goto done;
	}

	der = (unsigned char *)malloc((size_t) der_len);
	if (!der) {
		error = NN_IDENTITY_OUT_OF_MEMORY;
		goto done;
	}
	p = der;
	if (i2d_ECDSA_SIG(es, &p) != der_len) {
		error = NN_IDENTITY_OPENSSL_FAIL;
		goto done;
	}

	md = EVP_MD_CTX_new();
	if (!md || EVP_DigestVerifyInit(md, NULL, EVP_sha384(), NULL, cpk) != 1) {
		error = NN_IDENTITY_OPENSSL_FAIL;
		goto done;
	}

	if (EVP_DigestVerify(md, der, (size_t) der_len, (const unsigned char *) input, input_len) != 1) {
		error = NN_IDENTITY_BAD_SIGNATURE;
		goto done;
	}

done:
	EVP_MD_CTX_free(md);
	free(der);
	free(input);
	BN_free(r);
	BN_free(s);
	ECDSA_SIG_free(es);
	free(alg);
	return error;
}

EVP_PKEY *nn_load_operator_key(const char *path)
{
	if (!path || !*path) {
		return NULL;
	}

	EVP_PKEY *key = NULL;
	FILE *f = fopen(path, "rb");
	if (f) {
		fclose(f);
		BIO *in = BIO_new_file(path, "rb");
		key = in ? PEM_read_bio_PrivateKey(in, NULL, NULL, NULL) : NULL;
		BIO_free(in);
		if (!key) {
			nn_trace("operator key %s exists but could not be parsed", path);
			return NULL;
		}
		char group[64] = {0};
		if (EVP_PKEY_get_base_id(key) != EVP_PKEY_EC || !EVP_PKEY_get_group_name(key, group, sizeof(group), NULL) || strcmp(group, "secp384r1")) {
			nn_trace("operator key %s is not an EC P-384 key", path);
			EVP_PKEY_free(key);
			return NULL;
		}
		return key;
	}

	key = EVP_EC_gen("P-384");
	if (!key) {
		return NULL;
	}
#if defined(_WIN32) || defined(__WIN32__) || defined(_WIN64)
	BIO *out = BIO_new_file(path, "wb");
#else
	BIO *out = NULL;
	int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
	FILE *fp = fd >= 0 ? fdopen(fd, "wb") : NULL;
	if (fp) {
		out = BIO_new_fp(fp, BIO_CLOSE);
		if (!out) {
			fclose(fp);
		}
	} else if (fd >= 0) {
		close(fd);
	}
#endif
	if (!out) {
		EVP_PKEY_free(key);
		return NULL;
	}
	if (PEM_write_bio_PrivateKey(out, key, NULL, NULL, 0, NULL, NULL) != 1) {
		BIO_free(out);
		remove(path);
		EVP_PKEY_free(key);
		return NULL;
	}
	BIO_free(out);
	nn_trace("generated a new operator key: %s", path);
	return key;
}

char *nn_sign_es384_b64url(EVP_PKEY *key, const char *input, size_t input_len)
{
	EVP_MD_CTX *md = NULL;
	ECDSA_SIG *es = NULL;
	unsigned char *der = NULL, raw[96] = {0};
	const unsigned char *p = NULL;
	size_t der_len = 0;
	char *out = NULL;

	md = EVP_MD_CTX_new();
	if (!md || EVP_DigestSignInit(md, NULL, EVP_sha384(), NULL, key) != 1) {
		goto done;
	}
	if (EVP_DigestSign(md, NULL, &der_len, (const unsigned char *)input, input_len) != 1) {
		goto done;
	}
	der = (unsigned char *)malloc(der_len);
	if (!der || EVP_DigestSign(md, der, &der_len, (const unsigned char *)input, input_len) != 1) {
		goto done;
	}

	p = der;
	es = d2i_ECDSA_SIG(NULL, &p, (long)der_len);
	if (!es) {
		goto done;
	}
	const BIGNUM *r = NULL, *s = NULL;
	ECDSA_SIG_get0(es, &r, &s);
	if (BN_bn2binpad(r, raw, 48) != 48 || BN_bn2binpad(s, raw + 48, 48) != 48) {
		goto done;
	}

	out = (char *)malloc(129);
	if (out && !nn_base64url_encode(raw, sizeof(raw), out, 129)) {
		free(out);
		out = NULL;
	}

done:
	ECDSA_SIG_free(es);
	free(der);
	EVP_MD_CTX_free(md);
	return out;
}

static char *b64url_alloc(const char *data, size_t len)
{
	size_t cap = ((len + 2) / 3) * 4 + 1;
	char *out = (char *)malloc(cap);
	if (!out) {
		return NULL;
	}
	if (!nn_base64url_encode(data, len, out, cap) && len) {
		free(out);
		return NULL;
	}
	return out;
}

static char *join_dot(const char *a, const char *dots, const char *b)
{
	size_t la = strlen(a), ld = strlen(dots), lb = strlen(b);
	char *out = (char *)malloc(la + ld + lb + 1);
	if (!out) {
		return NULL;
	}
	memcpy(out, a, la);
	memcpy(out + la, dots, ld);
	memcpy(out + la + ld, b, lb);
	out[la + ld + lb] = '\0';
	return out;
}

static bool operator_cpk_json(EVP_PKEY *key, bool cpk_spki, char *out, size_t out_size)
{
	if (cpk_spki) {
		unsigned char *der = NULL;
		int der_len = i2d_PUBKEY(key, &der);
		if (der_len <= 0) {
			return false;
		}
		char b64[256] = {0};
		size_t b64_len = nn_base64_encode(der, (size_t)der_len, b64, sizeof(b64));
		OPENSSL_free(der);
		if (!b64_len) {
			return false;
		}
		int n = snprintf(out, out_size, "\"%s\"", b64);
		return n >= 0 && (size_t)n < out_size;
	}

	unsigned char x[48] = {0}, y[48] = {0};
	BIGNUM *bx = NULL, *by = NULL;
	bool ok = EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_EC_PUB_X, &bx) == 1
		&& EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_EC_PUB_Y, &by) == 1
		&& BN_bn2binpad(bx, x, 48) == 48
		&& BN_bn2binpad(by, y, 48) == 48;
	BN_free(bx);
	BN_free(by);
	if (!ok) {
		return false;
	}

	char x64[72] = {0}, y64[72] = {0};
	if (!nn_base64url_encode(x, 48, x64, sizeof(x64)) || !nn_base64url_encode(y, 48, y64, sizeof(y64))) {
		return false;
	}
	int n = snprintf(out, out_size, "{\"crv\":\"P-384\",\"kty\":\"EC\",\"x\":\"%s\",\"y\":\"%s\"}", x64, y64);
	return n >= 0 && (size_t)n < out_size;
}

char *nn_build_identity_envelope(EVP_PKEY *key, const char *fingerprints_json, size_t fingerprints_json_len, const char *token, const char *domain)
{
	char *hdr_jws = NULL, *fp_b64 = NULL, *signing = NULL, *sig = NULL, *jws = NULL;
	char *assertion = NULL, *envelope = NULL, *out = NULL;

	if (!key || !fingerprints_json || !fingerprints_json_len || !token || !domain) {
		return NULL;
	}

	const char jws_header[] = "{\"alg\":\"ES384\"}";
	hdr_jws = b64url_alloc(jws_header, sizeof(jws_header) - 1);
	fp_b64 = b64url_alloc(fingerprints_json, fingerprints_json_len);
	if (!hdr_jws || !fp_b64) {
		goto done;
	}

	signing = join_dot(hdr_jws, ".", fp_b64);
	if (!signing || !(sig = nn_sign_es384_b64url(key, signing, strlen(signing)))) {
		goto done;
	}
	jws = join_dot(hdr_jws, "..", sig);
	if (!jws) {
		goto done;
	}

	size_t assertion_len = strlen(jws) + strlen(token) + 64;
	assertion = (char *)malloc(assertion_len);
	if (!assertion) {
		goto done;
	}
	snprintf(assertion, assertion_len, "{\\\"fingerprints\\\":\\\"%s\\\",\\\"token\\\":\\\"%s\\\"}", jws, token);

	size_t envelope_cap = strlen(assertion) + strlen(domain) + 96;
	envelope = (char *)malloc(envelope_cap);
	if (!envelope) {
		goto done;
	}
	size_t envelope_len = snprintf(envelope, envelope_cap, "{\"assertion\":\"%s\",\"idp\":{\"domain\":\"%s\",\"protocol\":\"default\"}}", assertion, domain);
	if (envelope_len >= envelope_cap) {
		goto done;
	}

	size_t out_cap = ((envelope_len + 2) / 3) * 4 + 1;
	out = (char *)malloc(out_cap);
	if (out && !nn_base64_encode(envelope, envelope_len, out, out_cap)) {
		free(out);
		out = NULL;
	}

done:
	free(hdr_jws);
	free(fp_b64);
	free(signing);
	free(sig);
	free(jws);
	free(assertion);
	free(envelope);
	return out;
}

char *nn_build_server_identity(EVP_PKEY *key, const char *fingerprints_json, size_t fingerprints_json_len, const char *domain, bool cpk_spki)
{
	char cpk[512] = {0}, payload[768] = {0};
	char *hdr_jwt = NULL, *pld_b64 = NULL, *signing = NULL, *sig = NULL, *jwt = NULL, *out = NULL;

	if (!key || !fingerprints_json || !fingerprints_json_len) {
		return NULL;
	}
	if (!domain || !*domain) {
		domain = "nethernet.invalid";
	}

	if (!operator_cpk_json(key, cpk_spki, cpk, sizeof(cpk))) {
		goto done;
	}
	long long iat = (long long)time(NULL);
	size_t pld_len = snprintf(payload, sizeof(payload), "{\"cpk\":%s,\"exp\":%lld,\"iat\":%lld}", cpk, iat + NN_OPERATOR_TOKEN_TTL_SEC, iat);
	if (pld_len >= sizeof(payload)) {
		goto done;
	}

	const char jwt_header[] = "{\"alg\":\"ES384\",\"typ\":\"JWT\"}";
	hdr_jwt = b64url_alloc(jwt_header, sizeof(jwt_header) - 1);
	pld_b64 = b64url_alloc(payload, pld_len);
	if (!hdr_jwt || !pld_b64) {
		goto done;
	}
	signing = join_dot(hdr_jwt, ".", pld_b64);
	if (!signing || !(sig = nn_sign_es384_b64url(key, signing, strlen(signing)))) {
		goto done;
	}
	jwt = join_dot(signing, ".", sig);
	if (jwt) {
		out = nn_build_identity_envelope(key, fingerprints_json, fingerprints_json_len, jwt, domain);
	}

done:
	free(hdr_jwt);
	free(pld_b64);
	free(signing);
	free(sig);
	free(jwt);
	return out;
}

EVP_PKEY *nn_load_private_key_pem(const char *pem)
{
	if (!pem) {
		return NULL;
	}
	BIO *in = BIO_new_mem_buf(pem, -1);
	EVP_PKEY *key = in ? PEM_read_bio_PrivateKey(in, NULL, NULL, NULL) : NULL;
	BIO_free(in);
	char group[64] = {0};
	if (key && (EVP_PKEY_get_base_id(key) != EVP_PKEY_EC || !EVP_PKEY_get_group_name(key, group, sizeof(group), NULL) || strcmp(group, "secp384r1"))) {
		EVP_PKEY_free(key);
		key = NULL;
	}
	return key;
}

bool nn_public_keys_equal(EVP_PKEY *a, EVP_PKEY *b)
{
	return a && b && EVP_PKEY_eq(a, b) == 1;
}

NnIdentityError nn_verify_es384(EVP_PKEY *key, const char *input, size_t input_len, nn_str sig_b64)
{
	unsigned char raw[128] = {0}, *der = NULL, *p = NULL;
	ECDSA_SIG *es = NULL;
	BIGNUM *r = NULL, *s = NULL;
	EVP_MD_CTX *md = NULL;
	NnIdentityError error = NN_IDENTITY_OK;
	int der_len = 0;

	if (!key || sig_b64.len != 128 || nn_base64url_decode(sig_b64.buf, sig_b64.len, raw, sizeof(raw)) != 96) {
		return NN_IDENTITY_INVALID_ARGS;
	}
	es = ECDSA_SIG_new();
	r = BN_bin2bn(raw, 48, NULL);
	s = BN_bin2bn(raw + 48, 48, NULL);
	if (!es || !r || !s || ECDSA_SIG_set0(es, r, s) != 1) {
		error = NN_IDENTITY_OPENSSL_FAIL;
		goto done;
	}
	r = s = NULL;
	der_len = i2d_ECDSA_SIG(es, NULL);
	if (der_len <= 0 || !(der = (unsigned char *)malloc((size_t)der_len))) {
		error = NN_IDENTITY_OPENSSL_FAIL;
		goto done;
	}
	p = der;
	i2d_ECDSA_SIG(es, &p);
	md = EVP_MD_CTX_new();
	if (!md || EVP_DigestVerifyInit(md, NULL, EVP_sha384(), NULL, key) != 1 || EVP_DigestVerify(md, der, (size_t)der_len, (const unsigned char *)input, input_len) != 1) {
		error = NN_IDENTITY_BAD_SIGNATURE;
	}

done:
	EVP_MD_CTX_free(md);
	free(der);
	BN_free(r);
	BN_free(s);
	ECDSA_SIG_free(es);
	return error;
}

static EVP_PKEY *cpk_from_any(nn_str payload)
{
	nn_str cpk;
	if (!nn_json_find(payload, "$.cpk", &cpk)) {
		return NULL;
	}
	if (cpk.buf[0] == '"') {
		return nn_cpk_from_jwk(payload);
	}
	if (cpk.buf[0] != '{') {
		return NULL;
	}

	char *kty = nn_json_str(payload, "$.cpk.kty");
	char *crv = nn_json_str(payload, "$.cpk.crv");
	char *x = nn_json_str(payload, "$.cpk.x");
	char *y = nn_json_str(payload, "$.cpk.y");
	EVP_PKEY *key = NULL;
	unsigned char point[97] = {0}, xb[64] = {0}, yb[64] = {0};
	if (kty && crv && x && y && !strcmp(kty, "EC") && !strcmp(crv, "P-384")
		&& nn_base64url_decode(x, strlen(x), xb, sizeof(xb)) == 48
		&& nn_base64url_decode(y, strlen(y), yb, sizeof(yb)) == 48) {
		point[0] = 0x04;
		memcpy(point + 1, xb, 48);
		memcpy(point + 49, yb, 48);
		OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
		OSSL_PARAM *params = NULL;
		EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
		if (bld && ctx
			&& OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, "secp384r1", 0)
			&& OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, point, sizeof(point))
			&& (params = OSSL_PARAM_BLD_to_param(bld))
			&& EVP_PKEY_fromdata_init(ctx) == 1
		) {
			EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_PUBLIC_KEY, params);
		}
		OSSL_PARAM_free(params);
		OSSL_PARAM_BLD_free(bld);
		EVP_PKEY_CTX_free(ctx);
	}
	free(kty);
	free(crv);
	free(x);
	free(y);
	return key;
}

bool nn_key_fingerprint(EVP_PKEY *key, char *out, size_t out_size)
{
	unsigned char *der = NULL, digest[32];
	unsigned int digest_len = 0;
	int der_len = i2d_PUBKEY(key, &der);
	if (der_len <= 0 || out_size < 96) {
		OPENSSL_free(der);
		return false;
	}
	bool ok = EVP_Digest(der, (size_t)der_len, digest, &digest_len, EVP_sha256(), NULL) == 1 && digest_len == 32;
	OPENSSL_free(der);
	if (!ok) {
		return false;
	}
	for (int i = 0; i < 32; ++i) {
		snprintf(out + i * 3, 4, i < 31 ? "%02X:" : "%02X", digest[i]);
	}
	return true;
}

NnIdentityError nn_verify_server_identity(const char *identity_b64, size_t identity_b64_len, const char *fingerprints_json, size_t fingerprints_json_len, char *fingerprint_out, size_t fingerprint_size)
{
	NnIdentityError error = NN_IDENTITY_OK;
	char *envelope = NULL, *assertion = NULL, *token = NULL, *fingerprints = NULL, *alg = NULL;
	char hdr_buf[1024] = {0}, pld_buf[8192] = {0};
	EVP_PKEY *cpk = NULL;

	envelope = (char *)malloc(identity_b64_len + 1);
	if (!envelope) {
		return NN_IDENTITY_OUT_OF_MEMORY;
	}
	size_t envelope_len = nn_base64_decode(identity_b64, identity_b64_len, envelope, identity_b64_len + 1);
	if (!envelope_len) {
		error = NN_IDENTITY_BAD_ENCODING;
		goto done;
	}
	assertion = nn_json_str(nn_str_n(envelope, envelope_len), "$.assertion");
	if (!assertion) {
		error = NN_IDENTITY_MISSING_FIELD;
		goto done;
	}
	token = nn_json_str(nn_str_c(assertion), "$.token");
	fingerprints = nn_json_str(nn_str_c(assertion), "$.fingerprints");
	if (!token || !fingerprints) {
		error = NN_IDENTITY_MISSING_FIELD;
		goto done;
	}

	nn_str t_hdr = {0}, t_pld = {0}, t_sig = {0};
	if ((error = nn_extract_jwt(nn_str_c(token), &t_hdr, &t_pld, &t_sig)) != NN_IDENTITY_OK) {
		goto done;
	}
	size_t hdr_len = nn_base64url_decode(t_hdr.buf, t_hdr.len, hdr_buf, sizeof(hdr_buf));
	size_t pld_len = nn_base64url_decode(t_pld.buf, t_pld.len, pld_buf, sizeof(pld_buf));
	if (!hdr_len || !pld_len) {
		error = NN_IDENTITY_BAD_ENCODING;
		goto done;
	}
	alg = nn_json_str(nn_str_n(hdr_buf, hdr_len), "$.alg");
	if (!alg || strcmp(alg, "ES384")) {
		error = NN_IDENTITY_WRONG_ALGORITHM;
		goto done;
	}

	nn_str payload = nn_str_n(pld_buf, pld_len);
	cpk = cpk_from_any(payload);
	if (!cpk) {
		error = NN_IDENTITY_BAD_CPK;
		goto done;
	}
	if ((error = nn_verify_es384(cpk, token, t_hdr.len + 1 + t_pld.len, t_sig)) != NN_IDENTITY_OK) {
		goto done;
	}
	nn_str exp_token;
	double exp = 0;
	if (nn_json_find(payload, "$.exp", &exp_token) && (!nn_json_num(payload, "$.exp", &exp) || !exp_valid(exp))) {
		error = NN_IDENTITY_EXPIRED;
		goto done;
	}

	nn_str f_hdr = {0}, f_pld = {0}, f_sig = {0};
	if ((error = nn_extract_jws(nn_str_c(fingerprints), &f_hdr, &f_pld, &f_sig)) != NN_IDENTITY_OK) {
		goto done;
	}
	if ((error = nn_verify_fingerprints_jws(f_hdr, f_sig, fingerprints_json, fingerprints_json_len, cpk)) != NN_IDENTITY_OK) {
		goto done;
	}

	if (fingerprint_out && !nn_key_fingerprint(cpk, fingerprint_out, fingerprint_size)) {
		error = NN_IDENTITY_OPENSSL_FAIL;
	}
done:
	EVP_PKEY_free(cpk);
	free(alg);
	free(token);
	free(fingerprints);
	free(assertion);
	free(envelope);
	return error;
}
