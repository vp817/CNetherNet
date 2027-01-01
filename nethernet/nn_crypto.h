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

#include "nn_peer.h"
#include "nn_util.h"
#include <openssl/evp.h>

#define MAX_ISSUERS_NUM 1
#define NN_MINECRAFT_ISSUER "https://authorization.franchise.minecraft-services.net/"
#define MAX_FINGERPRINTS_COUNT 8
#define MAX_FINGERPRINT_ALGO_LEN 16
#define MAX_FINGERPRINT_DIGEST_LEN 191

typedef enum
{
	NN_IDENTITY_OK,
	NN_IDENTITY_INVALID_ARGS,
	NN_IDENTITY_OUT_OF_MEMORY,
	NN_IDENTITY_OPENSSL_FAIL,
	NN_IDENTITY_WRONG_PARTS,
	NN_IDENTITY_BAD_ENCODING,
	NN_IDENTITY_MISSING_FIELD,
	NN_IDENTITY_WRONG_ALGORITHM,
	NN_IDENTITY_WRONG_AUDIENCE,
	NN_IDENTITY_EXPIRED,
	NN_IDENTITY_UNKNOWN_KEY,
	NN_IDENTITY_BAD_CPK,
	NN_IDENTITY_BAD_PLAYER,
	NN_IDENTITY_BAD_SIGNATURE,
	NN_IDENTITY_BAD_FINGERPRINT,
	NN_IDENTITY_NO_FINGERPRINT,
	NN_IDENTITY_TOO_MANY_FINGERPRINTS,
	NN_IDENTITY_FINGERPRINTS_TOO_LONG
} NnIdentityError;

typedef struct
{
	char kid[64];
	EVP_PKEY *key;
} JwkEntry;

typedef struct
{
	char issuer[256];
	JwkEntry keys[16];
	int key_count;
} TrustedIssuer;

bool nn_trust_issuer(NetherNet *nn, const char *issuer);
bool nn_refresh_issuer(NetherNet *nn, const char *issuer);
bool nn_issuer_trusted(const char *issuer);

EVP_PKEY *nn_find_key(const char *iss, const char *kid);
EVP_PKEY *nn_rsa_from_jwk(const char *raw_n, const char *raw_e);

NnIdentityError nn_extract_jwt(nn_str token, nn_str *header, nn_str *payload, nn_str *signature);
NnIdentityError nn_extract_jws(nn_str token, nn_str *header, nn_str *payload, nn_str *signature);

EVP_PKEY *nn_cpk_from_jwk(nn_str tkn_payload);

NnIdentityError nn_validate_game_server_token(nn_str tkn, nn_str tkn_header, nn_str tkn_payload, nn_str tkn_signature, PlayerIdentity *identity, EVP_PKEY **cpk_out);

NnIdentityError nn_verify_fingerprints_jws(nn_str hdr_b64, nn_str sig_b64, const char *payload, size_t payload_len, EVP_PKEY *cpk);

EVP_PKEY *nn_load_operator_key(const char *path);

char *nn_sign_es384_b64url(EVP_PKEY *key, const char *input, size_t input_len);

char *nn_build_identity_envelope(EVP_PKEY *key, const char *fingerprints_json, size_t fingerprints_json_len, const char *token, const char *domain);

char *nn_build_server_identity(EVP_PKEY *key, const char *fingerprints_json, size_t fingerprints_json_len, const char *domain, bool cpk_spki);

EVP_PKEY *nn_load_private_key_pem(const char *pem);

bool nn_public_keys_equal(EVP_PKEY *a, EVP_PKEY *b);

NnIdentityError nn_verify_es384(EVP_PKEY *key, const char *input, size_t input_len, nn_str sig_b64);

bool nn_key_fingerprint(EVP_PKEY *key, char *out, size_t out_size);

NnIdentityError nn_verify_server_identity(const char *identity_b64, size_t identity_b64_len, const char *fingerprints_json, size_t fingerprints_json_len, char *fingerprint_out, size_t fingerprint_size);
