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

#include "nn_util.h"
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(_WIN32) || defined(__WIN32__) || defined(_WIN64)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#endif

#define NN_JSON_MAX_DEPTH 32

nn_str nn_str_n(const char *s, size_t len)
{
	nn_str r = { (char *)s, len };
	return r;
}

nn_str nn_str_c(const char *s)
{
	return nn_str_n(s, s ? strlen(s) : 0);
}

bool nn_str_eq(nn_str a, const char *b)
{
	size_t n = strlen(b);
	return a.len == n && (!n || !memcmp(a.buf, b, n));
}

static char lower(char x)
{
	return x >= 'A' && x <= 'Z' ? (char)(x + 32) : x;
}

bool nn_str_ieq(nn_str a, const char *b)
{
	if (a.len != strlen(b)) {
		return false;
	}
	for (size_t i = 0; i < a.len; ++i) {
		if (lower(a.buf[i]) != lower(b[i])) {
			return false;
		}
	}
	return true;
}

bool nn_str_split(nn_str s, char sep, nn_str *head, nn_str *tail)
{
	if (!s.buf || !s.len) {
		return false;
	}
	const char *p = (const char *)memchr(s.buf, sep, s.len);
	size_t n = p ? (size_t)(p - s.buf) : s.len;
	*head = nn_str_n(s.buf, n);
	*tail = p ? nn_str_n(p + 1, s.len - n - 1) : nn_str_n(s.buf + s.len, 0);
	return true;
}

static size_t b64_encode(const void *data, size_t len, char *out, size_t cap, bool url)
{
	const char *abc = url ? "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" : "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	const uint8_t *in = (const uint8_t *)data;
	size_t n = 0;
	if (cap) {
		out[0] = '\0';
	}
	if (len > SIZE_MAX / 2 || cap < (len + 2) / 3 * 4 + 1) {
		return 0;
	}
	for (size_t i = 0; i < len; i += 3) {
		size_t left = len - i;
		uint32_t v = (uint32_t)in[i] << 16 | (left > 1 ? (uint32_t)in[i + 1] << 8 : 0) | (left > 2 ? in[i + 2] : 0);
		out[n++] = abc[v >> 18 & 63];
		out[n++] = abc[v >> 12 & 63];
		if (left > 1) {
			out[n++] = abc[v >> 6 & 63];
		} else if (!url) {
			out[n++] = '=';
		}
		if (left > 2) {
			out[n++] = abc[v & 63];
		} else if (!url) {
			out[n++] = '=';
		}
	}
	out[n] = '\0';
	return n;
}

static int b64_value(char x, bool url)
{
	if (x >= 'A' && x <= 'Z') {
		return x - 'A';
	}
	if (x >= 'a' && x <= 'z') {
		return x - 'a' + 26;
	}
	if (x >= '0' && x <= '9') {
		return x - '0' + 52;
	}
	if (x == (url ? '-' : '+')) {
		return 62;
	}
	return x == (url ? '_' : '/') ? 63 : -1;
}

static size_t b64_decode(const char *data, size_t len, void *dst, size_t cap, bool url)
{
	uint8_t *out = (uint8_t *)dst;
	for (int pad = 0; pad < 2 && len && data[len - 1] == '='; ++pad) {
		--len;
	}
	if (len % 4 == 1 || cap < len / 4 * 3 + (len % 4 ? len % 4 - 1 : 0)) {
		return 0;
	}
	size_t n = 0;
	uint32_t acc = 0;
	int bits = 0;
	for (size_t i = 0; i < len; ++i) {
		int v = b64_value(data[i], url);
		if (v < 0) {
			return 0;
		}
		acc = acc << 6 | (uint32_t)v;
		bits += 6;
		if (bits >= 8) {
			bits -= 8;
			out[n++] = (uint8_t)(acc >> bits);
			acc &= (1u << bits) - 1;
		}
	}
	return n;
}

size_t nn_base64_encode(const void *data, size_t len, char *out, size_t cap)
{
	return b64_encode(data, len, out, cap, false);
}

size_t nn_base64_decode(const char *data, size_t len, void *out, size_t cap)
{
	return b64_decode(data, len, out, cap, false);
}

size_t nn_base64url_encode(const void *data, size_t len, char *out, size_t cap)
{
	return b64_encode(data, len, out, cap, true);
}

size_t nn_base64url_decode(const char *data, size_t len, void *out, size_t cap)
{
	return b64_decode(data, len, out, cap, true);
}

static void skip_ws(nn_str j, size_t *i)
{
	while (*i < j.len && (j.buf[*i] == ' ' || j.buf[*i] == '\t' || j.buf[*i] == '\r' || j.buf[*i] == '\n')) {
		++*i;
	}
}

static bool take(nn_str j, size_t *i, char x)
{
	if (*i >= j.len || j.buf[*i] != x) {
		return false;
	}
	++*i;
	return true;
}

static int hex4(const char *s)
{
	int v = 0;
	for (int i = 0; i < 4; ++i) {
		char x = lower(s[i]);
		if (x >= '0' && x <= '9') {
			v = v << 4 | (x - '0');
		} else if (x >= 'a' && x <= 'f') {
			v = v << 4 | (x - 'a' + 10);
		} else {
			return -1;
		}
	}
	return v;
}

static bool skip_string(nn_str j, size_t *i)
{
	if (!take(j, i, '"')) {
		return false;
	}
	while (*i < j.len) {
		unsigned char x = (unsigned char)j.buf[(*i)++];
		if (x == '"') {
			return true;
		}
		if (x < 0x20) {
			return false;
		}
		if (x == '\\') {
			if (*i >= j.len) {
				return false;
			}
			char e = j.buf[(*i)++];
			if (e == 'u') {
				if (j.len - *i < 4 || hex4(j.buf + *i) < 0) {
					return false;
				}
				*i += 4;
			} else if (!e || !strchr("\"\\/bfnrt", e)) {
				return false;
			}
		}
	}
	return false;
}

static bool skip_value(nn_str j, size_t *i, int depth)
{
	if (*i >= j.len || depth > NN_JSON_MAX_DEPTH) {
		return false;
	}
	char x = j.buf[*i];
	if (x == '"') {
		return skip_string(j, i);
	}
	if (x == '{' || x == '[') {
		char end = x == '{' ? '}' : ']';
		++*i;
		skip_ws(j, i);
		if (take(j, i, end)) {
			return true;
		}
		do {
			skip_ws(j, i);
			if (x == '{') {
				if (!skip_string(j, i)) {
					return false;
				}
				skip_ws(j, i);
				if (!take(j, i, ':')) {
					return false;
				}
				skip_ws(j, i);
			}
			if (!skip_value(j, i, depth + 1)) {
				return false;
			}
			skip_ws(j, i);
			if (take(j, i, end)) {
				return true;
			}
		} while (take(j, i, ','));
		return false;
	}
	static const char *const words[] = { "true", "false", "null" };
	for (int w = 0; w < 3; ++w) {
		size_t n = strlen(words[w]);
		if (j.len - *i >= n && !memcmp(j.buf + *i, words[w], n)) {
			*i += n;
			return true;
		}
	}
	size_t start = *i;
	while (*i < j.len && j.buf[*i] && strchr("+-.0123456789eE", j.buf[*i])) {
		++*i;
	}
	return *i > start;
}

bool nn_json_find(nn_str json, const char *path, nn_str *token)
{
	size_t i = 0;
	const char *p = path;
	if (!json.buf || *p++ != '$') {
		return false;
	}
	skip_ws(json, &i);
	while (*p) {
		bool object = *p == '.';
		const char *name = p + 1;
		size_t name_len = strcspn(name, object ? ".[" : "]");
		unsigned long index = object ? 0 : strtoul(name, NULL, 10);
		p = name + name_len + (object ? 0 : 1);
		if (!take(json, &i, object ? '{' : '[')) {
			return false;
		}
		bool match = false;
		while (!match) {
			match = !object && !index--;
			skip_ws(json, &i);
			if (object) {
				size_t key = i + 1;
				if (!skip_string(json, &i)) {
					return false;
				}
				match = i - 1 - key == name_len && !memcmp(json.buf + key, name, name_len);
				skip_ws(json, &i);
				if (!take(json, &i, ':')) {
					return false;
				}
				skip_ws(json, &i);
			}
			if (!match) {
				if (!skip_value(json, &i, 0)) {
					return false;
				}
				skip_ws(json, &i);
				if (!take(json, &i, ',')) {
					return false;
				}
			}
		}
	}
	size_t start = i;
	if (!skip_value(json, &i, 0)) {
		return false;
	}
	*token = nn_str_n(json.buf + start, i - start);
	return true;
}

static size_t put_utf8(char *out, uint32_t cp)
{
	if (cp < 0x80) {
		out[0] = (char)cp;
		return 1;
	}
	if (cp < 0x800) {
		out[0] = (char)(0xc0 | cp >> 6);
		out[1] = (char)(0x80 | (cp & 63));
		return 2;
	}
	if (cp < 0x10000) {
		out[0] = (char)(0xe0 | cp >> 12);
		out[1] = (char)(0x80 | (cp >> 6 & 63));
		out[2] = (char)(0x80 | (cp & 63));
		return 3;
	}
	out[0] = (char)(0xf0 | cp >> 18);
	out[1] = (char)(0x80 | (cp >> 12 & 63));
	out[2] = (char)(0x80 | (cp >> 6 & 63));
	out[3] = (char)(0x80 | (cp & 63));
	return 4;
}

char *nn_json_str(nn_str json, const char *path)
{
	nn_str t;
	if (!nn_json_find(json, path, &t) || t.buf[0] != '"') {
		return NULL;
	}
	char *out = (char *)malloc(t.len);
	if (!out) {
		return NULL;
	}
	size_t n = 0;
	for (size_t i = 1; i + 1 < t.len; ++i) {
		char x = t.buf[i];
		if (x != '\\') {
			out[n++] = x;
			continue;
		}
		x = t.buf[++i];
		switch (x) {
			case 'b':
				out[n++] = '\b';
				break;
			case 'f':
				out[n++] = '\f';
				break;
			case 'n':
				out[n++] = '\n';
				break;
			case 'r':
				out[n++] = '\r';
				break;
			case 't':
				out[n++] = '\t';
				break;
			case 'u': {
				uint32_t cp = (uint32_t)hex4(t.buf + i + 1);
				i += 4;
				if (cp >= 0xd800 && cp < 0xdc00 && i + 6 < t.len && t.buf[i + 1] == '\\' && t.buf[i + 2] == 'u') {
					uint32_t lo = (uint32_t)hex4(t.buf + i + 3);
					if (lo >= 0xdc00 && lo < 0xe000) {
						cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
						i += 6;
					}
				}
				if (!cp || (cp >= 0xd800 && cp < 0xe000)) {
					free(out);
					return NULL;
				}
				n += put_utf8(out + n, cp);
				break;
			}
			default: out[n++] = x; break;
		}
	}
	out[n] = '\0';
	return out;
}

bool nn_json_num(nn_str json, const char *path, double *out)
{
	nn_str t;
	char buf[64], *end = NULL;
	if (!nn_json_find(json, path, &t) || t.len >= sizeof(buf) || !(t.buf[0] == '-' || (t.buf[0] >= '0' && t.buf[0] <= '9'))) {
		return false;
	}
	memcpy(buf, t.buf, t.len);
	buf[t.len] = '\0';
	*out = strtod(buf, &end);
	return end == buf + t.len;
}

void nn_addr_normalize(nn_addr *addr)
{
	static const uint8_t mapped[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
	if (addr->is_ip6 && !memcmp(addr->ip, mapped, sizeof(mapped))) {
		memmove(addr->ip, addr->ip + 12, 4);
		memset(addr->ip + 4, 0, 12);
		addr->is_ip6 = false;
	}
}

bool nn_addr_parse(const char *text, nn_addr *out)
{
	nn_addr a = {0};
	char buf[INET6_ADDRSTRLEN + 2];
	size_t n = text ? strlen(text) : 0;
	if (n > 2 && text[0] == '[' && text[n - 1] == ']') {
		++text;
		n -= 2;
	}
	if (!n || n >= sizeof(buf)) {
		return false;
	}
	memcpy(buf, text, n);
	buf[n] = '\0';
	if (inet_pton(AF_INET, buf, a.ip) != 1) {
		if (inet_pton(AF_INET6, buf, a.ip) != 1) {
			return false;
		}
		a.is_ip6 = true;
		nn_addr_normalize(&a);
	}
	*out = a;
	return true;
}

void nn_addr_ip(const nn_addr *addr, char *out, size_t cap)
{
	if (!inet_ntop(addr->is_ip6 ? AF_INET6 : AF_INET, addr->ip, out, cap) && cap) {
		out[0] = '\0';
	}
}

void nn_addr_ip_port(const nn_addr *addr, char *out, size_t cap)
{
	char ip[INET6_ADDRSTRLEN];
	nn_addr_ip(addr, ip, sizeof(ip));
	snprintf(out, cap, addr->is_ip6 ? "[%s]:%u" : "%s:%u", ip, (unsigned)addr->port);
}

bool nn_random_uuid(char out[37])
{
	uint8_t b[16];
	if (RAND_bytes(b, sizeof(b)) != 1) {
		return false;
	}
	b[6] = (uint8_t)((b[6] & 0x0f) | 0x40);
	b[8] = (uint8_t)((b[8] & 0x3f) | 0x80);
	snprintf(out, 37, "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x", b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
	return true;
}
