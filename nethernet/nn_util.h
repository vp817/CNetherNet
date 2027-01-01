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

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct
{
	char *buf;
	size_t len;
} nn_str;

nn_str nn_str_c(const char *s);
nn_str nn_str_n(const char *s, size_t len);
bool nn_str_eq(nn_str a, const char *b);
bool nn_str_ieq(nn_str a, const char *b);
bool nn_str_split(nn_str s, char sep, nn_str *head, nn_str *tail);

size_t nn_base64_encode(const void *data, size_t len, char *out, size_t cap);
size_t nn_base64_decode(const char *data, size_t len, void *out, size_t cap);
size_t nn_base64url_encode(const void *data, size_t len, char *out, size_t cap);
size_t nn_base64url_decode(const char *data, size_t len, void *out, size_t cap);

bool nn_json_find(nn_str json, const char *path, nn_str *token);
char *nn_json_str(nn_str json, const char *path);
bool nn_json_num(nn_str json, const char *path, double *out);

typedef struct
{
	uint8_t ip[16];
	uint16_t port;
	bool is_ip6;
} nn_addr;

bool nn_addr_parse(const char *text, nn_addr *out);
void nn_addr_normalize(nn_addr *addr);
void nn_addr_ip(const nn_addr *addr, char *out, size_t cap);
void nn_addr_ip_port(const nn_addr *addr, char *out, size_t cap);

bool nn_random_uuid(char out[37]);
