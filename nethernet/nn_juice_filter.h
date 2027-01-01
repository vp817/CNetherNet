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

#if defined(_WIN32) || defined(__WIN32__) || defined(_WIN64)
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET nn_juice_socket;
typedef int nn_juice_len;
typedef int nn_juice_size;
typedef char nn_juice_byte;
#else
#include <sys/socket.h>
#include <sys/types.h>
typedef int nn_juice_socket;
typedef ssize_t nn_juice_len;
typedef size_t nn_juice_size;
typedef void nn_juice_byte;
#endif

// Only a STUN Binding error response with code 401. TURN uses 401 to ask for a login and those have another type.
static inline int nn_juice_is_binding_401(const unsigned char *p, nn_juice_len len)
{
	if (len < 20 || p[0] != 0x01 || p[1] != 0x11 || p[4] != 0x21 || p[5] != 0x12 || p[6] != 0xA4 || p[7] != 0x42) {
		return 0;
	}
	for (nn_juice_len i = 20; i + 8 <= len;) {
		nn_juice_len size = (p[i + 2] << 8) | p[i + 3];
		if (p[i] == 0x00 && p[i + 1] == 0x09 && size >= 4) {
			return (p[i + 6] & 7) == 4 && p[i + 7] == 1;
		}
		i += 4 + ((size + 3) & ~(nn_juice_len)3);
	}
	return 0;
}

static inline nn_juice_len nn_juice_recvfrom(nn_juice_socket sock, nn_juice_byte *buf, nn_juice_size size, int flags, struct sockaddr *from, socklen_t *from_len)
{
	const socklen_t room = *from_len;
	nn_juice_len len;
	do {
		*from_len = room;
		len = recvfrom(sock, buf, size, flags, from, from_len);
	} while (len > 0 && nn_juice_is_binding_401((const unsigned char *)buf, len));
	return len;
}

#define recvfrom nn_juice_recvfrom
