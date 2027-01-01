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

#include "nethernet/nn_peer.h"
#include "nethernet/nn_signal.h"
#include "nethernet/nn_thread.h"
#include <rtc/rtc.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct
{
	void (*send)(void *arg, const char *signal);
	void *arg;
	uint64_t id;
	int pc;
	int reliable;
	int unreliable;
	atomic_bool gathered;
	atomic_int open_channels;
	atomic_int answers;
	atomic_int candidates;
	atomic_int error;
	char received[256];
	atomic_int received_len;
} SignalClient;

static void RTC_API signal_client_gathering(int pc, rtcGatheringState state, void *ptr)
{
	(void)pc;
	if (state == RTC_GATHERING_COMPLETE) {
		atomic_store(&((SignalClient *)ptr)->gathered, true);
	}
}

static void RTC_API signal_client_open(int id, void *ptr)
{
	(void)id;
	atomic_fetch_add(&((SignalClient *)ptr)->open_channels, 1);
}

static void RTC_API signal_client_message(int id, const char *message, int size, void *ptr)
{
	SignalClient *c = (SignalClient *)ptr;
	(void)id;
	if (size > 1 && (size_t)size <= sizeof(c->received) && !atomic_load(&c->received_len)) {
		memcpy(c->received, message + 1, (size_t)size - 1);
		atomic_store(&c->received_len, size - 1);
	}
}

static void signal_client_send(SignalClient *c, const char *type, const char *data)
{
	char *text = nn_signal_format(type, c->id, data, strlen(data));
	c->send(c->arg, text);
	free(text);
}

static bool signal_client_offer(SignalClient *c)
{
	rtcConfiguration config = {0};
	rtcDataChannelInit reliable = {0}, unreliable = {0};
	char sdp[8192], offer[8192];
	size_t n = 0;
	config.disableAutoNegotiation = true;
	unreliable.reliability.unordered = true;
	unreliable.reliability.unreliable = true;
	c->pc = rtcCreatePeerConnection(&config);
	rtcSetUserPointer(c->pc, c);
	rtcSetGatheringStateChangeCallback(c->pc, signal_client_gathering);
	c->reliable = rtcCreateDataChannelEx(c->pc, NN_RELIABLE_CHANNEL_LABEL, &reliable);
	c->unreliable = rtcCreateDataChannelEx(c->pc, NN_UNRELIABLE_CHANNEL_LABEL, &unreliable);
	for (int i = 0; i < 2; ++i) {
		int dc = i ? c->unreliable : c->reliable;
		rtcSetUserPointer(dc, c);
		rtcSetOpenCallback(dc, signal_client_open);
		rtcSetMessageCallback(dc, signal_client_message);
	}
	rtcSetLocalDescription(c->pc, "offer");
	for (int i = 0; i < 1000 && !atomic_load(&c->gathered); ++i) {
		nn_thread_sleep_ms(5);
	}
	if (rtcGetLocalDescription(c->pc, sdp, sizeof(sdp)) < 0) {
		return false;
	}
	for (const char *line = sdp; *line; line += strcspn(line, "\n") + 1) {
		size_t len = strcspn(line, "\n") + 1;
		if (strncmp(line, "a=candidate:", 12) && strncmp(line, "a=end-of-candidates", 19)) {
			memcpy(offer + n, line, len);
			n += len;
		}
	}
	offer[n] = '\0';
	signal_client_send(c, NN_SIGNAL_CONNECT_REQUEST, offer);
	for (const char *line = sdp; *line; line += strcspn(line, "\n") + 1) {
		if (!strncmp(line, "a=candidate:", 12)) {
			char candidate[512];
			snprintf(candidate, sizeof(candidate), "%.*s generation 0 ufrag test network-id 1 network-cost 0", (int)strcspn(line, "\r\n") - 2, line + 2);
			signal_client_send(c, NN_SIGNAL_CANDIDATE_ADD, candidate);
		}
	}
	return true;
}

static inline void signal_client_receive(SignalClient *c, nn_str text)
{
	NnSignal signal;
	if (!nn_signal_parse(text, &signal) || signal.connection_id != c->id) {
		return;
	}
	char *data = (char *)malloc(signal.data.len + 1);
	memcpy(data, signal.data.buf, signal.data.len);
	data[signal.data.len] = '\0';
	if (signal.type == NN_SIGNAL_ANSWER) {
		atomic_fetch_add(&c->answers, 1);
		rtcSetRemoteDescription(c->pc, data, "answer");
	} else if (signal.type == NN_SIGNAL_CANDIDATE) {
		atomic_fetch_add(&c->candidates, 1);
		rtcAddRemoteCandidate(c->pc, data, NULL);
	} else if (signal.type == NN_SIGNAL_ERROR) {
		atomic_store(&c->error, atoi(data));
	}
	free(data);
}

static void signal_client_close(SignalClient *c)
{
	if (c->pc > 0) {
		rtcDeleteDataChannel(c->reliable);
		rtcDeleteDataChannel(c->unreliable);
		rtcDeletePeerConnection(c->pc);
	}
}
