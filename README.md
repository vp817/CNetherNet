# CNetherNet

The reason behind CNetherNet is so that it can be used in other programming languages(or c itself) without needing to write it all again and again in every single programming language(unless that programming language does not support touching stuff outside of its language).

It is written in c so that it can be used in other programming languages through an extension or FFI.

## Projects using CNetherNet

| Project | Language |
| ------- | -------- |
| [NetherNet](https://github.com/ArabSkillsNetwork/NetherNet) | PHP |

If you are using it in your project, open a pull request to add it here.

## What it can do

- [Host a server](#hosting-a-server) over HTTP or HTTPS, on IPv4 and IPv6
- [Connect to other servers](#connecting-to-a-server), also to experiences that [have no address](#servers-without-an-address)
- Show your server as a [LAN game](#lan-games)
- Let [Xbox friends](#joining-through-xbox-friends) join without an open port
- Refuse [banned or not whitelisted players](#bans-and-whitelist) before they connect
- Limit connections per IP and messages per player, and run behind NAT or a reverse proxy ([options](#server-options))

## Building

You need at least CMake 3.22, OpenSSL 3 and a c17/c++17 compiler.

On Debian or Ubuntu:

```sh
sudo apt-get install build-essential cmake libssl-dev
```

On macOS:

```sh
brew install cmake openssl@3
```

Clone with the submodules:

```sh
git clone --recursive https://github.com/vp817/CNetherNet.git
```

Then add it to your own CMake project:

```cmake
add_subdirectory(CNetherNet)
target_link_libraries(your_target PRIVATE nethernet)
```

If CMake can't find OpenSSL on Windows, use `-DOPENSSL_ROOT_DIR` to specify where the OpenSSL installation is.

## Hosting a server

```c
#include <nethernet/nn_peer.h>
#include <stdio.h>
#include <stdlib.h>

int main(void)
{
	// Must be calloc. if you prefer another way of allocating then you would have to zero out the allocated memory.
	NetherNet *nn = calloc(1, sizeof(NetherNet));
	nn->server_information = "{\"name\":\"Dedicated Server\",\"level\":\"Bedrock level\",\"version\":\"1.26.50\",\"protocol\":2177,\"players\":0,\"maxPlayers\":10,\"gameType\":0}";
	nn->operator_key_path = "operator_key.pem";
	nn->operator_domain = "example.com";

	// nn_startup is only for servers.
	if (nn_peer_init(nn) != NN_SUCCESS || nn_startup(nn, "http://0.0.0.0:19132") != NN_SUCCESS) {
		puts("Could not start the server");
		return 1;
	}

	while (true) {
		nn_update_cycle(nn);

		NetherNetEvent ev;
		while (nn_poll_event(nn, &ev)) {
			if (ev.type == NN_EVENT_CONNECTED) {
				printf("%s joined\n", ev.identity.xname);
			} else if (ev.type == NN_EVENT_DATA) {
				printf("%zu bytes from %llu\n", ev.len, (unsigned long long)ev.connection_id);
			} else if (ev.type == NN_EVENT_DISCONNECTED) {
				printf("%llu left\n", (unsigned long long)ev.connection_id);
			}
			nn_free_event(&ev);
		}

		nn_thread_sleep_ms(50);
	}
}
```

`server_information` is what the game shows in the server list. Set `version` and `protocol` to the game version you support, and call `nn_set_server_information` when something changes, like for example the player count.

> [!IMPORTANT]
> The operator key is created on the first start. Back it up and keep using the same file, because clients remember it.

### Events

| Event | Usage |
| ----- | ----- |
| `NN_EVENT_CONNECTED` | The verified name and xuid of the player. If `allow_unauthenticated` is true, then both are empty for players without a verified account. |
| `NN_EVENT_DATA` | When a player sent something. `data` and `len` have one complete payload. |
| `NN_EVENT_DISCONNECTED` | When the connection is gone. |

### Sending data

`nn_send(nn, id, data, len, channel)` sends a payload to a player. The channel is `NN_CHANNEL_RELIABLE` or `NN_CHANNEL_UNRELIABLE`.

To kick someone use `nn_disconnect(nn, id)`. What you sent before it still arrives as long as you keep calling `nn_update_cycle`.

### Stopping

Call `nn_destroy(nn)` and free up the allocated memory after that(we dont manage the nethernet memory, you do). This can take up to 3 seconds, because it waits for players to get what was already sent.

### Listening addresses

`nn_startup` takes one address or several separated by commas, for example `http://0.0.0.0:19132,http://[2001:db8::1]:19132`. `[::]` accepts both IPv4 and IPv6. For `https://`, set `tls_cert_path` and `tls_key_path` first.

## Connecting to a server

Call `nn_peer_init` first to initialize the initial stuff.

```c
NetherNetClientConfig cfg = {0};
cfg.server_url = "http://play.example.com:19132";
cfg.game_server_token = token;
cfg.client_key_pem = key;

uint64_t id;
char fingerprint[96];
NetherNetResult result = nn_client_connect(nn, &cfg, &id, fingerprint, sizeof(fingerprint));
```

`nn_client_connect` blocks until the connection is open or fails. It blocks for 15 seconds at most unless you set `timeout_ms`. After that you use the same events and `nn_send` as on a server.

`game_server_token` is the player's login token and `client_key_pem` is the P-384 private key it was made for, as PEM text. If the server doesn't check accounts you can leave both out.

The `fingerprint` you get back is a SHA-256 hash of the server's key. Save it and set it as `expected_fingerprint` the next time if you want to be sure it is still the same server.

Servers that don't send an identity are refused unless you set `allow_missing_identity`.

To only read the server info, call `nn_query(nn, "http://play.example.com:19132")`. It returns the JSON, or `NULL` if the server didn't answer. `free` it when you are done.

### Servers without an address

Some experiences in the game's server tab have no ip and port, there is only a NetherNet id. To join one you have to go through the signaling service:

```c
NetherNetSignalingConfig signaling = {0};
signaling.type = NN_SIGNALING_JSON_RPC;
signaling.url = "wss://...";      // signalingUri of the service
signaling.token = "MCToken ...";  // Authorization header

cfg.signaling = &signaling;
cfg.server_network_id = "...";    // netherNetId of the server
```

`server_url` is not used here, and the service is only needed until the connection is open. Its relay servers are not used, so the server itself has to be reachable.

If you get `NN_SIGNALING_FAIL`, the service could not be reached or it didn't accept the token. It is also the result when the service closes the connection too early. An id that nobody has ends in `NN_TIMEOUT`.

## LAN games

Call `nn_lan_start(nn, 0)` after `nn_startup` and the server shows up as a LAN game for everyone on the same network. `nn_lan_stop(nn)` hides it again.

The game only looks on UDP port 7551, so one server per machine can use it. If the port is taken you get `NN_LISTEN_FAIL`. Minecraft uses it too, but on Windows the server can still start next to it. Players without an account need `allow_unauthenticated`.

> [!WARNING]
> Do not open UDP 7551 to the internet, this is only for local networks.

## Joining through Xbox friends

Friends can join through the Xbox signaling service even if you have no open port. Start it after `nn_startup`:

```c
NetherNetSignalingConfig cfg = {0};
cfg.type = NN_SIGNALING_JSON_RPC;  // NN_SIGNALING_WEBSOCKET for the older service
cfg.url = "wss://...";             // signalingUri of the service
cfg.token = "MCToken ...";         // Authorization header
cfg.network_id = "1234567890";     // same id as in the Xbox session
nn_signaling_start(nn, &cfg);
```

It connects in the background and `nn_signaling_status(nn)` tells you how it is going. On `NN_SIGNALING_UNAUTHORIZED` or `NN_SIGNALING_DISCONNECTED`, get a new token and start it again. Players who are already in stay connected.

Leave `ice_port` at 0 for this. Joining without an open port works because of the relay servers, and those can't be used with a fixed port.

Your program has to do the Microsoft login and get the token. It also has to create the Xbox session, because that is what puts the server in the friends list. Use a separate account for the server. The service only keeps one connection per account, and only Xbox friends of that account see the server.

These parts of the session are needed to join:

```json
{
	"TransportLayer": 2,
	"SupportedConnections": [
		{ "ConnectionType": 7, "HostIpAddress": "", "HostPort": 0, "NetherNetId": "1234567890", "PmsgId": "..." }
	],
	"nonces": { "<xuid of the player>": "<16 random hex characters>" }
}
```

`PmsgId` is the `pmid` inside the token (the part after `MCToken` is a JWT). The game sends its messages to that id.

Every time a player joins the session you have to add a code for them to `nonces`. Until then their game stays at "Connecting to multiplayer game" and your server doesn't see them.

## Bans and whitelist

You can refuse players during signaling, before there is any WebRTC connection. All of it is off by default, so filling a list does nothing until you turn its check on with `nn_acl_set_policy`:

```c
const char *banned[] = { "SomePlayer" };
nn_acl_set(nn, NN_ACL_BANNED_NAMES, banned, 1);

const char *allowed[] = { "Friend1", "Friend2" };
nn_acl_set(nn, NN_ACL_WHITELIST, allowed, 2);
nn_acl_set_whitelist_enabled(nn, true);

nn_acl_set_capacity(nn, players_online, max_players);
nn_acl_set_policy(nn, true, true, true); // banned, not whitelisted, full
```

`NN_ACL_BANNED_IPS` takes IP addresses. Each `nn_acl_set` call replaces the whole list, and upper or lower case in names does not matter. Call `nn_acl_set_capacity` again when the player count changes.

## Server options

Set these on the `NetherNet` struct before `nn_startup`. Leave a limit at 0 to use its default.

| Option | Default | Use |
| ------ | ------- | --- |
| `allow_unauthenticated` | `false` | Accept players without a verified account. The server can then also start without internet. |
| `ice_port` | random ports | One UDP port for all game traffic, so you can open it in a firewall. |
| `advertise_addresses` | none | Public IPs to offer when the server is behind NAT, Docker or a cloud VM. Comma separated, 8 at most. |
| `mtu` | automatic | Try 1000 or 900 if players on VPN or mobile data can't finish joining. |
| `trusted_proxies` | none | IPs of your reverse proxies. Comma separated, 16 at most. |
| `real_ip_header` | `X-Forwarded-For` | The header those proxies put the player's IP in. |
| `max_pending` | 256 | Players joining at the same time. |
| `max_pending_per_ip` | 8 | The same, for one IP. |
| `max_connections_per_ip` | 32 | Connections from one IP. |
| `max_messages_per_sec` | 1000 | Messages one player may send per second, with a burst of 4 seconds. Players over it are disconnected. -1 turns it off. |

## Tests

```sh
cmake -S . -B build -DBUILD_NETHERNET_TESTS=TRUE -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
```

[server_test.c](tests/server_test.c) is a server you can join from the game. [client_test.c](tests/client_test.c) connects a client to a server in the same process and sends data both ways.

## Debugging

Set the environment variable `NN_DEBUG=1` to print what the library is doing to stderr. `2` and `3` also print the libdatachannel logs.

## License

[MIT](LICENSE)
