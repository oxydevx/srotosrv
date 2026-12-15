# sroto-mtproto-server

C++ gateway that exposes **Telegram MTProto transport over the SRoto protocol**.

Instead of the usual MTProto transport obfuscation, the client establishes a
SRoto session (TLS camouflage + X25519/Ed25519 handshake + ChaCha20-Poly1305
channel) to this server. Inside the protected SRoto channel the client sends a
small CONNECT frame with the target Telegram DC address; the server then relays
raw MTProto TCP bytes in both directions.

This gives MTProto traffic an outer SRoto transport layer (E2E-encrypted
session, traffic padding/cover, ratcheting) while keeping the inner Telegram
MTProto protocol intact.

## Protocol (SMT1)

All SMT1 messages are carried as SRoto application payloads.

### CONNECT (client -> server, first message)

| Field | Size | Value |
|---|---:|---|
| ver | 1 | `0x01` |
| cmd | 1 | `0x01` = CONNECT |
| atyp | 1 | `0x01` IPv4, `0x02` domain, `0x03` IPv6 |
| addr_len | 1 | length of addr |
| addr | N | address bytes |
| port | 2 | big-endian TCP port |

### STATUS (server -> client)

| Field | Size | Value |
|---|---:|---|
| ver | 1 | `0x01` |
| status | 1 | `0x00` OK, `0x01` ERR |

After `OK`, both sides relay raw MTProto TCP stream chunks as SRoto application
messages.

## Build

Requires: CMake >= 3.20, C++20 compiler, OpenSSL 3.0 dev, Linux (SRoto net layer
uses epoll).

```bash
# from this directory (SRoto source expected at ../SRoto)
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DSRTO_DIR=../SRoto
cmake --build build -j
```

## Run

```bash
./build/sroto-mtproto-server --listen 0.0.0.0:7443 --key /var/lib/sroto/server.key
```

Options:

- `--listen HOST:PORT`  listen address (default `0.0.0.0:7443`)
- `--key PATH`          identity key file (32-byte ed25519 seed + 32-byte x25519 private key). Generated on first run.
- `--allow-any-port`    allow forwarding to any TCP port (default: only common Telegram ports 80/88/443/8443/5222/853)
- `--max-sessions N`    max concurrent sessions (default 128)

On first start the server prints its Ed25519 public key and fingerprint. Pin
this key in the client.

## Security notes

- The server is a transport gateway, not a Telegram DC. Inner MTProto crypto is
  still handled by the real Telegram client/server.
- Keep the `server.key` file secret.
- Run behind a firewall; restrict egress to Telegram DC ranges if possible.
- For production, put proper TLS certs on the SRoto TLS layer (see SRoto docs).
