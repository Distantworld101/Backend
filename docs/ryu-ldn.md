# Ryubing RyuLDN server

Rustendo exposes a separate `ryu-ldn` command for the RLDN v1 TCP matchmaking
protocol used by Ryubing/Ryujinx. This is **not** the Switch `ldn_mitm` service
used by the existing Pokémon Sword/Pia implementation.

## Run

```sh
RYULDN_BIND=0.0.0.0:24872 cargo run -p rustendo -- ryu-ldn
```

The default listener is TCP `0.0.0.0:24872`. Configure Ryubing's custom LDN
server address to the Rustendo host and port `24872`, with multiplayer mode
set to **RyuLDN** (not LdnMitm). Open TCP port 24872 in the host firewall.

## Implemented in this first server pass

- RLDN v1 framing: `RLDN` magic, packet type, protocol version, little-endian
  payload length, and bounded payload reads.
- Client initialization and server-assigned session/MAC identity.
- Public room creation from the RyuLDN CreateAccessPoint packet, including the
  0x480-byte LDN NetworkInfo and appended advertise data.
- Room scanning and scan terminators.
- Joining a room by session ID, participant capacity checks, and local
  communication version checks.
- Connected and SyncNetwork notifications, participant node updates, and room
  cleanup on client disconnect.
- Passphrase storage/filtering and ping replies.
- Unit tests for wire header and node layout.

## Current limitations — not yet internet-playable

This is an initial **LAN/direct-IP matchmaking implementation**, not a complete
replacement for Ryubing's official LdnServer. It does not yet implement the
RyuLDN P2P proxy protocol (ProxyConfig, ProxyConnect, ProxyData, proxy token
exchange), NAT traversal/UPnP, external proxy authentication, or the server's
complete moderation, rejection, and timeout behavior. As a result, it should
only be used where clients can directly reach one another at the IP addresses
advertised in their node records (typically the same LAN). Setting the custom
server address alone will not make players behind unrelated NATs communicate.

The implementation also needs a build/test pass against the pinned Ryubing
client and two real emulator instances. In particular, validate packet field
offsets and endianness against the exact Ryubing revision in use, verify
password-protected room discovery, and test host departure while guests remain.
Do not advertise this as complete online multiplayer until the proxy path and
cross-network tests pass.

The existing `ldn-mitm` command and Pokémon Sword Pia implementation are
unchanged and remain separate.
