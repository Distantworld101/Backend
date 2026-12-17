# Ryujinx compatibility plan for Pokémon Sword

## Important compatibility boundary

Rustendo's existing `ldn-mitm` command is **not currently a Ryujinx RyuLDN matchmaking server**.

There are three different paths that must not be conflated:

1. **Ryujinx RyuLDN**: internet matchmaking between Ryujinx instances. It speaks the RLDN TCP protocol and uses a matchmaking server to create, scan, join, and proxy game networks.
2. **Ryujinx `ldn_mitm`**: local-network compatibility with a CFW Switch / other clients on the same network. This is not a configurable remote Rustendo endpoint.
3. **Rustendo `ldn-mitm`**: the current Rustendo command implements a Switch `ldn_mitm`-style Scan/Connect/SyncNetwork control plane plus Pia v4 station setup. Its TCP/UDP port 11452 and Pia UDP port 12345 do not make it RyuLDN-compatible.

Do not tell Ryujinx users to select RyuLDN and enter the Rustendo host address: the emulator's RyuLDN client uses the RLDN protocol, not Rustendo's existing control protocol. Likewise, selecting `ldn_mitm` does not configure a remote matchmaking server.

## Target

Support Pokémon Sword 1.3.2 (title ID `0100ABF008968000`) between two or more Ryujinx instances, with Rustendo managing matchmaking and forwarding local-wireless traffic. Preserve the existing LDN/Pia design and do not introduce NEX or a NEX access key.

## Ordered implementation plan

### Phase 1 — RyuLDN transport compatibility (required before emulator testing)

Implement a separate RyuLDN listener/adapter. Do not change the existing Switch `ldn-mitm` wire protocol. The initial control-plane listener is available as `rustendo ryujinx-ldn`, listening on TCP `0.0.0.0:24872` by default; configure `RYUJINX_LDN_BIND` and `RYUJINX_LDN_PORT` to override it.

The RyuLDN framing contract, as implemented by the Ryubing LdnServer reference, is:

- TCP stream.
- 10-byte `LdnHeader` followed by `DataSize` bytes (packed `uint32 magic`, `uint8 type`, `uint8 version`, `int32 dataSize`).
- Magic `RLDN` (little-endian integer `0x4e444c52`).
- Protocol version 1.
- Packet type byte and payload-size field.
- Support fragmented TCP reads and multiple complete packets in one read.
- Reject invalid magic/version, oversized payloads, and malformed packet payloads.

The initial server implements TCP framing and control-plane handling for Initialize, Passphrase, CreateAccessPoint (public/private), SetAcceptPolicy, SetAdvertiseData, Scan, Connect (public/private), Reject, Disconnect, and Ping. It emits Initialize/Connected/SyncNetwork/ScanReply/ScanReplyEnd/NetworkError responses. The RyuLDN proxy packet family (ProxyConfig/ProxyConnect/ProxyConnectReply/ProxyData/ProxyDisconnect and external proxy negotiation) is recognized but deliberately not forwarded until the separate proxy phase is implemented.

The Ryubing reference implementation is the protocol oracle for packet IDs, packed structure layouts, field sizes, and lifecycle behavior: https://github.com/Ryubing/LdnServer

### Phase 2 — complete matchmaking and room state

- Key rooms by game/title identity and session identity.
- Filter scans by local communication ID, scene ID, session ID, SSID, and network type.
- Enforce passphrases and game-version compatibility.
- Allocate virtual IPv4 addresses and stable node IDs.
- Maintain the owner, connected-node list, accept policy, and advertisement data.
- Correctly handle room owner disconnect, join rejection, stale rooms, and reconnects.

### Phase 3 — game packet proxy

Implement the RyuLDN proxy packet family (proxy configuration, connect, connect reply, data, disconnect) and route packets only between members of the same room. Validate claimed source addresses and prevent one client from impersonating another. Support both direct P2P and server-proxy paths; begin with server-proxy because it is deterministic for CI and NATed clients.

### Phase 4 — bridge into the existing Sword Pia host

Only after phases 1–3 pass protocol tests, bridge each RyuLDN room to the existing Sword LDN/Pia station layer. Keep room identity, virtual IP/node identity, and Pia station identity consistently mapped. Avoid double-forwarding when direct P2P is selected.

### Phase 5 — two-client emulator verification

Use two independent Ryujinx instances, same Sword 1.3.2 update and compatible saves:

1. Both clients initialize and authenticate to the RyuLDN listener.
2. Host creates a local-wireless room.
3. Guest scans and sees the host's Sword advertisement.
4. Guest connects; both receive consistent network state.
5. Both clients exchange proxy packets.
6. Both clients complete Pia station/session setup.
7. Both reach the in-game local Y-Comm interaction.

Capture sanitized protocol traces and add regression fixtures. Do not use proprietary game dumps, private keys, or personal save data in the repository.

### Phase 6 — Link Trade gameplay

After transport and lobby verification, implement/verify the Sword 1.3.2 Link Trade RPC flow, valid trainer/profile snapshots, valid PK8 offers, acceptance/confirmation sequence, completion, and disconnect recovery. A successful room join is not proof that trading works.

## Ryujinx client settings for local diagnostics

For current Ryubing builds, use a version that includes LDN support. Create a named emulator profile, use the same game version, keep Guest Internet Access disabled for local-wireless LDN, and allow the emulator through the firewall. RyuLDN is the internet matchmaking mode; `ldn_mitm` is the same-network Switch/LDN path. These settings are for diagnostics only and do not make the current Rustendo listener RyuLDN-compatible.

Reference: https://github.com/Ryubing/docs/blob/main/docs/guides/ldn-guide.md

## Completion criteria

Do not mark Ryujinx support complete until automated protocol tests pass and two real Ryujinx clients complete discovery, join, proxy traffic, Pia setup, and a Sword Link Trade. The existing Switch `ldn-mitm` command must continue to pass its current tests independently.
