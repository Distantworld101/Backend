# Pokémon Sword 1.3.2: LDN/Pia implementation

Sword uses local wireless through `ldn_mitm` and Pia v4 for this integration. This is not NEX and does not provide Nintendo Switch Online connectivity.

## Host command

Build and run:

```sh
LDN_HOST_IP=192.168.1.20 cargo run -p rustendo -- ldn-mitm
```

The host binds UDP and TCP port 11452 for the `ldn_mitm` control protocol and UDP 12345 for Pia. It responds to the Pia station handshake and maintains the local-session/initial mesh table. Set `LDN_HOST_IP` to the LAN IPv4 address reachable by all clients. Optional settings:

- `LDN_MODE`: `link-trade` (default), `link-battle`, `max-raid`, or `dynamax-adventure`; selects the documented local scene unless `LDN_SCENE_ID` overrides it. `link-battle` requires an explicit capture-verified `LDN_SCENE_ID` because no verified local scene value is encoded here.
- `LDN_HOST_NAME`: advertised host display name (default `Rustendo`).
- `LDN_PIA_RELAY=1`: advertise each joined station at the host's `LDN_HOST_IP` and route its Pia traffic through the host UDP socket. This is for clients on distinct public source IPs; clients behind the same public IP should use direct LAN mode because the current station lookup keys relay peers by source IP.
- `LDN_PIA_RETRY_MS`: retransmission interval for host-generated reliable responses (default 500 ms).
- `LDN_HOST_PLAYER_ID`: optional Rustendo account PID for host-only presence reporting. Also set `RUSTENDO_INTERNAL_KEY`; presence uses the Sword title ID directly and does not change `NEX_TITLE_ID`.
- `LDN_BIND`: bind interface/address (default `0.0.0.0`).
- `LDN_SCENE_ID`: local scene (default 60001, Link Trade).
- `LDN_APP_VERSION`: advertisement app version (default 7).
- `LDN_MAX_PARTICIPANTS`: maximum LDN nodes including the backend node (default 3 for Link Trade, 5 for Link Battle/Max Raid/Dynamax Adventure; range 2–8). The backend coordinator occupies one LDN node; the defaults reserve one additional node beyond the intended two- or four-console party.
- `LDN_APP_DATA_HEX`: override the generated 0x180-byte Sword application advertisement.

The default advertisement is a minimal Link Trade-shaped advertisement with a random network id and session seed. `LDN_HOST_NAME` configures the LDN node name, not the full in-game profile. It does not include a real player profile or link-code state. Use an exact advertisement captured from a compatible client/host for retail validation. Link Battle scene selection is configurable but requires a verified scene ID. Max Raid and Dynamax Adventure scene selection is configurable, but they still require their own scene-specific advertisement payloads; setting `LDN_MODE` alone does not make those modes playable.

## Implemented

- UDP `Scan` / `ScanResp` framing, including ldn_mitm zero-run compression.
- TCP `Connect` / `SyncNetwork` framing with a persistent association socket.
- 0x480-byte `NetworkInfo`, eight 0x40-byte node slots, host node identity and join/leave updates.
- Sword Pia v4 packet authentication/decryption and encryption, SEAD/AES-128-ECB session-key derivation, source-MAC-derived IV, v4 message framing parser/encoder and zlib decoding.
- Pia 0x14 station connection request/response, 0x24 local-session update/ack, and the initial 0x18 mesh join response/update bootstrap.
- Pia v4 reliable frame parsing, bounded (64-frame) out-of-order receive buffering, start/end-flag fragment reassembly, cumulative acknowledgements for host-addressed 0x7C/0x80 and mesh-port-1 traffic, retransmission of host-generated reliable replies, and RTT request responses.
- Sync-holder dispatch only after a complete 0x7C application message has been reassembled; individual fragments are no longer interpreted as standalone game messages.
- Optional UDP hub routing: when `LDN_PIA_RELAY=1`, station locations advertise the host endpoint and the host authenticates each incoming packet against the station MAC before forwarding it to the addressed peer. Relayed packets are re-encrypted under the host MAC while preserving their inner Pia source/destination IDs.
- Stateful sync-framework ping rounds for holders 97, 110, 120, and 130, followed by the measured BlockDataHolder result/imReady exchange (message 60000).
- Binary registration, `ldn-mitm` command, direct codec dependencies, configurable LDN scene mode and advertised host node name.
- Optional Sword-title host presence reporting using `LDN_HOST_PLAYER_ID` and `RUSTENDO_INTERNAL_KEY`; existing NEX presence startup remains title-configured as before.

## Not yet complete / important limits

This is an initial server transport implementation, not end-to-end Sword multiplayer. In particular:

- Reliable receive reordering is bounded to 64 queued frames and a 1 MiB reassembled message; the complete retail reset, stream-reinitialization, and selective-ack edge cases still need capture-based validation. Host-generated replies still use a fixed retry interval rather than RTT-adaptive retransmission.
- Mesh leave is answered, but host migration and complete mesh teardown are not implemented.
- `LDN_PIA_RELAY=1` currently requires each relay client to have a distinct public source IP. Same-NAT clients should use direct LAN mode. The default mode continues to advertise each client's own address for direct local peer-to-peer traffic.
- The relay is an authenticated Pia-aware UDP hub, not a layer-2 bridge. It preserves station identity by validating the sender's source-MAC-derived GCM IV and re-encrypting for the advertised host address.
- The server handles the common sync ping/block handshake, the 0x84 snapshot fragment ACK/reassembly and optional static host-snapshot transfer, and relays game traffic. It does not yet emulate the full Link Trade RPC state machine, PK8 offer/accept flow, confirmation ladder, Max Raid, Dynamax Adventure, or Link Battle application logic. Those modes rely on two real game clients exchanging their own application messages through direct or relayed Pia transport.
- The generated blank advertisement is not a substitute for a retail Sword capture. The game expects valid player profile data and scene-specific state.
- A successful codec/unit test does not prove two retail clients can join or play.

Do not advertise this as complete or retail-verified until two Sword 1.3.2 clients complete discovery, TCP association, Pia 0x14/0x24 station establishment, reliable message exchange and the selected game mode.

The shared NEX services remain separate and unchanged for other games.

## How game traffic is handled

The backend is an LDN/Pia coordinator and packet relay, not a running copy of Sword. It handles station setup, reliable delivery for its own sync responses, and the common sync-holder handshake. In relay mode, it forwards the consoles' Link Trade, Link Battle, Max Raid, and Dynamax Adventure application messages end-to-end; the consoles still execute their own game-mode state machines.

A virtual host cannot invent a valid trainer profile, party snapshot, or PK8 offer. The default advertisement is intentionally minimal. A server that must act as the actual in-game trade/raid host still needs a captured valid profile/advertisement, a matching 3456-byte host snapshot, a valid party PK8 offer, and the remaining application state machines. Until those are supplied and the remaining application state machines are implemented, this should be treated as multiplayer transport groundwork, not a verified standalone trade/raid host.

## Protocol references

The v4 reliable-window, broadcast-transfer, and Sword/Shield game-message layouts are cross-checked against the public [pokeldn Pia documentation](https://decryptu.github.io/pokeldn/pia.html), [Sword/Shield session notes](https://decryptu.github.io/pokeldn/swsh_session.html), [Link Trade protocol notes](https://decryptu.github.io/pokeldn/swsh_trade.html), and [Max Raid protocol notes](https://decryptu.github.io/pokeldn/swsh_raid.html). Those references are protocol research, not evidence that this backend has passed retail-client validation.
