# Pokémon Sword 1.3.2: LDN/Pia implementation

Sword uses local wireless through `ldn_mitm` and Pia v4 for this integration. This is not NEX and does not provide Nintendo Switch Online connectivity.

## Host command

Build and run:

```sh
LDN_HOST_IP=192.168.1.20 cargo run -p rustendo -- ldn-mitm
```

The host binds UDP and TCP port 11452 for the `ldn_mitm` control protocol and UDP 12345 for Pia. It responds to the Pia station handshake and maintains the local-session/initial mesh table. Set `LDN_HOST_IP` to the LAN IPv4 address reachable by all clients. Optional settings:

- `LDN_MODE`: `link-trade` (default), `max-raid`, or `dynamax-adventure`; selects the documented local scene unless `LDN_SCENE_ID` overrides it.
- `LDN_HOST_NAME`: advertised host display name (default `Rustendo`).
- `LDN_HOST_PLAYER_ID`: optional Rustendo account PID for host-only presence reporting. Also set `RUSTENDO_INTERNAL_KEY`; presence uses the Sword title ID directly and does not change `NEX_TITLE_ID`.
- `LDN_BIND`: bind interface/address (default `0.0.0.0`).
- `LDN_SCENE_ID`: local scene (default 60001, Link Trade).
- `LDN_APP_VERSION`: advertisement app version (default 7).
- `LDN_MAX_PARTICIPANTS`: maximum LDN nodes including the host (default 2; range 2–8).
- `LDN_APP_DATA_HEX`: override the generated 0x180-byte Sword application advertisement.

The default advertisement is a minimal Link Trade-shaped advertisement with a random network id and session seed. `LDN_HOST_NAME` configures the LDN node name, not the full in-game profile. It does not include a real player profile or link-code state. Use an exact advertisement captured from a compatible client/host for retail validation. Max Raid and Dynamax Adventure scene selection is configurable, but they still require their own scene-specific advertisement payloads; setting `LDN_MODE` alone does not make those modes playable.

## Implemented

- UDP `Scan` / `ScanResp` framing, including ldn_mitm zero-run compression.
- TCP `Connect` / `SyncNetwork` framing with a persistent association socket.
- 0x480-byte `NetworkInfo`, eight 0x40-byte node slots, host node identity and join/leave updates.
- Sword Pia v4 packet authentication/decryption and encryption, SEAD/AES-128-ECB session-key derivation, source-MAC-derived IV, v4 message framing parser/encoder and zlib decoding.
- Pia 0x14 station connection request/response, 0x24 local-session update/ack, and the initial 0x18 mesh join response/update bootstrap.
- Binary registration, `ldn-mitm` command, direct codec dependencies, configurable LDN scene mode and advertised host node name.
- Optional Sword-title host presence reporting using `LDN_HOST_PLAYER_ID` and `RUSTENDO_INTERNAL_KEY`; existing NEX presence startup remains title-configured as before.

## Not yet complete / important limits

This is an initial server transport implementation, not end-to-end Sword multiplayer. In particular:

- Pia reliable windows (0x7C / 0x80), retransmission/ack sequencing, mesh leave/migration, RTT keep-alives, fragmentation, and peer-to-peer packet routing are not implemented.
- The host does not yet provide a transparent layer-2 peer relay. Clients must be able to exchange their Pia UDP datagrams directly on the advertised LAN addresses; a normal UDP proxy changes the source address used in Pia's AES-GCM IV.
- No Link Trade RPC/protobuf handlers, Max Raid, Dynamax Adventure, or Link Battle application handlers are implemented here.
- The generated blank advertisement is not a substitute for a retail Sword capture. The game expects valid player profile data and scene-specific state.
- A successful codec/unit test does not prove two retail clients can join or play.

Do not advertise this as complete or retail-verified until two Sword 1.3.2 clients complete discovery, TCP association, Pia 0x14/0x24 station establishment, reliable message exchange and the selected game mode.

The shared NEX services remain separate and unchanged for other games.
