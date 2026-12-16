# Pokémon Sword 1.3.2: LDN/Pia implementation

Sword uses local wireless through `ldn_mitm` and Pia v4 for this integration. This is not NEX and does not provide Nintendo Switch Online connectivity.

## Host command

Build and run:

```sh
LDN_HOST_IP=192.168.1.20 cargo run -p rustendo -- ldn-mitm
```

The host binds UDP and TCP port 11452 for the `ldn_mitm` control protocol and UDP 12345 for Pia. Set `LDN_HOST_IP` to the LAN IPv4 address reachable by all clients. Optional settings:

- `LDN_BIND`: bind interface/address (default `0.0.0.0`).
- `LDN_SCENE_ID`: local scene (default 60001, Link Trade).
- `LDN_APP_VERSION`: advertisement app version (default 7).\n- `LDN_MAX_PARTICIPANTS`: maximum LDN nodes including the host (default 2; range 2–8).
- `LDN_APP_DATA_HEX`: override the generated 0x180-byte Sword application advertisement.

The default advertisement is a minimal Link Trade-shaped advertisement with a random network id and session seed. It does not include a real player profile or link-code state. Use an exact advertisement captured from a compatible client/host for retail validation. Max Raid and Dynamax Adventure require their own scene-specific advertisement payloads and are not configured by the default.

## Implemented

- UDP `Scan` / `ScanResp` framing, including ldn_mitm zero-run compression.
- TCP `Connect` / `SyncNetwork` framing with a persistent association socket.
- 0x480-byte `NetworkInfo`, eight 0x40-byte node slots, host node identity and join/leave updates.
- Sword Pia v4 packet header validation, SEAD/AES-128-ECB LDN session-key derivation, AES-128-GCM authentication/decryption, source-MAC-derived IV, and v4 message framing parser.
- Pia messages are decoded and logged with protocol, port, source, destination and payload length.

## Not yet complete / important limits

This is an initial server transport implementation, not end-to-end Sword multiplayer. In particular:

- Pia v4 currently authenticates and parses incoming messages but does not yet implement the Pia mesh station protocol (0x14), local protocol (0x24), acknowledgements, reliable delivery, fragmentation, keep-alives, or host migration.
- The host does not yet relay client datagrams at layer 2. A normal UDP proxy changes the source address used in Pia's AES-GCM IV; transparent peer forwarding needs a correct LDN virtual network/raw packet path, not naive UDP forwarding.
- No Link Trade RPC/protobuf handlers, Max Raid, Dynamax Adventure, or Link Battle application handlers are implemented here.
- The generated blank advertisement is not a substitute for a retail Sword capture. The game expects valid player profile data and scene-specific state.
- A successful codec/unit test does not prove two retail clients can join or play.

Do not advertise this as complete or retail-verified until two Sword 1.3.2 clients complete discovery, TCP association, Pia 0x14/0x24 station establishment, reliable message exchange and the selected game mode.

The shared NEX services remain separate and unchanged for other games.
