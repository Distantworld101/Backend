# Pokémon Sword (version 1.3.2): LDN/Pia local wireless

## Correct transport

This integration targets **local-wireless multiplayer through `ldn_mitm`**, not Nintendo's
NEX internet service. Sword does not need a NEX access key for this path. Do not configure
Sword to use Rustendo's `nex-auth` or `nex-secure` services, and do not attempt NEX ticket
granting or a NEX PRUDP Lite handshake as part of this local-wireless integration.

The layers are distinct:

1. `ldn_mitm` provides local-network discovery and station association.
2. The host handles the LDN-over-IP transport: UDP discovery (`Scan` / `ScanResp`) and
   TCP station association (`Connect` / `SyncNetwork`), conventionally on port 11452.
3. Once associated, Sword's game-level Pia v4 protocol carries trade, raid, and adventure
   traffic between peers. LDN association is not itself a Pia session handshake.

The documented IP-host flow uses a 10-byte LAN packet header, a 0x480-byte
`NetworkInfo` discovery response, and a 0x40-byte `NodeInfo` connect payload. The TCP
connection remains open after `SyncNetwork`; forwarding UDP discovery alone is insufficient
to join a room. The host must advertise a reachable node-0 address, and the network/session
identifiers and Pia key derivation must agree or peers may associate but silently drop Pia
traffic.

## Sword profile

- Application title ID: `0100ABF008968000`.
- Target update: `1.3.2`.
- Pia protocol version: `4`.
- Pia game key: `p1frXqxmeCZWFv0X`.
- LDN passphrase:
  `W3GoSMEn7RIIUQ89rzqBHGhGferRNb7k18ZBq2aNuj8Us9RO9Q9JYyGOZlLy8MYL`.

The Pia game key and LDN passphrase serve different protocol layers. Neither is a NEX
access key. These public game constants are kept in `pokemon_sword.rs`; no NEX credential
is required or stored for the Sword LDN profile.

## Game modes and current implementation status

The lobby-policy module currently models roster and lifecycle rules for Link Battles,
Max Raid Battles, and Dynamax Adventures. It is **not** a working LDN/Pia server and does
not establish retail-client connectivity.

Not yet implemented or validated in this repository:

- LDN LAN packet codec and UDP discovery responder.
- TCP `Connect` / `SyncNetwork` association server and live station table.
- Correct `NetworkInfo`, `NodeInfo`, session ID, SSID, and Pia session-key derivation.
- Sword Pia v4 framing, encryption, reliability, fragmentation, and peer routing.
- Link Trade, Max Raid, and Dynamax Adventure game-message handlers and retail-client tests.
- Link Battle protocol support; public reverse-engineering references do not document a
  working Sword/Shield Link Battle implementation.

Do not treat the existing lobby state-machine unit tests as protocol or retail compatibility
tests. End-to-end validation requires at least two Sword 1.3.2 clients using local wireless
with `ldn_mitm`, with packet captures confirming discovery, TCP association, Pia session
establishment, and each supported mode.

## Running alongside Rustendo

The existing `nex-auth` and `nex-secure` subcommands remain available for other titles,
including the existing ACNH profile. They are not part of Sword local wireless. The current
repository does not yet expose a production-ready Sword LDN host command; use a compatible
`ldn_mitm` host/relay implementation until the LDN/Pia server is implemented here.
