# Pokémon Sword (version 1.3.2)

## Verified identity and protocol facts

- Application title ID: `0100ABF008968000`.
- Target retail update: `1.3.2`.
- Rustendo profile selector: `NEX_GAME=pokemon-sword`.
- Switch NEX uses PRUDP Lite over a TLS WebSocket. This is distinct from the peer-to-peer Pia protocol.
- Sword/Shield use Pia protocol version 4 for the documented local-wireless Link Trade path.

## NEX access key and handshake status

**The Sword NEX access key is not verified.** It is not the title ID, the Pia game key, or the LDN passphrase. NEX access keys are title-specific and are used by the transport's packet-signature/checksum machinery; they must be read from the relevant game's client configuration or confirmed from an authorized retail-client trace. No Sword NEX access key was found in the public Sword/Shield protocol references consulted for this implementation.

Do not substitute ACNH's `v43a10em`, another game's key, or the Pia game key below. Rustendo intentionally requires `NEX_ACCESS_KEY` at runtime and does not commit a guessed value.

The current shared NEX auth and secure implementations support PRUDP Lite/WebSocket and the ticket-granting flow, but their supported-function values and RMC behavior are currently based on existing generic/ACNH validation. They have **not** been verified against a Sword 1.3.2 client handshake. A successful Rustendo unit test with a synthetic client is not proof of retail Sword compatibility.

Configure the title-specific value only as a protected runtime secret:

```sh
NEX_GAME=pokemon-sword
NEX_ACCESS_KEY='<verified Sword NEX access key>'
NEX_SECURE_KEY='<random secret of at least 16 characters>'
NEX_SECURE_URL='wss://<your-host>:60001'
NEX_TRANSPORT=websocket
NEX_CERT_FILE='data/certs/server.pem'
NEX_KEY_FILE='data/certs/server.key'
```

Start `rustendo nex-auth` and `rustendo nex-secure` as separate processes with the same title-specific NEX access key, secure key, certificate configuration, and account signing-key environment. The game must be configured to reach these endpoints through an authorized endpoint-redirection/configuration mechanism.

## Do not confuse the Pia/LDN keys with NEX

Public Sword/Shield reverse-engineering notes identify these values for the local-wireless path:

- Pia game key: `p1frXqxmeCZWFv0X` (16 ASCII bytes).
- LDN passphrase: `W3GoSMEn7RIIUQ89rzqBHGhGferRNb7K18ZBq2aNuj8Us9RO9Q9JYyGOZlLy8MYL` (64 bytes).
- Link Trade local-communication ID: `0x0100ABF008968000`.
- Pia protocol version: `4`.

These values are used by Pia/LDN local-wireless cryptography and discovery. They do **not** authenticate a client to the NEX auth or secure server and cannot be used as `NEX_ACCESS_KEY`. Rustendo does not yet implement the Switch LDN radio/network layer.

## Matchmaking and Link Trade

The Rustendo NEX crate already contains generic MatchMaking/MatchmakeExtension handlers, session creation/joining, browse criteria, participant notifications, station registration, NAT traversal hooks, and simulated two-client unit tests. Those tests validate the server's internal session lifecycle; the crate itself marks several wire layouts and method numbers as not yet checked against a Switch capture. They do not validate Sword's exact requests.

Public Sword/Shield Link Trade documentation describes the game-level Pia flow after two stations are associated: exchange 3456-byte player snapshots using protocol `0x84`; acknowledge fragments and transfers; then exchange trade RPCs, offers, readiness, acceptances, and the confirmation ladder. This game-level protocol is separate from NEX matchmaking. The documented local trade session uses scene `60001`, a two-player capacity, and application version `7`; those local-wireless values must not be assumed to be NEX MatchmakeSession fields without a retail online trace.

### Required evidence before implementing Sword-specific RMC handlers

1. A Sword 1.3.2 client trace showing the auth WebSocket handshake, SYN/CONNECT exchange, ticket request, and secure-server CONNECT. Redact bearer/id tokens, tickets, session keys, account IDs, and personal station addresses before sharing.
2. A trace of both clients creating/searching/joining a Link Trade, including RMC protocol ID, method ID, and parameter/response bytes. Remove authentication material and personal identifiers.
3. The title-specific NEX access key confirmed from the authorized client configuration or a known-good handshake. Keep it in a secret manager or environment variable, never in Git.
4. Two-client validation showing both clients receive the same gathering/session key, receive participant notifications, obtain the correct host station URL, complete NAT negotiation, and establish the Pia connection.
5. A retail trade test confirming the snapshot exchange and trade state machine complete without corrupting either save.

Without those captures, implementing guessed Sword-specific method numbers or payload layouts would risk a server that appears to match clients but fails at the Pia connection or trade screen.

## Current implementation status

- [x] Add a versioned Sword title profile and select its title ID with `NEX_GAME=pokemon-sword`.
- [x] Reuse the shared NEX auth and secure transport entry points.
- [x] Confirm public Sword/Shield Pia/LDN protocol facts and distinguish them from NEX credentials.
- [x] Confirm Rustendo has generic two-client matchmaking/session unit tests.
- [ ] Verify the Sword 1.3.2 NEX access key and retail PRUDP Lite handshake.
- [ ] Capture Sword-specific RMC matchmaking requests and responses.
- [ ] Validate online Link Trade matchmaking and NAT traversal between two retail clients.
- [ ] Implement/validate the Sword Pia session and trade application flow end to end.

Until the unchecked items pass, this is an integration scaffold, not working Sword online multiplayer. Do not use modified saves, injected Pokémon, or gameplay cheats in online tests.


## Sword online game-mode implementation

Rustendo now includes `crates/rustendo/src/pokemon_sword_modes.rs`, a tested game-mode lobby policy/state layer for:

- **Link Battles:** Single and Double use two human seats; Multi uses four. Link-code matching, duplicate/capacity checks, readiness, and host-only start are enforced. Unlike cooperative modes, Link Battles cannot be started with computer-partner fill.
- **Max Raid Battles:** four seats, host readiness/start, optional support-partner fill for unoccupied seats, and a host-controlled completion transition.
- **Dynamax Adventures:** four seats, optional computer-partner fill, and a four-step expedition lifecycle (three route encounters followed by the legendary encounter).

The module records the publicly documented local Pia/LDN values for context: Pia v4, Max Raid local scene 60006, Dynamax Adventure local scene 50000, and holder IDs 7000/8000. **These are local-wireless values, not verified NEX online matchmaking IDs.** The module is an in-process policy/state machine; it does not yet parse or emit Sword's Pia protobuf messages, provide NEX online matchmaking handlers for these modes, run Pokémon battle simulation, select raid/adventure encounter data, or implement retail host migration.

Public protocol notes describe Max Raid lobby messages on reliable Pia 0x80 and battle traffic on 0x7C; Dynamax Adventures use holder 7000 for the lobby and 8000 between encounters. The available public reverse-engineering reference explicitly lists Sword/Shield Link Battle protocol support as unimplemented. Accordingly, the new tests validate Rustendo's roster and lifecycle rules only, not a real Switch client handshake or end-to-end mode.

### Validation checklist

- [x] Add distinct mode policy for Link Battle Single/Double/Multi, Max Raid, and Dynamax Adventure.
- [x] Enforce room capacities, link-code equality, duplicate rejection, readiness, and host authorization.
- [x] Add support-partner fill for raid/adventure sessions only.
- [x] Add unit tests for the above policy and lifecycle transitions.
- [ ] Implement Sword-specific NEX matchmaking request/response layouts from online captures.
- [ ] Implement Pia v4 discovery, session establishment, reliable message routing, and host migration.
- [ ] Implement/validate Max Raid and Dynamax Adventure protobuf holders and battle stream against retail clients.
- [ ] Reverse-engineer and validate Link Battle online protocol.
- [ ] Run two- and four-client end-to-end tests on Sword 1.3.2.
