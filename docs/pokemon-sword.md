# Pokémon Sword (version 1.3.2)

This is the first Rustendo profile for Pokémon Sword. Retail application metadata:

- Application title ID: `0100ABF008968000`
- Target game version: `1.3.2`
- Rustendo profile selector: `NEX_GAME=pokemon-sword`

The profile currently selects the title ID for shared NEX configuration. It does **not** mean
that Sword multiplayer is fully implemented or that a retail Switch can connect successfully.
The shared NEX auth and secure transports are reusable foundations, but Sword's exact RMC
method set, request/response layouts, matchmaking rules, session attributes, NAT behavior,
and client endpoint configuration still need validation against lawful retail-client protocol
captures and repeatable console tests. Do not assume the ACNH-specific layouts are compatible.

## Initial server configuration

Run one auth and one secure process for the Sword title, with the same title-specific values
on both processes:

```sh
NEX_GAME=pokemon-sword
NEX_ACCESS_KEY='<title-specific key supplied by your authorized configuration>'
NEX_SECURE_KEY='<random secret of at least 16 characters>'
NEX_SECURE_URL='wss://<your-host>:60001'
NEX_TRANSPORT=websocket
NEX_CERT_FILE='data/certs/server.pem'
NEX_KEY_FILE='data/certs/server.key'
```

Start `rustendo nex-auth` on the auth listener and `rustendo nex-secure` on the secure
listener, using the same environment values and the account service's signing key. Set
`NEX_AUTH_LISTEN` / `NEX_SECURE_LISTEN` if the default ports are unsuitable. The server
certificate must be trusted by the test client, and the game must be configured to reach the
corresponding endpoints through an authorized redirect/configuration mechanism.

The Sword access key is intentionally **not** guessed, copied from another title, or committed
to this repository. Supply it only through a protected runtime secret. The title ID is metadata;
it is not an access key.

## Implementation status

- [x] Add a versioned Sword title profile and select its title ID with `NEX_GAME=pokemon-sword`.
- [x] Reuse the existing generic NEX ticket-granting and secure transport entry points.
- [ ] Verify the retail Sword 1.3.2 NEX access key and handshake parameters.
- [ ] Capture and implement Sword-specific RMC/Pia calls and matchmaking payloads.
- [ ] Validate Link Trade end-to-end between two independently authenticated clients.
- [ ] Validate Link Battle, Surprise Trade, and Dynamax Adventure separately.
- [ ] Verify presence, NAT traversal, reconnects, and error handling on retail hardware.

Until those checks pass, this is an integration scaffold, not a claim of working Sword online
multiplayer. Never use modified saves, injected Pokémon, or gameplay cheats in online tests.
