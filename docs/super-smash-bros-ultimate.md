# Super Smash Bros. Ultimate

Rustendo can host the Super Smash Bros. Ultimate NEX auth and secure services
alongside its existing title servers. The integration is opt-in and uses the
shared Rust NEX implementation; it does not embed or vendor the separately
licensed Go reference server.

> **Reference caveat:** the linked repository's README describes SSBU, but its
> `main.go` and monitoring dashboard still contain Mario Kart 8 labels and
> assumptions. Consequently, this integration only adopts the narrow SSBU
> initialization and Pia keepalive observations; it does not assume the
> reference server's embedded access key, title settings, or hostnames are
> valid for SSBU. Those values must be independently verified.

## Current implementation

- Uses the shared NEX ticket-granting and secure-connection services.
- Uses the shared matchmaking, NAT traversal, and presence/session handling.
- Adds PRUDP packet type 8 handling for Pia 5.19 keepalives; requests that ask
  for an acknowledgement receive an ACK on both PRUDP Lite (WebSocket) and UDP.
- Adds SSBU online-init compatibility for DataStore (0x73) and Utility (0x6E):
  empty-list responses are returned while SSBU mode is enabled, and
  DataStore method 8 returns the observed NotFound result 0x80690004.
- Leaves other titles' DataStore and Utility behavior unchanged.

The initialization responses are compatibility stubs, not a complete
implementation of every SSBU DataStore or Utility feature. Ranked data,
full game-specific matchmaking semantics, and retail-console multiplayer
still require protocol validation.

## Configuration

Run one auth process and one secure process, with the same title settings:

```sh
NEX_GAME=ssbu
NEX_TRANSPORT=websocket
NEX_ACCESS_KEY=<verified SSBU NEX access key>
NEX_SECURE_KEY=<shared random key of at least 16 characters>
NEX_SECURE_URL=prudps:/address=<public-host>;port=<secure-port>;CID=1;PID=2;sid=1;stream=10;type=2
NEX_CERT_FILE=data/certs/server.pem
NEX_KEY_FILE=data/certs/server.key
```

For the auth process, set `NEX_AUTH_LISTEN` to its listener. For the secure
process, set `NEX_SECURE_LISTEN` to the secure listener. The secure URL must
advertise the reachable secure endpoint, not a loopback address when clients
connect over the internet. Configure the TLS/SNI router or DNS redirect so the
game's auth and secure hostnames reach the corresponding listeners.

Use the same `NEX_ACCESS_KEY`, `NEX_SECURE_KEY`, `NEX_GAME`, and compatible
transport settings on both processes. Do not reuse the example placeholders.
For SSBU, the secure URL scheme is significant: it must begin with `prudps:/`.
Rustendo's auth service now rejects an SSBU configuration that advertises
`prudp:/`, because that causes the client to omit its Kerberos ticket from the
secure CONNECT request. The auth PRUDP Lite endpoint advertises supported
functions value 5; the secure endpoint advertises 0, matching the observed
SSBU setup. These values are intentionally separate.

The SSBU access key and the correct retail hostname mapping must be verified
against a legitimate client capture before public deployment.

## Validation status

The code has unit-level protocol coverage for the new packet type and
initialization response selection. A successful Rust build, emulator test,
two-console matchmaking test, and retail Switch validation are separate
acceptance steps; do not treat the online-init stub as proof that all online
modes work.
