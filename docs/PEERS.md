# Peers: two games on one network

Two Escapish world servers on the same network find each other, pair with a code both humans confirm, and then collaborate:
- **Allied cities.** The partner's own map replaces the ghost block its machine had on yours.
- **Outside-in checks.** Each crew tests the other's exposed ports from the LAN, which turns "bound to 0.0.0.0" into "confirmed reachable".
- **Shared LAN survey.** The two games merge their neighbor lists and split the subnet sweep.
- **Visiting crew.** Characters walk the wire to the ally's city and appear there as guests.

Design decisions: the pairing code is confirmed on **both** sides; once paired, a game shares **everything** (the full world, including evidence).

## Verified behavior
- **Server:** live-verified between two games: discovery via seed hello, pairing with the same code on both sides, allied cities rendered on both maps, visits both ways, and an outside-in port report landing as chests on the other game.
- **Tests:** 12 unit tests in `server/tests/test_peers.py`, plus real-socket coverage in `server/tests/test_peers_live.py` (same-subnet, cross-subnet, seed on one side only, full pair flow, both screens showing the same code).
- **Cross-subnet (Linux ↔ Windows) verified:** beacons don't cross subnets, so each side needs the other in `peers.seeds` - or one side seeding suffices (H21): the seeder unicasts its beacon to each seed's address, and a game that hears a beacon from outside its subnets answers with a rate-limited unicast, so the non-seeding player sees the game and can PAIR. A cold stranger is noted as `seen` and gets its reply from the next beacon; the whole internet is never beaconed back. A paired game's address is always allowed through the jail.
- **Client:** the pairing UI is unfinished; today pairing works through the local API (see "Local API" below).

## Listener
- **Where it listens.** Each world server opens a peer listener separate from its main API, on `peer_bind:peer_port`. The default is this machine's LAN address on port **8098**, using UDP for beacons and TCP for the protocol. The main API keeps its own bind (localhost by default).
- **Who it talks to.** It accepts beacons and connections only from addresses inside the allowed subnets (the same jail as neighbor discovery), plus any `peer_seeds` you configure.
- **Config** (`[peers]` in `escapish.toml`): `enabled`, `bind`, `port`, `seeds = ["host:port"]`, `name`.

## Discovery
- Every 20 s each server broadcasts a UDP datagram to the broadcast address of every allowed subnet: `{"escapish": 1, "id": <game id>, "name": <name>, "port": <peer tcp port>, "v": 1}`. It also unicasts the same datagram to each `peers.seeds` address - that is what makes "add a game by address" work on its own.
- A beacon (or a seed answering `GET /peer/hello`) adds a peer in state `seen`. A beacon from a game outside your subnets also adds it: beacons don't cross subnets by themselves, so you answer with a single unicast beacon - but only to configured seeds and games you already know (one per 20 s per ip). A cold stranger is noted as `seen` and is answered from its next beacon, so the rest of the internet is never beaconed back, and the TCP jail still decides what that game may actually do.
- A peer not heard from for 120 s becomes `lost`. A paired peer stays paired while lost.

## Pairing (human-confirmed key exchange)
1. You press **PAIR** on a seen peer. Your server (A) creates a Diffie-Hellman key pair (RFC 3526 group 14, 2048-bit; 256-bit secret exponent) and POSTs `/peer/pair/start {id, name, pub, nonce}` to B.
2. B answers with its own `{id, name, pub, nonce}`. Both sides derive the same values:
   - `S = DH(a, B) = DH(b, A)`
   - `K = HKDF-SHA256(S, salt = sha256(sorted(idA, idB) || nonceA || nonceB))`
   - from `K`: `k_mac`, `k_enc`, and the **6-digit code** = first 4 bytes of `HMAC(K, "sas")` mod 1,000,000.
3. Both games show the code. Each human checks the codes match and presses **APPROVE**. An attacker in the middle would hold different keys and different codes.
4. Approving sends `POST /peer/pair/confirm` with `HMAC(k_mac, "confirm" || id)`. When each side has approved and received the other's valid confirm, the state becomes `paired` and the keys are saved in the world file.
5. **REJECT** or **UNPAIR** on either side wipes the keys. A pairing left pending for 5 minutes expires. A server holds at most 3 pending requests from strangers.

## Authenticated messages
After pairing, every request and response body is sealed:
- **Encryption:** keystream = `HMAC-SHA256(k_enc, nonce || counter)` blocks, XORed with the plaintext.
- **Authentication:** `tag = HMAC-SHA256(k_mac, method || path || ts || nonce || ciphertext)` (encrypt-then-MAC).
- **Envelope:** `{"from": id, "ts": unix, "nonce": 16 random bytes hex, "ct": base64, "tag": hex}`.
- **Rejected:** a bad tag, a timestamp more than 120 s off, or a nonce already seen within that window (replay).

The stdlib has no AES. HMAC-SHA256 used as a PRF in counter mode, with encrypt-then-MAC, is a standard construction; it was chosen to keep the server dependency-free. Swap in AES-GCM if a dependency becomes acceptable.

| Route | Auth | Body → reply |
|---|---|---|
| `GET /peer/hello` | none | → `{escapish, id, name, v}` |
| `POST /peer/pair/start` | none (rate-limited) | `{id, name, pub, nonce}` → same, from the responder |
| `POST /peer/pair/confirm` | proof | `{id, proof}` → `{ok}` |
| `POST /peer/share` | sealed | `{}` → the sender's **share** |
| `POST /peer/report` | sealed | `{results: [{port, proto, reachable, t}]}` → `{ok}` (outside-in results about the receiver) |
| `POST /peer/visit` | sealed | `{agent: {id, name, persona}, seconds}` → `{ok}` (a guest arrives) |

**Share** (everything): `{host, districts, buildings, chests (all public fields including evidence), listening, neighbors, lans, agents}`, all from the sender's own world.

## In the snapshot (local `/api/world`)
- `peers`: `[{id, name, addr, state: seen|outgoing|incoming|paired|lost, code, i_approved, they_approved, last_seen}]`. `code` is present while pairing.
- **Allied cities:** districts with `"ally": "<peer id>"` and ids prefixed `ally:<peer id>:`. Their buildings and rects are translated to an ally slot far out, and a link of kind `ally` runs from `self:network` to the ally's kernel.
- **Ally chests:** chests with `"ally": "<peer name>"` are read-only here (triage happens on the owner's game). ASK still works.
- **Guests:** agents with `"guest": {"from": "<peer name>"}` are visiting characters.
- **Events:** `peer` (seen, pairing, paired, lost) and `visit`.

## Local API (the human's controls)
`POST /api/peers/<id>/pair | approve | reject | unpair` → `{ok, peer}`.

## Mechanics
- **Allied city:** each paired peer is pulled for its share every 30 s.
- **Outside-in:** Noodle visits the ally's city and TCP-connects to every port the ally reports as non-local (inside the jail). This repeats every 15 min, set by `ally_check_every`. It POSTs the results to the ally as `/peer/report`. The ally's checks then raise one chest per ally:
  - `lan-confirmed:<peer id>`: "N of your ports are reachable from <peer>". Low by default, medium if databases or risky services are among them, high if a port that looks localhost-only answered.
  - `lan-blocked:<peer id>` (info): "N listening ports are blocked from <peer>". Good news.
- **Shared survey:** a share's `neighbors` merge into your map as neighbors "seen by <peer>". Your crew probes only those inside your own jail. When two paired games share a subnet, the sweep is split: the lower id takes even chunks and the higher id takes odd ones.
- **Visits:** when Noodle goes out for an outside-in check, the ally's map shows Noodle as a guest by its network district for the duration.
