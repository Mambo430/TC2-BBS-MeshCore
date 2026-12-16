# BBS discovery and pairing protocol

The standalone codec in `discovery_protocol.py` validates the frames below.
With discovery enabled, the BBS sends no announcements yet. It does store and
exchange pairing requests and statuses as described below. Nothing it stores
activates sync. The format and limits may change after hardware testing and
security review.

## Discovery

With `[discovery] enabled = true`, the BBS checks for `#bbs-sync` on each
connection and creates it in an unused companion slot if absent. It never
overwrites occupied channels. A matching name with a different key, duplicate
matching names, a full channel list, or a read/write failure is logged and
disables channel setup for that connection; normal BBS operation continues.
The hashtag channel key is derived from its name and is public, not a pairing
secret. Channel indices are local to each device and may differ.

In a future milestone, an opted-in BBS would periodically broadcast this ASCII
application payload on that channel:

```text
~BD1|A|<public-key>
```

`public-key` is exactly 64 lowercase hexadecimal characters representing the
companion's full public key. The payload is 71 bytes. It is an **untrusted
claim**, not proof that the sender controls that key or runs a BBS. Channel
members may see and forge it. Never include a secret, mail, or location.

The MeshCore library exposes channel index and text, but not a verified full
sender key in its channel-message event. The companion may include a display
name in channel text; how that envelope is constructed and parsed for all
names, including length and truncation, still needs verification. The
standalone codec accepts only the application payload, not the channel
envelope. A channel message is not a contact: an unknown or ambiguous key
must not be treated as a usable peer. Contact discovery or explicit operator
action may be needed before sending a direct message.

Proposed conservative scheduling, subject to measured airtime and local
rules: disabled by default; random initial delay of 0–5 minutes; at least
30 minutes between announcement attempts plus a random 0–5 minute delay.
Persist the last attempt so restarting does not cause a burst. Operators may
need longer intervals. Failed attempts are logged and also count toward the
interval. Discovery does not automatically send pairing requests in the first
release.

## Pairing request and status

Direct-message application payloads are ASCII:

```text
~BH1|Q|<request-id>
~BH1|S|<request-id>|<status>
```

`request-id` is 16 cryptographically random bytes encoded as exactly 32
lowercase hexadecimal characters. It is generated once per request and
reused for retries. `Q` requests pairing. `S` reports `P` (pending), `A`
(administrator accepted), or `D` (administrator denied). An acceptance is an
administrative decision, **not** an active sync relationship: verification
and key establishment must complete on both sides before data is shared.
The three payloads are at most 41 bytes and are bounded by the current
120-byte application-frame limit. That limit does not include channel
envelope or radio overhead and is not a proven firmware limit.

Requests and statuses are unauthenticated until a reviewed pairing mechanism
is in place. A six-byte incoming contact prefix and a matching full key in
the contact list are not sufficient proof of sender identity. Pending,
accepted, and denied reports must therefore be displayed as unverified, and
must never activate sync or establish trust. Key-exchange frames are specified in "Key exchange frames" below and still
require the separate review noted there.
Never transmit the existing sync secret in these messages.

Pending requests are stored in `pairing_requests` (`pairing_store.py`) and
survive restarts. Current behavior:

- Incoming `Q` is recorded as pending and answered `P`. It is never accepted
  automatically. A repeated `Q` reports the stored state without changing it.
  A request ID already used by another peer or direction is rejected. Incoming
  `Q` from a sender whose full key is not in `[discovery] pairing_peers` is
  ignored; this pinned-key rule is the operator's candidate list.
- Administrators (full 64-hex keys in `[discovery] admin_keys`) manage requests
  by direct message, and only when discovery is enabled. Keys in the optional
  `[discovery] auto_accept_keys` (a subset of `pairing_peers`) are accepted
  automatically when they send a new request. All other requests need `pa` or `pd`:
  - `pr` lists up to 5 pending incoming requests as `<reqid8> <peer8>`.
  - `ps` lists up to 5 open requests as `<in|out> <state> <reqid8> <peer8>` and
    sync peers as `sync <handshake|manual> <peer8>`.
  - `pa <prefix>` accepts and `pd <prefix>` denies a pending incoming request.
    The prefix must be at least 8 hex characters and match exactly one request.
  - `pi <prefix>` starts an outgoing request to a pinned peer whose key matches
    the prefix uniquely.
  - `pv <prefix>` revokes a handshake-paired peer's sync secret, removes it
    from sync, and expires any open requests for that peer (with or without a
    secret). Manually configured peers are not affected. Re-pairing needs a new
    request approved by an administrator.
  The peer learns the decision on its next `Q` poll. Acceptance records the
  decision only and never activates sync.
- Limitation: there is no cancel frame. A request delivered after its requester
  expired it can still be auto-accepted or shown as pending. Live testing saw this
  with `auto_accept_keys`. Possible fixes are a sender-timestamp window or a cancel
  frame; neither is implemented.
- Outgoing requests are created by `pi` or the store API. Each attempt counts,
  including radio failures and unresolved contacts. An outgoing request is
  retried every `retry_seconds` (default hourly), up to 12 unanswered sends, and
  expires after 7 days. After a `P` reply, the BBS polls every `poll_seconds`
  (default 6 hours) until a decision or expiry, with no send limit beyond expiry.
- `A` or `D` is a final decision recorded only from the remote report. Later
  messages never change a decided request.
- Incoming pending requests are limited to 100 overall and 3 per peer.
  Expired requests are closed. Accepted and denied history is pruned after 30 days.
- Simultaneous requests: when both BBSes have open requests for each other, only
  the BBS with the lower Ed25519 public key starts the handshake. The other
  BBS answers only that handshake's first message. When a handshake completes,
  the BBS expires its other open requests for that peer, so they are not
  restarted. A duplicate handshake would store different secrets on each side.
  Live test: both sides stored secret fingerprint `62ba32a0bbc00e1b`.
- Liveness cost: the higher-key BBS never starts a handshake. If the lower-key
  BBS is offline or its request was denied or expired, no handshake runs until
  it sends a new request.
- Not implemented: channel-driven candidate discovery and authenticated key
  exchange.

Retries and duplicates must not create additional requests or reverse an
existing decision. Denials do not change existing trusted sync peers.

## Key exchange frames

Handshake messages do not fit in one 120-byte DM. Each message is split into
frames of the form `~BP1|<request-id>|<kind>|<NN part>|<NN count>|<base64url>`.
Each frame carries at most 54 bytes of payload (72 base64url characters, for a
frame of at most 118 bytes). Kinds are `1`, `2`, `3` (the three Noise XX
messages), `I` (initiator confirmation), and `R` (responder confirmation).

- Transfer is stop-and-wait. The sender transmits one frame and waits for
  `~BP1|<request-id>|K|<kind>|<NN part>` for the same part before sending the
  next. Only an exact match advances it.
- The receiver acknowledges every valid frame, including duplicates, so a lost
  acknowledgement is recovered by retransmission. A gap, a changed count, or a
  conflicting duplicate is rejected.
- The Noise prologue binds both Ed25519 identities (initiator first) and the
  request ID. Each side's Noise static key is fresh for the session.
- Confirmation is signed by the companion Ed25519 key over
  `"TC2-BBS pairing confirm v1|" + role + "|" + handshake hash`, and sent
  encrypted under the Noise transport. The peer verifies it against the pinned
  key.
- The sync secret is `HKDF-SHA256(transport key, salt = handshake hash,
  info = "TC2-BBS sync secret v1")`. It is available only after both
  confirmations verify.

Transport behaviour:

- The initiator resends its outstanding frame every 30 seconds and fails the
  handshake after 8 unanswered attempts. The responder does not time out on its
  own; it only answers frames it receives.
- A finished handshake keeps re-acknowledging retransmitted frames for 10
  minutes, so a lost final acknowledgement does not strand the peer.
- Outcomes are stored in `pairing_handshake_outcomes` as `complete` or
  `failed`. Only the initiator records `failed`.
- A failed initiator retries automatically under the same request ID up to 2
  more times, waiting 300 seconds between attempts. Retry state is in memory,
  so a process restart resets the count. After the last retry it records
  `failed` and stops.
- A handshake is answered only when the request ID matches an open request for
  that peer. An incoming request must be accepted. An outgoing request may be
  pending or accepted; a pending one is promoted to accepted.
- Only the lower-key BBS initiates (see the simultaneous-requests rule above).
  The higher-key BBS answers only the first message of a handshake from the
  lower-key BBS.
- Re-pairing after `complete` or `failed` needs a new request: `pi` creates it
  and the peer's administrator must approve it. A request ID with an outcome is
  never reused.
- Known gap: if the responder's final acknowledgement is lost after the
  initiator completes, the initiator holds a secret the responder never
  accepted. Sync does not use the secret until it is activated, so this is
  flagged rather than handled.
- Derived sync secrets are stored in the `sync_secrets` table of the BBS
  database. The database file and its journal are restricted to mode 0600 at
  startup. Only peers configured by hand in `secret_file` are kept in static
  config. A handshake never replaces a manual secret, and a hand-configured peer
  cannot be paired over the radio.

## Integration and safety

- Channel setup is off by default; discovery announcements and automatic
  acceptance are not implemented. Approval is performed only by a
  configured administrator key over direct message.
- Proposed request safeguards are a per-candidate cooldown, global send and
  receive limits, bounded pending storage, and explicit log messages when a
  limit is reached. Their numeric values remain to be tested and selected.
- Sync continues to use the existing pairwise HMAC secret. Key exchange for
  pairing uses the standard `Noise_XX_25519_ChaChaPoly_BLAKE2s` pattern
  (see the next section), not a custom protocol. Each side then signs the
  handshake hash with its pinned Ed25519 companion key, and a sync secret is
  released only after both signatures verify.
- Existing manual peers remain functional. Pairing grants the same access as
  an existing sync peer: all new mail and bulletins, including deletions.
  Existing direct-peer and no-backfill behavior remains unchanged.
- Only locally configured discovery channels are inspected. Other channel
  traffic is not interpreted as BBS protocol. Channel messages are currently
  drained but ignored by the BBS, so the receive loop will need an explicit
  change in a later milestone.

## Verified and unverified

With `meshcore==2.3.25`, the library's `get_contacts` returns full contact
keys, `send_advert(flood=True)` requests a flood advert, and `get_msg` can
return channel-message events. During earlier testing, two Heltec V3
companions running v1.19.0-a292187 accepted flood adverts and each subsequently
had the other as a contact. That test did not establish that the adverts
caused contact creation, or test a discovery-channel message.

On 15-Dec-2026, both companions were given `#bbs-sync` in unused slots and
independently checked with `meshcli`. One 71-byte announcement in each
direction arrived intact; received text contained prefixes of 13 and 10
bytes, respectively, and no suffix. This does not establish a general payload
limit or a safe channel-envelope parser. Behavior with unknown contacts,
announcement scheduling, pairing, and airtime remain unverified. Hardware
tests require explicit operator approval because they transmit on air and
drain the companion's queued messages.
