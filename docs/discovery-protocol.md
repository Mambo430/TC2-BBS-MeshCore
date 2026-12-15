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
must never activate sync or establish trust. The protocol does not yet specify
key-exchange frames; those require a separate security design and review.
Never transmit the existing sync secret in these messages.

Pending requests are stored in `pairing_requests` (`pairing_store.py`) and
survive restarts. Current behavior:

- Incoming `Q` is recorded as pending and answered `P`. It is never accepted
  automatically. A repeated `Q` reports the stored state without changing it.
  A request ID already used by another peer or direction is rejected. Incoming
  `Q` from a sender whose full key is not in `[discovery] pairing_peers` is
  ignored; this pinned-key rule is the operator's candidate list.
- Administrators (full 64-hex keys in `[discovery] admin_keys`) manage requests
  by direct message, and only when discovery is enabled:
  - `pr` lists up to 5 pending incoming requests as `<reqid8> <peer8>`.
  - `pa <prefix>` accepts and `pd <prefix>` denies a pending incoming request.
    The prefix must be at least 8 hex characters and match exactly one request.
  - `pi <prefix>` starts an outgoing request to a pinned peer whose key matches
    the prefix uniquely.
  The peer learns the decision on its next `Q` poll. Acceptance records the
  decision only and never activates sync.
- Outgoing requests are created by `pi` or the store API. Each attempt counts,
  including radio failures and unresolved contacts. An outgoing request is
  retried hourly, up to 12 unanswered sends, and expires after 7 days. After a
  `P` reply, the BBS polls every 6 hours until a decision or expiry, with no
  send limit beyond expiry.
- `A` or `D` is a final decision recorded only from the remote report. Later
  messages never change a decided request.
- Incoming pending requests are limited to 100 overall and 3 per peer.
  Expired requests are closed. Accepted and denied history is pruned after 30 days.
- Not implemented: channel-driven candidate discovery, deterministic resolution
  of simultaneous requests, and authenticated key exchange.

Retries and duplicates must not create additional requests or reverse an
existing decision. Denials do not change existing trusted sync peers.

## Integration and safety

- Channel setup is off by default; discovery announcements and automatic
  acceptance are not implemented. Approval is performed only by a
  configured administrator key over direct message.
- Proposed request safeguards are a per-candidate cooldown, global send and
  receive limits, bounded pending storage, and explicit log messages when a
  limit is reached. Their numeric values remain to be tested and selected.
- Sync continues to use the existing pairwise HMAC secret. Future pairing must
  bind both identities, roles, request ID, and transcript to a reviewed
  authenticated key exchange, with out-of-band verification or a previously
  established trust policy. It must not use a custom cryptographic protocol.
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
