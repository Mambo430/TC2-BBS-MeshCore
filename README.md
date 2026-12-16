# TC²-BBS MeshCore

**Work in progress:** single-server BBS workflows are implemented. Live tests
with one MeshCore user confirmed bulletin posting and reading, self-mail,
queued messages, and USB reconnection. Multi-part reply delivery is limited as
described below. Multi-user behavior still needs live validation.

## Using the BBS

Connect a radio running MeshCore serial companion firmware to the BBS host and
add the sending device to its contacts. Send `help` in a direct message from a
second MeshCore device to open the menu, or `ping` to check connectivity.
The BBS supports menus, mail,
bulletins, a channel directory, fortunes, and these quick commands:

- `SM,,recipient,,subject,,message`: send mail by contact name or full key.
- `CM`: list and read mail.
- `PB,,board,,subject,,content` and `CB,,board`: post or read bulletins.
- `CHP,,name,,URL-or-key` and `CHL`: add or list directory entries.

Replies are split into at most 120 UTF-8 bytes per message and sent in order
with acknowledgment-aware retries. If delivery fails, remaining parts of that
response are not sent; the failure is logged. This limit is conservative.
The companion tested here sends at most 150 characters per DM, including the
command text, so keep submitted bulletin bodies short.

Known limitations of reply delivery:

- Single-part replies were verified over RF with a companion radio. Multi-part
  delivery to a receiver that was not pinned has not been verified over RF.
- Airtime and end-to-end timing are not measured. The log records only that each
  part was acknowledged.

Unknown or ambiguous sender prefixes are rejected.
Recently repeated incoming messages are suppressed in memory for five minutes;
this cache does not survive a service restart.

The service drains the companion's pending message queue, including channel
messages. Channel messages are acted on only by the optional `[public]` responder
below. The companion provides a
six-byte sender prefix; resolving it against contacts is not by itself
cryptographic proof of identity.

Synchronization is optional and disabled by default; JS8Call is not yet
available. Mail and bulletin records are saved in `bulletins.db` in the
working directory. Existing mail identities are not automatically converted.
Back up the database before use.

MeshCore identities use full 64-character hexadecimal public keys. Future
`[allow_list] allowed_nodes` and `[sync] bbs_nodes` entries must use full keys.
An empty urgent-board allow list allows all contacts. An optional
`[announcements] channel` setting enables a brief
urgent-bulletin notice on that companion channel index. The notice omits the
bulletin's contents, and channel delivery is not acknowledged. Channel
announcements have not yet been validated on hardware.

Optional `[public]` responder (disabled by default):

```ini
[public]
enabled = true
channel_index = 0
cooldown_seconds = 3600
flood_advert = true
```

When enabled, a channel message whose text is `BBS?` (case-insensitive, ignoring
the sender-name prefix) on `channel_index` sends a flood advert and a short
reply on that channel. The service verifies on startup that the companion channel
is named `Public`; otherwise the responder stays off. Replies are rate-limited to
one per `cooldown_seconds` (minimum 60) and no other channel messages are acted
on. The sender-name prefix on channel text is assumed from the MeshCore companion
protocol and still needs confirmation on the selected firmware.

Mail is stored on the BBS host and is accessible to its operator. Directory
entries, including any keys or URLs submitted, are visible to BBS users.

## BBS synchronization

Synchronization is experimental. Basic exchange and restart recovery have
been tested with two real BBS radios; loss, reordering, and duplicate handling
have only been tested with simulated peers. Keep it disabled until the peers
are trusted and hardware testing is complete.

Enabling sync shares **all new mail and bulletins** with every directly
configured peer. Each peer operator can read the mail and can send changes
or deletions; this is not end-to-end private mail. Channel-directory entries
are not synchronized. Peers do not forward received events, so each desired
pair must be configured on both ends. Records created before a peer was
configured are not backfilled.

Each pair needs a distinct, randomly generated 32-byte secret shared securely
between the two operators. A pair normally gets its secret from the pairing
handshake over the radio (see the discovery protocol), which stores the result
in the BBS database with the file restricted to mode 0600 for the service user.
Use a manual secret only for a peer you configure by hand. For example, create
a file outside the repository:

```sh
umask 077
python -c 'import secrets; print(secrets.token_hex(32))' > /secure/path/peer-bbs.key
```

Never commit the secret or include it in the image. Securely provision the
same file contents on the other server, and ensure the service user can read
its local copy. Each companion must have the other companion as a contact.
A peer configured by hand cannot be paired over the radio, and a handshake
never replaces its manual secret. Static `bbs_nodes` entries are only needed
for hand-configured peers; with `[discovery] enabled = true`, handshake-paired
peers need no static entry.
On each server add the other companion's
full lowercase public key:

```ini
[sync]
enabled = true
bbs_nodes = <full-lowercase-peer-public-key>

[sync.peer.<full-lowercase-peer-public-key>]
secret_file = /run/secrets/peer-bbs.key
```

For Docker, mount the secret read-only using a local Compose override:

```yaml
services:
  tc2-bbs-meshcore:
    volumes:
      - type: bind
        source: /secure/path/peer-bbs.key
        target: /run/secrets/peer-bbs.key
        read_only: true
        bind:
          create_host_path: false
```

Pass both Compose files with `-f`. The container runs as UID 1000 and must
be able to read the host file. For a local Python installation, point
`secret_file` to the host file instead. Add one section and distinct secret
per peer; public-key prefixes must be unambiguous in the companion's contacts.

Changes and deletion tombstones are journaled atomically. Authenticated frames
are retried until the receiving BBS commits the change and acknowledges it.
Pending events, partial messages, and processed-event fingerprints survive
restarts; lost acknowledgments are regenerated on retry. Incomplete assemblies
expire after 24 hours and are retried. Tombstones and fingerprints are retained
to prevent replay and resurrection.
Queues can grow while peers are offline. Each synchronized record is limited
to 4096 bytes including its UTF-8 JSON metadata; large records are rejected
without saving. Fragmented transfers can consume substantial radio airtime.

Peer configuration takes effect when the server starts. Pending events are
retained if sync is disabled or a peer is removed and resume if that peer is
configured again. If editing settings while the server is stopped, restart it
before using the database administrator so its peer list is current. Run only
one BBS service per database.

Automatic BBS discovery is not yet available. `[discovery] enabled = true`
checks for the `#bbs-sync` channel on connection and creates it in an empty
companion slot if needed. Pairing is manual and limited to pinned peers:

- `pairing_peers` lists the only public keys that may pair with this BBS. Requests
  from other peers are ignored.
- `auto_accept_keys` (optional, empty by default) lists pinned keys whose new
  pairing requests are accepted without an administrator's reply, including
  re-pairing after a revocation. It must be a subset of `pairing_peers`. Every
  other request still waits for `pa` or `pd`.
- Plain-text DMs from a pinned peer get no menu reply. BBS nodes exchange protocol
  frames only, so two BBS nodes cannot answer each other's admin output in a loop.
- `admin_keys` lists administrators who may send these DMs to the BBS:
  `pr` lists pending incoming requests, `ps` shows open requests and sync peers
  (`sync handshake` or `sync manual`), `pa <id>` or `pd <id>` accepts or denies
  one, `pi <key prefix>` starts an outgoing request to a pinned peer, and
  `pv <key prefix>` revokes a handshake-paired peer's sync secret and stops sync
  with it. IDs and key prefixes must match exactly one entry (at least 8 hex
  characters). Manually configured peers are not affected by `pv`. Open requests
  for that peer are expired whether or not a secret exists, so re-pairing needs a
  new approved request.
- `[discovery] retry_seconds` (default 3600) and `poll_seconds` (default 21600)
  set how often an outgoing request is resent and how often a decision is polled.
  Both must be at least 60. The defaults suit a live mesh; lower values are only
  for testing.
- A decision reaches the peer on its next poll, so it can take up to `poll_seconds`.
  Acceptance is the remote peer's report and never activates sync.

If a handshake ends with one side paired and the other not (this happens when the
final acknowledgement is lost), recover from the side that is paired:

1. On that BBS, run `pv <responder key prefix>`. This removes its sync secret and
   closes its open requests for that peer.
2. Run `pi <responder key prefix>` on the same BBS to queue a new request.
3. On the other BBS, run `pr`, then `pa <id>` to approve the new request.

Simultaneous requests: only the BBS with the lower public key starts the handshake,
so the two BBSes cannot store different secrets. The higher-key BBS does not start a
handshake, so the pairing waits for the lower-key BBS to send a request.

Known limitation: the protocol has no cancel frame. If a request reaches the other
BBS after its requester closed it, that BBS may still auto-accept it (when listed in
`auto_accept_keys`) or show it in `pr` as pending. Deny stale requests with `pd`
when they appear. This is tracked as a protocol gap in
[discovery protocol draft](docs/discovery-protocol.md).

Discovery is off by default and does **not** send announcements. Hashtag channel
keys are public; the channel does not authenticate peers. Setup failures are
logged without stopping the BBS. See the experimental
[discovery protocol draft](docs/discovery-protocol.md).


## Docker Compose

The container uses Python 3.11, builds this checkout, and runs as a non-root
user. Configure the serial port and start it with:

```sh
cp -n example_config.ini config.ini
docker compose -f docker/docker-compose.yaml build
docker compose -f docker/docker-compose.yaml config
docker compose -f docker/docker-compose.yaml up -d
docker compose -f docker/docker-compose.yaml logs -f
```

Set `port = /dev/ttyUSB0` in `config.ini`. The host device defaults to
`/dev/ttyUSB0` and can be overridden with `SERIAL_PORT`; it is always exposed
inside the container as `/dev/ttyUSB0`. Set `SERIAL_GID` to the host device's
group ID (default `20`); check it with `stat -c '%g' /dev/ttyUSB0`. The
configuration is mounted read-only and the `bbs-data` volume persists the
database and fortunes across container recreation. Check the actual host group
after reconnecting the device. Do not run a second BBS service against the same
companion or database.

The Compose service runs with a read-only root filesystem, a `/tmp` tmpfs,
`cap_drop: ALL`, and `no-new-privileges`. The only writable locations are the
`bbs-data` volume and `/tmp`; the serial device is reached through the
`SERIAL_GID` group.

## Linux systemd installation

The supplied unit uses Python 3.11, a dedicated `tc2bbs` account, and the
fixed paths below. From this checkout, on a system with systemd, Python 3.11
with `venv`, and access to the package index:

```sh
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin tc2bbs
sudo install -d -m 0755 /opt/tc2-bbs-meshcore /etc/tc2-bbs-meshcore
sudo install -m 0644 ./*.py requirements.txt fortunes.txt example_config.ini MeshCore-bbs.service /opt/tc2-bbs-meshcore/
sudo python3.11 -m venv /opt/tc2-bbs-meshcore/.venv
sudo /opt/tc2-bbs-meshcore/.venv/bin/python -m pip install -r /opt/tc2-bbs-meshcore/requirements.txt
sudo install -d -o tc2bbs -g tc2bbs -m 0700 /var/lib/tc2-bbs-meshcore
sudo install -o tc2bbs -g tc2bbs -m 0600 fortunes.txt /var/lib/tc2-bbs-meshcore/fortunes.txt
sudo install -o root -g tc2bbs -m 0640 example_config.ini /etc/tc2-bbs-meshcore/config.ini
```

These are first-install commands: do not overwrite an existing configuration
or customized fortunes when upgrading. The `python3.11` used for the venv must
be readable by the `tc2bbs` account; an interpreter under a home directory
that is not traversable by other users will fail with status 203/EXEC. Edit `/etc/tc2-bbs-meshcore/config.ini`
and set `[interface] port` to the host serial device. Determine its group with
`stat -c '%G' /dev/ttyUSB0`, then add `tc2bbs` to that device group with
`sudo usermod -aG <device-group> tc2bbs`. If the device is owned by the root
group, arrange appropriate serial-device permissions instead of adding the
service account to that group. The account also needs read access to any sync
secret files.

Install and start the unit:

```sh
sudo install -m 0644 MeshCore-bbs.service /etc/systemd/system/MeshCore-bbs.service
sudo systemctl daemon-reload
sudo systemctl enable --now MeshCore-bbs.service
sudo systemctl status MeshCore-bbs.service
sudo journalctl -u MeshCore-bbs.service -f
```

After changing configuration or group membership, restart with
`sudo systemctl restart MeshCore-bbs.service`. The unit stores its database
and fortunes in `/var/lib/tc2-bbs-meshcore`; the code and virtual environment
are separate. The unit was tested as an installed service on a companion; crash
restart and boot-time start remain untested.

## Backups and troubleshooting

Stop the service before copying `bulletins.db` so the SQLite backup is
consistent, and keep the backup private: it contains mail and directory data.
For Compose, run `docker compose -f docker/docker-compose.yaml stop`, then
`docker compose -f docker/docker-compose.yaml cp tc2-bbs-meshcore:/data/bulletins.db ./bulletins-backup.db`,
and restart with `docker compose -f docker/docker-compose.yaml up -d`.
For systemd, stop the unit, copy
`/var/lib/tc2-bbs-meshcore/bulletins.db` securely, then start the unit.
Back up configuration, customized fortunes, and sync secrets separately.
The database also holds handshake-derived sync secrets in `sync_secrets`, so
the backup is as sensitive as the database itself.
Restoring an old database can also restore pending sync events and old
tombstones; coordinate recovery with trusted peers.

- If connection retries continue, check the configured port, device group,
  permissions, companion firmware, and whether another process owns the port.
- If DMs are ignored, add the sender as a contact on the companion and check
  logs for unknown or ambiguous public-key prefixes.
- If a channel announcement is missing, verify the configured channel index
  and membership. Channel sends are not acknowledged.
- If sync stalls, check peer contacts, matching secrets (a `secret_file` for
  hand-configured peers, or a completed pairing on both servers), and logs on
  both servers. A failed pairing handshake is retried twice; after that, run
  `pi` again and have the peer approve the new request. Queued records can take
  substantial airtime.

## Local development

Install the pinned dependencies in a virtual environment and run the offline
tests:

```sh
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
cp -n example_config.ini config.ini
python server.py --config config.ini
```

The process needs permission to access the companion's serial device. Only
serial connections are currently supported. `python server.py --help` lists
the command-line options without requiring a configuration file.

## Compatibility and release validation

| Component | Current evidence |
| --- | --- |
| Python 3.11, Linux Docker image | Automated tests, a radio-free Compose restart/backup smoke test, and a hardened Compose run on a companion (help DM answered) pass. |
| `meshcore` 2.3.25 | Pinned dependency; serial DM and basic sync workflows have been tested with real radios. |
| Companion hardware and firmware | Two Heltec V3 companions running v1.19.0-a292187 (build 03-Dec-2026), tested 15-Dec-2026; other combinations are unverified. |
| Linux systemd | Installed unit ran as a dedicated account with the README paths, connected to a companion, and answered a multi-part bulletin read. Restart after a crash and boot-time start were not tested. |
| Two-server synchronization | Bulletin and mail exchange, deletion, and offline-service restart tested with the above companions; fault and multi-peer cases remain unverified on hardware. |
| TCP, BLE, JS8Call | Not supported by the BBS service. |

GitHub Actions runs the offline tests on Python 3.11 and in the built image.
CI cannot validate firmware, serial permissions, radio delivery, or airtime.

In one hardware test a submitted multiword bulletin was stored with only its
first word, although the full text was reported as sent. Later controlled
repeats were stored intact, including a multiword bulletin sent with the
`PB,,General,,subject,,hello big wide world` command. The first result remains
unexplained.
Verify posted content until this can be reproduced and resolved.

Before calling a release hardware-validated, record the date, BBS revision,
device models and firmware versions, Python/library versions, region and radio
settings, test setup, and pass/fail results. Do not publish private messages,
sync secrets, or full contact keys. Use test data and a separate database;
back up existing data and get permission before starting: the service drains
the companion's queued direct **and channel** messages. Use radio settings and
traffic rates permitted in your region.

- [ ] Start from the documented Compose and systemd installations separately;
      confirm serial permissions, service startup, restart, and persistence.
- [ ] With at least two user contacts, test `ping`, menus and quick commands,
      mail between users, bulletin post/read/delete, and concurrent sessions.
      Confirm users cannot read or delete another user's mail and that the
      urgent-board allow list denies unauthorized posts.
- [ ] Test long and Unicode messages, including payloads near the 120-byte
      outgoing chunk limit; verify every part arrives in order and intact.
- [ ] Disconnect and reconnect the companion; send a queued DM while the
      service is stopped, restart it, and verify recovery without duplicates.
- [ ] If announcements are enabled, check delivery on the selected channel
      and confirm that the notice contains no bulletin content.
- [ ] If synchronization is enabled, use two separately configured BBS
      companions and trusted test peers. Verify new mail, bulletins, and
      deletions in both directions, retries after an offline peer and restart,
      and no duplicate or resurrected records. Confirm pre-existing records
      are not backfilled.
- [ ] Record actual UTF-8 payload sizes and, using suitable radio
      instrumentation, observed on-air packet sizes and airtime for the
      selected firmware and settings. Application payload length alone is not
      an on-air packet or airtime measurement.

## Credits and license

TC²-BBS was created by TheCommsChannel and modified by Mambo430. JS8Call
integration draws on the [JS8Call example API script](https://bitbucket.org/widefido/js8call/src/js8call/tcp.py).
This project is distributed under the [GNU GPL v3](LICENSE).
