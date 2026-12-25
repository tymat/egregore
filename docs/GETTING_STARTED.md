# Getting Started with Egregore

Egregore is an IRC bot network: a **hub** (encrypted state store, SSH
botnet, TLS web console) supervising any number of **leaves** (one
process per bot) that live on IRC and enforce channel policy. It is a
modernized wraith successor — see `docs/FEATURES.md` for the parity
contract and `docs/ARCHITECTURE.md` for design.

This guide walks a working deployment up from nothing. Every command
and config here has been run against a real IRCd (Ergo 2.7).

---

## 1. Requirements

- Docker (simplest), or a Rust toolchain to build the `egregore`
  binary yourself.
- An IRC network the bots can reach. Any standard ircd works; on
  services networks (Libera, Ergo, Atheme) the **server
  password doubles as NickServ auth** — see §5.
- Outbound TCP from leaves to the hub's SSH port (4488). Leaves never
  listen.

## 2. Build

Both paths produce the same self-contained `egregore` binary; pick
one and use the matching run instructions in §3–§4.

**With Docker:**

```sh
git clone https://github.com/tymat/egregore
cd egregore
docker build -t egregore:latest .        # release image
```

**Native (any platform with a Rust toolchain):**

```sh
git clone https://github.com/tymat/egregore
cd egregore
cargo build --release                   # stable toolchain; no nightly needed
sudo install -m 0755 target/release/egregore /usr/local/bin/egregore
```

The binary is static in behavior (no runtime files beyond what the
configs reference), so copying it to other hosts is fine.

## 3. Start a hub

Create a state directory and hub config. The file **must be mode
0600** (it carries credentials — the loader refuses otherwise):

```sh
mkdir -p /srv/egregore/state
cat > /srv/egregore/hub.json <<'EOF'
{
  "hubs": {
    "name": "myhub",
    "host": "hub.example.org",
    "port": 4488,
    "authorized_keys_path": "/srv/egregore/authorized_keys"
  },
  "web_listen": { "addr": "0.0.0.0", "port": 8443 },
  "admin_email": "you@example.org",
  "master_password": "change-me-now",
  "state": {
    "path": "/srv/egregore/state/egregore.state",
    "master_secret_ref": "env:EGREGORE_MASTER_SECRET"
  }
}
EOF
chmod 600 /srv/egregore/hub.json
```

Run it. The hub **refuses to run as root** — use a normal user (or a
container with a non-root user, which the image already is).

**With Docker:**

```sh
export EGREGORE_MASTER_SECRET="$(openssl rand -hex 32)"   # state encryption key
docker run -d --name egregore-hub \
  -p 4488:4488 -p 8443:8443 \
  -e EGREGORE_MASTER_SECRET \
  -v /srv/egregore:/srv/egregore \
  egregore:latest -c /srv/egregore/hub.json
docker logs -f egregore-hub        # watch the first-run lines below
```

**Native:**

```sh
export EGREGORE_MASTER_SECRET="$(openssl rand -hex 32)"   # state encryption key
egregore -c /srv/egregore/hub.json
```

(For a persistent install, see the systemd units in §4.1.)

Expected first-run logs:

```
egregore: hub `myhub` up — ssh :4488 (SHA256:…)
egregore: pin this into leaf configs (`hostkey`): AAAAC3NzaC1lZDI1NTE5…
egregore: bootstrapped master admin `you@example.org` (handle `admin`)
egregore: fresh state at `/srv/egregore/state/egregore.state` (schema v1)
egregore: web plane on https://0.0.0.0:8443 with a SELF-SIGNED certificate
```

**Save the `hostkey` line** — leaves pin it and refuse a changed key.

Log in at `https://<host>:8443/` with the admin e-mail and
`master_password`. (Self-signed certificate until you configure
`web_tls`.) Web sessions are in-memory; a hub restart logs everyone
out — nothing is lost, just re-login.

## 4. Add bots and channels

Each IRC bot runs as its own supervised process on a **leaf**.

**The recommended path — `--via`, against the running hub** (the hub
never stops). The command logs into the hub's web API and drives the
enrollment wizard: keypair generated, `authorized_keys` appended
(hot-reloaded — no restart), bot records provisioned through the
state actor (no race):

```sh
EGREGORE_ADMIN_EMAIL=you@example.org \
EGREGORE_ADMIN_PASSWORD='<master password>' \
egregore gen-leaf-config \
  --nick Athena --handle shell1 \
  --via https://hub.example.org:8443 \
  --out egregore-leaf.json --keydir /etc/egregore
```

(Self-signed web certificate? add `--insecure-tls`; better, install a
CA cert in the system roots. Password unset in the env → hidden
prompt. The web console's enrollment wizard does the same from the
browser.)

**The direct path** (offline hosts, first-boot automation) writes the
state file itself, so it must not race a running hub. The hub holds a
lock (`<state>.hublock`) for exactly this: the direct command
**refuses while the hub is live** with a pointer to `--via`. With the
hub stopped it works as before:

```sh
EGREGORE_MASTER_SECRET=<same secret as the hub> \
egregore -c /srv/egregore/hub.json gen-leaf-config \
  --nick Athena --handle shell1 --authorize \
  --out /srv/egregore-leaf.json --keydir /srv/egregore
```

`--force` overrides the refusal (the hub's next save will clobber the
provisioning — you were warned). `import-state` obeys the same lock.

Copy `egregore-leaf.json` + `shell1.ed25519` to the leaf host and add
the IRC servers (the generator emits an empty list):

```json
{
  "handle": "shell1",
  "privkey_path": "/etc/egregore/shell1.ed25519",
  "hubs": [{ "host": "hub.example.org", "port": 4488, "hostkey": "AAAAC3…" }],
  "servers": ["irc.example.net:6697"],
  "bots": [{ "nick": "Athena" }]
}
```

Run the leaf (chmod 600 the config — it references key material).

**Native:**

```sh
chmod 600 /etc/egregore/leaf.json /etc/egregore/shell1.ed25519
egregore -c /etc/egregore/leaf.json
```

**With Docker:**

```sh
docker run -d --name egregore-leaf \
  -v /etc/egregore:/etc/egregore \
  --restart unless-stopped \
  egregore:latest -c /etc/egregore/leaf.json
```

With multiple `bots` entries, that one command launches and
supervises one process per bot (exponential-backoff restarts,
SIGTERM-propagating graceful stop). `--check` validates a config
without running.

Finally, create the channels to manage (web console → channels, or
`POST /api/v1/channels`). Channels live in the hub's state; leaves
see them via the encrypted sync and **slowjoin** them (one channel
per 10s, jittered — wraith parity).

Expected leaf logs:

```
egregore: leaf bot `Athena` (user `shell1/Athena`) linking to the hub list…
egregore: linked to hub `…` (subsystems: tandem, egregore-sync@egregore, egregore-update@egregore)
egregore: state synced from `…`: 3 user(s), 1 channel(s), …
egregore: irc `Athena` registered on ExampleNet (…) [MODES=… NICKLEN=…]
egregore: irc `Athena` slowjoin: #lab
```

And on the hub: `bot \`Athena\` is UP`, `full state → \`Athena\``,
then RTT lines every keepalive. If a leaf's bot is refused with
`no bot record with \`+o\``, re-run `gen-leaf-config --authorize`
(hub stopped) — the link gate requires the bot record.

### 4.1. Keeping it running (non-Docker)

systemd units for both roles. The processes handle SIGTERM
gracefully (hub persists state, exits 0; leaves drop the IRC
connection without parting), so a plain `Type=simple` unit is enough:

**Hub** — `/etc/systemd/system/egregore-hub.service`:

```ini
[Unit]
Description=Egregore hub
After=network-online.target
Wants=network-online.target

[Service]
User=egregore
Group=egregore
Environment=EGREGORE_MASTER_SECRET=<secret>   # or EnvironmentFile=/etc/egregore/secret
ExecStart=/usr/local/bin/egregore -c /srv/egregore/hub.json
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

**Leaf** — `/etc/systemd/system/egregore-leaf.service`:

```ini
[Unit]
Description=Egregore leaf (Athena)
After=network-online.target
Wants=network-online.target

[Service]
User=egregore
Group=egregore
ExecStart=/usr/local/bin/egregore -c /etc/egregore/leaf.json
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

```sh
sudo useradd --system --home /srv/egregore egregore
sudo systemctl daemon-reload
sudo systemctl enable --now egregore-hub      # on the hub host
sudo systemctl enable --now egregore-leaf     # on each leaf host
journalctl -u egregore-hub -f                 # follow the logs
```

(Docker users get the equivalent from `--restart unless-stopped`;
the in-process launcher already supervises per-bot children, so one
unit per host is enough regardless of bot count.)

## 5. IRC servers and services

Server entries are `[ircs://]host[:port[:password]]`:

- `ircs://` selects TLS (default port 6697); plain defaults to 6697→6667.
- The optional password is sent as `PASS` **before** NICK/USER —
  wraith parity. On services networks that password **is NickServ
  auth**: `ircs://irc.libera.chat:6697:your-nickserv-password`.
- IPv6 literals must be bracketed: `"[2001:db8::42]:6667"`.
- Dual-stack hostnames (`irc.efnet.org` resolves both families) follow
  resolver order — force one with the family schemes `irc6://`,
  `ircs6://`, `irc4://`, `ircs4://`, e.g. `irc6://irc.efnet.org`.

Per-bot **vhosts** are the wraith convention: `"host"` in a bot
entry, where a leading `+` selects IPv6 — `"host": "shell.v4.example.org"`
binds IPv4, `"host": "+shell.v6.example.org"` binds IPv6. IP literals
or resolvable names both work (resolved once at startup); a vhost with
no same-family server address is a clear connect-time error.

```json
"bots": [
  { "nick": "Athena", "host": "+2001:db8::10" },
  { "nick": "Apollo", "host": "198.51.100.7" }
]
```

A whole bot on v6 without binding a specific address is wraith
`net.v6` parity: `"ipv6": true` on the bot entry forces IPv6 for its
entire server pool (`false` forces IPv4; absent = resolver order):

```json
{ "nick": "Athena", "ipv6": true }
```

Generators stamp vhosts in one shot — `--vhost +2001:db8::10` for
every bot, or `--vhost Athena=+2001:db8::10` per nick (repeatable) —
on both the `--via` and direct paths:

```sh
egregore gen-leaf-config --nick Athena --nick Apollo --handle shell1 \
  --vhost +2001:db8::10 --vhost Apollo=198.51.100.7 \
  --via https://hub.example.org:8443 --keydir /etc/egregore
```

Bots hold their nick with MONITOR/ISON regain and BX-style rotation.
There is no SASL (wraith has none either) — SASL-mandatory networks
are not supported yet.

The first bot to join an empty channel creates it and gets op; from
there the fleet coordinates ops itself (`gi o` get-in, cookie
verification, mass-deop takeover detection — see
`docs/ARCHITECTURE.md`).

## 6. Day-2 operations

All via the web console or `https://<hub>:8443/api/v1/…`:

| Surface | What |
|---|---|
| `/api/v1/fleet` | Fleet commands per bot: `status`, `say …`, `who #c`, `jump host:port`, `cycle #c`, `down`, `trace`. Dangerous words (`die`, `restart`, `jump`, `rollback`, …) need `confirm_dangerous: true`. |
| `/api/v1/fleet/versions` | Live build/commit/RTT matrix. |
| `/api/v1/fleet/deploy` | Signed binary rollout (see §7). |
| `/api/v1/debug/{timers,connections,dns,traffic}` | Operational introspection (manager-gated). |
| `/metrics` | Prometheus text — enable with `"metrics_enabled": true` in the hub config; otherwise admin-gated. |
| `/api/v1/audit` | Every privileged action. |

Console traffic (`/console`) is the partyline: fleet replies, NET
ALARMS, and forwarded leaf telemetry land there, filtered by your
per-user console classes (`/api/v1/profile/console-flags`, wraith
one-letter classes).

**What the system does when things break** (all live-verified):
leaves reconnect with exponential backoff + jitter; a leaf killed
with `kill -9` mid-sync converges on restart via a full state sync;
SIGTERM on the hub persists state and exits 0 (previous generation
rotates to `<state>~`); leaves never PART on shutdown (silent-rejoin
parity); a flapping hub link trips a **restart-storm degrade** —
enforcement suspends, IRC links stay, an alarm hits the console —
and lifts after a stable minute.

## 7. Signed fleet updates (optional)

1. Pin a release key in **both** hub and leaf configs:
   `"release_key": "<64-hex verifying key>"`.
2. Build a release binary, sign it on any machine:
   `egregore sign-artifact --seed <64-hex seed> ./egregore > egregore.sig`
   (the tool prints the verifying key to pin).
3. Upload via `POST /api/v1/fleet/deploy`
   (`artifact_b64`, `sig`, `version`, `target`).
4. The hub verifies **before storing**; tampered artifacts are
   rejected with a SECURITY log and nothing touches disk. Leaves
   verify again, install atomically, and re-exec — rolling back is
   `egregore rollback` or `POST /api/v1/fleet/rollback`.

## 8. Production hardening checklist

- [ ] Replace `master_password` with `"master_password_hash"`:
      `egregore hash-password` (read from stdin), file stays 0600.
- [ ] Configure real TLS: `"web_tls": { "cert": "…", "key": "…" }`
      (hot-reloaded on mtime change; a bad reload keeps the old cert).
- [ ] Keep `EGREGORE_MASTER_SECRET` in a secret manager — losing it
      loses the state file; it can also be an env-reference of your
      own (`master_secret_ref`).
- [ ] Back up the state directory; `egregore -c hub.json
      export-state` decrypts to JSON (secret required) for
      inspection/migration, `import-state` restores atomically.
- [ ] Leave `metrics_enabled` off unless you intend to scrape.
- [ ] Run containers as a non-root user (the binary refuses root).

## 9. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `config file has mode 644 but contains key material` | `chmod 600` the config. |
| `refuses to run as root` | Run as a normal user / container user. |
| Leaf: `no bot record with +o` | Bot record missing — re-run `gen-leaf-config --authorize` (hub stopped) or use the web wizard. |
| Leaf never joins channels | Channels must exist in hub state first (web console); leaves only join what they synced. |
| `cannot reach hub` from a fresh leaf | Check the `hostkey` pin and the SSH port; the hub prints the exact pin on startup. |
| Provisioning "didn't stick" | You ran `gen-leaf-config --authorize` while the hub was running. Stop, re-run, start. |
| `servers: []` in a fresh leaf config | Expected — the generator can't know your IRC network; fill it in. |
| `refused: the hub (pid N) is running and owns the state` | Working as intended — use `--via <hub-url>` instead of stopping the hub. |
| Bot online but not opped | Empty channels grant op to the creator; on taken-over channels the get-in machinery needs a second fleet bot with op. |
| Web login fails after hub restart | Sessions are in-memory by design — log in again. |

---

*For the full feature contract see `docs/FEATURES.md`; for internals,
`docs/ARCHITECTURE.md`; for the IRC-hostmask login flow,
`docs/irc-auth.md`.*
