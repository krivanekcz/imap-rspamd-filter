# imap-rspamd-filter

Watches IMAP mailboxes, scores every new message with rspamd and moves spam
to the spam folder. One agent container runs per mailbox; a small dashboard
shows the decisions.

| Service | Role |
|---|---|
| `agent-*` | Polls the inbox, sends new messages to rspamd, moves spam, optionally trains Bayes |
| `rspamd` | Scoring; controller/web UI on `:11334`, password-protected |
| `redis` | Bayes and rspamd state (valkey) |
| `unbound` | Local resolver so RBL lookups aren't refused |
| `web-ui` | Dashboard on `:8000`, HTTP basic auth |
| `docker-proxy` | Gate to the Docker API for the dashboard's Logs and Admin tabs |

## Setup

1. **rspamd passwords.** Generate two hashes and put them in
   `rspamd/override.d/worker-controller.inc` (git-ignored; see the `.example`):

   ```sh
   docker compose run --rm rspamd rspamadm pw -p 'read-only-password'
   docker compose run --rm rspamd rspamadm pw -p 'enable-password'
   ```

   Only connections from inside the rspamd container skip the password.
   The rspamd web UI (`http://<host>:11334`) and the dashboard (`http://<host>:8000`)
   are published on all host interfaces so they can be reached from the LAN.
   Both are plain HTTP: keep the host off the public internet, or firewall these
   ports to your LAN.

2. **`.env.common`** (shared by all agents):

   ```ini
   POLL_INTERVAL=60
   SPAM_THRESHOLD=8.0
   HAM_THRESHOLD=2.0
   DRY_RUN=true
   RSPAMD_ENABLE_PASSWORD=enable-password   # needed for learning
   ```

3. **`.env.<account>`** per mailbox (e.g. `.env.gmail`), each with its own
   `agent-<account>` service in `docker-compose.yml` (e.g. `agent-gmail`, see
   [Mail providers](#mail-providers)):

   ```ini
   IMAP_PROVIDER=gmail          # or seznam, yahoo, icloud, fastmail, custom
   ACCOUNT_NAME=gmail.com       # how the dashboard names the mailbox
   IMAP_USER=someone@gmail.com
   IMAP_PASSWORD=app-password
   ```

   Any setting from `.env.common` can be overridden here, e.g. `DRY_RUN=true`
   for a new mailbox. An agent whose user or password is still empty only
   logs what is missing and waits.

4. **`.env.web`**:

   ```ini
   DASHBOARD_USER=admin
   DASHBOARD_PASSWORD=...           # required, the dashboard refuses to serve without it
   RSPAMD_PASSWORD=read-only-password
   ```

5. `./deploy.sh` (or `./deploy.sh web-ui agent-gmail` for just some services)

### Version

The dashboard header and each agent's startup log show the version of the
code that is running. `./deploy.sh` works it out with
[GitVersion](https://gitversion.net) (`GitVersion.yml`, run in Docker by
`./version.sh`) and builds it into the images as `APP_VERSION`. The repo
follows GitFlow, and releases are tagged `vX.Y.Z` on `main`:

| Branch | Example |
|---|---|
| `main` | `1.0.0` |
| `develop` | `1.1.0-alpha.8` |
| `feature/*` | `1.1.0-alpha.learn-inbox.1` (branch name included) |
| `release/*`, `hotfix/*` | `1.1.0-beta.1` |

A plain `docker compose up -d --build` still works, but then the version
shows as `dev`.

## Sender blacklist / whitelist

Tap a message in the dashboard to put its sender's address or whole domain on
the blacklist or whitelist; the "Sender lists" card shows and removes entries.
The lists are rspamd map files in the `lists_data` volume, used by the multimap
rules in `rspamd/local.d/multimap.conf`, and rspamd reloads them within about
a minute. They only affect mail scored after the change.

- Blacklist adds +20, so the message ends up as SPAM.
- Whitelist adds -20, but only when the sender's domain passes DMARC or has an
  aligned DKIM signature, so a forged From of a whitelisted sender is not let
  through. Senders without DKIM/DMARC can't be whitelisted this way.
- Matching uses the visible From header: exact address, or exact domain
  (subdomains are not included).

Adding a sender from a message's menu also moves **that message**:
blacklisting moves it to the spam folder, whitelisting moves it back to INBOX.
Each message says which folder it is in, next to its verdict. The
dashboard has no mailbox passwords: it queues the move in the database
(`move_requests`) and the account's agent carries it out within a few seconds.
Moves are skipped while `DRY_RUN` is on. A message that comes back to INBOX
after being checked once (restored here or by hand in a mail client) is
recognised by its content and not judged or moved again.

## Message cards

Each card in the dashboard has the same parts, in the same order:

1. Subject and time, then the sender: the flag of the country the message was
   sent from (the sending server's, by IP), name and address.
2. A row of pills: **verdict and score**, **DKIM**, **SPF** and **DMARC**. A check is green when it passed, amber when in
   doubt (e.g. an SPF softfail, or a DKIM signature from another domain), red
   with a **⚠** when it failed, and grey when not published or not checked.
   DMARC is the one that answers "is the From address genuine".
3. Plain facts: account and current folder, how it got there (`caught by
   provider`, `rescued`, `marked by you`), whether your sender lists
   weighed in (`blacklisted by you`, `whitelisted by you`) and `newsletter` (it has
   a `List-Unsubscribe` or `List-Id` header). A ⚠ line follows when the message
   seems to be in the wrong folder.
4. **Details** (tap, at the right), with the technical data:
   - *Server, Hostname, HELO, Network*: the server that handed the message to
     your provider, read from the provider's own `Received` header. Hostname is
     the provider's reverse-DNS lookup of the IP, HELO the name the server
     announced itself with. Countries come from the free DB-IP database,
     downloaded when the `web-ui` image is built and looked up locally, so no
     IP leaves the server; rebuild the image now and then to refresh it.
   - *Sent with*: the sending software (`X-Mailer` / `User-Agent`).
   - *DKIM, SPF, DMARC*: the result and what it means. SPF needs the sender's
     IP: `not checked` means `RSPAMD_PASS_IP` is off for that account, or the
     provider strips the envelope sender.
   - *Reply-To*, when it isn't the sender. The tap menu shows it too, in amber
     when it's another domain and DMARC failed.
   - *Score* and rspamd's *Symbols*.

Messages logged before this was added can be filled in afterwards; it reads
the inbox read-only and only updates these fields:

```sh
docker compose exec agent-seznam python main.py --backfill-origin
```

## Dashboard tabs

- **Overview**: verdicts, recent messages (grouped by day when the period spans
  several), accounts, sender lists, Bayes trainings.
- **Logs**: live logs of every container in the stack (polled every 2 s),
  filterable by container or to errors/warnings only.
- **Admin**:
  - **Spam threshold** slider: the score at which new mail is moved to spam,
    with a preview of how many recent messages it would catch. Stored in the
    database and picked up by the agents at their next check; `SPAM_THRESHOLD`
    in `.env.common` is only the default until it is first changed here.
  - **Learn from Spam folder**: each agent reads its account's spam folder
    (read-only) and teaches rspamd's Bayes every message as spam, skipping ones
    learned before and the ones the filter moved there itself. Shows progress
    and how many spam/ham learns Bayes has (it needs 200 of each).
  - **Learn from INBOX**: the same for ham. Each agent reads the newest
    `LEARN_INBOX_MAX` messages in its INBOX (read-only) and teaches them as
    ham, skipping the ones the filter scored as spam or grayzone unless you
    marked them as not spam. Messages older than the filter (never checked)
    are learned, so clear spam out of INBOX first.
  - **rspamd**: its own statistics, Bayes counts and version.
  - Container status and restart buttons, plus "Restart all"
  (unbound, redis, rspamd first, the dashboard last). Restart keeps the current
  config and image; after code or compose changes run `./deploy.sh` on the
  server instead.

The dashboard doesn't get the Docker socket itself: `docker-proxy` (HAProxy,
`docker-proxy/haproxy.cfg`) only lets through listing and inspecting
containers, reading logs and restarting, and refuses everything else
(creating containers, exec, stop/kill, images, volumes...). It sits on an
internal network that only `web-ui` can reach, and the dashboard only touches
containers of its own compose project. Anyone with the dashboard password can
still read all logs and restart containers.

## Tests

```bash
tests/run.sh                  # unit and API tests, in Docker (Python 3.12)
tests/run.sh --integration    # also IMAP tests against a throwaway GreenMail server
tests/run.sh -k threshold     # extra arguments go to pytest
```

- The agent is tested against an in-memory IMAP server (`tests/fake_imap.py`):
  filtering, the dashboard's moves, bulk learning (including that the spam
  folder stays read-only), and that a plain `EXPUNGE` never runs.
- The dashboard is tested through FastAPI's test client: login, the CSRF
  checks, sender lists, threshold, learning, the page, and the Docker
  endpoints against a fake Docker API.
- rspamd is replaced in every test, and no test touches a real mailbox.

GitHub Actions runs everything, the integration tests included, on every
push and pull request (`.github/workflows/tests.yml`).

## Mail providers

`IMAP_PROVIDER` fills in the server; each value can still be set by hand.

| Provider | Server | Spam folder | Password |
|---|---|---|---|
| `gmail` | imap.gmail.com:993 | `[Gmail]/Spam` (found by its \Junk flag, whatever the account language) | App password: needs 2-Step Verification, then Google account → Security → App passwords |
| `seznam` | imap.seznam.cz:993 | `spam` | Account password |
| `yahoo` | imap.mail.yahoo.com:993 | found (`Bulk`) | App password |
| `icloud` | imap.mail.me.com:993 | found (`Junk`) | App-specific password |
| `fastmail` | imap.fastmail.com:993 | found (`Spam`) | App password |
| `custom` | `IMAP_HOST` (required) | found | Whatever the server takes |

Outlook.com, Hotmail and Microsoft 365 accept only OAuth2 sign-in, which the
agent doesn't do; it says so in its log instead of trying.

Gmail notes: Gmail already filters spam itself, so the agent mostly catches
what Gmail let through. Gmail deletes messages in Spam after 30 days.
With `gmail`, `RSPAMD_PASS_IP` defaults to `true`: Gmail's topmost `Received`
header is an internal hop naming no host, so without the sender's IP rspamd
adds `HFILTER_HOSTNAME_UNKNOWN` (+2.5) to every message. The hop from
mx.google.com below it reliably names the real sender.

### Own server (custom)

```ini
IMAP_PROVIDER=custom
IMAP_HOST=mail.home.lan
IMAP_PORT=993                   # 143 implies STARTTLS
IMAP_SECURITY=ssl               # ssl, starttls or plain
IMAP_TLS_FINGERPRINT=AB:CD:...  # self-signed certificate: pin it
```

The certificate is always checked: against the system CAs, against
`IMAP_CA_FILE` (a CA bundle mounted into the container) if set, or against
`IMAP_TLS_FINGERPRINT`. Get the fingerprint with

```sh
openssl s_client -connect mail.home.lan:993 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256
```

`IMAP_TLS_VERIFY=false` skips the check and `IMAP_SECURITY=plain` sends the
password unencrypted; both are logged as warnings and only belong on a
network you trust. If the server passes mail through its own public relays,
list them in `TRUSTED_RELAYS` (see below).

## Agent settings

| Variable | Default | Meaning |
|---|---|---|
| `IMAP_PROVIDER` | `custom` | Preset for the next four, see [Mail providers](#mail-providers) |
| `IMAP_HOST` / `IMAP_PORT` | preset / `993` (`143` for STARTTLS or plain) | IMAP server |
| `IMAP_SECURITY` | preset / `ssl` (`starttls` on port 143) | `ssl`, `starttls` or `plain` |
| `IMAP_SPAM_FOLDER` | preset / found | Case-sensitive. Empty: the folder the server flags \Junk, else one named Spam, Junk or Bulk |
| `IMAP_INBOX_FOLDER` | `INBOX` | |
| `IMAP_TLS_VERIFY` / `IMAP_CA_FILE` / `IMAP_TLS_FINGERPRINT` | `true` / system CAs / none | How the server certificate is checked |
| `DRY_RUN` | `true` | Score and log only, never move mail |
| `SPAM_THRESHOLD` / `HAM_THRESHOLD` | `8.0` / `2.0` | Score ≥ spam threshold is moved; between the two is logged as GRAYZONE. The spam threshold is only the initial default: once set from the dashboard's Admin tab, that value wins |
| `INITIAL_SCAN_DAYS` | `1` | On first start, or when the server resets UIDVALIDITY, also check messages from this many days back |
| `RSPAMD_PASS_IP` | `false` (`true` for `gmail`) | Pass the sender's IP and HELO (from `Received` headers) to rspamd so SPF and IP blocklists work. See below |
| `TRUSTED_RELAYS` | empty | Comma-separated CIDRs of your provider's own public relays, skipped when looking for the sender's IP |
| `LEARN_ENABLED` | `false` | Train rspamd Bayes from folders |
| `LEARN_SPAM_FOLDER` | `$IMAP_SPAM_FOLDER` | New messages here are learned as spam, except the ones this filter moved itself |
| `LEARN_HAM_FOLDER` | empty | New messages here are learned as ham (e.g. a "NotSpam" folder for false positives) |
| `LEARN_INBOX_MAX` | `500` | **Learn from INBOX** reads only the newest this many messages (`0` = all), so ham doesn't swamp spam |

The agent remembers the last processed UID per folder and UIDVALIDITY, so
messages are checked even if they were already read on another device.

### Sender IP (`RSPAMD_PASS_IP`)

Over IMAP the real connecting IP is only known from `Received` headers. The
agent takes the first one, reading from the top, whose sending IP is public
and not in `TRUSTED_RELAYS`. If your provider passes mail through its own
public-IP hops, list them in `TRUSTED_RELAYS` **before** enabling this.
Otherwise rspamd sees the provider's relay as the sender and SPF fails on
legitimate mail. Check a few messages' headers first.

Envelope sender (`Return-Path`) and recipient (`Delivered-To`, `X-Original-To`
or `IMAP_USER`) are always passed.

### Bayes training

rspamd's Bayes classifier needs about 200 spam and 200 ham messages before it
contributes to scores. With `LEARN_ENABLED=true`, anything the user drags into
the spam folder is learned as spam. Point `LEARN_HAM_FOLDER` at a folder where
false positives get rescued to learn ham. For a one-off pass over everything
already in the spam folder, use **Learn from Spam folder** in the Admin tab,
and **Learn from INBOX** to give Bayes its ham from the mail you kept.
