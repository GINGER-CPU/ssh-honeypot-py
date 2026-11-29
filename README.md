# ssh-honeypot-py

A low-interaction SSH honeypot written in Python, with structured JSON logging and a log analyzer that turns captured attacks into a report.

It speaks real SSH (key exchange, host key, authentication) so scanners and brute-forcers talk to it as if it were a real server, but it **never grants access**: every password and public key is rejected. What you get is intelligence about who is knocking, what software they use, and which credentials they try.

## Features

- **Captures** usernames, passwords, offered public keys (with fingerprints), client version strings, and the client's **HASSH** fingerprint.
- **Structured logs**: one JSON object per line, safe against log injection (see [Design notes](#design-notes)).
- **Abuse limits**: caps on total and per-IP connections, a login timeout, a hard connection lifetime, and a maximum number of attempts per connection.
- **Stable host key**: generated once with owner-only permissions and reused, so the fingerprint does not change between restarts.
- **Configurable banner** (defaults to an OpenSSH-looking version string).
- **Analyzer** (`ssh-honeypot-report`): top IPs, usernames, passwords, credential pairs, client software, HASSH fingerprints, likely brute-forcers, and attempts per hour, as Markdown or JSON.
- Tested: unit tests for every module plus end-to-end tests against a live server using a real SSH client.

## Quick start

Requires Python 3.10+.

```bash
git clone https://github.com/GINGER-CPU/ssh-honeypot-py.git
cd ssh-honeypot-py
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# Listen on localhost:2222 and also write events to a file
ssh-honeypot --host 127.0.0.1 --log-file events.jsonl
```

In another terminal, generate a few failed logins against your own local honeypot and read the report:

```bash
python scripts/demo_client.py          # 5 failed logins to 127.0.0.1:2222
ssh-honeypot-report events.jsonl
```

Run the tests:

```bash
pytest
```

## Docker

```bash
docker build -t ssh-honeypot-py .

docker run -d --name ssh-honeypot \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  -p 2222:2222 -v honeypot-data:/data \
  ssh-honeypot-py
```

The container runs as an unprivileged user, with a read-only root filesystem and no Linux capabilities. Keys and logs live in the `/data` volume.

## Configuration

| Option | Default | Meaning |
|---|---|---|
| `--host` | `0.0.0.0` | Address to bind |
| `--port` | `2222` | Port to listen on (ports below 1024 need extra privileges) |
| `--host-key` | `host_key` | ED25519 host key file, created if missing |
| `--log-file` | none | Also append events to this file (mode `0600`) |
| `--max-connections` | `200` | Concurrent connections in total |
| `--max-per-ip` | `5` | Concurrent connections per source IP |
| `--login-timeout` | `20` | Seconds allowed to finish authentication |
| `--max-lifetime` | `60` | Hard cap on a connection's length, in seconds |
| `--max-auth-attempts` | `6` | Disconnect after this many failed attempts |
| `--banner` | `OpenSSH_8.9p1 Ubuntu-3ubuntu0.13` | Server version string (appended to `SSH-2.0-`) |

Events are always printed to stdout; `--log-file` adds a file copy.

## Log format

Each line is a JSON object. Example (real output from a local run against the demo client):

```json
{"ts":"2026-11-29T14:19:25.793+00:00","event":"auth_attempt","session":"87322aebc1de","src_ip":"127.0.0.1","src_port":47936,"dst_port":36223,"method":"password","username":"root","attempt":1,"password":"hunter2"}
```

| Event | Meaning |
|---|---|
| `server_start` / `server_stop` | Lifecycle, including the host key fingerprint |
| `connection_open` | A connection was admitted |
| `connection_rejected` | Refused by a limit (`reason`: `max_connections` or `max_connections_per_ip`) |
| `client_info` | Client version string and `hassh` fingerprint |
| `auth_attempt` | A login attempt: `method` is `password` or `publickey` |
| `connection_timeout` | Cut at `--max-lifetime` |
| `connection_close` | Duration and number of attempts; zero attempts usually means a scanner |

## Analyzing attacks

```bash
ssh-honeypot-report events.jsonl --top 10 --min-attempts 10
ssh-honeypot-report events.jsonl --format json     # for scripts / other tools
```

Sample of the Markdown report (from the local demo run):

```text
## Top credential pairs

| Username | Password | Attempts |
|---|---|---|
| `root` | `123456` | `2` |
| `root` | `password` | `1` |
| `admin` | `admin` | `1` |
| `ubuntu` | `ubuntu` | `1` |
```

Attacker-controlled text is rendered inside code spans, so a hostile password cannot inject HTML, links, or break the tables.

## Design notes

- **Never accepts a login.** This is the "low-interaction" part: no shell, no command execution, so there is no sandbox to escape. The trade-off is that you see credentials but not what an attacker would do after logging in.
- **Log injection.** Usernames and passwords are attacker-controlled. Events are serialised with `json.dumps` (ASCII-only), which escapes control characters, so `root\n{"event":"fake"}` stays on one line and cannot forge an event. Values are also truncated at 256 characters.
- **Resource limits.** An open honeypot must not be an easy target itself, so connections are capped globally and per IP, and every connection has a hard time limit.
- **HASSH.** The hash of the algorithms a client offers identifies the tool (for example a specific scanner or library) even when the version string is spoofed. HASSH is a technique by Salesforce: <https://github.com/salesforce/hassh>.
- **Ports.** The default is 2222 so that no root is needed. To catch real-world scanners you would redirect port 22 to it (for example with a firewall rule or `-p 22:2222`), moving your real SSH daemon elsewhere first.

## Limitations

- HASSH reads the client's raw `KEXINIT` from an internal asyncssh attribute (`_client_kexinit`), because the public API does not expose it. If a future asyncssh version removes it, the honeypot keeps working but logs no `hassh`. The dependency is pinned to `asyncssh>=2.14,<3`.
- Only password and public-key authentication are offered.
- The analyzer reads whole files into memory, which is fine for typical honeypot logs but not for multi-gigabyte ones.

## Responsible use

This tool records the credentials people send to it. Run it only on infrastructure you own or are authorised to use, isolated from systems you care about (a throwaway VM or container, not your home or work network), and check the laws and your provider's terms for where you deploy it. Never log in to it with real credentials.

## Roadmap

- Continuous integration with GitHub Actions
- GeoIP and ASN enrichment in the report
- Wazuh decoder and rules for the JSON events
- Optional alerting when a new HASSH or a high-volume IP appears

## Acknowledgements

- [asyncssh](https://github.com/ronf/asyncssh) by Ron Frederick (EPL-2.0 / GPL-2.0-or-later) provides the SSH protocol implementation.
- [HASSH](https://github.com/salesforce/hassh) by Salesforce defines the client fingerprint.
- [tiny-ssh-honeypot](https://github.com/sjinks/tiny-ssh-honeypot) by sjinks (MIT) was studied as a reference for what a minimal low-interaction honeypot looks like. No code from it is used here.

## License

MIT. See [LICENSE](LICENSE).
