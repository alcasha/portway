# Portway

An HTTP-based TCP port-tunneling client and server written in Go, with OIDC/Keycloak authentication, optional end-to-end payload encryption, and both desktop GUI (Fyne) and terminal UI (tview) clients.

## Features

- **HTTP-based tunneling** (`server/main`, `client/main`) for forwarding local ports to remote targets over HTTP/HTTPS.
- **OIDC / Keycloak authentication** (`libs/oidc`) using server-driven Authorization Code flow so client secrets stay on the server.
- **Optional payload encryption** (`libs/protocol`): `None`, `AES-256-GCM`, or `ChaCha20-Poly1305`.
- **Cross-platform client UI**: Auto-detects GUI (`fyne.io/fyne/v2`) or TUI (`github.com/rivo/tview`), or can be selected explicitly with `-ui`.
- **TLS support** on both server and client, including custom CA certificates and encrypted private keys.

## Repository Structure

```text
.
├── agent/           # Outbound mTLS reverse-tunnel agent (github.com/alcasha/portway/agent)
├── client/          # Desktop GUI & TUI tunnel client (github.com/alcasha/portway/client)
├── docker/          # Containerfiles (Dockerfile.server, Dockerfile.agent)
├── libs/            # Shared protocol, crypto, OIDC, certgen, and mux helpers (github.com/alcasha/portway/libs)
├── scripts/         # Linux/macOS (.sh) and Windows (.ps1) helper scripts
├── server/          # Tunnel server, session manager, and built-in cert generator (github.com/alcasha/portway/server)
├── Makefile
└── go.work
```

## Prerequisites

- **Go** 1.26+ (uses `go.work`)
- **CGo & system libraries** (for building the Fyne GUI client on Linux, e.g. `gcc`, `pkg-config`, X11/Wayland, and OpenGL development headers; `x86_64-w64-mingw32-gcc` for Windows cross-compilation)
- **OIDC / Keycloak provider** for authentication
- **Docker** (optional, for building the server container image)

## Building

Use the `Makefile` targets to build binaries into `dist/`:

```bash
# Build server and client for Linux (amd64)
make build-linux

# Build server and client for Windows (amd64)
make build-win64

# Build all targets
make build-all

# Remove build artifacts
make clean
```

Or build individual packages directly:

```bash
go build ./server/main
go build ./client/main
```

### Docker (Server & Agent)

Linux / macOS:
```bash
# Build local images portway-server:1.0.0 and portway-agent:1.0.0
./scripts/build-docker-server.sh 1.0.0
./scripts/build-docker-agent.sh 1.0.0

# Build and push to a custom registry
REGISTRY=ghcr.io/alcasha ./scripts/build-docker-server.sh 1.0.0
```

Windows (PowerShell):
```powershell
.\scripts\build-docker-server.ps1 1.0.0
.\scripts\build-docker-agent.ps1 1.0.0
```

## Server Configuration

### CLI Flags & Environment Variables

| Flag | Env Var | Default | Description |
| --- | --- | --- | --- |
| `-port` | `SERVER_PORT` | `8080` | Port for the tunnel server to listen on |
| `-tls` | `SERVER_ENABLE_TLS` | `false` | Enable HTTPS/TLS mode |
| `-cert` | `CERT_PATH` | `""` | Path to TLS certificate file |
| `-key` | `KEY_FILE` | `""` | Path to TLS private key file |
| `-key-pass` | `CERT_PASS` | `""` | Passphrase for encrypted private key |
| `-client-ca` | `TLS_CLIENT_CA` | `""` | Path to CA bundle for optional mTLS client certificate authentication |
| `-agent-port` | `AGENT_PORT` | `""` | Port for persistent mTLS reverse-tunnel agents to connect on (disabled if empty) |
| `-agent-ca` | `AGENT_CLIENT_CA` | `""` | CA bundle for verifying connecting agents (defaults to `-client-ca`) |

### OIDC / OAuth2 / Local Auth & Session Environment Variables

| Env Var | Default | Description |
| --- | --- | --- |
| `AUTH_PROVIDER` | `oidc` | Comma-separated providers: `oidc`, `github`, and/or `local` (e.g. `local`, `oidc`, `github`, `oidc,local`, `github,local`) |
| `LOCAL_AUTH_TOKENS` | `""` | Comma-separated local tokens (`user:token` or `token` for `local-user`). In `local`-only mode with no tokens or `TLS_CLIENT_CA`, a startup token is auto-generated and logged |
| `LOCAL_TOKENS_FILE` | `""` | Path to a file with one `user:token` or `token` per line (`#` comments ignored) |
| `TLS_CLIENT_CA` | `""` | Path to CA certificate bundle for mTLS client authentication on `/session` (when `-tls` is enabled) |
| `OIDC_ISSUER_URL` | `""` | Standard OIDC issuer URL (e.g. `https://accounts.google.com`, `https://login.microsoftonline.com/<tenant>/v2.0`). Falls back to `KEYCLOAK_BASE_URL/realms/KEYCLOAK_REALM` if unset |
| `OIDC_CLIENT_ID` | `portway` | OAuth2 / OIDC client ID (falls back to `KEYCLOAK_CLIENT_ID`) |
| `OIDC_CLIENT_SECRET` | `""` | OAuth2 / OIDC confidential client secret (falls back to `KEYCLOAK_CLIENT_SECRET`) |
| `OIDC_REDIRECT_URL` | `http://localhost:8015/callback` | Public callback URL (`https://<host>/callback`; falls back to `KEYCLOAK_REDIRECT_URL`) |
| `KEYCLOAK_BASE_URL` | `https://sso.example.com/auth` | Legacy Keycloak base URL (used when `OIDC_ISSUER_URL` is unset) |
| `KEYCLOAK_REALM` | `example` | Legacy Keycloak realm name (used when `OIDC_ISSUER_URL` is unset) |
| `ALLOWED_EMAILS` | `""` | Comma-separated list of allowed user emails (if both allowlists are empty, all authenticated users are allowed) |
| `ALLOWED_EMAIL_DOMAINS` | `""` | Comma-separated list of allowed email domains (e.g. `example.com,corp.io`) |
| `SESSION_MAX_LIFETIME` | `8h` | Maximum session lifetime |
| `SESSION_IDLE_TIMEOUT` | `15m` | Idle session timeout |

Example run with TLS via `scripts/run-server.sh` (or `scripts/run-server.ps1` on Windows):

```bash
CERT_BASE_PATH=./certs CERT_PREFIX=server ./scripts/run-server.sh
```

```powershell
$env:CERT_BASE_PATH=".\certs"; $env:CERT_PREFIX="server"; .\scripts\run-server.ps1
```

## Client Usage

```bash
./dist/portway-client-linux-amd64 [flags]
```

| Flag | Default | Description |
| --- | --- | --- |
| `-h` | `localhost` | Address the local client proxy listens on |
| `-p` | `8080` | Port to bind the local listener to (`1024-65535` for non-privileged users) |
| `-ui` | `auto` | Interface mode: `auto`, `gui`, or `tui` |
| `-help` | `false` | Show help |

Client connection settings are persisted at `<UserConfigDir>/portway/config.json`.

## Agent Usage (Reverse mTLS Tunnel)

The agent runs inside a private network with no inbound ports and dials outbound to the server over mTLS. The server identifies the agent by its client certificate `CommonName` (or first `DNSName`) and multiplexes tunnel streams back down the persistent connection.

1. Generate CA, server, and agent certificates (cross-platform, zero external tools):

```bash
./dist/portway-server-linux-amd64 cert init-ca
./dist/portway-server-linux-amd64 cert server -hosts localhost,127.0.0.1,tunnel.example.com
./dist/portway-server-linux-amd64 cert agent office-1
```

2. Start the server with an agent mTLS listener:

```bash
./dist/portway-server-linux-amd64 -tls -cert server.crt -key server.key -agent-port 8443 -agent-ca ca.crt
```

2. Start the agent inside the private network:

```bash
./dist/portway-agent-linux-amd64 -server tunnel.example.com:8443 -cert certs/agents/office-1/agent.crt -key certs/agents/office-1/agent.key -ca certs/ca/ca.crt
```

Or use the helper scripts (`./scripts/run-agent.sh` on Linux/macOS, `.\scripts\run-agent.ps1` on Windows).

3. From the client, target internal services through that agent using `agent://<agent-cn>/<host:port>` (e.g., `agent://office-1/127.0.0.1:5432`).

| Flag | Env Var | Default | Description |
| --- | --- | --- | --- |
| `-server` | `AGENT_SERVER` | `""` | Server mTLS address (`host:port`) |
| `-cert` | `AGENT_CERT` | `""` | Path to agent client certificate PEM |
| `-key` | `AGENT_KEY` | `""` | Path to agent client private key PEM |
| `-ca` | `AGENT_CA` | `""` | Path to server CA certificate PEM |
| `-server-name` | `AGENT_SERVER_NAME` | `""` | Optional TLS SNI override |
| `-allow` | `AGENT_ALLOW_TARGETS` | `""` | Optional comma-separated allowlist of `host:port` targets |
| `-dial-timeout` | `AGENT_DIAL_TIMEOUT` | `15s` | Timeout for dialing internal targets |
| `-reconnect` | `AGENT_RECONNECT_INTERVAL` | `5s` | Base reconnect delay after disconnect |

## License

This project is licensed under the [MIT License](LICENSE). See [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) for third-party dependency licenses.
