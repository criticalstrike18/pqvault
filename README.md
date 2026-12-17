# PQVault

Lightweight, self-hostable secrets manager with strict **frontend/backend separation** and **hybrid Post-Quantum cryptography**.

- **`backend/` (Go 1.26 + SQLite WAL):** Single ~15 MB static binary that runs comfortably inside `<40 MB` RAM on a 1 GB micro VPS. Zero Postgres or Redis required.
- **`frontend/` (React + Vite + TypeScript + Tailwind CSS):** Static SPA ready to deploy for `$0` on Cloudflare Workers Assets, Cloudflare Pages, or any static host, and connect to any self-hosted backend endpoint.

---

## Security & Post-Quantum Model

1. **Envelope Encryption at Rest (`AES-256-GCM`):**
   - Each project gets a dedicated 256-bit Data Encryption Key (DEK) wrapped by the server `MASTER_KEY` (KEK).
   - Every secret version is encrypted individually with `AES-256-GCM` and authenticated associated data (`secret:<project>:<env>:<key>:v<version>`).
2. **Post-Quantum Hybrid Key Exchange in Transit (`X25519MLKEM768`):**
   - Go 1.24+ `crypto/tls` enables `X25519MLKEM768` (NIST FIPS 203) on TLS 1.3 by default; when fronted by Cloudflare Tunnel, edge-to-client traffic negotiates hybrid post-quantum TLS automatically.
3. **Post-Quantum Hybrid Offline Backups (`X25519 + ML-KEM-768`):**
   - Generate hybrid `pqv-pqpub1:` / `pqv-pqsec1:` keypairs using Go stdlib `crypto/ecdh` (`X25519`) + `crypto/mlkem` (`ML-KEM-768`) + `HKDF-SHA256` + `AES-256-GCM`, export sealed `.pqvault.json` snapshots from the UI, and restore offline with the Go CLI.
4. **Private-by-Default Access Controls:**
   - **No public setup or signup endpoints:** Owner accounts are created strictly server-side via `pqvault create-owner` (direct SQLite + Argon2id), and `ALLOW_SELF_SIGNUP=false` by default.
   - Optional `EDGE_SHARED_SECRET` enforces `X-PQVault-Edge-Secret` on all `/v1/*` routes so requests bypassing your Cloudflare Worker proxy or Cloudflare Transform Rule are rejected with `403`.
   - Scoped machine tokens (`pqv_...`) stored only as `SHA-256` digests and bound to a single environment (`development`, `staging`, `production`) or `*`.

---

## Architecture

```text
Browser / Cloudflare Access (SSO)
        │
        ▼ HTTPS (X25519MLKEM768 TLS 1.3)
Cloudflare Workers Assets + /v1/* BFF Proxy (adds X-PQVault-Edge-Secret)
        │
        ▼ Cloudflare Named Tunnel (outbound-only from VPS)
http://127.0.0.1:8090 — PQVault Go Server (backend/) ──► SQLite WAL (AES-256-GCM)
        ▲
        └── pqvault CLI (injects secrets directly into process memory)
```

---

## Quick Start (Local Development)

### 1. Start the Go Backend & Create Owner Account (Server-Side Only)
```sh
cd backend
cp .env.example .env
go run ./cmd/server create-owner --email you@domain.com --name Owner
go run ./cmd/server
```
Runs on `http://127.0.0.1:8090`.

### 2. Start the TypeScript Frontend
```sh
cd frontend
pnpm install
pnpm dev
```
Runs on `http://localhost:5173` (proxies `/v1` and `/health` to `127.0.0.1:8090`).

---

## CLI Usage (Zero `.env` Files in Production)

Build the CLI:
```sh
cd backend
go build -o pqvault ./cmd/pqvault
```

Inject secrets directly into any service's memory at startup:
```sh
pqvault run --url https://your-vault-url --token pqv_xxx --env production -- ./your-server
```

Generate a Post-Quantum hybrid backup keypair and restore sealed backups offline:
```sh
pqvault keygen
pqvault restore --key "pqv-pqsec1:..." --in project-production.pqvault.json --format dotenv
```

---

## Self-Hosting Deployment

### Backend on a 1 GB Linux VPS (`systemd` + `cloudflared`)
1. Cross-compile a static binary (`CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o pqvault ./cmd/server`).
2. Provision the host with `sudo bash backend/deploy/setup.sh` (generates 256-bit `MASTER_KEY` and `JWT_SECRET`, configures `MemoryMax=128M`, binds `127.0.0.1:8090`, and starts `cloudflared`).

### Frontend on Cloudflare Workers (`*.workers.dev` + Built-in Zero-Card Edge Gate)
The `frontend/` app includes a Cloudflare Worker proxy and built-in **HMAC Edge Gate** (`worker/index.ts`) alongside static assets (`wrangler.jsonc`), so you get Cloudflare Access-style edge isolation **for $0 with no custom domain and no Zero Trust billing setup**:

1. Deploy from `frontend/` (or push to `main` with `CLOUDFLARE_API_TOKEN` + `CLOUDFLARE_ACCOUNT_ID` GitHub secrets):
   ```sh
   cd frontend
   pnpm deploy
   ```
2. Set the required Worker secrets (`GATE_PASSCODE` + `GATE_SIGNING_KEY` lock the entire site, assets, `/health`, and `/v1/*` behind an `HttpOnly; Secure; SameSite=Strict` HMAC cookie):
   ```sh
   pnpm exec wrangler secret put BACKEND_ORIGIN
   pnpm exec wrangler secret put EDGE_SHARED_SECRET
   pnpm exec wrangler secret put GATE_PASSCODE
   pnpm exec wrangler secret put GATE_SIGNING_KEY
   ```
