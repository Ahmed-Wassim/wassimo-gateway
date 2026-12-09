# Wassimo API Gateway

Single public HTTP/WebSocket entry point for Wassimo microservices. Generates request IDs, verifies Ed25519 JWTs locally, and proxies traffic to upstream services.

**Stack:** Go · stdlib `net/http` · Ed25519 (`EdDSA`)

## How It Works

```mermaid
flowchart LR
    C[Client] --> R[RequestID Middleware]
    R -->|Public| P[Keep-Path Proxy]
    R -->|Protected| A[RequireAuth: Local Ed25519 Verify + X-User-*]
    A --> P
    P --> S[Catalog / Identity / Cart / Order / Delivery / Notification]
```

## Quick Start

### Local

```bash
cp .env.example .env
# Set JWT_PUBLIC_KEY from wassimo-identity (base64url, 32 bytes / 43 chars)
go run ./cmd/api
```

### Docker Compose

```bash
docker compose up -d --build gateway
```

*(Uses `.env` via `env_file` and requires the external `wassimo-network` Docker network; exposes port `9051`.)*

### Verify

```bash
curl http://localhost:9051/health
curl http://localhost:9051/identity/ready
```

## Configuration

| Variable | Required | Default | Description |
|---|---|---|---|
| `PORT` | No | `8080` | Listen port (`.env.example` uses `9051`) |
| `ENV` | No | `development` | Set `prod` to skip loading `.env` |
| `CATALOG_SERVICE_URL` | Yes | — | Catalog upstream base URL |
| `IDENTITY_SERVICE_URL` | Yes | — | Identity upstream base URL |
| `CART_SERVICE_URL` | Yes | — | Cart upstream base URL |
| `ORDER_SERVICE_URL` | Yes | — | Order upstream base URL |
| `DELIVERY_SERVICE_URL` | Yes | — | Delivery upstream base URL |
| `NOTIFICATION_SERVICE_URL` | Yes | — | Notification upstream base URL |
| `JWT_PUBLIC_KEY` | Yes | — | Base64url-encoded 32-byte Ed25519 public key |
| `JWT_ISSUER` | Yes | — | Expected `iss` claim (e.g. `wassimo-identity`) |
| `JWT_AUDIENCE` | Yes | — | Expected `aud` claim (e.g. `wassimo-gateway`) |
| `JWT_KID` | No | `""` | Expected header `kid` (empty accepts any non-empty `kid`) |

## Routes Overview

| Area | Paths | Auth | Upstream |
|---|---|---|---|
| Health / Ready | `/health`, `/identity/ready` | Public | Local / Identity (`/v1/ready`) |
| Catalog | `/restaurants*`, `/branches/*`, `/categories/*`, `/items/*` | Public | Catalog |
| Auth (Public) | `/v1/auth/register`, `/v1/auth/login`, `/v1/auth/refresh` | Public | Identity |
| Auth & RBAC | `/v1/auth/me`, `/v1/auth/logout*`, `/v1/auth/tokens*`, `/v1/auth/password/change`, `/v1/users*`, `/v1/roles*`, `/v1/permissions*` | JWT | Identity |
| Cart | `/cart*` | JWT (`X-User-*`) | Cart |
| Orders & Payments | `/orders*`, `/restaurant/orders*`, `/pay-options` *(plus public `/rates`)* | JWT (`X-User-*`) | Order |
| Delivery | `/deliveries*` | JWT (`X-User-*`) | Delivery |
| Notifications | `/notifications*`, `/restaurant/notifications*` | JWT (`X-User-*`) | Notification |
| WebSockets | `/ws/notifications`, `/ws/restaurant/notifications` | `?token=` JWT | Notification |

## Key Behavior

- **Local JWT verification:** Verifies `EdDSA` signature, `iss`, `aud`, `kid`, required claims, and timestamps (`30s` leeway) in memory—no DB or Identity call per request.
- **Identity header propagation:** Protected routes strip incoming `X-User-Id`, `X-User-Roles`, `X-User-Permissions`, and `X-Restaurant-Id`, then inject verified claims for domain services (`cart`, `order`, `delivery`, `notification`).
- **Identity double-check:** Protected Identity routes keep `Authorization` and omit `X-User-*` (`forwardUser = false`), so Identity verifies tokens and loads fresh DB state itself.
- **Timeouts & errors:** HTTP upstream calls use a `5s` timeout; failures return `502 {"error":"upstream unavailable"}`.

## Documentation

- [docs/gateway-flow.md](docs/gateway-flow.md) — Full service walkthrough, `Input -> Code -> Output` user auth cycle, JWT claim table, and known gaps.
- [docs/auth-cycle.md](docs/auth-cycle.md) — Architecture rationale, alternatives considered, troubleshooting checklist, and FAQ.
- [docs/contract.md](docs/contract.md) — Route list, token claims, and error contract.
