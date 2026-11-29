# Wassimo API Gateway

Single public entry point for Wassimo services. Routes requests, verifies JWTs locally, and forwards to upstream services.

## Stack

Go · stdlib `net/http`

## Run

```bash
go run ./cmd/api
```

## Configuration

Copy `.env.example` to `.env`.

Required: `PORT`, `CATALOG_SERVICE_URL`, `IDENTITY_SERVICE_URL`, `CART_SERVICE_URL`, `ORDER_SERVICE_URL`, `JWT_PUBLIC_KEY`, `JWT_ISSUER`, `JWT_AUDIENCE`. Optional: `JWT_KID`.

## Behavior

- Keep-path proxy to upstream services.
- Identity routes: `/v1/auth/*`, `/v1/users*`, `/v1/roles`, `/v1/permissions` (protected routes require valid EdDSA JWT; gateway verifies signature/claims including `sid`/`nbf`).
- `/identity/ready` rewrites to identity `/v1/ready`.
- Upstream responses are passed through.
- Upstream failure/timeout returns `502 {"error":"upstream unavailable"}`.
