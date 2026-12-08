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

Required: `CATALOG_SERVICE_URL`, `IDENTITY_SERVICE_URL`, `CART_SERVICE_URL`, `ORDER_SERVICE_URL`, `DELIVERY_SERVICE_URL`, `NOTIFICATION_SERVICE_URL`, `JWT_PUBLIC_KEY`, `JWT_ISSUER`, and one `JWT_AUDIENCE` value (normally `wassimo-gateway`). Optional: `PORT` (default `8080`) and `JWT_KID`.

## Behavior

- Keep-path proxy to upstream services.
- Identity routes: `/v1/auth/*`, `/v1/users*`, `/v1/roles`, `/v1/permissions` (protected routes require a valid EdDSA JWT with the configured key ID when set, issuer, audience, and required identity/time claims).
- Identity and gateway allow 30 seconds of clock skew.
- `/identity/ready` rewrites to identity `/v1/ready`.
- Protected routes receive `X-User-Id`, `X-User-Roles`, `X-User-Permissions`
  and, when the token carries a restaurant affiliation,
  `X-Restaurant-Id`. All of them are deleted before verification.
- `/restaurant/orders*` proxies to order; order enforces permission names and
  the restaurant scope.
- `/pay-options` proxies to order (the order service asks payment for the
  available provider accounts).
- Upstream responses are passed through.
- Upstream failure/timeout returns `502 {"error":"upstream unavailable"}`.
