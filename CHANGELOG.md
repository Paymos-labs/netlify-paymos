# Changelog

All notable changes to `@paymos/netlify` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.3] - 2027-01-01

- fix(plugins): enable npm OIDC trusted publishing across 28 npm packages [release:patch]
- ci(plugins): add npm OIDC publish workflows for 28 live npm packages

## [1.0.2] - 2026-12-31

- fix(ecosystem): fix lockfile-less CI workflows, dynamic SemVer assertions, and canonical contract SHA-256 across 25 Tier-2 mirrors

## [1.0.1] - 2026-12-30

- fix(plugins,sdks): harden webhook env parity, retry storms, SSRF, redirects & release scripts (Waves 3-10)

## [1.0.0] - 2026-12-09

### Added

- Zero-dependency Web Standards runtime (`crypto.subtle`, `fetch`, `Request`, `Response`, `Headers`, `ReadableStream`, `TextEncoder`/`TextDecoder`) compatible with Netlify Functions v2 (Node.js 20/22) and Netlify Edge Functions (Deno).
- `PaymosNetlifyClient` (plus `PaymosNetlifyClient.fromEnv()`) for Paymos Merchant API v1 (`https://api.paymos.io`) with canonical HMAC-SHA256 signing (`Authorization: HMAC-SHA256 <api_key_id>:<base64_signature>` + `X-Request-Timestamp`), encode-before-sort RFC 3986 query canonicalization, `redirect: "manual"` enforcement, bounded response reads, automatic `network` omission on fiat invoices, deposit-only withdrawal guards (`NEAR`/`SUI`), and `PaymosScopeError` isolation between Payment (`pk_*`) and Payout (`rk_*`) keys.
- `createPaymosCheckoutHandler` compatible with Netlify Functions v2 and Edge Functions with mandatory server-side `resolveOrder(request, body)`, `Content-Type: application/json` enforcement (`415`), chunked-safe bounded byte-stream reads (`413`), optional exact-origin CORS allowlist, strict public `https://` `payment_url` validation (`502`), and canonical RFC 9457 `ProblemDetails` error responses.
- `createPaymosWebhookHandler` with POST-only enforcement (`405`), chunked-safe bounded `ReadableStream` byte-stream reads (`413`), uniform byte-identical `401 invalid_signature` anti-oracle responses across all unauthenticated failures, dual-`v1` constant-time HMAC-SHA256 secret rotation verification, and idempotent `store` (`claimEvent` / `markProcessed` / `releaseClaim`) with guaranteed claim release on transient `onEvent` failures.
- `createPaymosBuildPlugin`, `validatePaymosEnv`, and dedicated `@paymos/netlify/build-plugin` + `netlify/build-plugin/` entrypoints (exporting strictly `{ onPreBuild }` for `@netlify/build` compatibility) validating `PAYMOS_API_KEY` (`pk_live_*`/`pk_test_*`, rejecting `rk_*`), live/test key parity, secret whitespace hygiene, and optional `PAYMOS_WEBHOOK_SECRET`/`PAYMOS_PROJECT_ID`/`PAYMOS_BASE_URL`, without ever logging secret values.
- Ready-to-deploy TypeScript starter templates in `netlify/functions/paymos-checkout.ts`, `netlify/functions/paymos-webhook.ts`, and `netlify/edge-functions/paymos-webhook.ts`.
