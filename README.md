# @paymos/netlify

Official **Netlify Functions v2**, **Netlify Edge Functions (Deno)**, and **Netlify Build Plugin** integration for [Paymos](https://paymos.io/docs/overview) — a **custodial** crypto payment processor supporting **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI`) and **1 gold-backed asset** (`XAUT`) across **13 mainnet deposit networks** and **11 withdrawal networks**, plus **45 fiat pricing currencies**.

Built exclusively on Web Standards (`crypto.subtle`, `fetch`, `Request`, `Response`, `Headers`, `ReadableStream`, `TextEncoder`/`TextDecoder`) with **zero runtime dependencies**, running identically in **Netlify Functions v2 (Node.js 20/22)** and **Netlify Edge Functions (Deno)**.

## Why Paymos + Netlify

- **Custodial settlement in accepted assets**: Accept **USDT, USDC, USD1, DAI** (4 stablecoins) and **XAUT** (gold-backed asset) with unified per-asset merchant balances, or price invoices in **45 fiat currencies** (omitting `network` on fiat invoices).
- **Transparent pricing**: Standard **1.0%** incoming processing fee (`0.3%` available on request) and **no Paymos withdrawal commission** (`0%` Paymos withdrawal markup, with subsidised network fees across all 11 payout networks).
- **Zero-dependency Web Crypto signing**: Canonical Merchant API v1 HMAC-SHA256 signing (`Authorization: HMAC-SHA256 <api_key_id>:<base64_signature>` + `X-Request-Timestamp`) against `https://api.paymos.io` (single host for both Sandbox and Production; separate `pk_*` Payment and `rk_*` Payout key scopes).
- **Hardened Netlify handlers**: Strict **RFC 9457 `ProblemDetails`** (`application/problem+json; charset=utf-8`) on every error response, zero exception-message leakage, mandatory server-side `resolveOrder` checkout pricing, validated `https://` `payment_url` output, chunked-safe bounded byte-stream reads (`413`), and byte-identical `401 invalid_signature` anti-oracle protection on webhook endpoints.
- **Pre-build environment guard**: Netlify Build Plugin (`onPreBuild`) validates Paymos key prefixes (`pk_live_*`/`pk_test_*`), blocks accidental Payout keys (`rk_*`) in `PAYMOS_API_KEY`, detects live/test mismatches across keys, validates `PAYMOS_BASE_URL`, and never logs secret values.

## Supported Assets & Mainnet Networks

| Category | Assets |
| --- | --- |
| **Stablecoins (4)** | `USDT`, `USDC`, `USD1`, `DAI` |
| **Gold-backed asset (1)** | `XAUT` |
| **Fiat pricing currencies** | 45 fiat currencies (omit `network` on fiat-priced invoices; customers pick the crypto asset & network at checkout) |

| Capability | Count | Canonical Wire Codes (with common aliases) |
| --- | --- | --- |
| **Deposits (Invoices & Payment Channels)** | **13 networks** | `TRC20` (Tron), `ERC20` (Ethereum), `BEP20` (BSC), `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `AVAX` (Avalanche), `SOL` (Solana), `TON`, `NEAR`, `SUI`, `PLASMA` |
| **Withdrawals (Payouts)** | **11 networks** | `TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `AVAX`, `SOL`, `TON`, `PLASMA` (**`NEAR` and `SUI` are deposit-only**) |

## Architecture

```text
Browser / Storefront
        │  POST /api/paymos/checkout  (JSON: { sku, quantity, order_id })
        ▼
Netlify Function v2: paymos-checkout
  ├─ Enforces POST (405), Content-Type: application/json (415), bounded stream read (413)
  ├─ Calls mandatory resolveOrder(req, body) to compute authoritative server-side price
  ├─ Signs POST https://api.paymos.io/v1/invoices with pk_* via Web Crypto HMAC-SHA256
  └─ Validates public https:// payment_url before returning HTTP 201

Paymos Webhook Delivery (X-Webhook-Signature: t=...,v1=...)
        │  POST /api/paymos/webhook  (or Edge Function /api/paymos/edge-webhook)
        ▼
Netlify Function v2 / Edge Function (Deno): paymos-webhook
  ├─ Enforces POST (405) & bounded ReadableStream byte read (413)
  ├─ Verifies dual-v1 HMAC-SHA256 over raw bytes (byte-identical 401 on any failure)
  ├─ Atomically claims event_id via store (releases claim on transient error for retries)
  └─ Runs onEvent() and returns HTTP 200 {"received":true}
```

## Quickstart

### 1. Install the package

```bash
npm install @paymos/netlify
```

### 2. Configure Netlify environment variables

Set your Paymos credentials in **Site configuration -> Environment variables** (or via Netlify CLI). Both Sandbox (`*_test_*`) and Production (`*_live_*`) use the single API host `https://api.paymos.io`:

| Variable | Scope | Description |
| --- | --- | --- |
| `PAYMOS_API_KEY` | Payment (`pk_test_*` / `pk_live_*`) | Invoices, refunds, and payment channels |
| `PAYMOS_API_SECRET` | Payment (`sk_*`) | HMAC-SHA256 signing secret matching `PAYMOS_API_KEY` |
| `PAYMOS_PROJECT_ID` | Payment (`prj_*`) | Default Paymos project ID for checkout invoices |
| `PAYMOS_WEBHOOK_SECRET` | Webhook (`whsec_*`) | Signing secret for `X-Webhook-Signature` verification |
| `PAYMOS_PAYOUT_API_KEY` | Payout (`rk_test_*` / `rk_live_*`) | Optional dedicated key for balances and withdrawals |
| `PAYMOS_PAYOUT_API_SECRET` | Payout (`sk_*`) | Optional signing secret matching `PAYMOS_PAYOUT_API_KEY` |
| `PAYMOS_BASE_URL` | Optional | Defaults to `https://api.paymos.io` (must be a public HTTPS root origin) |

### 3. Enable the Netlify Build Plugin (`onPreBuild`)

`@netlify/build` strictly requires Build Plugin entrypoints to export **only** official lifecycle hooks (`onPreBuild`, etc.), so `@paymos/netlify/build-plugin` ships a dedicated subpath exporting **strictly `{ onPreBuild }`**.

Create a self-contained local plugin directory in your site (`plugins/paymos-env/`):

**`plugins/paymos-env/manifest.yml`** (or copy `node_modules/@paymos/netlify/netlify/build-plugin/manifest.yml`):

```yaml
name: "@paymos/netlify"
inputs:
  - name: requireWebhookSecret
    description: "Require PAYMOS_WEBHOOK_SECRET (whsec_*) to be configured during pre-build validation."
    default: false
    required: false
  - name: requireProjectId
    description: "Require PAYMOS_PROJECT_ID to be configured during pre-build validation."
    default: false
    required: false
  - name: failOnMissingEnv
    description: "Fail the Netlify build when required Paymos environment variables are missing. Invalid key prefixes, scope violations, or live/test mismatches always fail the build."
    default: true
    required: false
```

**`plugins/paymos-env/index.js`** (for ESM sites with `"type": "module"` in `package.json`, or use `module.exports = require("@paymos/netlify/build-plugin");` for CommonJS sites):

```js
export { onPreBuild } from "@paymos/netlify/build-plugin";
```

Then register your local plugin in **`netlify.toml`**:

```toml
[[plugins]]
  package = "./plugins/paymos-env"

  [plugins.inputs]
    requireWebhookSecret = true
    requireProjectId = true
    failOnMissingEnv = true
```

During `onPreBuild`, misconfigured keys, `rk_*` scope mistakes in `PAYMOS_API_KEY`, live/test mismatches across keys, or invalid `PAYMOS_BASE_URL` values fail the build early without ever printing secret values.

### 4. Add Checkout & Webhook Functions

Copy the ready-to-deploy TypeScript templates from `node_modules/@paymos/netlify/netlify/` into your site:

- `netlify/functions/paymos-checkout.ts` — Netlify Functions v2 checkout endpoint (`POST /api/paymos/checkout`)
- `netlify/functions/paymos-webhook.ts` — Netlify Functions v2 webhook receiver (`POST /api/paymos/webhook`)
- `netlify/edge-functions/paymos-webhook.ts` — Netlify Edge Function (Deno) webhook receiver (`POST /api/paymos/edge-webhook`)

Register `https://<your-site>.netlify.app/api/paymos/webhook` in your Paymos Dashboard webhook settings.

## Usage

### Fail-closed Checkout Handler (`createPaymosCheckoutHandler`)

`resolveOrder(request, body)` is **mandatory** so server code always computes the authoritative price, currency, and `external_order_id` from your catalog or database instead of trusting client-supplied amounts:

```ts
import {
  PaymosNetlifyClient,
  createPaymosCheckoutHandler,
} from "@paymos/netlify";

const client = PaymosNetlifyClient.fromEnv();

export default createPaymosCheckoutHandler({
  client,
  defaultProjectId: process.env.PAYMOS_PROJECT_ID,
  allowedOrigins: ["https://shop.example.com"],
  resolveOrder: async (_request, body) => {
    const sku = typeof body.sku === "string" ? body.sku : "";
    if (sku !== "pro-plan") {
      return { reject: true, status: 404 };
    }
    return {
      amount: "49.00",
      currency: "USD",
      external_order_id: `order-${crypto.randomUUID()}`,
    };
  },
});

export const config = { path: "/api/paymos/checkout" };
```

### Idempotent Webhook Handler (`createPaymosWebhookHandler`)

Pass a durable `store` implementing `claimEvent`, `markProcessed`, and `releaseClaim` (backed by Netlify Blobs, Postgres, or Redis). If `onEvent` throws a transient error, the handler **always** calls `releaseClaim(eventId)` before returning `500 webhook_processing_failed` so Paymos retries can succeed instead of dropping the event:

```ts
import {
  createPaymosWebhookHandler,
  getNetlifyEnv,
  type PaymosWebhookStore,
} from "@paymos/netlify";

const store: PaymosWebhookStore = {
  async claimEvent(eventId) {
    // Atomically insert/claim `eventId` in your durable store.
    // Return `true` if newly claimed, or `false` if already processed.
    return true;
  },
  async markProcessed(eventId) {
    // Persist terminal processed state after `onEvent` succeeds.
  },
  async releaseClaim(eventId) {
    // Delete unprocessed claim if `onEvent` throws a transient error.
  },
};

export default createPaymosWebhookHandler({
  webhookSecret: () => getNetlifyEnv("PAYMOS_WEBHOOK_SECRET"),
  store,
  onEvent: async (event) => {
    if (event.event_type === "invoice.paid" || event.event_type === "invoice.paid_over") {
      // Fulfill order exactly once
    }
  },
});

export const config = { path: "/api/paymos/webhook" };
```

### Direct Merchant API Client (`PaymosNetlifyClient`)

```ts
import { PaymosNetlifyClient } from "@paymos/netlify";

const paymos = new PaymosNetlifyClient({
  apiKey: process.env.PAYMOS_API_KEY,                 // pk_live_* or pk_test_*
  apiSecret: process.env.PAYMOS_API_SECRET,           // sk_*
  payoutApiKey: process.env.PAYMOS_PAYOUT_API_KEY,    // rk_live_* or rk_test_*
  payoutApiSecret: process.env.PAYMOS_PAYOUT_API_SECRET,
});

// Payment API (uses pk_* scope)
const invoice = await paymos.createInvoice({
  project_id: "prj_1",
  amount: "50.00",
  currency: "USDT",
  network: "TRC20",
  external_order_id: "order-1001",
});

const refund = await paymos.createRefund({
  invoice_id: invoice.invoice_id,
  mode: "full",
  external_order_id: "refund-1001",
});

// Payout API (uses rk_* scope; NEAR and SUI are deposit-only)
const balances = await paymos.getBalances();
const withdrawal = await paymos.createWithdrawal({
  destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
  network: "TRC20",
  currency: "USDT",
  amount: "25.00",
  external_order_id: "payout-1001",
});
```

## RFC 9457 `ProblemDetails` Error Contract

Every HTTP error response returned by `createPaymosCheckoutHandler` and `createPaymosWebhookHandler` strictly complies with RFC 9457 and sets:

- `Content-Type: application/problem+json; charset=utf-8`
- `X-Content-Type-Options: nosniff`
- `Cache-Control: no-store`
- Exact JSON body `{ type, title, status, detail, code }` with static safe messages and zero `err.message` or stack trace exposure:

```json
{
  "type": "https://paymos.io/docs/errors/codes#invalid_signature",
  "title": "Unauthorized",
  "status": 401,
  "detail": "Invalid Paymos webhook signature.",
  "code": "invalid_signature"
}
```

On webhook endpoints, missing/blank secrets, invalid tolerance configuration, missing or malformed `X-Webhook-Signature` headers, expired or future timestamps, and HMAC mismatches all return the **byte-identical `401 invalid_signature`** response above while logging redacted diagnostics server-side only.

| HTTP Status | `code` | Endpoint(s) |
| --- | --- | --- |
| `400` | `invalid_payload`, `invalid_order`, `invalid_quantity`, `invalid_request`, `invalid_amount`, `invalid_currency`, `invalid_network`, `invalid_external_order_id` | Checkout / Webhook (post-verification only) |
| `401` | `unauthorized` (Checkout), `invalid_signature` (Webhook) | Checkout / Webhook |
| `403` | `origin_not_allowed`, `forbidden` | Checkout |
| `404` | `order_not_found` | Checkout |
| `405` | `method_not_allowed` | Checkout / Webhook |
| `409` | `conflict` (Checkout), `webhook_event_in_progress` (Webhook concurrent delivery) | Checkout / Webhook |
| `413` | `payload_too_large` | Checkout / Webhook (chunked-safe `ReadableStream` byte cap) |
| `415` | `unsupported_media_type` | Checkout |
| `429` | `rate_limited` | Checkout |
| `500` | `internal_error` (Checkout), `webhook_processing_failed` (Webhook) | Checkout / Webhook |
| `502` | `upstream_error` | Checkout (upstream API failure or invalid non-HTTPS/IP-literal `payment_url`) |
| `503` | `service_unavailable` | Checkout template (missing config) / Webhook (in-flight store capacity) |

## Documentation & Resources

- [Paymos API Overview](https://paymos.io/docs/overview)
- [Paymos Server SDKs & Signing Specification](https://paymos.io/docs/server-sdks)
- [Paymos Webhooks Guide](https://paymos.io/docs/webhooks)
- [Paymos Error Codes Reference](https://paymos.io/docs/errors/codes)
- [Source Repository](https://github.com/Paymos-labs/netlify-paymos)

## License

MIT — Copyright (c) 2026 Paymos Labs (`support@paymos.io`).
