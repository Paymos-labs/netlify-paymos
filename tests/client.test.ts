import { describe, expect, it, vi } from "vitest";
import {
  PAYMOS_TIMESTAMP_HEADER,
  PAYMOS_USER_AGENT,
  PaymosApiError,
  PaymosConfigError,
  PaymosError,
  PaymosNetlifyClient,
  PaymosScopeError,
  PaymosWebhookError,
  redactSecrets,
} from "../src/index.js";

function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

describe("PaymosNetlifyClient", () => {
  it("sends canonical HMAC-SHA256 headers, User-Agent, redirect: manual, and omits network on fiat invoices", async () => {
    const captured: Array<{ url: string; init: RequestInit }> = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      captured.push({ url: String(input), init: init ?? {} });
      return jsonResponse({
        invoice_id: "inv_1",
        project_id: "prj_1",
        status: "awaiting_client",
        is_final: false,
        is_test: true,
        payment_url: "https://pay.paymos.io/i/inv_1",
        order: { external_id: "ord_1", amount: "47.00", currency: "USD" },
        created_at: 1700000000,
        updated_at: 1700000000,
      });
    });

    const client = new PaymosNetlifyClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      fetch: fetchMock as unknown as typeof globalThis.fetch,
      clock: () => 1700000000 * 1000,
    });

    const invoice = await client.createInvoice({
      project_id: "prj_1",
      amount: "47.00",
      currency: "USD",
      network: "TRC20", // automatically omitted for fiat-priced invoices
      external_order_id: "ord_1",
    });

    expect(invoice.invoice_id).toBe("inv_1");
    expect(captured).toHaveLength(1);
    const call = captured[0]!;
    expect(call.url).toBe("https://api.paymos.io/v1/invoices");
    expect(call.init.method).toBe("POST");
    expect(call.init.redirect).toBe("manual");
    expect(JSON.parse(String(call.init.body))).toEqual({
      project_id: "prj_1",
      amount: "47.00",
      currency: "USD",
      external_order_id: "ord_1",
    });

    const headers = new Headers(call.init.headers);
    expect(headers.get("user-agent")).toBe(PAYMOS_USER_AGENT);
    expect(headers.get(PAYMOS_TIMESTAMP_HEADER)).toBe("1700000000");
    expect(headers.get("authorization")).toMatch(/^HMAC-SHA256 pk_test_key:[A-Za-z0-9+/]+=*$/);
  });

  it("supports fromEnv() and full Merchant API v1 payment and payout endpoints", async () => {
    const calls: Array<{ method: string; url: string; auth: string | null; body?: string }> = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const headers = new Headers(init?.headers);
      calls.push({
        method: init?.method ?? "GET",
        url: String(input),
        auth: headers.get("authorization"),
        body: init?.body ? String(init.body) : undefined,
      });
      return jsonResponse({ ok: true });
    });

    const client = PaymosNetlifyClient.fromEnv(
      {
        PAYMOS_API_KEY: "pk_test_pay",
        PAYMOS_API_SECRET: "sk_test_pay_secret",
        PAYMOS_PAYOUT_API_KEY: "rk_test_payout",
        PAYMOS_PAYOUT_API_SECRET: "sk_test_payout_secret",
      },
      {
        fetch: fetchMock as unknown as typeof globalThis.fetch,
        clock: () => 1700000000 * 1000,
      },
    );

    await client.createInvoice({
      project_id: "prj_1",
      amount: "10.00",
      currency: "USDT",
      network: "TRON",
      external_order_id: "ord_tron",
    });
    await client.getInvoice("inv_1");
    await client.listInvoices({ project_id: "prj/1", status: ["paid_over", "paid"], limit: 25 });
    await client.cancelInvoice("inv_1", "Customer cancelled");
    await client.confirmInvoicePayment("inv_1", { currency: "USDT", network: "TRON" });
    await client.createRefund({
      invoice_id: "inv_1",
      mode: "full",
      external_order_id: "ref_1",
    });
    await client.getRefund("wdr_ref_1");
    await client.listRefunds({ invoice_id: "inv_1", limit: 10 });
    await client.createPaymentChannel({ project_id: "prj_1", external_id: "ch_ext_1" });
    await client.getPaymentChannel("pch_1");
    await client.listPaymentChannels({ project_id: "prj_1", limit: 10 });
    await client.blockPaymentChannel("pch_1");
    await client.unblockPaymentChannel("pch_1");
    await client.listPaymentChannelDeposits({ payment_channel_id: "pch_1", limit: 10 });
    await client.getPaymentChannelDeposit("pcd_1");
    await client.getBalances();
    await client.createWithdrawal({
      destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
      network: "TRON",
      currency: "USDT",
      amount: "15.00",
      external_order_id: "wdr_ord_1",
    });
    await client.getWithdrawal("wdr_1");
    await client.listWithdrawals({ limit: 5 });
    await client.cancelWithdrawal("wdr_1", "Manual hold");
    await client.getTime();

    expect(calls.map((c) => `${c.method} ${c.url}`)).toEqual([
      "POST https://api.paymos.io/v1/invoices",
      "GET https://api.paymos.io/v1/invoices/inv_1",
      "GET https://api.paymos.io/v1/invoices?limit=25&project_id=prj%2F1&status=paid&status=paid_over",
      "POST https://api.paymos.io/v1/invoices/inv_1/cancel",
      "POST https://api.paymos.io/v1/invoices/inv_1/confirm-payment",
      "POST https://api.paymos.io/v1/refunds",
      "GET https://api.paymos.io/v1/refunds/wdr_ref_1",
      "GET https://api.paymos.io/v1/refunds?invoice_id=inv_1&limit=10",
      "POST https://api.paymos.io/v1/payment-channels",
      "GET https://api.paymos.io/v1/payment-channels/pch_1",
      "GET https://api.paymos.io/v1/payment-channels?limit=10&project_id=prj_1",
      "POST https://api.paymos.io/v1/payment-channels/pch_1/block",
      "POST https://api.paymos.io/v1/payment-channels/pch_1/unblock",
      "GET https://api.paymos.io/v1/payment-channel-deposits?limit=10&payment_channel_id=pch_1",
      "GET https://api.paymos.io/v1/payment-channel-deposits/pcd_1",
      "GET https://api.paymos.io/v1/balances",
      "POST https://api.paymos.io/v1/withdrawals",
      "GET https://api.paymos.io/v1/withdrawals/wdr_1",
      "GET https://api.paymos.io/v1/withdrawals?limit=5",
      "POST https://api.paymos.io/v1/withdrawals/wdr_1/cancel",
      "GET https://api.paymos.io/v1/time",
    ]);

    expect(JSON.parse(calls[0]!.body!)).toMatchObject({ network: "TRC20" });
    expect(JSON.parse(calls[16]!.body!)).toMatchObject({ network: "TRC20" });
    expect(calls[0]!.auth).toContain("HMAC-SHA256 pk_test_pay:");
    expect(calls[15]!.auth).toContain("HMAC-SHA256 rk_test_payout:");
    expect(calls[16]!.auth).toContain("HMAC-SHA256 rk_test_payout:");
    expect(calls[20]!.auth).toBeNull();
  });

  it("enforces PaymosScopeError isolation, environment parity, deposit-only blocks, and refund rules", async () => {
    const fetchMock = vi.fn(async () => jsonResponse({}));

    const paymentOnly = new PaymosNetlifyClient({
      apiKey: "pk_live_abc",
      apiSecret: "sk_live_secret",
      fetch: fetchMock as unknown as typeof globalThis.fetch,
    });
    await expect(paymentOnly.getBalances()).rejects.toThrow(PaymosScopeError);

    const payoutOnly = new PaymosNetlifyClient({
      apiKey: "rk_live_abc",
      apiSecret: "sk_live_secret",
      fetch: fetchMock as unknown as typeof globalThis.fetch,
    });
    await expect(payoutOnly.getInvoice("inv_1")).rejects.toThrow(PaymosScopeError);

    expect(
      () =>
        new PaymosNetlifyClient({
          apiKey: "pk_live_abc",
          apiSecret: "sk_live_1",
          payoutApiKey: "pk_live_wrong_scope",
          payoutApiSecret: "sk_live_2",
          fetch: fetchMock as unknown as typeof globalThis.fetch,
        }),
    ).toThrow(PaymosScopeError);

    expect(
      () =>
        new PaymosNetlifyClient({
          apiKey: "pk_test_abc",
          apiSecret: "sk_test_1",
          payoutApiKey: "rk_live_abc",
          payoutApiSecret: "sk_live_1",
          fetch: fetchMock as unknown as typeof globalThis.fetch,
        }),
    ).toThrow(PaymosConfigError);

    // Enforce live/test parity between apiKey and apiSecret (and payoutApiKey / payoutApiSecret)
    expect(
      () =>
        new PaymosNetlifyClient({
          apiKey: "pk_live_abc",
          apiSecret: "sk_test_mismatch",
          fetch: fetchMock as unknown as typeof globalThis.fetch,
        }),
    ).toThrow(PaymosConfigError);

    expect(
      () =>
        new PaymosNetlifyClient({
          apiKey: "rk_test_abc",
          apiSecret: "sk_live_mismatch",
          fetch: fetchMock as unknown as typeof globalThis.fetch,
        }),
    ).toThrow(PaymosConfigError);

    // Reject case-sensitive reserved `wgt_` external_order_id prefix
    expect(() =>
      paymentOnly.createInvoice({
        project_id: "prj_1",
        amount: "10.00",
        currency: "USD",
        external_order_id: "wgt_123",
      }),
    ).toThrow(TypeError);

    expect(() =>
      paymentOnly.createInvoice({
        project_id: "prj_1",
        amount: "10.00",
        currency: "USD",
        external_order_id: "  wgt_123",
      }),
    ).toThrow(TypeError);

    expect(() =>
      payoutOnly.createWithdrawal({
        destination_address: "alice.near",
        network: "NEAR",
        currency: "USDT",
        amount: "10.00",
        external_order_id: "wdr_near",
      }),
    ).toThrow(/deposit-only/i);

    expect(() =>
      payoutOnly.createWithdrawal({
        destination_address: "0x" + "a".repeat(64),
        network: "SUI",
        currency: "USDC",
        amount: "10.00",
        external_order_id: "wdr_sui",
      }),
    ).toThrow(/deposit-only/i);

    expect(() =>
      paymentOnly.createRefund({
        invoice_id: "inv_1",
        mode: "full",
        external_order_id: "ref_bad",
        amount: "5.00",
      } as unknown as Parameters<PaymosNetlifyClient["createRefund"]>[0]),
    ).toThrow(/rejected by the Paymos API/i);

    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("rejects 3xx redirects, retries GET on 429/5xx, and never retries POST on 5xx", async () => {
    const redirectFetch = vi.fn(
      async () => new Response(null, { status: 302, headers: { location: "https://evil.example" } }),
    );
    const redirectClient = new PaymosNetlifyClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      fetch: redirectFetch as unknown as typeof globalThis.fetch,
      retry: false,
    });
    await expect(redirectClient.getInvoice("inv_1")).rejects.toThrow(/redirect/i);

    let getAttempts = 0;
    const sleepCalls: number[] = [];
    const retryFetch = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
      if (init?.method === "GET") {
        getAttempts += 1;
        if (getAttempts === 1) {
          return jsonResponse({ detail: "rate limited" }, 429, { "retry-after": "1" });
        }
        if (getAttempts === 2) return jsonResponse({ detail: "temp error" }, 503);
        return jsonResponse({ invoice_id: "inv_ok" }, 200);
      }
      return jsonResponse({ detail: "server error" }, 503);
    });

    const retryClient = new PaymosNetlifyClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      fetch: retryFetch as unknown as typeof globalThis.fetch,
      sleep: async (ms) => {
        sleepCalls.push(ms);
      },
      retry: { maxRetries: 2, baseDelayMs: 50 },
    });

    const res = await retryClient.getInvoice("inv_ok");
    expect(res).toEqual({ invoice_id: "inv_ok" });
    expect(getAttempts).toBe(3);
    expect(sleepCalls).toEqual([1000, 100]);

    // Non-idempotent POST MUST NOT retry on 5xx
    let postAttempts = 0;
    const postFetch = vi.fn(async () => {
      postAttempts += 1;
      return jsonResponse({ detail: "upstream down" }, 503);
    });
    const postClient = new PaymosNetlifyClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      fetch: postFetch as unknown as typeof globalThis.fetch,
      sleep: async () => undefined,
      retry: { maxRetries: 2, baseDelayMs: 10 },
    });
    await expect(
      postClient.createInvoice({
        project_id: "prj_1",
        amount: "10.00",
        currency: "USD",
        external_order_id: "ord_no_retry",
      }),
    ).rejects.toThrow(PaymosApiError);
    expect(postAttempts).toBe(1);
  });

  it("redacts secrets across PaymosApiError, PaymosError, PaymosWebhookError, and client serialization", async () => {
    const secret = "sk_live_CANARY_SECRET_VALUE_999";
    const key = "pk_live_CANARY_KEY_999";

    const fetchMock = vi.fn(
      async () =>
        new Response(
          JSON.stringify({
            type: "about:blank",
            title: "Bad Request",
            status: 400,
            detail: `Rejected request for ${key} with ${secret}`,
            code: "validation_failed",
          }),
          {
            status: 400,
            headers: {
              "content-type": "application/problem+json",
              authorization: `HMAC-SHA256 ${key}:sig`,
            },
          },
        ),
    );

    const client = new PaymosNetlifyClient({
      apiKey: key,
      apiSecret: secret,
      fetch: fetchMock as unknown as typeof globalThis.fetch,
    });

    expect(JSON.stringify(client)).not.toContain(secret);
    expect(JSON.stringify(client)).not.toContain(key);

    let caught: unknown;
    try {
      await client.getInvoice("inv_1");
    } catch (e) {
      caught = e;
    }
    expect(caught).toBeInstanceOf(PaymosApiError);
    const apiErr = caught as PaymosApiError;
    expect(apiErr.message).not.toContain(secret);
    expect(apiErr.message).not.toContain(key);
    expect(apiErr.rawBody).not.toContain(secret);
    expect(apiErr.headers.get("authorization")).toBe("[REDACTED]");
    expect(redactSecrets(`leak whsec_abc123456 and ${secret}`, [secret])).toBe(
      "leak [REDACTED] and [REDACTED]",
    );

    const wrapped = new PaymosError(`oops ${secret}`, { secrets: [secret] });
    expect(wrapped.message).toBe("oops [REDACTED]");

    const webhookErr = new PaymosWebhookError(`failed ${secret}`, {
      reason: "signature_mismatch",
      secrets: [secret],
    });
    expect(webhookErr.reason).toBe("signature_mismatch");
    expect(webhookErr.message).toBe("failed [REDACTED]");
  });

  it("accepts uppercase WGT_ external_order_id, canonicalizes raw query strings, guards undefined JSON.stringify, and retries mid-stream GET failures", async () => {
    const captured: Array<{ url: string; method: string; body: unknown; auth: string | null }> = [];
    let midStreamAttempts = 0;

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      const headers = new Headers(init?.headers);
      captured.push({ url, method, body: init?.body, auth: headers.get("authorization") });

      if (url.endsWith("/v1/invoices/inv_midstream")) {
        midStreamAttempts += 1;
        if (midStreamAttempts === 1) {
          return new Response(
            new ReadableStream<Uint8Array>({
              start(controller) {
                controller.enqueue(new TextEncoder().encode('{"invoice_id":'));
                controller.error(new TypeError("socket hang up mid-stream"));
              },
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }
        return jsonResponse({ invoice_id: "inv_midstream", status: "paid" });
      }

      if (url.endsWith("/v1/invoices/inv_oversize")) {
        return new Response(
          new ReadableStream<Uint8Array>({
            start(controller) {
              controller.enqueue(new Uint8Array(200).fill(0x61));
              controller.close();
            },
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }

      return jsonResponse({ invoice_id: "inv_ok", ok: true });
    });

    const client = new PaymosNetlifyClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      fetch: fetchMock as unknown as typeof globalThis.fetch,
      clock: () => 1700000000 * 1000,
      maxResponseBytes: 128,
      sleep: async () => undefined,
      retry: { maxRetries: 2, baseDelayMs: 5 },
    });

    // Uppercase WGT_ is accepted per Paymos case-sensitive ordinal semantics
    await client.createInvoice({
      project_id: "prj_1",
      amount: "10.00",
      currency: "USD",
      external_order_id: "WGT_123",
    });

    // Unsorted raw query string is canonicalized for BOTH URL and HMAC signature
    await client.request("GET", "/v1/invoices", {
      query: "status=paid_over&project_id=prj/a&limit=50&status=paid",
    });
    const rawQueryCall = captured[1]!;
    expect(rawQueryCall.url).toBe(
      "https://api.paymos.io/v1/invoices?limit=50&project_id=prj%2Fa&status=paid&status=paid_over",
    );
    expect(rawQueryCall.auth).toBe(
      "HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=",
    );

    // Body whose JSON.stringify returns undefined is treated as empty body "" (never sends undefined)
    await client.request("POST", "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel", {
      body: () => undefined,
    });
    const undefinedJsonCall = captured[2]!;
    expect(undefinedJsonCall.body).toBeUndefined();
    expect(undefinedJsonCall.auth).toBe(
      "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=",
    );

    // Mid-stream socket reset on idempotent GET retries and succeeds on attempt 2
    const retried = await client.getInvoice("inv_midstream");
    expect(retried).toEqual({ invoice_id: "inv_midstream", status: "paid" });
    expect(midStreamAttempts).toBe(2);

    // maxResponseBytes overflow throws PaymosError directly and MUST NOT retry
    const callsBeforeOversize = captured.length;
    await expect(client.getInvoice("inv_oversize")).rejects.toThrow(/maxResponseBytes/i);
    expect(captured.length - callsBeforeOversize).toBe(1);
  });
});
