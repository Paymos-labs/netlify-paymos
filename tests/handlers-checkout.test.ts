import { describe, expect, it, vi } from "vitest";
import {
  PROBLEM_CONTENT_TYPE,
  PaymosConfigError,
  PaymosNetlifyClient,
  createPaymosCheckoutHandler,
  type NetlifyContext,
} from "../src/index.js";

function makeClient(fetchImpl: typeof globalThis.fetch): PaymosNetlifyClient {
  return new PaymosNetlifyClient({
    apiKey: "pk_test_checkout",
    apiSecret: "sk_test_checkout_secret",
    fetch: fetchImpl,
    clock: () => 1700000000 * 1000,
    retry: false,
  });
}

function makeCheckoutRequest(
  body: unknown,
  headers: Record<string, string> = {},
  method = "POST",
): Request {
  return new Request("https://shop.netlify.app/api/paymos/checkout", {
    method,
    headers: {
      "content-type": "application/json",
      ...headers,
    },
    body:
      method === "GET" || method === "OPTIONS"
        ? undefined
        : typeof body === "string"
          ? body
          : JSON.stringify(body),
  });
}

function createChunkedStream(chunks: Uint8Array[]): ReadableStream<Uint8Array> {
  return new ReadableStream({
    start(controller) {
      for (const chunk of chunks) {
        controller.enqueue(chunk);
      }
      controller.close();
    },
  });
}

function assertRfc9457Headers(res: Response): void {
  expect(res.headers.get("content-type")).toBe(PROBLEM_CONTENT_TYPE);
  expect(res.headers.get("x-content-type-options")).toBe("nosniff");
  expect(res.headers.get("cache-control")).toBe("no-store");
}

describe("createPaymosCheckoutHandler — fail-closed resolveOrder, bounded reads, HTTPS payment_url, and RFC 9457", () => {
  it("requires mandatory resolveOrder callback and forbids wildcard CORS at config time", () => {
    const client = makeClient(vi.fn() as unknown as typeof globalThis.fetch);

    expect(() =>
      createPaymosCheckoutHandler({
        client,
        resolveOrder: undefined as unknown as () => null,
      }),
    ).toThrow(PaymosConfigError);

    expect(() =>
      createPaymosCheckoutHandler({
        client,
        resolveOrder: () => ({
          project_id: "prj_1",
          amount: "10.00",
          currency: "USD",
          external_order_id: "ord_1",
        }),
        allowedOrigins: ["*"],
      }),
    ).toThrow(PaymosConfigError);
  });

  it("ignores attacker-supplied amount/currency and uses server-resolved pricing from resolveOrder", async () => {
    let forwardedBody: Record<string, unknown> | undefined;
    const fetchMock = vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
      forwardedBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
      return new Response(
        JSON.stringify({
          invoice_id: "inv_server_priced",
          project_id: "prj_server",
          status: "awaiting_client",
          is_final: false,
          is_test: true,
          payment_url: "https://pay.paymos.io/i/inv_server_priced",
          order: {
            external_id: "order-server-1",
            amount: "149.00",
            currency: "USD",
          },
          created_at: 1700000000,
          updated_at: 1700000000,
        }),
        { status: 201, headers: { "content-type": "application/json" } },
      );
    });

    const onInvoiceCreated = vi.fn();
    const netlifyCtx: NetlifyContext = { requestId: "req-netlify-42", ip: "203.0.113.10" };
    let seenContext: NetlifyContext | undefined;

    const handler = createPaymosCheckoutHandler({
      client: makeClient(fetchMock as unknown as typeof globalThis.fetch),
      defaultProjectId: "prj_server",
      allowedOrigins: ["https://shop.example.com"],
      resolveOrder: async (_req, body, ctx) => {
        seenContext = ctx;
        if (body.sku !== "team-monthly") {
          return { reject: true, status: 404 };
        }
        // Server ignores client's spoofed amount/currency and returns authoritative catalog total.
        return {
          amount: "149.00",
          currency: "USD",
          external_order_id: "order-server-1",
        };
      },
      onInvoiceCreated,
      logger: {},
    });

    const res = await handler(
      makeCheckoutRequest(
        {
          sku: "team-monthly",
          amount: "0.01", // attacker price tampering attempt
          currency: "USDT",
          project_id: "prj_attacker",
        },
        { origin: "https://shop.example.com" },
      ),
      netlifyCtx,
    );

    expect(res.status).toBe(201);
    expect(res.headers.get("access-control-allow-origin")).toBe("https://shop.example.com");
    expect(res.headers.get("x-content-type-options")).toBe("nosniff");
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(seenContext).toBe(netlifyCtx);
    expect(forwardedBody).toEqual({
      project_id: "prj_server",
      amount: "149.00",
      currency: "USD",
      external_order_id: "order-server-1",
    });
    expect(onInvoiceCreated).toHaveBeenCalledTimes(1);
    const json = (await res.json()) as { invoice_id: string; payment_url: string };
    expect(json.invoice_id).toBe("inv_server_priced");
    expect(json.payment_url).toBe("https://pay.paymos.io/i/inv_server_priced");
  });

  it("enforces POST (405), Content-Type: application/json (415), chunked-safe bounded reads (413), and CORS", async () => {
    const client = makeClient(vi.fn() as unknown as typeof globalThis.fetch);
    const handler = createPaymosCheckoutHandler({
      client,
      defaultProjectId: "prj_1",
      allowedOrigins: ["https://shop.example.com"],
      maxBodyBytes: 64,
      resolveOrder: () => ({
        amount: "10.00",
        currency: "USD",
        external_order_id: "ord_1",
      }),
      logger: {},
    });

    // Allowed OPTIONS preflight
    const preflightOk = await handler(
      new Request("https://shop.netlify.app/api/paymos/checkout", {
        method: "OPTIONS",
        headers: { origin: "https://shop.example.com" },
      }),
    );
    expect(preflightOk.status).toBe(204);
    expect(preflightOk.headers.get("access-control-allow-origin")).toBe("https://shop.example.com");
    expect(preflightOk.headers.get("vary")).toBe("Origin");

    // Disallowed origin -> 403
    const badOrigin = await handler(
      makeCheckoutRequest({ sku: "pro" }, { origin: "https://evil.example" }),
    );
    expect(badOrigin.status).toBe(403);
    assertRfc9457Headers(badOrigin);
    expect((await badOrigin.json()).code).toBe("origin_not_allowed");

    // GET -> 405
    const badMethod = await handler(makeCheckoutRequest(null, {}, "GET"));
    expect(badMethod.status).toBe(405);
    assertRfc9457Headers(badMethod);
    expect((await badMethod.json()).code).toBe("method_not_allowed");

    // Wrong / missing / empty Content-Type -> 415
    for (const req of [
      makeCheckoutRequest("sku=pro", { "content-type": "text/plain" }),
      new Request("https://shop.netlify.app/api/paymos/checkout", {
        method: "POST",
        body: JSON.stringify({ sku: "pro" }),
      }),
      new Request("https://shop.netlify.app/api/paymos/checkout", {
        method: "POST",
        headers: { "content-type": "   " },
        body: JSON.stringify({ sku: "pro" }),
      }),
    ]) {
      const res = await handler(req);
      expect(res.status).toBe(415);
      assertRfc9457Headers(res);
      expect(await res.json()).toEqual({
        type: "https://paymos.io/docs/errors/codes#unsupported_media_type",
        title: "Unsupported Media Type",
        status: 415,
        detail: "Content-Type must be application/json.",
        code: "unsupported_media_type",
      });
    }

    // Chunked stream > maxBodyBytes WITH lying small Content-Length -> 413
    const bigPayload = new TextEncoder().encode(JSON.stringify({ sku: "x".repeat(120) }));
    const chunkedOversize = new Request("https://shop.netlify.app/api/paymos/checkout", {
      method: "POST",
      headers: {
        "content-type": "application/json; charset=utf-8",
        "content-length": "10",
      },
      body: createChunkedStream([bigPayload.slice(0, 40), bigPayload.slice(40)]),
      duplex: "half",
    } as RequestInit);
    const oversizeRes = await handler(chunkedOversize);
    expect(oversizeRes.status).toBe(413);
    assertRfc9457Headers(oversizeRes);
    expect(await oversizeRes.json()).toEqual({
      type: "https://paymos.io/docs/errors/codes#payload_too_large",
      title: "Payload Too Large",
      status: 413,
      detail: "Request payload exceeds the maximum allowed size.",
      code: "payload_too_large",
    });

    // Malformed JSON and non-object JSON -> 400 invalid_payload
    for (const badBody of ["{bad-json", "[]"]) {
      const res = await handler(makeCheckoutRequest(badBody));
      expect(res.status).toBe(400);
      assertRfc9457Headers(res);
      const json = (await res.json()) as Record<string, unknown>;
      expect("error" in json).toBe(false);
      expect(json.code).toBe("invalid_payload");
    }
  });

  it("rejects non-HTTPS, bare IPv4/IPv6 literals, or unsafe payment_url from upstream with 502 upstream_error", async () => {
    const badUrls = [
      "http://pay.paymos.io/i/inv_1",
      "javascript:alert(1)",
      "https://user:pass@pay.paymos.io/i/inv_1",
      "https://127.0.0.1/i/inv_1",
      "https://1.1.1.1/i/inv_1",
      "https://[2606:4700:4700::1111]/i/inv_1",
      "https://[::1]/i/inv_1",
      "https://[::ffff:127.0.0.1]/i/inv_1",
      "https://[fe80::1]/i/inv_1",
      "https://[fc00::1]/i/inv_1",
      "",
    ];

    for (const badUrl of badUrls) {
      const onInvoiceCreated = vi.fn();
      const client = makeClient(
        vi.fn(
          async () =>
            new Response(
              JSON.stringify({
                invoice_id: "inv_bad_url",
                project_id: "prj_1",
                status: "awaiting_client",
                is_final: false,
                is_test: true,
                payment_url: badUrl,
                order: { external_id: "ord_1", amount: "10.00", currency: "USD" },
                created_at: 1700000000,
                updated_at: 1700000000,
              }),
              { status: 201, headers: { "content-type": "application/json" } },
            ),
        ) as unknown as typeof globalThis.fetch,
      );

      const handler = createPaymosCheckoutHandler({
        client,
        defaultProjectId: "prj_1",
        resolveOrder: () => ({
          amount: "10.00",
          currency: "USD",
          external_order_id: "ord_1",
        }),
        onInvoiceCreated,
        logger: {},
      });

      const res = await handler(makeCheckoutRequest({ sku: "pro" }));
      expect(res.status, badUrl).toBe(502);
      assertRfc9457Headers(res);
      expect(onInvoiceCreated).not.toHaveBeenCalled();
      expect(await res.json()).toEqual({
        type: "https://paymos.io/docs/errors/codes#upstream_error",
        title: "Bad Gateway",
        status: 502,
        detail: "Paymos returned an invalid checkout payment URL.",
        code: "upstream_error",
      });
    }
  });

  it("never leaks exception messages from authorizeRequest, resolveOrder, upstream API, or onInvoiceCreated", async () => {
    const canary = "INTERNAL_CANARY_SECRET_STACK_DO_NOT_REFLECT";
    const client = makeClient(vi.fn() as unknown as typeof globalThis.fetch);

    // 1. Throwing authorizeRequest -> 401 unauthorized
    const authFailHandler = createPaymosCheckoutHandler({
      client,
      authorizeRequest: async () => {
        throw new Error(canary);
      },
      resolveOrder: () => ({
        project_id: "prj_1",
        amount: "10.00",
        currency: "USD",
        external_order_id: "ord_1",
      }),
      logger: {},
    });
    const authRes = await authFailHandler(makeCheckoutRequest({ sku: "pro" }));
    expect(authRes.status).toBe(401);
    assertRfc9457Headers(authRes);
    const authRaw = await authRes.text();
    expect(authRaw).not.toContain(canary);
    expect(JSON.parse(authRaw).code).toBe("unauthorized");

    // 2. Throwing resolveOrder -> 500 internal_error
    const resolveFailHandler = createPaymosCheckoutHandler({
      client,
      resolveOrder: async () => {
        throw new Error(canary);
      },
      logger: {},
    });
    const resolveRes = await resolveFailHandler(makeCheckoutRequest({ sku: "pro" }));
    expect(resolveRes.status).toBe(500);
    assertRfc9457Headers(resolveRes);
    const resolveRaw = await resolveRes.text();
    expect(resolveRaw).not.toContain(canary);
    expect(JSON.parse(resolveRaw).code).toBe("internal_error");

    // 3. Structured rejection { reject: true, status: 404 } -> 404 order_not_found
    const notFoundHandler = createPaymosCheckoutHandler({
      client,
      resolveOrder: () => ({ reject: true, status: 404 }),
      logger: {},
    });
    const notFoundRes = await notFoundHandler(makeCheckoutRequest({ sku: "missing" }));
    expect(notFoundRes.status).toBe(404);
    assertRfc9457Headers(notFoundRes);
    expect(await notFoundRes.json()).toEqual({
      type: "https://paymos.io/docs/errors/codes#order_not_found",
      title: "Not Found",
      status: 404,
      detail: "Requested checkout order was not found.",
      code: "order_not_found",
    });

    // 4. Upstream PaymosApiError -> mapped static RFC 9457 without leaking detail
    const upstreamClient = makeClient(
      vi.fn(
        async () =>
          new Response(
            JSON.stringify({
              type: "about:blank",
              title: "Conflict",
              status: 409,
              detail: canary,
              code: "duplicate_order",
            }),
            { status: 409, headers: { "content-type": "application/problem+json" } },
          ),
      ) as unknown as typeof globalThis.fetch,
    );
    const conflictHandler = createPaymosCheckoutHandler({
      client: upstreamClient,
      defaultProjectId: "prj_1",
      resolveOrder: () => ({
        amount: "10.00",
        currency: "USD",
        external_order_id: "ord_dup",
      }),
      logger: {},
    });
    const conflictRes = await conflictHandler(makeCheckoutRequest({ sku: "pro" }));
    expect(conflictRes.status).toBe(409);
    assertRfc9457Headers(conflictRes);
    const conflictRaw = await conflictRes.text();
    expect(conflictRaw).not.toContain(canary);
    expect(JSON.parse(conflictRaw).code).toBe("conflict");
  });

  it("rejects reserved case-sensitive wgt_ external_order_id with 400 invalid_external_order_id while accepting WGT_", async () => {
    const fetchMock = vi.fn(
      async () =>
        new Response(
          JSON.stringify({
            invoice_id: "inv_wgt_upper",
            project_id: "prj_1",
            status: "awaiting_client",
            is_final: false,
            is_test: true,
            payment_url: "https://pay.paymos.io/i/inv_wgt_upper",
            order: { external_id: "WGT_123", amount: "10.00", currency: "USD" },
            created_at: 1700000000,
            updated_at: 1700000000,
          }),
          { status: 201, headers: { "content-type": "application/json" } },
        ),
    );
    const handler = createPaymosCheckoutHandler({
      client: makeClient(fetchMock as unknown as typeof globalThis.fetch),
      defaultProjectId: "prj_1",
      resolveOrder: (_req, body) => ({
        amount: "10.00",
        currency: "USD",
        external_order_id: String(body.order_id ?? ""),
      }),
      logger: {},
    });

    const badRes = await handler(makeCheckoutRequest({ order_id: "wgt_123" }));
    expect(badRes.status).toBe(400);
    assertRfc9457Headers(badRes);
    expect(await badRes.json()).toEqual({
      type: "https://paymos.io/docs/errors/codes#invalid_external_order_id",
      title: "Bad Request",
      status: 400,
      detail: "external_order_id cannot start with the reserved 'wgt_' prefix.",
      code: "invalid_external_order_id",
    });
    expect(fetchMock).not.toHaveBeenCalled();

    const okRes = await handler(makeCheckoutRequest({ order_id: "WGT_123" }));
    expect(okRes.status).toBe(201);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("validates checkout template prototype-key rejection, strict quantity checks, and 503 CORS preservation", async () => {
    const prevEnv = {
      PAYMOS_API_KEY: process.env.PAYMOS_API_KEY,
      PAYMOS_API_SECRET: process.env.PAYMOS_API_SECRET,
      PAYMOS_PROJECT_ID: process.env.PAYMOS_PROJECT_ID,
      PAYMOS_ALLOWED_ORIGINS: process.env.PAYMOS_ALLOWED_ORIGINS,
    };

    try {
      // 1. Missing PAYMOS_PROJECT_ID -> template returns 503 WITH preserved CORS headers
      delete process.env.PAYMOS_PROJECT_ID;
      process.env.PAYMOS_ALLOWED_ORIGINS = "https://shop.example.com";
      const templateModUnconfigured = await import("../netlify/functions/paymos-checkout.js");
      const unconfiguredRes = await templateModUnconfigured.default(
        makeCheckoutRequest({ sku: "pro-monthly", order_id: "ord_1" }, { origin: "https://shop.example.com" }),
        {},
      );
      expect(unconfiguredRes.status).toBe(503);
      assertRfc9457Headers(unconfiguredRes);
      expect(unconfiguredRes.headers.get("vary")).toBe("Origin");
      expect(unconfiguredRes.headers.get("access-control-allow-origin")).toBe(
        "https://shop.example.com",
      );
      expect((await unconfiguredRes.json()).code).toBe("service_unavailable");

      // 2. Configured template -> rejects prototype keys with 404 and invalid quantities with 400 invalid_quantity
      vi.resetModules();
      process.env.PAYMOS_API_KEY = "pk_test_tpl";
      process.env.PAYMOS_API_SECRET = "sk_test_tpl_secret";
      process.env.PAYMOS_PROJECT_ID = "prj_tpl";
      process.env.PAYMOS_ALLOWED_ORIGINS = "https://shop.example.com";
      const templateMod = await import("../netlify/functions/paymos-checkout.js");

      for (const protoSku of ["toString", "constructor", "__proto__"]) {
        const res = await templateMod.default(
          makeCheckoutRequest(
            { sku: protoSku, order_id: "ord_proto" },
            { origin: "https://shop.example.com" },
          ),
          {},
        );
        expect(res.status, protoSku).toBe(404);
        assertRfc9457Headers(res);
        expect((await res.json()).code).toBe("order_not_found");
      }

      for (const badQty of [0.5, "3", null, 0, -1, 21]) {
        const res = await templateMod.default(
          makeCheckoutRequest(
            { sku: "pro-monthly", quantity: badQty, order_id: "ord_qty" },
            { origin: "https://shop.example.com" },
          ),
          {},
        );
        expect(res.status, String(badQty)).toBe(400);
        assertRfc9457Headers(res);
        expect(await res.json()).toEqual({
          type: "https://paymos.io/docs/errors/codes#invalid_quantity",
          title: "Bad Request",
          status: 400,
          detail: "Order quantity must be a valid positive integer.",
          code: "invalid_quantity",
        });
      }
    } finally {
      for (const [k, v] of Object.entries(prevEnv)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
    }
  });
});
