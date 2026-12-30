import { describe, expect, it, vi } from "vitest";
import {
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
  PROBLEM_CONTENT_TYPE,
  PaymosConfigError,
  createMemoryWebhookStore,
  createPaymosWebhookHandler,
  signWebhook,
  type NetlifyContext,
  type PaymosLogger,
  type PaymosWebhookStore,
} from "../src/index.js";

const SECRET = "whsec_test_secret";
const NOW = 1700000000;
const VALID_BODY =
  '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123","status":"paid","is_final":true,"is_test":true}}';

const EXPECTED_401_OBJECT = {
  type: "https://paymos.io/docs/errors/codes#invalid_signature",
  title: "Unauthorized",
  status: 401,
  detail: "Invalid Paymos webhook signature.",
  code: "invalid_signature",
};
const EXPECTED_401_RAW = JSON.stringify(EXPECTED_401_OBJECT);

function makeWebhookRequest(
  body: BodyInit | null,
  headers: Record<string, string> = {},
  method = "POST",
): Request {
  return new Request("https://shop.netlify.app/api/paymos/webhook", {
    method,
    headers,
    body: method === "GET" ? undefined : body,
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

function createFailingStream(): ReadableStream<Uint8Array> {
  return new ReadableStream({
    start(controller) {
      controller.error(new Error("STREAM_RESET_CANARY_INTERNAL"));
    },
  });
}

function assertRfc9457Headers(res: Response, label?: string): void {
  expect(res.headers.get("content-type"), label).toBe(PROBLEM_CONTENT_TYPE);
  expect(res.headers.get("x-content-type-options"), label).toBe("nosniff");
  expect(res.headers.get("cache-control"), label).toBe("no-store");
}

describe("createPaymosWebhookHandler — anti-oracle, chunked 413, RFC 9457, and transient retry claim release", () => {
  it("returns byte-identical 401 invalid_signature across every unauthenticated failure mode", async () => {
    const validSigned = await signWebhook({
      secret: SECRET,
      timestamp: NOW,
      rawBody: VALID_BODY,
    });
    const staleSigned = await signWebhook({
      secret: SECRET,
      timestamp: NOW - 301,
      rawBody: VALID_BODY,
    });
    const futureSigned = await signWebhook({
      secret: SECRET,
      timestamp: NOW + 301,
      rawBody: VALID_BODY,
    });
    const wrongSecretSigned = await signWebhook({
      secret: "whsec_wrong_secret",
      timestamp: NOW,
      rawBody: VALID_BODY,
    });

    const canary = "CANARY_SECRET_INTERNAL_DO_NOT_LEAK_whsec_live_999";
    const loggedEvents: Array<{ level: string; message: string; meta?: Record<string, unknown> }> = [];
    const logger: PaymosLogger = {
      warn: (message, meta) => loggedEvents.push({ level: "warn", message, meta }),
      error: (message, meta) => loggedEvents.push({ level: "error", message, meta }),
    };
    const onEvent = vi.fn();

    const cases: Array<{ name: string; run: () => Promise<Response> }> = [
      {
        name: "empty secret string",
        run: () =>
          createPaymosWebhookHandler({ webhookSecret: "", nowSeconds: NOW, onEvent, logger })(
            makeWebhookRequest(VALID_BODY, { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: validSigned.header }),
          ),
      },
      {
        name: "undefined secret",
        run: () =>
          createPaymosWebhookHandler({ webhookSecret: undefined, nowSeconds: NOW, onEvent, logger })(
            makeWebhookRequest(VALID_BODY, { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: validSigned.header }),
          ),
      },
      {
        name: "whitespace secret",
        run: () =>
          createPaymosWebhookHandler({ webhookSecret: "   ", nowSeconds: NOW, onEvent, logger })(
            makeWebhookRequest(VALID_BODY, { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: validSigned.header }),
          ),
      },
      {
        name: "throwing secret resolver with canary",
        run: () =>
          createPaymosWebhookHandler({
            webhookSecret: async () => {
              throw new Error(canary);
            },
            nowSeconds: NOW,
            onEvent,
            logger,
          })(makeWebhookRequest(VALID_BODY, { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: validSigned.header })),
      },
      {
        name: "negative toleranceSeconds",
        run: () =>
          createPaymosWebhookHandler({
            webhookSecret: SECRET,
            toleranceSeconds: -1,
            nowSeconds: NOW,
            onEvent,
            logger,
          })(makeWebhookRequest(VALID_BODY, { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: validSigned.header })),
      },
      {
        name: "NaN toleranceSeconds",
        run: () =>
          createPaymosWebhookHandler({
            webhookSecret: SECRET,
            toleranceSeconds: Number.NaN,
            nowSeconds: NOW,
            onEvent,
            logger,
          })(makeWebhookRequest(VALID_BODY, { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: validSigned.header })),
      },
      {
        name: "excessive toleranceSeconds (> 86400)",
        run: () =>
          createPaymosWebhookHandler({
            webhookSecret: SECRET,
            toleranceSeconds: 100_000,
            nowSeconds: NOW,
            onEvent,
            logger,
          })(makeWebhookRequest(VALID_BODY, { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: validSigned.header })),
      },
      {
        name: "throwing nowSeconds clock with canary",
        run: () =>
          createPaymosWebhookHandler({
            webhookSecret: SECRET,
            nowSeconds: () => {
              throw new Error(canary);
            },
            onEvent,
            logger,
          })(makeWebhookRequest(VALID_BODY, { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: validSigned.header })),
      },
      {
        name: "missing signature header",
        run: () =>
          createPaymosWebhookHandler({ webhookSecret: SECRET, nowSeconds: NOW, onEvent, logger })(
            makeWebhookRequest(VALID_BODY, {}),
          ),
      },
      {
        name: "malformed signature header",
        run: () =>
          createPaymosWebhookHandler({ webhookSecret: SECRET, nowSeconds: NOW, onEvent, logger })(
            makeWebhookRequest(VALID_BODY, { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: "not-a-valid-header" }),
          ),
      },
      {
        name: "stale timestamp outside replay window",
        run: () =>
          createPaymosWebhookHandler({ webhookSecret: SECRET, nowSeconds: NOW, onEvent, logger })(
            makeWebhookRequest(VALID_BODY, { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: staleSigned.header }),
          ),
      },
      {
        name: "future timestamp outside replay window",
        run: () =>
          createPaymosWebhookHandler({ webhookSecret: SECRET, nowSeconds: NOW, onEvent, logger })(
            makeWebhookRequest(VALID_BODY, { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: futureSigned.header }),
          ),
      },
      {
        name: "wrong HMAC signature",
        run: () =>
          createPaymosWebhookHandler({ webhookSecret: SECRET, nowSeconds: NOW, onEvent, logger })(
            makeWebhookRequest(VALID_BODY, {
              [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: wrongSecretSigned.header,
            }),
          ),
      },
      {
        name: "tampered payload byte",
        run: () =>
          createPaymosWebhookHandler({ webhookSecret: SECRET, nowSeconds: NOW, onEvent, logger })(
            makeWebhookRequest(VALID_BODY + " ", {
              [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: validSigned.header,
            }),
          ),
      },
      {
        name: "unreadable stream before signature verification (never 400/500 before auth)",
        run: () =>
          createPaymosWebhookHandler({ webhookSecret: SECRET, nowSeconds: NOW, onEvent, logger })(
            new Request("https://shop.netlify.app/api/paymos/webhook", {
              method: "POST",
              headers: { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: validSigned.header },
              body: createFailingStream(),
              duplex: "half",
            } as RequestInit),
          ),
      },
    ];

    const rawBodies: string[] = [];
    for (const tc of cases) {
      const res = await tc.run();
      expect(res.status, tc.name).toBe(401);
      assertRfc9457Headers(res, tc.name);

      const text = await res.text();
      expect(text, tc.name).toBe(EXPECTED_401_RAW);
      expect(text, tc.name).not.toContain(canary);
      expect(text, tc.name).not.toContain(SECRET);
      expect("error" in JSON.parse(text), tc.name).toBe(false);
      rawBodies.push(text);
    }

    expect(new Set(rawBodies).size).toBe(1);
    expect(onEvent).not.toHaveBeenCalled();

    // Server-side logs redacted secrets.
    expect(loggedEvents.length).toBeGreaterThanOrEqual(cases.length);
    const serializedLogs = JSON.stringify(loggedEvents);
    expect(serializedLogs).not.toContain("whsec_live_999");
    expect(serializedLogs).not.toContain(SECRET);
  });

  it("enforces POST-only (405) and chunked-safe bounded ReadableStream reads (413) without trusting Content-Length", async () => {
    const handler = createPaymosWebhookHandler({
      webhookSecret: SECRET,
      maxBodyBytes: 64,
      nowSeconds: NOW,
      logger: {},
    });

    const getRes = await handler(makeWebhookRequest(null, {}, "GET"));
    expect(getRes.status).toBe(405);
    expect(getRes.headers.get("allow")).toBe("POST");
    assertRfc9457Headers(getRes);
    expect(await getRes.json()).toEqual({
      type: "https://paymos.io/docs/errors/codes#method_not_allowed",
      title: "Method Not Allowed",
      status: 405,
      detail: "Only POST requests are accepted on this endpoint.",
      code: "method_not_allowed",
    });

    // Huge declared Content-Length -> 413
    const declaredBig = await handler(makeWebhookRequest("x", { "content-length": "9999999" }));
    expect(declaredBig.status).toBe(413);
    assertRfc9457Headers(declaredBig);
    expect((await declaredBig.json()).code).toBe("payload_too_large");

    // Chunked stream exceeding maxBodyBytes WITH spoofed small Content-Length: 5 -> MUST return 413
    const bigBytes = new Uint8Array(80).fill(0x61);
    const signedBig = await signWebhook({ secret: SECRET, timestamp: NOW, rawBody: bigBytes });
    const spoofedLengthStreamReq = new Request("https://shop.netlify.app/api/paymos/webhook", {
      method: "POST",
      headers: {
        "content-length": "5",
        [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signedBig.header,
      },
      body: createChunkedStream([bigBytes.slice(0, 30), bigBytes.slice(30, 60), bigBytes.slice(60)]),
      duplex: "half",
    } as RequestInit);
    const spoofedRes = await handler(spoofedLengthStreamReq);
    expect(spoofedRes.status).toBe(413);
    assertRfc9457Headers(spoofedRes);
    expect((await spoofedRes.json()).code).toBe("payload_too_large");

    // Byte-identical 413 across secret/timestamp/tolerance variations (zero 413-vs-401 oracle)
    const makeChunkedReq = (headers: Record<string, string>) =>
      new Request("https://shop.netlify.app/api/paymos/webhook", {
        method: "POST",
        headers,
        body: createChunkedStream([bigBytes.slice(0, 40), bigBytes.slice(40)]),
        duplex: "half",
      } as RequestInit);

    const responses = await Promise.all([
      createPaymosWebhookHandler({ webhookSecret: SECRET, maxBodyBytes: 64, nowSeconds: NOW, logger: {} })(
        makeChunkedReq({ [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signedBig.header }),
      ),
      createPaymosWebhookHandler({ webhookSecret: "", maxBodyBytes: 64, nowSeconds: NOW, logger: {} })(
        makeChunkedReq({}),
      ),
      createPaymosWebhookHandler({
        webhookSecret: SECRET,
        toleranceSeconds: -1,
        maxBodyBytes: 64,
        nowSeconds: NOW,
        logger: {},
      })(makeChunkedReq({})),
    ]);

    const rawBodies = await Promise.all(
      responses.map(async (r) => {
        expect(r.status).toBe(413);
        assertRfc9457Headers(r);
        return r.text();
      }),
    );
    expect(new Set(rawBodies).size).toBe(1);
  });

  it("rejects invalid UTF-8, bad JSON, and malformed envelopes with 400 invalid_payload ONLY after verification", async () => {
    const handler = createPaymosWebhookHandler({
      webhookSecret: SECRET,
      nowSeconds: NOW,
      logger: {},
    });

    const badPayloads: Array<{ label: string; raw: Uint8Array | string }> = [
      { label: "invalid UTF-8 bytes", raw: new Uint8Array([0xff, 0xfe, 0xfd]) },
      { label: "malformed JSON", raw: "{not-json" },
      { label: "JSON array", raw: '["not-an-object"]' },
      {
        label: "missing event_id",
        raw: '{"event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}',
      },
      {
        label: "non-object data",
        raw: '{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":[]}',
      },
    ];

    for (const tc of badPayloads) {
      const signed = await signWebhook({ secret: SECRET, timestamp: NOW, rawBody: tc.raw });
      const res = await handler(
        makeWebhookRequest(tc.raw as BodyInit, {
          [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signed.header,
        }),
      );
      expect(res.status, tc.label).toBe(400);
      assertRfc9457Headers(res, tc.label);
      expect(await res.json(), tc.label).toEqual({
        type: "https://paymos.io/docs/errors/codes#invalid_payload",
        title: "Bad Request",
        status: 400,
        detail: "Invalid Paymos webhook payload.",
        code: "invalid_payload",
      });
    }
  });

  it("releases unprocessed store claim on transient onEvent error so Paymos retries succeed, then deduplicates", async () => {
    const canary = "TRANSIENT_DB_CANARY_PASSWORD_sk_live_999";
    const signed = await signWebhook({
      secret: "whsec_old_secret",
      secondarySecret: SECRET,
      timestamp: NOW,
      rawBody: VALID_BODY,
    });

    const baseStore = createMemoryWebhookStore();
    const claimSpy = vi.spyOn(baseStore, "claimEvent");
    const markSpy = vi.spyOn(baseStore, "markProcessed");
    const releaseSpy = vi.spyOn(baseStore, "releaseClaim");

    let attempt = 0;
    const seenNetlifyContexts: Array<NetlifyContext | undefined> = [];
    const onEvent = vi.fn(async (_event, ctx) => {
      attempt += 1;
      seenNetlifyContexts.push(ctx.netlifyContext);
      if (attempt === 1) {
        throw new Error(canary);
      }
    });

    const handler = createPaymosWebhookHandler({
      webhookSecret: SECRET,
      nowSeconds: NOW,
      store: baseStore,
      onEvent,
      logger: {},
    });

    const netlifyCtx: NetlifyContext = { requestId: "edge-req-1" };

    // Delivery 1: transient failure -> 500 RFC 9457 (zero canary leak), claim MUST be released!
    const first = await handler(
      makeWebhookRequest(VALID_BODY, { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signed.header }),
      netlifyCtx,
    );
    expect(first.status).toBe(500);
    assertRfc9457Headers(first);
    const firstText = await first.text();
    expect(firstText).not.toContain(canary);
    expect(JSON.parse(firstText)).toEqual({
      type: "https://paymos.io/docs/errors/codes#webhook_processing_failed",
      title: "Internal Server Error",
      status: 500,
      detail: "Failed to process Paymos webhook event.",
      code: "webhook_processing_failed",
    });
    expect(claimSpy).toHaveBeenCalledTimes(1);
    expect(releaseSpy).toHaveBeenCalledTimes(1);
    expect(releaseSpy).toHaveBeenCalledWith("evt_123", expect.objectContaining({ event_id: "evt_123" }));
    expect(markSpy).not.toHaveBeenCalled();

    // Delivery 2 (Paymos retry of same event_id): succeeds because claim was released!
    const second = await handler(
      makeWebhookRequest(VALID_BODY, { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signed.header }),
      netlifyCtx,
    );
    expect(second.status).toBe(200);
    expect(second.headers.get("x-content-type-options")).toBe("nosniff");
    expect(second.headers.get("cache-control")).toBe("no-store");
    expect(await second.json()).toEqual({ received: true });
    expect(onEvent).toHaveBeenCalledTimes(2);
    expect(markSpy).toHaveBeenCalledTimes(1);
    expect(seenNetlifyContexts).toEqual([netlifyCtx, netlifyCtx]);

    // Delivery 3 (duplicate after markProcessed): returns 200 without re-running onEvent!
    const third = await handler(
      makeWebhookRequest(VALID_BODY, { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signed.header }),
      netlifyCtx,
    );
    expect(third.status).toBe(200);
    expect(await third.json()).toEqual({ received: true });
    expect(onEvent).toHaveBeenCalledTimes(2);
    expect(markSpy).toHaveBeenCalledTimes(1);
    expect(releaseSpy).toHaveBeenCalledTimes(1);
  });

  it("handles failing releaseClaim gracefully without leaking error messages", async () => {
    const signed = await signWebhook({
      secret: SECRET,
      timestamp: NOW,
      rawBody: VALID_BODY,
    });
    const brokenStore: PaymosWebhookStore = {
      claimEvent: async () => ({ claimed: true }),
      markProcessed: async () => undefined,
      releaseClaim: async () => {
        throw new Error("RELEASE_CLAIM_CANARY_LEAK");
      },
    };
    const handler = createPaymosWebhookHandler({
      webhookSecret: SECRET,
      nowSeconds: NOW,
      store: brokenStore,
      onEvent: async () => {
        throw new Error("ON_EVENT_CANARY_LEAK");
      },
      logger: {},
    });

    const res = await handler(
      makeWebhookRequest(VALID_BODY, { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signed.header }),
    );
    expect(res.status).toBe(500);
    assertRfc9457Headers(res);
    const raw = await res.text();
    expect(raw).not.toContain("RELEASE_CLAIM_CANARY_LEAK");
    expect(raw).not.toContain("ON_EVENT_CANARY_LEAK");
    expect(JSON.parse(raw).code).toBe("webhook_processing_failed");
  });

  it("returns retryable 409 webhook_event_in_progress on concurrent in-flight delivery and recovers after transient failure", async () => {
    const raceBody =
      '{"event_id":"evt_race_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_race","is_test":true}}';
    const signed = await signWebhook({
      secret: SECRET,
      timestamp: NOW,
      rawBody: raceBody,
    });

    let rejectFirst!: (reason: Error) => void;
    let enteredFirst!: () => void;
    const firstEntered = new Promise<void>((resolve) => {
      enteredFirst = resolve;
    });

    let calls = 0;
    const store = createMemoryWebhookStore();
    const handler = createPaymosWebhookHandler({
      webhookSecret: SECRET,
      nowSeconds: NOW,
      store,
      logger: {},
      onEvent: async () => {
        calls += 1;
        if (calls === 1) {
          enteredFirst();
          await new Promise<void>((_resolve, reject) => {
            rejectFirst = reject;
          });
        }
      },
    });

    // Start Delivery A (pauses mid-flight)
    const deliveryAPromise = handler(
      makeWebhookRequest(raceBody, { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signed.header }),
    );
    await firstEntered;

    // Delivery B arrives while Delivery A is still in-flight -> MUST return retryable 409 (NOT 200)
    const deliveryB = await handler(
      makeWebhookRequest(raceBody, { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signed.header }),
    );
    expect(deliveryB.status).toBe(409);
    assertRfc9457Headers(deliveryB);
    expect(await deliveryB.json()).toEqual({
      type: "https://paymos.io/docs/errors/codes#webhook_event_in_progress",
      title: "Conflict",
      status: 409,
      detail: "Webhook event is already being processed; please retry shortly.",
      code: "webhook_event_in_progress",
    });
    expect(calls).toBe(1);

    // Delivery A fails transiently -> returns 500 and releases claim
    rejectFirst(new Error("TRANSIENT_TIMEOUT"));
    const deliveryA = await deliveryAPromise;
    expect(deliveryA.status).toBe(500);
    assertRfc9457Headers(deliveryA);
    expect((await deliveryA.json()).code).toBe("webhook_processing_failed");

    // Delivery C (retry after 409/500) -> succeeds and marks processed
    const deliveryC = await handler(
      makeWebhookRequest(raceBody, { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signed.header }),
    );
    expect(deliveryC.status).toBe(200);
    expect(await deliveryC.json()).toEqual({ received: true });
    expect(calls).toBe(2);

    // Delivery D (after markProcessed) -> deduplicated 200 without re-running onEvent
    const deliveryD = await handler(
      makeWebhookRequest(raceBody, { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signed.header }),
    );
    expect(deliveryD.status).toBe(200);
    expect(await deliveryD.json()).toEqual({ received: true });
    expect(calls).toBe(2);
  });

  it("bounds createMemoryWebhookStore growth, evicts oldest processed entries, and returns 503 when full of in-flight entries", async () => {
    expect(() => createMemoryWebhookStore({ maxEntries: 0 })).toThrow(PaymosConfigError);
    expect(() => createMemoryWebhookStore({ maxEntries: -5 })).toThrow(PaymosConfigError);
    expect(() => createMemoryWebhookStore({ maxEntries: 1.5 })).toThrow(PaymosConfigError);

    const makeEvent = (id: string) =>
      `{"event_id":"${id}","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_${id}","is_test":true}}`;

    const store = createMemoryWebhookStore({ maxEntries: 2 });
    const releaseResolvers: Array<() => void> = [];
    const onEvent = vi.fn(async (event) => {
      if (event.event_id.startsWith("evt_hold_")) {
        await new Promise<void>((resolve) => {
          releaseResolvers.push(resolve);
        });
      }
    });

    const handler = createPaymosWebhookHandler({
      webhookSecret: SECRET,
      nowSeconds: NOW,
      store,
      onEvent,
      logger: {},
    });

    const sendEvent = async (id: string) => {
      const body = makeEvent(id);
      const signed = await signWebhook({ secret: SECRET, timestamp: NOW, rawBody: body });
      return handler(makeWebhookRequest(body, { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signed.header }));
    };

    // Process 2 events (fills maxEntries = 2 with processed entries)
    expect((await sendEvent("evt_done_1")).status).toBe(200);
    expect((await sendEvent("evt_done_2")).status).toBe(200);

    // 3rd event evicts oldest processed entry ("evt_done_1") and succeeds
    expect((await sendEvent("evt_done_3")).status).toBe(200);

    // Hold 2 concurrent in-flight events (evicts evt_done_2 and evt_done_3 -> now 2/2 in_progress!)
    const hold1 = sendEvent("evt_hold_1");
    const hold2 = sendEvent("evt_hold_2");
    await Promise.resolve();
    await Promise.resolve();

    // 3rd new event while all 2 slots are in_progress -> MUST NOT evict in_progress; returns 503!
    const overflow = await sendEvent("evt_overflow");
    expect(overflow.status).toBe(503);
    assertRfc9457Headers(overflow);
    expect(await overflow.json()).toEqual({
      type: "https://paymos.io/docs/errors/codes#service_unavailable",
      title: "Service Unavailable",
      status: 503,
      detail: "Webhook processor is temporarily at capacity; please retry.",
      code: "service_unavailable",
    });

    // Finish held events cleanly
    for (const resolve of releaseResolvers) resolve();
    expect((await hold1).status).toBe(200);
    expect((await hold2).status).toBe(200);
  });

  it("R10-A5-07: enforces explicit whsec_live_/whsec_test_ vs strict boolean data.is_test BEFORE store.claimEvent and onEvent", async () => {
    const store = createMemoryWebhookStore();
    const claimSpy = vi.spyOn(store, "claimEvent");
    const onEvent = vi.fn();

    const liveHandler = createPaymosWebhookHandler({
      webhookSecret: "whsec_live_netlify_primary",
      nowSeconds: NOW,
      store,
      onEvent,
      logger: {},
    });

    const postSigned = async (
      handler: ReturnType<typeof createPaymosWebhookHandler>,
      signingSecret: string,
      data: Record<string, unknown>,
      eventId = "evt_env_netlify",
    ) => {
      const body = JSON.stringify({
        event_id: eventId,
        event_type: "invoice.paid",
        version: 1,
        occurred_at: NOW,
        data,
      });
      const signed = await signWebhook({ secret: signingSecret, timestamp: NOW, rawBody: body });
      return handler(makeWebhookRequest(body, { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signed.header }));
    };

    // 1. whsec_live_* rejects true, missing, null, strings, numbers BEFORE store.claimEvent and onEvent
    for (const badData of [
      { invoice_id: "inv_1", is_test: true },
      { invoice_id: "inv_2" },
      { invoice_id: "inv_3", is_test: null },
      { invoice_id: "inv_4", is_test: "false" },
      { invoice_id: "inv_5", is_test: 0 },
      { invoice_id: "inv_6", is_test: 1 },
    ]) {
      const res = await postSigned(liveHandler, "whsec_live_netlify_primary", badData);
      expect(res.status).toBe(403);
      assertRfc9457Headers(res);
      expect(await res.json()).toEqual({
        type: "https://paymos.io/docs/errors/codes#environment_mismatch",
        title: "Forbidden",
        status: 403,
        detail: "Webhook event environment does not match the signing secret environment.",
        code: "environment_mismatch",
      });
    }
    expect(claimSpy).not.toHaveBeenCalled();
    expect(onEvent).not.toHaveBeenCalled();

    // Accepts strict boolean is_test: false
    const liveOk = await postSigned(liveHandler, "whsec_live_netlify_primary", {
      invoice_id: "inv_live_ok",
      is_test: false,
    });
    expect(liveOk.status).toBe(200);
    expect(claimSpy).toHaveBeenCalledTimes(1);
    expect(onEvent).toHaveBeenCalledTimes(1);

    // 2. whsec_test_* rejects false, missing, "true", 1 BEFORE store.claimEvent and onEvent
    const testStore = createMemoryWebhookStore();
    const testClaimSpy = vi.spyOn(testStore, "claimEvent");
    const testOnEvent = vi.fn();
    const testHandler = createPaymosWebhookHandler({
      webhookSecret: "whsec_test_netlify_primary",
      nowSeconds: NOW,
      store: testStore,
      onEvent: testOnEvent,
      logger: {},
    });

    for (const badData of [
      { invoice_id: "inv_1", is_test: false },
      { invoice_id: "inv_2" },
      { invoice_id: "inv_3", is_test: "true" },
      { invoice_id: "inv_4", is_test: 1 },
    ]) {
      const res = await postSigned(testHandler, "whsec_test_netlify_primary", badData);
      expect(res.status).toBe(403);
      assertRfc9457Headers(res);
      expect((await res.json()).code).toBe("environment_mismatch");
    }
    expect(testClaimSpy).not.toHaveBeenCalled();
    expect(testOnEvent).not.toHaveBeenCalled();

    // 3. Rotated secrets array tracks exact matched secret prefix
    const rotStore = createMemoryWebhookStore();
    const rotClaimSpy = vi.spyOn(rotStore, "claimEvent");
    const rotOnEvent = vi.fn();
    const rotHandler = createPaymosWebhookHandler({
      webhookSecret: ["whsec_live_rot_1", "whsec_test_rot_2"],
      nowSeconds: NOW,
      store: rotStore,
      onEvent: rotOnEvent,
      logger: {},
    });

    const rotBad = await postSigned(
      rotHandler,
      "whsec_test_rot_2",
      { invoice_id: "inv_rot", is_test: false },
      "evt_rot_bad",
    );
    expect(rotBad.status).toBe(403);
    expect(rotClaimSpy).not.toHaveBeenCalled();
    expect(rotOnEvent).not.toHaveBeenCalled();

    const rotGoodTest = await postSigned(
      rotHandler,
      "whsec_test_rot_2",
      { invoice_id: "inv_rot", is_test: true },
      "evt_rot_ok_test",
    );
    expect(rotGoodTest.status).toBe(200);
    const rotGoodLive = await postSigned(
      rotHandler,
      "whsec_live_rot_1",
      { invoice_id: "inv_rot", is_test: false },
      "evt_rot_ok_live",
    );
    expect(rotGoodLive.status).toBe(200);
    expect(rotOnEvent).toHaveBeenCalledTimes(2);

    // 4. Generic unprefixed whsec_* remains backwards compatible without data.is_test
    const genericOnEvent = vi.fn();
    const genericHandler = createPaymosWebhookHandler({
      webhookSecret: "whsec_generic_custom",
      nowSeconds: NOW,
      onEvent: genericOnEvent,
      logger: {},
    });
    const genericOk = await postSigned(genericHandler, "whsec_generic_custom", {
      invoice_id: "inv_generic",
    });
    expect(genericOk.status).toBe(200);
    expect(genericOnEvent).toHaveBeenCalledTimes(1);
  });
});
