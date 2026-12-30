import {
  PaymosNetlifyClient,
  isValidDecimalAmount,
  normalizeInvoiceProduct,
  type CreateInvoiceInput,
  type Invoice,
  type InvoiceProduct,
  type PaymosWebhookEvent,
} from "./client.js";
import {
  DEFAULT_MAX_BODY_BYTES,
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  MAX_WEBHOOK_TOLERANCE_SECONDS,
  MIN_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
  normalizePaymosNetwork,
  type PaymosNetworkInput,
} from "./constants.js";
import {
  inferExpectedIsTestFromWebhookSecret,
  isValidHttpsUrl,
  parseWebhookSignatureHeader,
  verifyWebhookSignatureWithMatchedSecret,
} from "./crypto.js";
import {
  PaymosApiError,
  PaymosConfigError,
  PaymosWebhookStoreCapacityError,
  problemResponse,
  redactSecrets,
  type PaymosLogger,
} from "./errors.js";

const strictUtf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const RFC7230_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const CURRENCY_CODE_RE = /^[A-Z0-9]{2,10}$/;
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/;

/**
 * Structural context passed to Netlify Functions v2 and Netlify Edge Functions.
 * Compatible with `@netlify/functions` and `@netlify/edge-functions` without runtime dependencies.
 */
export interface NetlifyContext {
  readonly requestId?: string;
  readonly site?: {
    readonly id?: string;
    readonly name?: string;
    readonly url?: string;
  };
  readonly geo?: {
    readonly city?: string;
    readonly country?: {
      readonly code?: string;
      readonly name?: string;
    };
    readonly subdivision?: {
      readonly code?: string;
      readonly name?: string;
    };
    readonly timezone?: string;
  };
  readonly ip?: string;
  readonly params?: Readonly<Record<string, string>>;
  readonly deploy?: {
    readonly id?: string;
    readonly context?: string;
  };
  readonly [key: string]: unknown;
}

/** Handler signature compatible with Netlify Functions v2 and Netlify Edge Functions. */
export type PaymosNetlifyHandler = (
  request: Request,
  context?: NetlifyContext,
) => Promise<Response>;

export type CheckoutAuthResult =
  | boolean
  | {
      readonly authorized: boolean;
      readonly clientId?: string | null;
    };

/**
 * Authoritative server-resolved Paymos order returned by `resolveOrder(request, body)`.
 * Prices, currencies, and order IDs MUST be derived server-side rather than trusting raw client input.
 */
export interface ResolvedPaymosOrder {
  readonly project_id?: string;
  readonly amount: string;
  readonly currency: string;
  readonly external_order_id: string;
  readonly network?: PaymosNetworkInput | null;
  readonly customer_fee_percent?: number | null;
  readonly client_id?: string | null;
  readonly products?: readonly InvoiceProduct[] | null;
}

export type CheckoutRejectionCode =
  | "invalid_order"
  | "invalid_quantity"
  | "unauthorized"
  | "forbidden"
  | "order_not_found"
  | "conflict";

/**
 * Structured rejection returned by `resolveOrder(request, body)` mapped to static RFC 9457 responses.
 */
export interface CheckoutOrderRejection {
  readonly reject: true;
  readonly status: 400 | 401 | 403 | 404 | 409 | 422;
  readonly code?: CheckoutRejectionCode;
}

export type ResolveOrderResult =
  | ResolvedPaymosOrder
  | CheckoutOrderRejection
  | null
  | undefined;

export interface PaymosCheckoutHandlerOptions {
  /** Configured `PaymosNetlifyClient` or per-request factory. */
  client:
    | PaymosNetlifyClient
    | ((request: Request, context?: NetlifyContext) => PaymosNetlifyClient | Promise<PaymosNetlifyClient>);
  /**
   * Mandatory server-side order resolver. Computes authoritative `amount`, `currency`, and
   * `external_order_id` from server state (catalog, cart, or database) so client-supplied
   * pricing is never blindly trusted.
   */
  resolveOrder: (
    request: Request,
    body: Record<string, unknown>,
    context?: NetlifyContext,
  ) => ResolveOrderResult | Promise<ResolveOrderResult>;
  /** Optional fail-closed request authenticator executed before reading the JSON body. */
  authorizeRequest?: (
    request: Request,
    context?: NetlifyContext,
  ) => CheckoutAuthResult | Promise<CheckoutAuthResult>;
  /**
   * Optional default Paymos project identifier (`prj_*`) applied when `resolveOrder` omits `project_id`.
   */
  defaultProjectId?: string;
  /**
   * Optional strict CORS allowlist of exact origin URLs (e.g. `["https://shop.example.com"]`).
   * Wildcard `"*"` is rejected at configuration time. When omitted, no CORS headers are emitted.
   */
  allowedOrigins?: readonly string[];
  /** Maximum request body size in bytes before returning HTTP `413`. Defaults to 1 MiB (`1048576`). */
  maxBodyBytes?: number;
  /** Optional hook invoked after invoice creation and `https://` `payment_url` validation succeed. */
  onInvoiceCreated?: (
    invoice: Invoice,
    context: {
      readonly request: Request;
      readonly netlifyContext?: NetlifyContext;
      readonly order: ResolvedPaymosOrder;
      readonly clientId?: string;
    },
  ) => void | Promise<void>;
  /** Optional server-side diagnostic logger (all secret values are redacted prior to logging). */
  logger?: PaymosLogger;
}

export interface PaymosWebhookVerificationMetadata {
  readonly timestamp: number;
  readonly matchedSignature: string;
  readonly matchedIndex: number;
  readonly signatureCount: number;
  readonly skewSeconds: number;
}

export interface PaymosWebhookContext {
  readonly request: Request;
  readonly netlifyContext?: NetlifyContext;
  readonly rawBody: string;
  readonly rawBytes: Uint8Array;
  readonly verification: PaymosWebhookVerificationMetadata;
  readonly duplicate: boolean;
}

export type PaymosWebhookSecretResolver =
  | string
  | readonly string[]
  | null
  | undefined
  | ((
      request: Request,
      context?: NetlifyContext,
    ) =>
      | string
      | readonly string[]
      | null
      | undefined
      | Promise<string | readonly string[] | null | undefined>);

export type WebhookClaimStatus = "claimed" | "duplicate" | "in_progress";

export type WebhookClaimResult =
  | WebhookClaimStatus
  | boolean
  | {
      readonly status?: WebhookClaimStatus;
      readonly claimed?: boolean;
      readonly duplicate?: boolean;
      readonly inProgress?: boolean;
    };

export interface MemoryWebhookStoreOptions {
  /** Maximum number of event IDs held in memory. Defaults to `10_000`. */
  maxEntries?: number;
}

/**
 * Idempotent webhook event deduplication store.
 * When `onEvent` throws a transient error, `createPaymosWebhookHandler` ALWAYS calls
 * `releaseClaim(eventId)` so Paymos retries can succeed instead of being permanently dropped.
 */
export interface PaymosWebhookStore {
  claimEvent(
    eventId: string,
    event: PaymosWebhookEvent<unknown>,
  ): WebhookClaimResult | Promise<WebhookClaimResult>;
  markProcessed(eventId: string, event: PaymosWebhookEvent<unknown>): void | Promise<void>;
  releaseClaim(eventId: string, event: PaymosWebhookEvent<unknown>): void | Promise<void>;
}

export interface PaymosWebhookHandlerOptions<TData = Record<string, unknown>> {
  /**
   * Paymos webhook signing secret (`whsec_*`) or async resolver.
   * Missing, blank, or throwing secrets fail closed with uniform byte-identical `401 invalid_signature`.
   */
  webhookSecret?: PaymosWebhookSecretResolver;
  /** Replay window tolerance in seconds (`0..86400`, defaults to `300`). Invalid values fail closed with `401 invalid_signature`. */
  toleranceSeconds?: number;
  /** Header carrying the Paymos signature. Defaults to `"X-Webhook-Signature"`. */
  signatureHeader?: string;
  /** Maximum raw request body size in bytes before returning HTTP `413`. Defaults to 1 MiB (`1048576`). */
  maxBodyBytes?: number;
  /** Optional deterministic reference Unix timestamp (seconds) or clock function. */
  nowSeconds?: number | (() => number);
  /**
   * Optional idempotent deduplication store (`claimEvent` / `markProcessed` / `releaseClaim`).
   * Unprocessed claims are automatically released if `onEvent` throws a transient error.
   */
  store?: PaymosWebhookStore;
  /**
   * Invoked after signature verification, payload validation, and idempotent claim succeed.
   * Skipped on duplicate deliveries unless `invokeOnEventForDuplicates` is `true`.
   */
  onEvent?: (
    event: PaymosWebhookEvent<TData>,
    context: PaymosWebhookContext,
  ) => void | Promise<void>;
  /** Whether to invoke `onEvent` on duplicate `event_id` deliveries. Defaults to `false`. */
  invokeOnEventForDuplicates?: boolean;
  /** Optional server-side diagnostic logger (all secret values are redacted prior to logging). */
  logger?: PaymosLogger;
}

class PayloadTooLargeError extends Error {
  constructor() {
    super("Request payload exceeds maximum allowed size.");
    this.name = "PayloadTooLargeError";
  }
}

const STATIC_ORDER_REJECTIONS: Readonly<
  Record<
    CheckoutOrderRejection["status"],
    { readonly status: number; readonly code: CheckoutRejectionCode; readonly detail: string }
  >
> = {
  400: { status: 400, code: "invalid_order", detail: "Unable to resolve a valid checkout order." },
  401: { status: 401, code: "unauthorized", detail: "Authentication is required." },
  403: { status: 403, code: "forbidden", detail: "Access to this checkout order is forbidden." },
  404: { status: 404, code: "order_not_found", detail: "Requested checkout order was not found." },
  409: { status: 409, code: "conflict", detail: "Checkout order conflicts with an existing order." },
  422: { status: 422, code: "invalid_order", detail: "Unable to resolve a valid checkout order." },
};

const STATIC_REJECTION_BY_CODE: Readonly<
  Record<
    CheckoutRejectionCode,
    { readonly status: number; readonly code: CheckoutRejectionCode; readonly detail: string }
  >
> = {
  invalid_order: {
    status: 400,
    code: "invalid_order",
    detail: "Unable to resolve a valid checkout order.",
  },
  invalid_quantity: {
    status: 400,
    code: "invalid_quantity",
    detail: "Order quantity must be a valid positive integer.",
  },
  unauthorized: { status: 401, code: "unauthorized", detail: "Authentication is required." },
  forbidden: {
    status: 403,
    code: "forbidden",
    detail: "Access to this checkout order is forbidden.",
  },
  order_not_found: {
    status: 404,
    code: "order_not_found",
    detail: "Requested checkout order was not found.",
  },
  conflict: {
    status: 409,
    code: "conflict",
    detail: "Checkout order conflicts with an existing order.",
  },
};

function logServerDiagnostic(
  logger: PaymosLogger | undefined,
  level: "warn" | "error",
  message: string,
  meta: Record<string, unknown>,
  secrets: readonly string[] = [],
): void {
  const safeMessage = redactSecrets(message, secrets);
  const safeMeta: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(meta)) {
    safeMeta[key] = typeof value === "string" ? redactSecrets(value, secrets) : value;
  }

  if (logger !== undefined) {
    const fn = logger[level];
    if (typeof fn === "function") {
      try {
        fn(safeMessage, safeMeta);
      } catch {
        // Never allow logger failures to alter HTTP responses.
      }
    }
    return;
  }

  if (typeof console !== "undefined" && typeof console[level] === "function") {
    console[level](`[@paymos/netlify] ${safeMessage}`, safeMeta);
  }
}

function diagnosticReason(cause: unknown, secrets: readonly string[] = []): string {
  const raw = cause instanceof Error ? cause.message : String(cause);
  return redactSecrets(raw, secrets);
}

async function cancelBodySafely(request: Request): Promise<void> {
  if (request.body && !request.bodyUsed) {
    await request.body.cancel().catch(() => undefined);
  }
}

/**
 * Reads exact raw request bytes with a strict byte ceiling enforced via `ReadableStream`
 * chunk counting. Never trusts a small or missing `Content-Length` header.
 */
async function readBoundedRawBytes(request: Request, maxBodyBytes: number): Promise<Uint8Array> {
  const contentLengthHeader = request.headers.get("content-length");
  if (contentLengthHeader !== null && /^\d+$/.test(contentLengthHeader.trim())) {
    if (Number(contentLengthHeader.trim()) > maxBodyBytes) {
      await cancelBodySafely(request);
      throw new PayloadTooLargeError();
    }
  }

  if (request.body && typeof request.body.getReader === "function") {
    const reader = request.body.getReader();
    const chunks: Uint8Array[] = [];
    let totalBytes = 0;

    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        totalBytes += value.byteLength;
        if (totalBytes > maxBodyBytes) {
          await reader.cancel().catch(() => undefined);
          throw new PayloadTooLargeError();
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }

    const combined = new Uint8Array(totalBytes);
    let offset = 0;
    for (const chunk of chunks) {
      combined.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return combined;
  }

  if (request.body === null) {
    return new Uint8Array(0);
  }

  const buffer = new Uint8Array(await request.arrayBuffer());
  if (buffer.byteLength > maxBodyBytes) {
    throw new PayloadTooLargeError();
  }
  return buffer;
}

function createJsonResponse(
  status: number,
  body: Record<string, unknown>,
  extraHeaders?: HeadersInit,
): Response {
  const headers = new Headers(extraHeaders);
  headers.set("content-type", "application/json; charset=utf-8");
  headers.set("x-content-type-options", "nosniff");
  headers.set("cache-control", "no-store");
  return new Response(JSON.stringify(body), { status, headers });
}

function normalizeAllowedOrigins(origins?: readonly string[]): ReadonlySet<string> | null {
  if (origins === undefined) return null;
  if (!Array.isArray(origins)) {
    throw new PaymosConfigError("allowedOrigins must be an array of exact origin URLs.");
  }
  const normalized = new Set<string>();
  for (const raw of origins) {
    if (typeof raw !== "string" || raw.trim() === "" || raw.trim() === "*") {
      throw new PaymosConfigError(
        'allowedOrigins must contain exact origin URLs; wildcard "*" is forbidden.',
      );
    }
    let parsed: URL;
    try {
      parsed = new URL(raw.trim());
    } catch {
      throw new PaymosConfigError(`Invalid origin in allowedOrigins: '${raw}'.`);
    }
    if (
      (parsed.protocol !== "https:" && parsed.protocol !== "http:") ||
      parsed.username !== "" ||
      parsed.password !== "" ||
      parsed.pathname !== "/" ||
      parsed.search !== "" ||
      parsed.hash !== "" ||
      parsed.origin === "null"
    ) {
      throw new PaymosConfigError(
        `Origin in allowedOrigins must be a bare scheme+host(+port) origin: '${raw}'.`,
      );
    }
    normalized.add(parsed.origin);
  }
  return normalized;
}

function isOrderRejection(value: unknown): value is CheckoutOrderRejection {
  return (
    value !== null &&
    typeof value === "object" &&
    (value as { reject?: unknown }).reject === true &&
    typeof (value as { status?: unknown }).status === "number"
  );
}

function isValidWebhookEnvelope(value: unknown): value is PaymosWebhookEvent {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const obj = value as Record<string, unknown>;
  if (typeof obj.event_id !== "string" || obj.event_id.trim() === "") {
    return false;
  }
  if (typeof obj.event_type !== "string" || obj.event_type.trim() === "") {
    return false;
  }
  if (
    typeof obj.version !== "number" ||
    !Number.isSafeInteger(obj.version) ||
    obj.version < 1
  ) {
    return false;
  }
  if (
    typeof obj.occurred_at !== "number" ||
    !Number.isSafeInteger(obj.occurred_at) ||
    obj.occurred_at < 0
  ) {
    return false;
  }
  if (obj.data === null || typeof obj.data !== "object" || Array.isArray(obj.data)) {
    return false;
  }
  return true;
}

function classifyClaimResult(result: WebhookClaimResult): WebhookClaimStatus {
  if (result === "claimed" || result === "duplicate" || result === "in_progress") {
    return result;
  }
  if (typeof result === "boolean") {
    return result ? "claimed" : "duplicate";
  }
  if (result !== null && typeof result === "object") {
    if (
      result.status === "claimed" ||
      result.status === "duplicate" ||
      result.status === "in_progress"
    ) {
      return result.status;
    }
    if (result.inProgress === true) {
      return "in_progress";
    }
    if (typeof result.duplicate === "boolean") {
      return result.duplicate ? "duplicate" : "claimed";
    }
    if (typeof result.claimed === "boolean") {
      return result.claimed ? "claimed" : "duplicate";
    }
  }
  throw new Error("Webhook store claimEvent() returned an invalid claim result.");
}

/**
 * Uniform byte-identical 401 ProblemDetails response returned across ALL webhook
 * configuration, header, timestamp, and HMAC verification failures to prevent
 * unauthenticated secret-presence, tolerance, or timestamp oracles.
 */
function invalidWebhookSignatureResponse(): Response {
  return problemResponse(401, "invalid_signature", "Invalid Paymos webhook signature.");
}

function mapUpstreamCheckoutError(apiError: PaymosApiError, corsHeaders?: HeadersInit): Response {
  if (apiError.status === 400 || apiError.status === 422) {
    return problemResponse(
      400,
      "invalid_request",
      "The Paymos payment request was rejected due to invalid parameters.",
      corsHeaders,
    );
  }
  if (apiError.status === 409) {
    return problemResponse(
      409,
      "conflict",
      "An invoice with this external order identifier conflicts with an existing order.",
      corsHeaders,
    );
  }
  if (apiError.status === 429) {
    return problemResponse(
      429,
      "rate_limited",
      "Too many requests. Please try again later.",
      corsHeaders,
    );
  }
  return problemResponse(
    502,
    "upstream_error",
    "Unable to complete request with Paymos API.",
    corsHeaders,
  );
}

/**
 * Creates a fail-closed Netlify Functions v2 / Edge Functions handler for Paymos checkout invoices.
 *
 * Security invariants:
 * - Requires a mandatory server-side `resolveOrder(request, body)` callback so client-supplied
 *   `amount`/`currency` values are never blindly trusted.
 * - Enforces `POST` (`405`), `Content-Type: application/json` (`415`), bounded `ReadableStream`
 *   raw body reads (`413`), optional strict `allowedOrigins` CORS allowlist (no wildcard `*`),
 *   and strict public `https://` validation on the returned `payment_url` (`502` on invalid URL).
 * - Returns canonical RFC 9457 `application/problem+json` on every error with zero exception leaks.
 */
export function createPaymosCheckoutHandler(
  options: PaymosCheckoutHandlerOptions,
): PaymosNetlifyHandler {
  if (!options || typeof options !== "object") {
    throw new PaymosConfigError("createPaymosCheckoutHandler() options are required.");
  }
  if (typeof options.client !== "function" && !(options.client instanceof PaymosNetlifyClient)) {
    throw new PaymosConfigError(
      "createPaymosCheckoutHandler() requires a PaymosNetlifyClient instance or factory function.",
    );
  }
  if (typeof options.resolveOrder !== "function") {
    throw new PaymosConfigError(
      "createPaymosCheckoutHandler() requires a server-side resolveOrder(request, body) callback.",
    );
  }
  if (options.authorizeRequest !== undefined && typeof options.authorizeRequest !== "function") {
    throw new PaymosConfigError(
      "createPaymosCheckoutHandler() authorizeRequest must be a function when provided.",
    );
  }

  const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
  if (!Number.isSafeInteger(maxBodyBytes) || maxBodyBytes < 1) {
    throw new PaymosConfigError(
      "createPaymosCheckoutHandler() maxBodyBytes must be a positive integer.",
    );
  }

  const allowedOrigins = normalizeAllowedOrigins(options.allowedOrigins);
  const defaultProjectId =
    typeof options.defaultProjectId === "string" && options.defaultProjectId.trim() !== ""
      ? options.defaultProjectId.trim()
      : undefined;

  return async (request: Request, netlifyContext?: NetlifyContext): Promise<Response> => {
    const corsHeaders = new Headers();
    const requestOrigin = request.headers.get("origin");

    if (allowedOrigins !== null) {
      corsHeaders.set("vary", "Origin");
      if (requestOrigin !== null && requestOrigin.trim() !== "") {
        if (!allowedOrigins.has(requestOrigin)) {
          await cancelBodySafely(request);
          return problemResponse(
            403,
            "origin_not_allowed",
            "Request origin is not allowed.",
            corsHeaders,
          );
        }
        corsHeaders.set("access-control-allow-origin", requestOrigin);
      }

      if (request.method === "OPTIONS") {
        if (!requestOrigin || !allowedOrigins.has(requestOrigin)) {
          return problemResponse(
            403,
            "origin_not_allowed",
            "Request origin is not allowed.",
            corsHeaders,
          );
        }
        corsHeaders.set("access-control-allow-methods", "POST, OPTIONS");
        corsHeaders.set("access-control-allow-headers", "authorization, content-type");
        corsHeaders.set("access-control-max-age", "600");
        return new Response(null, { status: 204, headers: corsHeaders });
      }
    }

    if (request.method !== "POST") {
      await cancelBodySafely(request);
      const headers = new Headers(corsHeaders);
      headers.set("allow", allowedOrigins !== null ? "POST, OPTIONS" : "POST");
      return problemResponse(
        405,
        "method_not_allowed",
        "Only POST requests are accepted on this endpoint.",
        headers,
      );
    }

    let authClientId: string | undefined;
    if (options.authorizeRequest !== undefined) {
      try {
        const authResult = await options.authorizeRequest(request, netlifyContext);
        const isAuthorized =
          authResult === true ||
          (typeof authResult === "object" && authResult !== null && authResult.authorized === true);
        if (!isAuthorized) {
          await cancelBodySafely(request);
          return problemResponse(401, "unauthorized", "Authentication is required.", corsHeaders);
        }
        if (
          typeof authResult === "object" &&
          authResult !== null &&
          typeof authResult.clientId === "string" &&
          authResult.clientId.trim() !== ""
        ) {
          authClientId = authResult.clientId.trim();
        }
      } catch (cause) {
        await cancelBodySafely(request);
        logServerDiagnostic(options.logger, "warn", "Checkout authorization callback failed.", {
          reason: diagnosticReason(cause),
        });
        return problemResponse(401, "unauthorized", "Authentication is required.", corsHeaders);
      }
    }

    const contentType = request.headers.get("content-type");
    const mediaType =
      contentType !== null ? (contentType.split(";")[0]?.trim().toLowerCase() ?? "") : "";
    if (mediaType !== "application/json") {
      await cancelBodySafely(request);
      return problemResponse(
        415,
        "unsupported_media_type",
        "Content-Type must be application/json.",
        corsHeaders,
      );
    }

    let rawBytes: Uint8Array;
    try {
      rawBytes = await readBoundedRawBytes(request, maxBodyBytes);
    } catch (cause) {
      if (cause instanceof PayloadTooLargeError) {
        return problemResponse(
          413,
          "payload_too_large",
          "Request payload exceeds the maximum allowed size.",
          corsHeaders,
        );
      }
      logServerDiagnostic(options.logger, "warn", "Failed to read checkout request body.", {
        reason: diagnosticReason(cause),
      });
      return problemResponse(400, "invalid_payload", "Invalid JSON request payload.", corsHeaders);
    }

    let rawBody: string;
    try {
      rawBody = strictUtf8Decoder.decode(rawBytes);
    } catch {
      return problemResponse(400, "invalid_payload", "Invalid JSON request payload.", corsHeaders);
    }

    let parsed: unknown;
    try {
      const jsonText = rawBody.startsWith("\uFEFF") ? rawBody.slice(1) : rawBody;
      parsed = JSON.parse(jsonText);
    } catch {
      return problemResponse(400, "invalid_payload", "Invalid JSON request payload.", corsHeaders);
    }

    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      return problemResponse(
        400,
        "invalid_payload",
        "Request payload must be a JSON object.",
        corsHeaders,
      );
    }

    const requestBody = parsed as Record<string, unknown>;

    let resolvedResult: ResolveOrderResult;
    try {
      resolvedResult = await options.resolveOrder(request, requestBody, netlifyContext);
    } catch (cause) {
      logServerDiagnostic(options.logger, "error", "Checkout resolveOrder callback threw an error.", {
        reason: diagnosticReason(cause),
      });
      return problemResponse(
        500,
        "internal_error",
        "An unexpected error occurred while creating the invoice.",
        corsHeaders,
      );
    }

    if (resolvedResult === null || resolvedResult === undefined) {
      return problemResponse(
        400,
        "invalid_order",
        "Unable to resolve a valid checkout order.",
        corsHeaders,
      );
    }

    if (isOrderRejection(resolvedResult)) {
      const byCode =
        typeof resolvedResult.code === "string" &&
        Object.hasOwn(STATIC_REJECTION_BY_CODE, resolvedResult.code)
          ? STATIC_REJECTION_BY_CODE[resolvedResult.code]
          : undefined;
      if (byCode !== undefined) {
        const status =
          resolvedResult.status === 422 && byCode.status === 400 ? 422 : byCode.status;
        return problemResponse(status, byCode.code, byCode.detail, corsHeaders);
      }
      const mapped = STATIC_ORDER_REJECTIONS[resolvedResult.status] ?? STATIC_ORDER_REJECTIONS[400];
      return problemResponse(mapped.status, mapped.code, mapped.detail, corsHeaders);
    }

    if (typeof resolvedResult !== "object" || Array.isArray(resolvedResult)) {
      return problemResponse(
        400,
        "invalid_order",
        "Unable to resolve a valid checkout order.",
        corsHeaders,
      );
    }

    const resolvedOrder = resolvedResult;

    // Validate resolved project_id
    const resolvedProjectId =
      typeof resolvedOrder.project_id === "string" && resolvedOrder.project_id.trim() !== ""
        ? resolvedOrder.project_id.trim()
        : (defaultProjectId ?? "");
    if (
      resolvedProjectId === "" ||
      resolvedProjectId.length > 128 ||
      CONTROL_CHARS_RE.test(resolvedProjectId)
    ) {
      return problemResponse(400, "invalid_request", "A valid project_id is required.", corsHeaders);
    }

    // Validate resolved amount (strictly positive decimal string)
    if (typeof resolvedOrder.amount !== "string" || !isValidDecimalAmount(resolvedOrder.amount)) {
      return problemResponse(
        400,
        "invalid_amount",
        "Invoice amount must be a positive decimal string.",
        corsHeaders,
      );
    }
    const amount = resolvedOrder.amount.trim();

    // Validate resolved currency
    if (
      typeof resolvedOrder.currency !== "string" ||
      !CURRENCY_CODE_RE.test(resolvedOrder.currency.trim().toUpperCase())
    ) {
      return problemResponse(
        400,
        "invalid_currency",
        "Invoice currency must be a valid currency or asset code.",
        corsHeaders,
      );
    }
    const currency = resolvedOrder.currency.trim().toUpperCase();

    // Validate optional network
    let normalizedNetwork: string | undefined;
    if (resolvedOrder.network !== undefined && resolvedOrder.network !== null) {
      if (typeof resolvedOrder.network !== "string") {
        return problemResponse(
          400,
          "invalid_network",
          "Deposit network must be a supported Paymos network code.",
          corsHeaders,
        );
      }
      const trimmedNetwork = resolvedOrder.network.trim();
      if (trimmedNetwork !== "") {
        const resolved = normalizePaymosNetwork(trimmedNetwork);
        if (!resolved) {
          return problemResponse(
            400,
            "invalid_network",
            "Deposit network must be a supported Paymos network code.",
            corsHeaders,
          );
        }
        normalizedNetwork = resolved;
      }
    }

    // Validate external_order_id (including case-sensitive reserved `wgt_` prefix guard)
    if (
      typeof resolvedOrder.external_order_id !== "string" ||
      resolvedOrder.external_order_id.trim().length === 0 ||
      resolvedOrder.external_order_id.length > 128 ||
      CONTROL_CHARS_RE.test(resolvedOrder.external_order_id)
    ) {
      return problemResponse(
        400,
        "invalid_external_order_id",
        "A valid external_order_id (1 to 128 characters) is required.",
        corsHeaders,
      );
    }
    const externalOrderId = resolvedOrder.external_order_id.trim();
    if (externalOrderId.startsWith("wgt_")) {
      return problemResponse(
        400,
        "invalid_external_order_id",
        "external_order_id cannot start with the reserved 'wgt_' prefix.",
        corsHeaders,
      );
    }

    // Validate optional customer_fee_percent
    let customerFeePercent: number | undefined;
    if (
      resolvedOrder.customer_fee_percent !== undefined &&
      resolvedOrder.customer_fee_percent !== null
    ) {
      const feePercent = resolvedOrder.customer_fee_percent;
      if (
        typeof feePercent !== "number" ||
        !Number.isInteger(feePercent) ||
        feePercent < 0 ||
        feePercent > 100
      ) {
        return problemResponse(
          400,
          "invalid_request",
          "customer_fee_percent must be an integer between 0 and 100.",
          corsHeaders,
        );
      }
      customerFeePercent = feePercent;
    }

    // Validate optional client_id (preferring authenticated clientId if present)
    let orderClientId: string | undefined;
    if (resolvedOrder.client_id !== undefined && resolvedOrder.client_id !== null) {
      if (typeof resolvedOrder.client_id !== "string") {
        return problemResponse(
          400,
          "invalid_request",
          "client_id must be a valid string of up to 200 characters.",
          corsHeaders,
        );
      }
      const trimmedClientId = resolvedOrder.client_id.trim();
      if (trimmedClientId.length > 200 || CONTROL_CHARS_RE.test(trimmedClientId)) {
        return problemResponse(
          400,
          "invalid_request",
          "client_id must be a valid string of up to 200 characters.",
          corsHeaders,
        );
      }
      if (trimmedClientId !== "") {
        orderClientId = trimmedClientId;
      }
    }
    const effectiveClientId = authClientId ?? orderClientId;

    // Validate optional products
    let validatedProducts: InvoiceProduct[] | null | undefined;
    if (resolvedOrder.products !== undefined) {
      if (resolvedOrder.products === null) {
        validatedProducts = null;
      } else if (Array.isArray(resolvedOrder.products)) {
        if (resolvedOrder.products.length < 1 || resolvedOrder.products.length > 50) {
          return problemResponse(
            400,
            "invalid_request",
            "products must contain between 1 and 50 valid items.",
            corsHeaders,
          );
        }
        try {
          validatedProducts = resolvedOrder.products.map((item) =>
            normalizeInvoiceProduct(item as InvoiceProduct),
          );
        } catch {
          return problemResponse(
            400,
            "invalid_request",
            "products must contain between 1 and 50 valid items.",
            corsHeaders,
          );
        }
      } else {
        return problemResponse(
          400,
          "invalid_request",
          "products must contain between 1 and 50 valid items.",
          corsHeaders,
        );
      }
    }

    const invoiceInput: CreateInvoiceInput = {
      project_id: resolvedProjectId,
      amount,
      currency,
      external_order_id: externalOrderId,
      ...(normalizedNetwork !== undefined ? { network: normalizedNetwork } : {}),
      ...(customerFeePercent !== undefined ? { customer_fee_percent: customerFeePercent } : {}),
      ...(effectiveClientId !== undefined ? { client_id: effectiveClientId } : {}),
      ...(validatedProducts !== undefined ? { products: validatedProducts } : {}),
    };

    let invoice: Invoice;
    try {
      const client =
        typeof options.client === "function"
          ? await options.client(request, netlifyContext)
          : options.client;
      if (!(client instanceof PaymosNetlifyClient)) {
        throw new PaymosConfigError(
          "Checkout handler client factory did not return a PaymosNetlifyClient.",
        );
      }
      invoice = await client.createInvoice(invoiceInput);
    } catch (cause) {
      if (cause instanceof PaymosApiError) {
        logServerDiagnostic(options.logger, "warn", "Paymos API rejected checkout invoice creation.", {
          upstreamStatus: cause.status,
          upstreamCode: cause.code ?? "unknown",
        });
        return mapUpstreamCheckoutError(cause, corsHeaders);
      }
      logServerDiagnostic(options.logger, "error", "Unexpected error creating Paymos invoice.", {
        reason: diagnosticReason(cause),
      });
      return problemResponse(
        500,
        "internal_error",
        "An unexpected error occurred while creating the invoice.",
        corsHeaders,
      );
    }

    // Strictly validate `payment_url` is a safe public `https://` URL before returning checkout response.
    if (!isValidHttpsUrl(invoice?.payment_url)) {
      logServerDiagnostic(
        options.logger,
        "error",
        "Paymos API returned an invalid or non-HTTPS checkout payment_url.",
        { invoiceId: typeof invoice?.invoice_id === "string" ? invoice.invoice_id : "unknown" },
      );
      return problemResponse(
        502,
        "upstream_error",
        "Paymos returned an invalid checkout payment URL.",
        corsHeaders,
      );
    }

    if (options.onInvoiceCreated) {
      try {
        await options.onInvoiceCreated(invoice, {
          request,
          ...(netlifyContext !== undefined ? { netlifyContext } : {}),
          order: resolvedOrder,
          ...(effectiveClientId !== undefined ? { clientId: effectiveClientId } : {}),
        });
      } catch (cause) {
        logServerDiagnostic(options.logger, "error", "Failed to run onInvoiceCreated hook.", {
          invoiceId: invoice.invoice_id,
          reason: diagnosticReason(cause),
        });
        return problemResponse(
          500,
          "internal_error",
          "An unexpected error occurred while creating the invoice.",
          corsHeaders,
        );
      }
    }

    return createJsonResponse(201, invoice as unknown as Record<string, unknown>, corsHeaders);
  };
}

const DEFAULT_MEMORY_STORE_MAX_ENTRIES = 10_000;

/**
 * Creates a bounded in-memory {@link PaymosWebhookStore} suitable for unit tests and local
 * development. Distinguishes `"in_progress"` from `"processed"` deliveries, evicts the oldest
 * `"processed"` entry when `maxEntries` is reached, and never evicts active `"in_progress"`
 * entries (throwing {@link PaymosWebhookStoreCapacityError} instead so callers return `503`).
 *
 * For production Netlify Functions / Edge Functions, use a durable store (e.g. Netlify Blobs,
 * Postgres, or Redis) because serverless isolates do not share memory across invocations.
 */
export function createMemoryWebhookStore(
  options: MemoryWebhookStoreOptions = {},
): PaymosWebhookStore {
  if (options === null || typeof options !== "object") {
    throw new PaymosConfigError("createMemoryWebhookStore() options must be an object.");
  }
  const maxEntries = options.maxEntries ?? DEFAULT_MEMORY_STORE_MAX_ENTRIES;
  if (!Number.isSafeInteger(maxEntries) || maxEntries < 1) {
    throw new PaymosConfigError(
      "createMemoryWebhookStore() maxEntries must be a positive integer.",
    );
  }

  const entries = new Map<string, "in_progress" | "processed">();
  return {
    claimEvent(eventId: string): WebhookClaimStatus {
      const existing = entries.get(eventId);
      if (existing === "processed") {
        return "duplicate";
      }
      if (existing === "in_progress") {
        return "in_progress";
      }
      if (entries.size >= maxEntries) {
        let evictedKey: string | undefined;
        for (const [key, state] of entries.entries()) {
          if (state === "processed") {
            evictedKey = key;
            break;
          }
        }
        if (evictedKey === undefined) {
          throw new PaymosWebhookStoreCapacityError();
        }
        entries.delete(evictedKey);
      }
      entries.set(eventId, "in_progress");
      return "claimed";
    },
    markProcessed(eventId: string): void {
      entries.delete(eventId);
      entries.set(eventId, "processed");
    },
    releaseClaim(eventId: string): void {
      if (entries.get(eventId) === "in_progress") {
        entries.delete(eventId);
      }
    },
  };
}

/**
 * Creates a fail-closed Netlify Functions v2 / Edge Functions handler for Paymos webhooks.
 *
 * Security invariants:
 * - Enforces `POST` (`405 method_not_allowed`) and bounded `ReadableStream` raw byte reading
 *   (`413 payload_too_large`, never trusting `Content-Length`).
 * - Returns byte-identical `401 invalid_signature` RFC 9457 `ProblemDetails` across missing/blank
 *   secret, throwing secret resolver, bad tolerance, invalid clock, missing/malformed header,
 *   stale/future timestamp, and HMAC mismatch — NEVER returning `400` or `500` before signature
 *   verification succeeds.
 * - Supports idempotent deduplication via `store` (`claimEvent` / `markProcessed` / `releaseClaim`)
 *   and ALWAYS releases an unprocessed claim if `onEvent` throws so Paymos retries can succeed.
 */
export function createPaymosWebhookHandler<TData = Record<string, unknown>>(
  options: PaymosWebhookHandlerOptions<TData> = {},
): PaymosNetlifyHandler {
  if (!options || typeof options !== "object") {
    throw new PaymosConfigError("createPaymosWebhookHandler() options must be an object.");
  }

  const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
  if (!Number.isSafeInteger(maxBodyBytes) || maxBodyBytes < 1) {
    throw new PaymosConfigError(
      "createPaymosWebhookHandler() maxBodyBytes must be a positive integer.",
    );
  }

  return async (request: Request, netlifyContext?: NetlifyContext): Promise<Response> => {
    // 1. Enforce POST method first.
    if (request.method !== "POST") {
      await cancelBodySafely(request);
      return problemResponse(
        405,
        "method_not_allowed",
        "Only POST requests are accepted on this endpoint.",
        { allow: "POST" },
      );
    }

    // 2. Enforce strict bounded raw byte-stream reading BEFORE inspecting secret, tolerance,
    // clock, or signature headers so unauthenticated callers cannot use 413 vs 401 as an oracle.
    let rawBytes: Uint8Array;
    try {
      rawBytes = await readBoundedRawBytes(request, maxBodyBytes);
    } catch (cause) {
      if (cause instanceof PayloadTooLargeError) {
        return problemResponse(
          413,
          "payload_too_large",
          "Webhook payload exceeds the maximum allowed size.",
        );
      }
      logServerDiagnostic(options.logger, "warn", "Unable to read webhook request body stream.", {
        reason: diagnosticReason(cause),
      });
      return invalidWebhookSignatureResponse();
    }

    // 3. Resolve secret, tolerance, header name, reference clock, header syntax, timestamp skew,
    // and constant-time dual-v1 HMAC-SHA256 over exact raw bytes. Every failure returns the
    // byte-identical 401 invalid_signature response.
    let resolvedSecret: string | readonly string[] | null | undefined;
    try {
      resolvedSecret =
        typeof options.webhookSecret === "function"
          ? await options.webhookSecret(request, netlifyContext)
          : options.webhookSecret;
    } catch (cause) {
      logServerDiagnostic(options.logger, "error", "Webhook secret resolver threw an error.", {
        reason: diagnosticReason(cause),
      });
      return invalidWebhookSignatureResponse();
    }

    const secretRedactionList: string[] =
      typeof resolvedSecret === "string" && resolvedSecret.length > 0
        ? [resolvedSecret]
        : Array.isArray(resolvedSecret)
          ? resolvedSecret.filter((s): s is string => typeof s === "string" && s.length > 0)
          : [];

    const hasValidSecret =
      (typeof resolvedSecret === "string" && resolvedSecret.trim() !== "") ||
      (Array.isArray(resolvedSecret) &&
        resolvedSecret.length > 0 &&
        resolvedSecret.every((item) => typeof item === "string" && item.trim() !== ""));

    if (!hasValidSecret) {
      logServerDiagnostic(options.logger, "error", "Webhook signing secret is not configured.", {
        code: "empty_secret",
      });
      return invalidWebhookSignatureResponse();
    }

    const toleranceSeconds = options.toleranceSeconds ?? DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
    if (
      typeof toleranceSeconds !== "number" ||
      !Number.isSafeInteger(toleranceSeconds) ||
      toleranceSeconds < MIN_WEBHOOK_TOLERANCE_SECONDS ||
      toleranceSeconds > MAX_WEBHOOK_TOLERANCE_SECONDS
    ) {
      logServerDiagnostic(
        options.logger,
        "error",
        "Webhook replay tolerance configuration is invalid.",
        { code: "invalid_tolerance" },
      );
      return invalidWebhookSignatureResponse();
    }

    const headerName = options.signatureHeader ?? PAYMOS_WEBHOOK_SIGNATURE_HEADER;
    if (typeof headerName !== "string" || !RFC7230_TOKEN_RE.test(headerName)) {
      logServerDiagnostic(
        options.logger,
        "error",
        "Webhook signatureHeader configuration is invalid.",
        { code: "invalid_header_config" },
      );
      return invalidWebhookSignatureResponse();
    }

    let nowSeconds: number;
    if (typeof options.nowSeconds === "function") {
      try {
        nowSeconds = options.nowSeconds();
      } catch (cause) {
        logServerDiagnostic(
          options.logger,
          "error",
          "Webhook reference clock threw an error.",
          { code: "invalid_timestamp", reason: diagnosticReason(cause, secretRedactionList) },
          secretRedactionList,
        );
        return invalidWebhookSignatureResponse();
      }
    } else {
      nowSeconds = options.nowSeconds ?? Math.floor(Date.now() / 1000);
    }

    if (typeof nowSeconds !== "number" || !Number.isSafeInteger(nowSeconds) || nowSeconds < 0) {
      logServerDiagnostic(
        options.logger,
        "error",
        "Webhook reference clock returned invalid timestamp.",
        { code: "invalid_timestamp" },
      );
      return invalidWebhookSignatureResponse();
    }

    const signatureHeader = request.headers.get(headerName);
    if (!signatureHeader || signatureHeader.trim() === "") {
      logServerDiagnostic(options.logger, "warn", "Webhook delivery missing signature header.", {
        code: "missing_signature",
      });
      return invalidWebhookSignatureResponse();
    }

    const parsedHeader = parseWebhookSignatureHeader(signatureHeader);
    if (!parsedHeader) {
      logServerDiagnostic(
        options.logger,
        "warn",
        "Webhook delivery has malformed signature header.",
        { code: "malformed_header" },
      );
      return invalidWebhookSignatureResponse();
    }

    const preCheckSkew = Math.abs(nowSeconds - parsedHeader.timestamp);
    if (preCheckSkew > toleranceSeconds) {
      logServerDiagnostic(
        options.logger,
        "warn",
        "Webhook timestamp outside replay tolerance window.",
        {
          code: "timestamp_skew",
          skewSeconds: preCheckSkew,
          toleranceSeconds,
        },
      );
      return invalidWebhookSignatureResponse();
    }

    let verification: Awaited<ReturnType<typeof verifyWebhookSignatureWithMatchedSecret>>;
    try {
      verification = await verifyWebhookSignatureWithMatchedSecret({
        secret: resolvedSecret,
        signatureHeader,
        rawBody: rawBytes,
        nowSeconds,
        toleranceSeconds,
      });
    } catch (cause) {
      logServerDiagnostic(
        options.logger,
        "error",
        "Unexpected error during webhook signature verification.",
        { reason: diagnosticReason(cause, secretRedactionList) },
        secretRedactionList,
      );
      return invalidWebhookSignatureResponse();
    }

    if (!verification.valid) {
      logServerDiagnostic(
        options.logger,
        "warn",
        "Webhook signature verification failed.",
        {
          code: verification.reason,
          skewSeconds: verification.skewSeconds,
        },
        secretRedactionList,
      );
      return invalidWebhookSignatureResponse();
    }

    // 4. ONLY AFTER signature verification passes: decode UTF-8, parse JSON, and validate envelope.
    let rawBody: string;
    try {
      rawBody = strictUtf8Decoder.decode(rawBytes);
    } catch {
      logServerDiagnostic(options.logger, "warn", "Verified webhook body is not valid UTF-8.", {
        code: "invalid_utf8",
      });
      return problemResponse(400, "invalid_payload", "Invalid Paymos webhook payload.");
    }

    let parsed: unknown;
    try {
      const jsonText = rawBody.startsWith("\uFEFF") ? rawBody.slice(1) : rawBody;
      parsed = JSON.parse(jsonText);
    } catch {
      logServerDiagnostic(options.logger, "warn", "Verified webhook body is not valid JSON.", {
        code: "invalid_json",
      });
      return problemResponse(400, "invalid_payload", "Invalid Paymos webhook payload.");
    }

    if (!isValidWebhookEnvelope(parsed)) {
      logServerDiagnostic(
        options.logger,
        "warn",
        "Verified webhook payload failed Paymos envelope validation.",
        { code: "invalid_envelope" },
      );
      return problemResponse(400, "invalid_payload", "Invalid Paymos webhook payload.");
    }

    const event = parsed as PaymosWebhookEvent<TData>;

    // 4b. Enforce explicit signing-secret prefix (`whsec_live_` / `whsec_test_`) vs strict boolean
    // `data.is_test` strictly BEFORE deduplication claim and downstream handler dispatch.
    const expectedIsTest = inferExpectedIsTestFromWebhookSecret(verification.matchedSecret);
    if (expectedIsTest !== null) {
      const dataObj = event.data as Record<string, unknown>;
      const hasOwnIsTest = Object.prototype.hasOwnProperty.call(dataObj, "is_test");
      if (
        !hasOwnIsTest ||
        typeof dataObj.is_test !== "boolean" ||
        dataObj.is_test !== expectedIsTest
      ) {
        logServerDiagnostic(
          options.logger,
          "warn",
          "Webhook event environment does not match matched signing secret prefix.",
          {
            eventId: event.event_id,
            eventType: event.event_type,
            code: "environment_mismatch",
          },
          secretRedactionList,
        );
        return problemResponse(
          403,
          "environment_mismatch",
          "Webhook event environment does not match the signing secret environment.",
        );
      }
    }

    const baseContext: Omit<PaymosWebhookContext, "duplicate"> = {
      request,
      ...(netlifyContext !== undefined ? { netlifyContext } : {}),
      rawBody,
      rawBytes,
      verification: {
        timestamp: verification.timestamp,
        matchedSignature: verification.matchedSignature,
        matchedIndex: verification.matchedIndex,
        signatureCount: verification.signatureCount,
        skewSeconds: verification.skewSeconds,
      },
    };

    // 5. Idempotent claim -> invoke onEvent -> markProcessed; ALWAYS release unprocessed claim on throw.
    let hasUnprocessedClaim = false;
    try {
      let duplicate = false;

      if (options.store) {
        const claimResult = await options.store.claimEvent(event.event_id, event);
        const claimStatus = classifyClaimResult(claimResult);
        if (claimStatus === "in_progress") {
          logServerDiagnostic(
            options.logger,
            "warn",
            "Concurrent Paymos webhook delivery arrived while event is already in progress.",
            {
              eventId: event.event_id,
              eventType: event.event_type,
              code: "webhook_event_in_progress",
            },
            secretRedactionList,
          );
          return problemResponse(
            409,
            "webhook_event_in_progress",
            "Webhook event is already being processed; please retry shortly.",
          );
        }
        if (claimStatus === "duplicate") {
          duplicate = true;
        } else {
          hasUnprocessedClaim = true;
        }
      }

      const fullContext: PaymosWebhookContext = {
        ...baseContext,
        duplicate,
      };

      if (!duplicate || options.invokeOnEventForDuplicates === true) {
        if (options.onEvent) {
          await options.onEvent(event, fullContext);
        }
      }

      if (options.store && hasUnprocessedClaim) {
        await options.store.markProcessed(event.event_id, event);
        hasUnprocessedClaim = false;
      }
    } catch (cause) {
      if (options.store && hasUnprocessedClaim) {
        try {
          await options.store.releaseClaim(event.event_id, event);
        } catch (releaseCause) {
          logServerDiagnostic(
            options.logger,
            "error",
            "Failed to release unprocessed Paymos webhook claim after handler error.",
            {
              eventId: event.event_id,
              reason: diagnosticReason(releaseCause, secretRedactionList),
            },
            secretRedactionList,
          );
        }
      }
      if (cause instanceof PaymosWebhookStoreCapacityError) {
        logServerDiagnostic(
          options.logger,
          "warn",
          "Paymos webhook store is at in-flight capacity.",
          {
            eventId: event.event_id,
            eventType: event.event_type,
            code: "service_unavailable",
          },
          secretRedactionList,
        );
        return problemResponse(
          503,
          "service_unavailable",
          "Webhook processor is temporarily at capacity; please retry.",
        );
      }
      logServerDiagnostic(
        options.logger,
        "error",
        "Failed to process verified Paymos webhook event.",
        {
          eventId: event.event_id,
          eventType: event.event_type,
          reason: diagnosticReason(cause, secretRedactionList),
        },
        secretRedactionList,
      );
      return problemResponse(
        500,
        "webhook_processing_failed",
        "Failed to process Paymos webhook event.",
      );
    }

    return createJsonResponse(200, { received: true });
  };
}
