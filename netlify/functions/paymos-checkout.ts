// Ready-to-deploy Netlify Function v2 for creating Paymos checkout invoices.
// Copy to `netlify/functions/paymos-checkout.ts` in your Netlify site.
//
// Required Netlify environment variables:
//   PAYMOS_API_KEY      (pk_test_* or pk_live_*)
//   PAYMOS_API_SECRET   (sk_*)
//   PAYMOS_PROJECT_ID   (prj_*)
// Optional environment variables:
//   PAYMOS_BASE_URL        (defaults to https://api.paymos.io)
//   PAYMOS_ALLOWED_ORIGINS (comma-separated exact origins, e.g. "https://shop.example.com")

import {
  PaymosNetlifyClient,
  createPaymosCheckoutHandler,
  getNetlifyEnv,
  problemResponse,
  redactSecrets,
  type NetlifyContext,
  type PaymosNetlifyHandler,
} from "@paymos/netlify";

interface CatalogItem {
  readonly title: string;
  readonly description: string;
  readonly unitAmount: string;
  readonly currency: string;
}

// Authoritative server-side product catalog.
// Never trust client-supplied `amount` or `currency` values directly.
const CATALOG: Readonly<Record<string, CatalogItem>> = {
  "pro-monthly": {
    title: "Pro Plan (Monthly)",
    description: "30-day Pro workspace subscription",
    unitAmount: "49.00",
    currency: "USD",
  },
  "team-monthly": {
    title: "Team Plan (Monthly)",
    description: "30-day Team workspace subscription",
    unitAmount: "149.00",
    currency: "USD",
  },
};

function parseAllowedOrigins(): string[] {
  return (getNetlifyEnv("PAYMOS_ALLOWED_ORIGINS") ?? "")
    .split(",")
    .map((origin) => origin.trim())
    .filter((origin) => origin.length > 0);
}

function buildFallbackCorsHeaders(request: Request): Headers {
  const headers = new Headers();
  const configured = parseAllowedOrigins();
  if (configured.length === 0) {
    return headers;
  }

  const normalized = new Set<string>();
  for (const raw of configured) {
    if (raw === "*") continue;
    try {
      const parsed = new URL(raw);
      if (
        (parsed.protocol === "https:" || parsed.protocol === "http:") &&
        parsed.username === "" &&
        parsed.password === "" &&
        parsed.pathname === "/" &&
        parsed.search === "" &&
        parsed.hash === "" &&
        parsed.origin !== "null"
      ) {
        normalized.add(parsed.origin);
      }
    } catch {
      // Ignore malformed origins in fallback CORS header builder.
    }
  }

  if (normalized.size === 0) {
    return headers;
  }

  headers.set("vary", "Origin");
  const requestOrigin = request.headers.get("origin");
  if (requestOrigin !== null && normalized.has(requestOrigin)) {
    headers.set("access-control-allow-origin", requestOrigin);
  }
  return headers;
}

let cachedHandler: PaymosNetlifyHandler | null = null;

function getCheckoutHandler(): PaymosNetlifyHandler {
  if (cachedHandler !== null) {
    return cachedHandler;
  }

  const projectId = (getNetlifyEnv("PAYMOS_PROJECT_ID") ?? "").trim();
  if (projectId === "") {
    throw new Error("PAYMOS_PROJECT_ID is not configured.");
  }

  const allowedOrigins = parseAllowedOrigins();
  const client = PaymosNetlifyClient.fromEnv();

  cachedHandler = createPaymosCheckoutHandler({
    client,
    defaultProjectId: projectId,
    ...(allowedOrigins.length > 0 ? { allowedOrigins } : {}),
    resolveOrder: async (_request, body) => {
      const sku = typeof body.sku === "string" ? body.sku.trim() : "";
      const item = Object.hasOwn(CATALOG, sku) ? CATALOG[sku] : undefined;
      if (!item) {
        return { reject: true, status: 404 };
      }

      let quantity = 1;
      if (body.quantity !== undefined) {
        if (
          typeof body.quantity !== "number" ||
          !Number.isInteger(body.quantity) ||
          body.quantity < 1 ||
          body.quantity > 20
        ) {
          return { reject: true, status: 400, code: "invalid_quantity" };
        }
        quantity = body.quantity;
      }

      const orderId = typeof body.order_id === "string" ? body.order_id.trim() : "";
      if (orderId === "") {
        return { reject: true, status: 400 };
      }

      const totalCents = Math.round(Number(item.unitAmount) * 100) * quantity;
      const totalAmount = (totalCents / 100).toFixed(2);

      return {
        amount: totalAmount,
        currency: item.currency,
        external_order_id: orderId,
        products: [
          {
            title: item.title,
            description: item.description,
            quantity,
            unit_amount: item.unitAmount,
          },
        ],
      };
    },
  });

  return cachedHandler;
}

export default async function handler(
  request: Request,
  context: NetlifyContext,
): Promise<Response> {
  try {
    return await getCheckoutHandler()(request, context);
  } catch (cause) {
    const reason = redactSecrets(cause instanceof Error ? cause.message : String(cause));
    console.error("[@paymos/netlify] Checkout function unavailable due to configuration error.", {
      reason,
    });
    return problemResponse(
      503,
      "service_unavailable",
      "Paymos checkout service is temporarily unavailable.",
      buildFallbackCorsHeaders(request),
    );
  }
}

export const config = {
  path: "/api/paymos/checkout",
};
