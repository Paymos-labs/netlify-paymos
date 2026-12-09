// Ready-to-deploy Netlify Edge Function (Deno runtime) for verifying Paymos webhooks at the edge.
// Copy to `netlify/edge-functions/paymos-webhook.ts` in your Netlify site.
//
// Uses Web Standards (`crypto.subtle`, `Request`, `Response`, `ReadableStream`) with zero
// Node-only dependencies so verification executes directly on Netlify's Deno Edge runtime.
//
// Required Netlify environment variable:
//   PAYMOS_WEBHOOK_SECRET (whsec_*)

import {
  createPaymosWebhookHandler,
  getNetlifyEnv,
  type NetlifyContext,
} from "@paymos/netlify";

const handleEdgeWebhook = createPaymosWebhookHandler({
  webhookSecret: () => getNetlifyEnv("PAYMOS_WEBHOOK_SECRET"),
  onEvent: async (event, context) => {
    switch (event.event_type) {
      case "invoice.paid":
      case "invoice.paid_over":
        // Forward verified event to your durable fulfillment backend or Netlify Blobs store.
        void context.netlifyContext?.requestId;
        break;
      case "invoice.paid_late":
        // Handle late settlement review or trigger server-calculated refund.
        break;
      case "payment_channel.deposit.confirmed":
        // Credit deposit only on `confirmed` (`is_final: true`).
        break;
      default:
        break;
    }
  },
});

export default async function handler(
  request: Request,
  context: NetlifyContext,
): Promise<Response> {
  return handleEdgeWebhook(request, context);
}

export const config = {
  path: "/api/paymos/edge-webhook",
};
