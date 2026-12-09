// Ready-to-deploy Netlify Function v2 for verifying and processing Paymos webhooks.
// Copy to `netlify/functions/paymos-webhook.ts` in your Netlify site.
//
// Required Netlify environment variables:
//   PAYMOS_WEBHOOK_SECRET (whsec_*)
//
// Register `https://<your-site>.netlify.app/api/paymos/webhook` in your Paymos Dashboard.

import {
  createPaymosWebhookHandler,
  getNetlifyEnv,
  type NetlifyContext,
  type PaymosWebhookStore,
} from "@paymos/netlify";

// Replace this placeholder with a durable production store (for example Netlify Blobs,
// Postgres, or Redis) so `event_id` deduplication persists across serverless cold starts.
function createDurableWebhookStore(): PaymosWebhookStore | undefined {
  return undefined;
}

const handleWebhook = createPaymosWebhookHandler({
  webhookSecret: () => getNetlifyEnv("PAYMOS_WEBHOOK_SECRET"),
  store: createDurableWebhookStore(),
  onEvent: async (event) => {
    switch (event.event_type) {
      case "invoice.paid":
      case "invoice.paid_over":
        // Fulfill order exactly once (idempotently keyed on `event.event_id`).
        break;
      case "invoice.paid_late":
        // Late payment arrived on an expired or underpaid invoice; trigger manual review or refund.
        break;
      case "invoice.expired":
      case "invoice.cancelled":
        // Release reserved inventory if applicable.
        break;
      case "withdrawal.completed":
      case "withdrawal.failed":
      case "withdrawal.cancelled":
        // Reconcile payout status in your ledger.
        break;
      case "payment_channel.deposit.confirmed":
        // Credit customer deposit only on `confirmed` (`is_final: true`), never on `confirming`.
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
  return handleWebhook(request, context);
}

export const config = {
  path: "/api/paymos/webhook",
};
