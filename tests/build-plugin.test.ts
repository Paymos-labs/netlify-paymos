import { describe, expect, it, vi } from "vitest";
import {
  createPaymosBuildPlugin,
  validatePaymosEnv,
  type NetlifyBuildUtils,
  type PaymosLogger,
} from "../src/index.js";
import { onPreBuild } from "../src/plugin.js";

function makeUtils(): {
  utils: NetlifyBuildUtils;
  failBuild: ReturnType<typeof vi.fn>;
  showStatus: ReturnType<typeof vi.fn>;
} {
  const failBuild = vi.fn();
  const showStatus = vi.fn();
  return {
    failBuild,
    showStatus,
    utils: {
      build: { failBuild },
      status: { show: showStatus },
    },
  };
}

describe("Paymos Netlify Build Plugin (createPaymosBuildPlugin / onPreBuild / validatePaymosEnv)", () => {
  it("passes cleanly for valid live and test Paymos env configs and NEVER logs secret values", async () => {
    const apiKey = "pk_live_CANARY_PAYMENT_KEY_777";
    const apiSecret = "sk_live_CANARY_PAYMENT_SECRET_777";
    const payoutKey = "rk_live_CANARY_PAYOUT_KEY_777";
    const payoutSecret = "sk_live_CANARY_PAYOUT_SECRET_777";
    const webhookSecret = "whsec_CANARY_WEBHOOK_SECRET_777";

    const logs: string[] = [];
    const logger: PaymosLogger = {
      info: (m) => logs.push(m),
      warn: (m) => logs.push(m),
      error: (m) => logs.push(m),
    };

    const { utils, failBuild, showStatus } = makeUtils();
    const plugin = createPaymosBuildPlugin({
      env: {
        PAYMOS_API_KEY: apiKey,
        PAYMOS_API_SECRET: apiSecret,
        PAYMOS_PAYOUT_API_KEY: payoutKey,
        PAYMOS_PAYOUT_API_SECRET: payoutSecret,
        PAYMOS_WEBHOOK_SECRET: webhookSecret,
        PAYMOS_PROJECT_ID: "prj_live_001",
        PAYMOS_BASE_URL: "https://api.paymos.io",
        CONTEXT: "production",
      },
      logger,
    });

    const result = await plugin.onPreBuild({
      inputs: {
        requireWebhookSecret: true,
        requireProjectId: true,
        failOnMissingEnv: true,
      },
      utils,
    });

    expect(result.ok).toBe(true);
    expect(result.environment).toBe("live");
    expect(result.missingIssues).toEqual([]);
    expect(result.configIssues).toEqual([]);
    expect(result.warnings).toEqual([]);
    expect(result.configuredFeatures).toEqual(
      expect.arrayContaining(["payments", "payouts", "webhooks", "project_id", "custom_base_url"]),
    );
    expect(failBuild).not.toHaveBeenCalled();
    expect(showStatus).toHaveBeenCalledTimes(1);

    const allOutputs = JSON.stringify({ result, logs, statusCalls: showStatus.mock.calls });
    for (const secret of [apiKey, apiSecret, payoutKey, payoutSecret, webhookSecret]) {
      expect(allOutputs).not.toContain(secret);
    }
  });

  it("rejects rk_* payout keys in PAYMOS_API_KEY and fails the build even when failOnMissingEnv is false", async () => {
    const payoutKey = "rk_live_WRONG_SLOT_CANARY_999";
    const secret = "sk_live_SECRET_CANARY_999";
    const logs: string[] = [];
    const { utils, failBuild } = makeUtils();

    const plugin = createPaymosBuildPlugin({
      env: {
        PAYMOS_API_KEY: payoutKey,
        PAYMOS_API_SECRET: secret,
      },
      logger: {
        info: (m) => logs.push(m),
        warn: (m) => logs.push(m),
        error: (m) => logs.push(m),
      },
    });

    const result = await plugin.onPreBuild({
      inputs: { failOnMissingEnv: false },
      utils,
    });

    expect(result.ok).toBe(false);
    expect(result.configIssues.some((issue) => /Payout key \(rk_\*\)/i.test(issue))).toBe(true);
    expect(failBuild).toHaveBeenCalledTimes(1);

    const combined = JSON.stringify({ result, logs, failArgs: failBuild.mock.calls });
    expect(combined).not.toContain(payoutKey);
    expect(combined).not.toContain(secret);
  });

  it("detects live/test mismatch across Payment and Payout keys and fails build", async () => {
    const { utils, failBuild } = makeUtils();
    const plugin = createPaymosBuildPlugin({
      env: {
        PAYMOS_API_KEY: "pk_live_abc123",
        PAYMOS_API_SECRET: "sk_live_secret123",
        PAYMOS_PAYOUT_API_KEY: "rk_test_xyz789",
        PAYMOS_PAYOUT_API_SECRET: "sk_test_secret789",
      },
      logger: {},
    });

    const result = await plugin.onPreBuild({ utils });
    expect(result.ok).toBe(false);
    expect(result.environment).toBe("mixed");
    expect(result.configIssues.some((i) => /mismatch/i.test(i))).toBe(true);
    expect(failBuild).toHaveBeenCalledTimes(1);
    expect(String(failBuild.mock.calls[0]?.[0])).not.toContain("pk_live_abc123");
    expect(String(failBuild.mock.calls[0]?.[0])).not.toContain("rk_test_xyz789");
  });

  it("rejects invalid PAYMOS_API_KEY prefixes, misplaced secrets, invalid PAYMOS_BASE_URL, and bad webhook secrets", () => {
    const invalidBaseUrls = [
      "http://api.paymos.io",
      "https://api.paymos.io/v1",
      "https://169.254.169.254",
      "https://user:pass@api.paymos.io",
      "https://localhost",
    ];

    for (const badUrl of invalidBaseUrls) {
      const res = validatePaymosEnv({
        PAYMOS_API_KEY: "pk_test_good",
        PAYMOS_API_SECRET: "sk_test_good",
        PAYMOS_BASE_URL: badUrl,
      });
      expect(res.ok, badUrl).toBe(false);
      expect(res.configIssues.some((i) => i.includes("PAYMOS_BASE_URL")), badUrl).toBe(true);
      expect(JSON.stringify(res)).not.toContain("user:pass");
    }

    const badPrefix = validatePaymosEnv({
      PAYMOS_API_KEY: "invalid_prefix_key",
      PAYMOS_API_SECRET: "pk_test_accidentally_pasted_key",
      PAYMOS_PAYOUT_API_KEY: "pk_test_wrong_scope_in_payout",
      PAYMOS_PAYOUT_API_SECRET: "sk_test_payout",
      PAYMOS_WEBHOOK_SECRET: "not_a_whsec_secret",
    });
    expect(badPrefix.ok).toBe(false);
    expect(badPrefix.configIssues.length).toBeGreaterThanOrEqual(4);
    expect(badPrefix.configIssues.some((i) => i.includes("PAYMOS_API_KEY"))).toBe(true);
    expect(badPrefix.configIssues.some((i) => i.includes("PAYMOS_API_SECRET"))).toBe(true);
    expect(badPrefix.configIssues.some((i) => i.includes("PAYMOS_PAYOUT_API_KEY"))).toBe(true);
    expect(badPrefix.configIssues.some((i) => i.includes("PAYMOS_WEBHOOK_SECRET"))).toBe(true);

    // Reject whitespace in PAYMOS_API_SECRET and PAYMOS_PAYOUT_API_SECRET
    const whitespaceSecrets = validatePaymosEnv({
      PAYMOS_API_KEY: "pk_test_good",
      PAYMOS_API_SECRET: " sk_test_leading_space",
      PAYMOS_PAYOUT_API_KEY: "rk_test_good",
      PAYMOS_PAYOUT_API_SECRET: "sk_test_with space",
    });
    expect(whitespaceSecrets.ok).toBe(false);
    expect(
      whitespaceSecrets.configIssues.some(
        (i) => i.includes("PAYMOS_API_SECRET") && i.includes("whitespace"),
      ),
    ).toBe(true);
    expect(
      whitespaceSecrets.configIssues.some(
        (i) => i.includes("PAYMOS_PAYOUT_API_SECRET") && i.includes("whitespace"),
      ),
    ).toBe(true);
  });

  it("respects requireWebhookSecret, requireProjectId, and failOnMissingEnv inputs", async () => {
    const { utils: strictUtils, failBuild: strictFail } = makeUtils();
    const pluginMissing = createPaymosBuildPlugin({
      env: {},
      logger: {},
    });

    // failOnMissingEnv defaults to true -> fails build
    const strictResult = await pluginMissing.onPreBuild({
      inputs: { requireWebhookSecret: true, requireProjectId: true },
      utils: strictUtils,
    });
    expect(strictResult.ok).toBe(false);
    expect(strictResult.missingIssues).toHaveLength(4);
    expect(strictFail).toHaveBeenCalledTimes(1);

    // failOnMissingEnv: false -> warns via status.show without failing build when ONLY missing
    const { utils: warnUtils, failBuild: warnFail, showStatus: warnStatus } = makeUtils();
    const warnResult = await pluginMissing.onPreBuild({
      inputs: {
        requireWebhookSecret: true,
        requireProjectId: true,
        failOnMissingEnv: false,
      },
      utils: warnUtils,
    });
    expect(warnResult.ok).toBe(false);
    expect(warnFail).not.toHaveBeenCalled();
    expect(warnStatus).toHaveBeenCalledTimes(1);
  });

  it("warns (without failing) when pk_test_* keys are used in a Netlify production context", async () => {
    const warnings: string[] = [];
    const { utils, failBuild } = makeUtils();
    const plugin = createPaymosBuildPlugin({
      env: {
        PAYMOS_API_KEY: "pk_test_staging_123",
        PAYMOS_API_SECRET: "sk_test_staging_secret",
        CONTEXT: "production",
      },
      logger: {
        warn: (m) => warnings.push(m),
      },
    });

    const res = await plugin.onPreBuild({ utils });
    expect(res.ok).toBe(true);
    expect(res.environment).toBe("test");
    expect(res.warnings).toHaveLength(1);
    expect(warnings).toHaveLength(1);
    expect(failBuild).not.toHaveBeenCalled();
    expect(typeof onPreBuild).toBe("function");
  });
});
