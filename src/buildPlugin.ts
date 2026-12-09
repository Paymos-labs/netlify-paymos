import { readRuntimeEnvRecord, type RuntimeEnvMap } from "./client.js";
import { isValidBaseUrl } from "./crypto.js";
import { redactSecrets, type PaymosLogger } from "./errors.js";

export interface PaymosBuildPluginInputs {
  readonly requireWebhookSecret?: boolean;
  readonly requireProjectId?: boolean;
  readonly failOnMissingEnv?: boolean;
}

export interface NetlifyBuildUtils {
  readonly build: {
    failBuild(message: string, options?: { error?: Error }): never | void;
    failPlugin?(message: string, options?: { error?: Error }): never | void;
  };
  readonly status?: {
    show(options: { title?: string; summary: string; text?: string }): void;
  };
}

export interface NetlifyPreBuildArgs {
  readonly inputs?: PaymosBuildPluginInputs;
  readonly utils: NetlifyBuildUtils;
  readonly constants?: {
    readonly IS_LOCAL?: boolean;
    readonly SITE_ID?: string;
    readonly [key: string]: unknown;
  };
}

export interface PaymosBuildPluginOptions {
  /** Optional explicit environment variable map (defaults to reading Netlify / Node / Deno env). */
  env?: RuntimeEnvMap | (() => RuntimeEnvMap);
  /** Optional sanitized build logger (never receives raw secret values). */
  logger?: PaymosLogger;
}

export interface PaymosEnvValidationResult {
  readonly ok: boolean;
  readonly environment: "live" | "test" | "mixed" | "unknown";
  readonly missingIssues: readonly string[];
  readonly configIssues: readonly string[];
  readonly warnings: readonly string[];
  readonly configuredFeatures: readonly string[];
}

export interface PaymosBuildPlugin {
  readonly onPreBuild: (args: NetlifyPreBuildArgs) => Promise<PaymosEnvValidationResult>;
}

const INVALID_KEY_CHARS_RE = /[\u0000-\u001f\u007f\s:]/;
const WHITESPACE_OR_CONTROL_RE = /[\u0000-\u001f\u007f\s]/;
const PAYMENT_KEY_RE = /^pk_(live|test)_[A-Za-z0-9_+/=-]+$/i;
const PAYOUT_KEY_RE = /^rk_(live|test)_[A-Za-z0-9_+/=-]+$/i;
const SECRET_ENV_PREFIX_RE = /^sk_(live|test)_/i;
const WEBHOOK_SECRET_PREFIX_RE = /^whsec_[A-Za-z0-9_+/=-]+$/i;

function readEnvValue(env: RuntimeEnvMap, key: string): string | undefined {
  const raw = env[key];
  if (typeof raw !== "string") return undefined;
  return raw;
}

function collectSensitiveValues(env: RuntimeEnvMap): string[] {
  const keys = [
    "PAYMOS_API_KEY",
    "PAYMOS_API_SECRET",
    "PAYMOS_PAYOUT_API_KEY",
    "PAYMOS_PAYOUT_API_SECRET",
    "PAYMOS_WEBHOOK_SECRET",
    "PAYMOS_BASE_URL",
  ] as const;
  const secrets: string[] = [];
  for (const key of keys) {
    const val = env[key];
    if (typeof val === "string" && val.length > 0) {
      secrets.push(val);
    }
  }
  return secrets;
}

function logPlugin(
  logger: PaymosLogger | undefined,
  level: "info" | "warn" | "error",
  message: string,
  secrets: readonly string[],
): void {
  const safe = redactSecrets(message, secrets);
  if (logger !== undefined) {
    const fn = logger[level];
    if (typeof fn === "function") {
      try {
        fn(safe);
      } catch {
        // Never allow logger failures to alter build outcomes.
      }
    }
    return;
  }
  if (typeof console !== "undefined" && typeof console[level] === "function") {
    console[level](`[@paymos/netlify] ${safe}`);
  }
}

/**
 * Validates Paymos environment variables for a Netlify site without ever logging or
 * returning secret values.
 *
 * Checks performed:
 * - `PAYMOS_API_KEY`: validates `pk_live_*` / `pk_test_*` prefix and rejects Payout keys (`rk_*`).
 * - `PAYMOS_API_SECRET`: checks presence, control-character hygiene, and rejects misplaced key prefixes.
 * - Optional `PAYMOS_PAYOUT_API_KEY` / `PAYMOS_PAYOUT_API_SECRET`: validates pairing, `rk_live_*`/`rk_test_*`
 *   prefix, and rejects Payment keys (`pk_*`).
 * - Detects live/test environment mismatches across all configured Paymos keys and secrets.
 * - Optional/required `PAYMOS_WEBHOOK_SECRET`: validates `whsec_*` prefix and whitespace/control hygiene.
 * - Optional/required `PAYMOS_PROJECT_ID`: validates length (1..128) and character hygiene.
 * - Optional `PAYMOS_BASE_URL`: validates strict public ASCII `https://` origin root (no path/userinfo/private IP).
 */
export function validatePaymosEnv(
  env?: RuntimeEnvMap,
  inputs: PaymosBuildPluginInputs = {},
): PaymosEnvValidationResult {
  const source = readRuntimeEnvRecord(env);
  const secrets = collectSensitiveValues(source);
  const missingIssues: string[] = [];
  const configIssues: string[] = [];
  const warnings: string[] = [];
  const configuredFeatures: string[] = [];
  const detectedEnvs = new Set<"live" | "test">();

  const apiKeyRaw = readEnvValue(source, "PAYMOS_API_KEY");
  const apiSecretRaw = readEnvValue(source, "PAYMOS_API_SECRET");
  const payoutKeyRaw = readEnvValue(source, "PAYMOS_PAYOUT_API_KEY");
  const payoutSecretRaw = readEnvValue(source, "PAYMOS_PAYOUT_API_SECRET");
  const webhookSecretRaw = readEnvValue(source, "PAYMOS_WEBHOOK_SECRET");
  const projectIdRaw = readEnvValue(source, "PAYMOS_PROJECT_ID");
  const baseUrlRaw = readEnvValue(source, "PAYMOS_BASE_URL");
  const deployContext = (readEnvValue(source, "CONTEXT") ?? "").trim().toLowerCase();

  const hasApiKey = apiKeyRaw !== undefined && apiKeyRaw.trim() !== "";
  const hasApiSecret = apiSecretRaw !== undefined && apiSecretRaw.trim() !== "";

  if (!hasApiKey) {
    missingIssues.push("PAYMOS_API_KEY is not set.");
  } else {
    const apiKey = apiKeyRaw;
    if (/^rk_/i.test(apiKey.trim())) {
      configIssues.push(
        "PAYMOS_API_KEY contains a Payout key (rk_*). Use a Payment API key (pk_live_* or pk_test_*) for PAYMOS_API_KEY and configure Payout keys via PAYMOS_PAYOUT_API_KEY.",
      );
    } else if (INVALID_KEY_CHARS_RE.test(apiKey) || !PAYMENT_KEY_RE.test(apiKey)) {
      configIssues.push(
        "PAYMOS_API_KEY must be a valid Paymos Payment API key starting with 'pk_live_' or 'pk_test_' without whitespace or control characters.",
      );
    } else {
      const envMatch = /^pk_(live|test)_/i.exec(apiKey);
      if (envMatch) {
        detectedEnvs.add(envMatch[1]!.toLowerCase() as "live" | "test");
      }
      configuredFeatures.push("payments");
    }
  }

  if (!hasApiSecret) {
    missingIssues.push("PAYMOS_API_SECRET is not set.");
  } else {
    const apiSecret = apiSecretRaw;
    if (WHITESPACE_OR_CONTROL_RE.test(apiSecret)) {
      configIssues.push("PAYMOS_API_SECRET must not contain whitespace or control characters.");
    } else if (/^(?:pk|rk)_/i.test(apiSecret) || /^whsec_/i.test(apiSecret)) {
      configIssues.push(
        "PAYMOS_API_SECRET appears to contain an API key ID or webhook secret instead of an API signing secret (sk_*).",
      );
    } else {
      const secretEnvMatch = SECRET_ENV_PREFIX_RE.exec(apiSecret);
      if (secretEnvMatch) {
        detectedEnvs.add(secretEnvMatch[1]!.toLowerCase() as "live" | "test");
      }
    }
  }

  // Optional Payout key pair
  const hasPayoutKey = payoutKeyRaw !== undefined && payoutKeyRaw.trim() !== "";
  const hasPayoutSecret = payoutSecretRaw !== undefined && payoutSecretRaw.trim() !== "";

  if (hasPayoutKey !== hasPayoutSecret) {
    configIssues.push(
      "PAYMOS_PAYOUT_API_KEY and PAYMOS_PAYOUT_API_SECRET must both be configured together.",
    );
  }
  if (hasPayoutKey) {
    const payoutKey = payoutKeyRaw;
    if (/^pk_/i.test(payoutKey.trim())) {
      configIssues.push(
        "PAYMOS_PAYOUT_API_KEY contains a Payment key (pk_*). Payout operations require a Payout API key starting with 'rk_live_' or 'rk_test_'.",
      );
    } else if (INVALID_KEY_CHARS_RE.test(payoutKey) || !PAYOUT_KEY_RE.test(payoutKey)) {
      configIssues.push(
        "PAYMOS_PAYOUT_API_KEY must be a valid Paymos Payout API key starting with 'rk_live_' or 'rk_test_' without whitespace or control characters.",
      );
    } else {
      const payoutEnvMatch = /^rk_(live|test)_/i.exec(payoutKey);
      if (payoutEnvMatch) {
        detectedEnvs.add(payoutEnvMatch[1]!.toLowerCase() as "live" | "test");
      }
      if (hasPayoutSecret) {
        configuredFeatures.push("payouts");
      }
    }
  }
  if (hasPayoutSecret) {
    const payoutSecret = payoutSecretRaw;
    if (WHITESPACE_OR_CONTROL_RE.test(payoutSecret)) {
      configIssues.push(
        "PAYMOS_PAYOUT_API_SECRET must not contain whitespace or control characters.",
      );
    } else if (/^(?:pk|rk)_/i.test(payoutSecret) || /^whsec_/i.test(payoutSecret)) {
      configIssues.push(
        "PAYMOS_PAYOUT_API_SECRET appears to contain an API key ID or webhook secret instead of an API signing secret (sk_*).",
      );
    } else {
      const payoutSecretEnvMatch = SECRET_ENV_PREFIX_RE.exec(payoutSecret);
      if (payoutSecretEnvMatch) {
        detectedEnvs.add(payoutSecretEnvMatch[1]!.toLowerCase() as "live" | "test");
      }
    }
  }

  // Live vs Test parity check across all configured keys/secrets
  if (detectedEnvs.size > 1) {
    configIssues.push(
      "Environment mismatch detected across Paymos credentials: live and test keys cannot be mixed in the same Netlify deploy.",
    );
  }

  // Webhook secret
  const hasWebhookSecret = webhookSecretRaw !== undefined && webhookSecretRaw.trim() !== "";
  if (!hasWebhookSecret) {
    if (inputs.requireWebhookSecret === true) {
      missingIssues.push(
        "PAYMOS_WEBHOOK_SECRET is required when requireWebhookSecret is enabled.",
      );
    }
  } else if (
    WHITESPACE_OR_CONTROL_RE.test(webhookSecretRaw) ||
    !WEBHOOK_SECRET_PREFIX_RE.test(webhookSecretRaw)
  ) {
    configIssues.push(
      "PAYMOS_WEBHOOK_SECRET must start with 'whsec_' and must not contain whitespace or control characters.",
    );
  } else {
    configuredFeatures.push("webhooks");
  }

  // Project ID
  const hasProjectId = projectIdRaw !== undefined && projectIdRaw.trim() !== "";
  if (!hasProjectId) {
    if (inputs.requireProjectId === true) {
      missingIssues.push("PAYMOS_PROJECT_ID is required when requireProjectId is enabled.");
    }
  } else if (WHITESPACE_OR_CONTROL_RE.test(projectIdRaw) || projectIdRaw.length > 128) {
    configIssues.push(
      "PAYMOS_PROJECT_ID must be 1 to 128 characters without whitespace or control characters.",
    );
  } else {
    configuredFeatures.push("project_id");
  }

  // Optional PAYMOS_BASE_URL override
  const hasBaseUrl = baseUrlRaw !== undefined && baseUrlRaw.trim() !== "";
  if (hasBaseUrl) {
    if (!isValidBaseUrl(baseUrlRaw.trim())) {
      configIssues.push(
        "PAYMOS_BASE_URL must be a valid public ASCII HTTPS origin root URL (defaults to https://api.paymos.io without any path prefix).",
      );
    } else {
      configuredFeatures.push("custom_base_url");
    }
  }

  const environment: PaymosEnvValidationResult["environment"] =
    detectedEnvs.size > 1
      ? "mixed"
      : detectedEnvs.has("live")
        ? "live"
        : detectedEnvs.has("test")
          ? "test"
          : "unknown";

  if (environment === "test" && deployContext === "production") {
    warnings.push(
      "Paymos test credentials (pk_test_*) are configured in a Netlify production deploy context.",
    );
  }

  const sanitizeList = (items: string[]): readonly string[] =>
    items.map((item) => redactSecrets(item, secrets));

  return {
    ok: missingIssues.length === 0 && configIssues.length === 0,
    environment,
    missingIssues: sanitizeList(missingIssues),
    configIssues: sanitizeList(configIssues),
    warnings: sanitizeList(warnings),
    configuredFeatures,
  };
}

/**
 * Creates a Netlify Build Plugin (`onPreBuild`) that validates Paymos environment variables
 * before deployment while never logging secret values.
 */
export function createPaymosBuildPlugin(options: PaymosBuildPluginOptions = {}): PaymosBuildPlugin {
  return {
    onPreBuild: async ({ inputs, utils }: NetlifyPreBuildArgs): Promise<PaymosEnvValidationResult> => {
      const envSource =
        typeof options.env === "function" ? options.env() : readRuntimeEnvRecord(options.env);
      const secrets = collectSensitiveValues(envSource);
      const failOnMissingEnv = inputs?.failOnMissingEnv !== false;

      const result = validatePaymosEnv(envSource, inputs);

      for (const warning of result.warnings) {
        logPlugin(options.logger, "warn", warning, secrets);
      }

      if (result.configIssues.length > 0) {
        const allIssues = [...result.configIssues, ...(failOnMissingEnv ? result.missingIssues : [])];
        const detail = redactSecrets(
          `Paymos environment validation failed:\n- ${allIssues.join("\n- ")}`,
          secrets,
        );
        logPlugin(options.logger, "error", detail, secrets);
        utils.build.failBuild(detail);
        return result;
      }

      if (result.missingIssues.length > 0) {
        const summary = redactSecrets(
          `Missing Paymos environment variables:\n- ${result.missingIssues.join("\n- ")}`,
          secrets,
        );
        if (failOnMissingEnv) {
          logPlugin(options.logger, "error", summary, secrets);
          utils.build.failBuild(summary);
          return result;
        }
        logPlugin(options.logger, "warn", `${summary} (continuing because failOnMissingEnv is false).`, secrets);
        utils.status?.show({
          title: "Paymos environment check (warning)",
          summary: `Missing ${result.missingIssues.length} Paymos environment variable(s); build continued because failOnMissingEnv is false.`,
          text: summary,
        });
        return result;
      }

      const featureList =
        result.configuredFeatures.length > 0 ? result.configuredFeatures.join(", ") : "none";
      const okSummary = redactSecrets(
        `Paymos configuration verified (mode: ${result.environment}; enabled: ${featureList}).`,
        secrets,
      );
      logPlugin(options.logger, "info", okSummary, secrets);
      utils.status?.show({
        title: "Paymos environment check passed",
        summary: okSummary,
      });

      return result;
    },
  };
}

/**
 * Default Netlify Build Plugin `onPreBuild` lifecycle handler for `@paymos/netlify`.
 */
export const onPreBuild: PaymosBuildPlugin["onPreBuild"] = createPaymosBuildPlugin().onPreBuild;
