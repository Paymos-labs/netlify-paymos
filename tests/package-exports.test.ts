import { createRequire } from "node:module";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { describe, expect, it } from "vitest";

const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const srcDir = resolve(rootDir, "src");
const distDir = resolve(rootDir, "dist");

function listFilesRecursive(dir: string): string[] {
  const results: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...listFilesRecursive(full));
    } else {
      results.push(full);
    }
  }
  return results;
}

describe("@paymos/netlify package metadata, portability, build-plugin isolation, templates, and dist exports", () => {
  it("declares clean package metadata, files whitelist, zero runtime dependencies, and no root manifest.yml", () => {
    const pkg = JSON.parse(readFileSync(resolve(rootDir, "package.json"), "utf8")) as {
      name: string;
      version: string;
      license: string;
      author: string;
      files: string[];
      engines: { node: string };
      publishConfig: { access: string };
      dependencies?: Record<string, string>;
    };

    expect(pkg.name).toBe("@paymos/netlify");
    expect(pkg.version).toMatch(/^\d+\.\d+\.\d+$/);
    expect(pkg.license).toBe("MIT");
    expect(pkg.author).toBe("Paymos Labs <support@paymos.io>");
    expect(pkg.files).toEqual(["dist", "netlify", "README.md", "LICENSE", "CHANGELOG.md"]);
    expect(pkg.engines.node).toBe(">=20.0.0");
    expect(pkg.publishConfig.access).toBe("public");
    expect(pkg.dependencies).toBeUndefined();

    // Root manifest.yml MUST NOT exist so @netlify/build never loads the SDK barrel as a plugin.
    expect(existsSync(resolve(rootDir, "manifest.yml"))).toBe(false);

    const pluginManifest = readFileSync(
      resolve(rootDir, "netlify", "build-plugin", "manifest.yml"),
      "utf8",
    );
    expect(pluginManifest).toContain('name: "@paymos/netlify"');
    expect(pluginManifest).toContain("requireWebhookSecret");
    expect(pluginManifest).toContain("requireProjectId");
    expect(pluginManifest).toContain("failOnMissingEnv");

    for (const templateRel of [
      "netlify/functions/paymos-checkout.ts",
      "netlify/functions/paymos-webhook.ts",
      "netlify/edge-functions/paymos-webhook.ts",
      "netlify/build-plugin/manifest.yml",
      "netlify/build-plugin/index.js",
    ]) {
      expect(existsSync(resolve(rootDir, templateRel)), `Missing ${templateRel}`).toBe(true);
    }
  });

  it("contains zero Node-only imports in src/ for Netlify Edge Functions (Deno) portability", () => {
    const srcFiles = listFilesRecursive(srcDir).filter((f) => f.endsWith(".ts"));
    expect(srcFiles.length).toBeGreaterThanOrEqual(7);

    const nodeImportRe =
      /\bfrom\s+["'](?:node:|fs|path|crypto|http|https|url|buffer|stream|util|os|child_process|process)["']/;
    for (const file of srcFiles) {
      const content = readFileSync(file, "utf8");
      expect(nodeImportRe.test(content), `Found Node-only import in ${file}`).toBe(false);
    }
  });

  it("emits zero .map files in dist/, exports identical SDK APIs in ESM/CJS, and isolates onPreBuild strictly to build-plugin entrypoints", async () => {
    expect(statSync(distDir).isDirectory()).toBe(true);
    const distFiles = listFilesRecursive(distDir);
    const mapFiles = distFiles.filter((f) => f.endsWith(".map"));
    expect(mapFiles).toEqual([]);

    const esmUrl = pathToFileURL(resolve(distDir, "esm", "index.js")).href;
    const esmMod = (await import(esmUrl)) as Record<string, unknown>;

    const require = createRequire(import.meta.url);
    const cjsMod = require(resolve(distDir, "cjs", "index.js")) as Record<string, unknown>;

    const requiredExports = [
      "PAYMOS_API_BASE_URL",
      "PAYMOS_USER_AGENT",
      "PROBLEM_CONTENT_TYPE",
      "PROBLEM_TYPE_BASE",
      "PaymosNetlifyClient",
      "PaymosError",
      "PaymosConfigError",
      "PaymosScopeError",
      "PaymosWebhookError",
      "PaymosWebhookStoreCapacityError",
      "PaymosApiError",
      "createPaymosCheckoutHandler",
      "createPaymosWebhookHandler",
      "createMemoryWebhookStore",
      "createPaymosBuildPlugin",
      "validatePaymosEnv",
      "problemResponse",
      "redactSecrets",
      "signRequest",
      "verifyWebhookSignature",
      "buildCanonicalQuery",
      "canonicalizeRawQueryString",
      "isValidHttpsUrl",
      "getNetlifyEnv",
    ];

    for (const name of requiredExports) {
      expect(esmMod[name], `ESM missing ${name}`).toBeDefined();
      expect(cjsMod[name], `CJS missing ${name}`).toBeDefined();
    }

    // Root SDK barrel must NOT export Netlify lifecycle hooks directly.
    expect(esmMod.onPreBuild).toBeUndefined();
    expect(cjsMod.onPreBuild).toBeUndefined();

    expect(esmMod.PAYMOS_USER_AGENT).toMatch(/^paymos-netlify\/\d+\.\d+\.\d+$/);
    expect(cjsMod.PAYMOS_USER_AGENT).toBe(esmMod.PAYMOS_USER_AGENT);

    // Verify dedicated Netlify Build Plugin entrypoints export STRICTLY ["onPreBuild"] in BOTH ESM and CJS.
    const pluginEsm = (await import(
      pathToFileURL(resolve(distDir, "esm", "plugin.js")).href
    )) as Record<string, unknown>;
    const pluginCjs = require(resolve(distDir, "cjs", "plugin.js")) as Record<string, unknown>;
    const pluginBridge = (await import(
      pathToFileURL(resolve(rootDir, "netlify", "build-plugin", "index.js")).href
    )) as Record<string, unknown>;

    expect(Object.keys(pluginEsm)).toEqual(["onPreBuild"]);
    expect(Object.keys(pluginCjs)).toEqual(["onPreBuild"]);
    expect(Object.keys(pluginBridge)).toEqual(["onPreBuild"]);
    expect(typeof pluginEsm.onPreBuild).toBe("function");
    expect(typeof pluginCjs.onPreBuild).toBe("function");
    expect(typeof pluginBridge.onPreBuild).toBe("function");
  });
});
