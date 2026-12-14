import assert from "node:assert/strict";
import fs from "node:fs/promises";
import http from "node:http";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { ConsentGuard, redactSensitiveText } from "../src/runtime/consent-guard.js";
import {
  WwawBrowserRuntime,
  validateManifest,
  validateNetwork,
} from "../src/runtime/wwaw-runtime.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SRC_ROOT = path.resolve(__dirname, "../src");

async function loadLocalJson(relPath) {
  const fullPath = path.resolve(SRC_ROOT, relPath);
  const raw = await fs.readFile(fullPath, "utf8");
  return JSON.parse(raw);
}

test("manifest and declarative networks conform strictly to WWAW MVP schema", async () => {
  const manifest = await loadLocalJson("./agent-manifest.json");
  const primary = await loadLocalJson(manifest.network);
  const peer = await loadLocalJson(manifest.allowed_peers[0]);

  assert.equal(validateManifest(manifest).valid, true);
  assert.equal(validateNetwork(primary).valid, true);
  assert.equal(validateNetwork(peer).valid, true);
  assert.equal(manifest.front_man, primary.front_man);
});

test("validateNetwork rejects missing front_man, self-cycles, multi-hop cycles, and excessive max_steps", () => {
  const bad = validateNetwork({
    front_man: "missing",
    max_steps: 99,
    agents: [
      {
        name: "a1",
        description: "d",
        instructions: "i",
        input_schema: {},
        delegates: ["a1"],
      },
    ],
  });
  assert.equal(bad.valid, false);
  assert.ok(bad.errors.some((e) => e.includes("front_man")));
  assert.ok(bad.errors.some((e) => e.includes("itself")));
  assert.ok(bad.errors.some((e) => e.includes("max_steps")));

  const cycle = validateNetwork({
    front_man: "a",
    max_steps: 4,
    agents: [
      { name: "a", description: "d", instructions: "i", input_schema: {}, delegates: ["b"] },
      { name: "b", description: "d", instructions: "i", input_schema: {}, delegates: ["a"] },
    ],
  });
  assert.equal(cycle.valid, false);
  assert.ok(cycle.errors.some((e) => e.includes("cycle")));
});

test("cross-network peer call executes when user approves consent", async () => {
  const manifest = await loadLocalJson("./agent-manifest.json");
  const primary = await loadLocalJson(manifest.network);
  let consentPrompted = false;

  const rt = new WwawBrowserRuntime({
    manifest,
    network: primary,
    fetchJson: loadLocalJson,
    onConsentRequest: async (req) => {
      consentPrompted = true;
      assert.equal(req.kind, "cross_network_call");
      return true;
    },
  });

  const result = await rt.runQuery(
    "Audit release v2.4.0 for checkout-service: 48/48 tests passed, database migration included.",
    { requestPeerReview: true }
  );

  assert.equal(consentPrompted, true);
  assert.equal(result.decision, "GO_WITH_CONDITIONS");
  assert.equal(result.peerAdvisory.status, "completed");
  assert.equal(result.peerAdvisory.posture, "HARDENED");
  assert.equal(result.cruseCards.length, 2);
});

test("cross-network peer call is blocked cleanly when user denies consent", async () => {
  const manifest = await loadLocalJson("./agent-manifest.json");
  const primary = await loadLocalJson(manifest.network);
  let fetchCalled = false;

  const rt = new WwawBrowserRuntime({
    manifest,
    network: primary,
    fetchJson: async (url) => {
      fetchCalled = true;
      return loadLocalJson(url);
    },
    onConsentRequest: async () => false,
  });

  const result = await rt.runQuery(
    "Run cross-network security review for payments-gateway v3.1.0",
    { requestPeerReview: true }
  );

  assert.equal(fetchCalled, false, "peer network must NEVER be fetched when consent is denied");
  assert.equal(result.peerAdvisory.status, "skipped_by_user_consent");
  assert.ok(result.consentAudit.some((a) => a.type === "peer_call" && a.approved === false));
});

test("ConsentGuard rejects unallowlisted peer URL without invoking prompt", async () => {
  let prompted = false;
  const guard = new ConsentGuard({
    allowedPeers: ["./networks/peer-security-advisor.network.json"],
    onConsentRequest: async () => {
      prompted = true;
      return true;
    },
  });
  const res = await guard.authorizePeerCall({
    peerUrl: "https://untrusted.example.com/evil.network.json",
    callerAgent: "release_coordinator",
    payloadSummary: "test",
  });
  assert.equal(res.approved, false);
  assert.equal(prompted, false);
});

test("HOLD decision triggers on skipped tests, pending secret rotation, or sensitive leaks", async () => {
  const manifest = await loadLocalJson("./agent-manifest.json");
  const primary = await loadLocalJson(manifest.network);
  const rt = new WwawBrowserRuntime({
    manifest,
    network: primary,
    fetchJson: loadLocalJson,
    onConsentRequest: async () => false,
  });

  const result = await rt.runQuery(
    "Hotfix v2.4.1-rc1 with skipped integration tests, pending token rotation, and account=000011112222",
    { requestPeerReview: false }
  );

  assert.equal(result.decision, "HOLD");
  assert.ok(result.blockers.length >= 3);
  // Ensure sensitive number is redacted in trace output
  const serialized = JSON.stringify(result.trace);
  assert.equal(serialized.includes("000011112222"), false);
  assert.ok(serialized.includes("[REDACTED_FINANCIAL_ID]"));
});

test("BYOK API key stays isolated in memory and never appears in traces or safe summary", async () => {
  const manifest = await loadLocalJson("./agent-manifest.json");
  const primary = await loadLocalJson(manifest.network);
  const secretKey = "sk-byok-demo-secret-key-987654321";

  const rt = new WwawBrowserRuntime({
    manifest,
    network: primary,
    fetchJson: loadLocalJson,
    onConsentRequest: async () => true,
  });
  rt.setByokConfig({
    mode: "local_deterministic",
    endpoint: "https://api.example.com/v1/chat/completions",
    model: "gpt-4o-mini",
    apiKey: secretKey,
  });

  const result = await rt.runQuery("Audit release v1.0.0: 10/10 tests passed", {
    requestPeerReview: true,
  });
  const dumped = JSON.stringify(result);
  assert.equal(dumped.includes(secretKey), false);
  assert.equal(result.provider.keyConfigured, true);
});

test("sensitive WebMCP export_readiness_report action requires explicit user consent", async () => {
  const manifest = await loadLocalJson("./agent-manifest.json");
  const primary = await loadLocalJson(manifest.network);

  const deniedRt = new WwawBrowserRuntime({
    manifest,
    network: primary,
    fetchJson: loadLocalJson,
    onConsentRequest: async () => false,
  });
  const blocked = await deniedRt.mcpBridge.invoke("export_readiness_report", {
    report: { decision: "GO" },
  });
  assert.equal(blocked.ok, false);
  assert.equal(blocked.blocked, true);

  const approvedRt = new WwawBrowserRuntime({
    manifest,
    network: primary,
    fetchJson: loadLocalJson,
    onConsentRequest: async () => true,
  });
  const allowed = await approvedRt.mcpBridge.invoke("export_readiness_report", {
    report: { decision: "GO" },
  });
  assert.equal(allowed.ok, true);
  assert.ok(allowed.result.filename.endsWith(".json"));
});

test("short/empty query is rejected with RangeError and redactSensitiveText scrubs cards, bank_account, stk, IBAN, email", async () => {
  const manifest = await loadLocalJson("./agent-manifest.json");
  const primary = await loadLocalJson(manifest.network);
  const rt = new WwawBrowserRuntime({
    manifest,
    network: primary,
    fetchJson: loadLocalJson,
  });
  await assert.rejects(() => rt.runQuery("hi"), RangeError);
  assert.equal(
    redactSensitiveText("card 4111-1111-1111-1111"),
    "[REDACTED_FINANCIAL_ID]"
  );
  const scrubbed = redactSensitiveText(
    "bank_account=123456789012 stk=19034567890123 IBAN: DE89 3704 0044 0532 0130 00 ops@example.com"
  );
  assert.equal(scrubbed.includes("123456789012"), false);
  assert.equal(scrubbed.includes("19034567890123"), false);
  assert.equal(scrubbed.includes("DE89"), false);
  assert.equal(scrubbed.includes("ops@example.com"), false);
  // Lowercase hex UUIDs must not false-positive as IBANs
  assert.equal(
    redactSensitiveText("trace_id=ab12cd34ef5678901234567890abcdef"),
    "trace_id=ab12cd34ef5678901234567890abcdef"
  );
});

test("negated risk phrases ('0 skipped tests', 'no pending secret rotation') do not cause false HOLD", async () => {
  const manifest = await loadLocalJson("./agent-manifest.json");
  const primary = await loadLocalJson(manifest.network);
  const rt = new WwawBrowserRuntime({
    manifest,
    network: primary,
    fetchJson: loadLocalJson,
    onConsentRequest: async () => false,
  });
  const res = await rt.runQuery(
    "Audit release v2.5.0: 50/50 tests passed, 0 skipped tests, no pending secret rotation, no migrations.",
    { requestPeerReview: false }
  );
  assert.equal(res.decision, "GO");
  assert.equal(res.blockers.length, 0);
  assert.equal(res.warnings.length, 0);
});

test("BYOK HTTPS enforcement, mocked fetch synthesis, and recursive WebMCP export redaction", async () => {
  const manifest = await loadLocalJson("./agent-manifest.json");
  const primary = await loadLocalJson(manifest.network);
  const secretKey = "sk-byok-live-test-key-1234567890";
  let seenAuthHeader = "";

  const mockFetch = async (_url, init) => {
    seenAuthHeader = init.headers.Authorization;
    return {
      ok: true,
      status: 200,
      json: async () => ({
        choices: [
          {
            message: {
              content: "Release looks ready; scrubbed note bank_account=998877665544.",
            },
          },
        ],
      }),
    };
  };

  const rt = new WwawBrowserRuntime({
    manifest,
    network: primary,
    fetchJson: loadLocalJson,
    onConsentRequest: async () => true,
    fetchFn: mockFetch,
  });

  // Insecure remote HTTP endpoint must be rejected before sending API key
  rt.setByokConfig({
    mode: "openai_compatible_byok",
    endpoint: "http://insecure.example.com/v1/chat/completions",
    model: "gpt-4o-mini",
    apiKey: secretKey,
  });
  await assert.rejects(() => rt.runQuery("Audit release v1.0.0: 10/10 tests passed"), /HTTPS/);

  // Valid HTTPS endpoint runs synthesis and scrubs sensitive values from LLM output & export
  rt.setByokConfig({
    mode: "openai_compatible_byok",
    endpoint: "https://api.example.com/v1/chat/completions",
    model: "gpt-4o-mini",
    apiKey: secretKey,
  });
  const res = await rt.runQuery("Audit release v1.0.0: 10/10 tests passed");
  assert.equal(seenAuthHeader, `Bearer ${secretKey}`);
  assert.equal(res.executiveSummary.includes("998877665544"), false);
  assert.equal(JSON.stringify(res).includes(secretKey), false);

  const exported = await rt.mcpBridge.invoke("export_readiness_report", {
    report: { note: "bank_account=554433221100", decision: res.decision },
  });
  assert.equal(exported.ok, true);
  assert.equal(exported.result.content.includes("554433221100"), false);
});

test(".well-known/agent-manifest.json exists, passes schema, stays in sync with root manifest, and resolves networks cleanly", async () => {
  const rootManifestPath = path.resolve(SRC_ROOT, "agent-manifest.json");
  const wellKnownManifestPath = path.resolve(SRC_ROOT, ".well-known/agent-manifest.json");

  const rootManifest = JSON.parse(await fs.readFile(rootManifestPath, "utf8"));
  const wellKnownManifest = JSON.parse(await fs.readFile(wellKnownManifestPath, "utf8"));

  assert.equal(validateManifest(rootManifest).valid, true);
  assert.equal(validateManifest(wellKnownManifest).valid, true);

  // Normalize relative paths against each manifest's own directory to assert 100% sync
  const normalizeManifest = (manifest, manifestFilePath) => {
    const dir = path.dirname(manifestFilePath);
    const resolveRel = (rel) => path.relative(SRC_ROOT, path.resolve(dir, rel)).replaceAll("\\", "/");
    const normalizedLabels = {};
    for (const [k, v] of Object.entries(manifest.link_labels || {})) {
      normalizedLabels[resolveRel(k)] = v;
    }
    return {
      ...manifest,
      network: resolveRel(manifest.network),
      allowed_peers: (manifest.allowed_peers || []).map(resolveRel),
      link_labels: normalizedLabels,
    };
  };

  assert.deepEqual(
    normalizeManifest(wellKnownManifest, wellKnownManifestPath),
    normalizeManifest(rootManifest, rootManifestPath)
  );

  // Verify browser-style relative resolution from /.well-known/agent-manifest.json executes end-to-end
  const wellKnownDir = path.dirname(wellKnownManifestPath);
  const loadFromWellKnown = async (rel) => {
    const full = path.resolve(wellKnownDir, rel);
    return JSON.parse(await fs.readFile(full, "utf8"));
  };
  const primary = await loadFromWellKnown(wellKnownManifest.network);
  assert.equal(validateNetwork(primary).valid, true);

  const rt = new WwawBrowserRuntime({
    manifest: wellKnownManifest,
    network: primary,
    fetchJson: loadFromWellKnown,
    onConsentRequest: async () => true,
  });
  const result = await rt.runQuery(
    "Audit release v2.4.0 for checkout-service: 48/48 tests passed, database migration included.",
    { requestPeerReview: true }
  );
  assert.equal(result.peerAdvisory.status, "completed");
  assert.equal(result.decision, "GO_WITH_CONDITIONS");

  // Verify front_man.peer_links inside release-readiness.network.json resolves relative to the network file itself
  const primaryPath = path.resolve(wellKnownDir, wellKnownManifest.network);
  const frontAgent = primary.agents.find((a) => a.name === primary.front_man);
  assert.ok(frontAgent && Array.isArray(frontAgent.peer_links) && frontAgent.peer_links.length > 0);
  const resolvedPeerLink = path.resolve(path.dirname(primaryPath), frontAgent.peer_links[0]);
  const resolvedAllowedPeer = path.resolve(wellKnownDir, wellKnownManifest.allowed_peers[0]);
  assert.equal(resolvedPeerLink, resolvedAllowedPeer);
  const linkedPeer = JSON.parse(await fs.readFile(resolvedPeerLink, "utf8"));
  assert.equal(validateNetwork(linkedPeer).valid, true);

  // Verify GitHub Pages .nojekyll and Apache-2.0 LICENSE files exist
  await fs.access(path.resolve(SRC_ROOT, ".nojekyll"));
  const licenseText = await fs.readFile(path.resolve(SRC_ROOT, "../LICENSE"), "utf8");
  assert.ok(licenseText.includes("Apache License") && licenseText.includes("Version 2.0"));
});

test("live HTTP discovery resolves .well-known, root fallback, networks, and peer_links on root and subpath deploys", async () => {
  let blockWellKnown = false;
  const server = http.createServer(async (req, res) => {
    let urlPath = new URL(req.url, "http://127.0.0.1").pathname;
    if (urlPath.startsWith("/pulseops/")) {
      urlPath = urlPath.slice("/pulseops".length);
    }
    if (urlPath === "/") urlPath = "/index.html";
    if (blockWellKnown && urlPath.startsWith("/.well-known/")) {
      res.writeHead(404);
      res.end("Not Found");
      return;
    }
    const filePath = path.join(SRC_ROOT, urlPath);
    try {
      const data = await fs.readFile(filePath);
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(data);
    } catch {
      res.writeHead(404);
      res.end("Not Found");
    }
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();

  const fetchJson = async (url) => {
    const resp = await fetch(url);
    if (!resp.ok) throw new Error(`HTTP ${resp.status} for ${url}`);
    return resp.json();
  };

  try {
    for (const base of [`http://127.0.0.1:${port}/`, `http://127.0.0.1:${port}/pulseops/`]) {
      for (const simulateFallback of [false, true]) {
        blockWellKnown = simulateFallback;
        let manifestUrl = new URL("./.well-known/agent-manifest.json", base);
        let manifest;
        try {
          manifest = await fetchJson(manifestUrl.href);
        } catch {
          manifestUrl = new URL("./agent-manifest.json", base);
          manifest = await fetchJson(manifestUrl.href);
        }
        const fetchRel = (target) => fetchJson(new URL(target, manifestUrl).href);
        const networkUrl = new URL(manifest.network, manifestUrl);
        const network = await fetchRel(manifest.network);
        const front = network.agents.find((a) => a.name === network.front_man);
        for (const peerLink of front.peer_links) {
          const peerJson = await fetchJson(new URL(peerLink, networkUrl).href);
          assert.equal(validateNetwork(peerJson).valid, true);
        }
        const rt = new WwawBrowserRuntime({
          manifest,
          network,
          fetchJson: fetchRel,
          onConsentRequest: async () => true,
        });
        const out = await rt.runQuery(
          "Audit release v2.4.0 for checkout-service: 48/48 tests passed, database migration included.",
          { requestPeerReview: true }
        );
        assert.equal(out.decision, "GO_WITH_CONDITIONS");
        assert.equal(out.peerAdvisory.status, "completed");
      }
    }
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
