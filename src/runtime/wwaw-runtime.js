/**
 * Browser-Native World Wide Agentic Web (WWAW) MVP Runtime.
 *
 * - Validates declarative `agent-manifest.json` and `.network.json` definitions.
 * - Executes multi-agent delegation graphs with bounded `max_steps`.
 * - Enforces User-in-the-Loop consent via `ConsentGuard` before cross-network peer calls.
 * - Isolates visitor BYOK LLM credentials strictly in transient memory (never persisted,
 *   never sent to peer networks, never written into traces).
 * - Produces CRUSE-style structured UI cards for safe DOM rendering.
 */

import { ConsentGuard, redactSensitiveText } from "./consent-guard.js";
import { WebMcpBridge } from "./mcp-bridge.js";

export function validateManifest(manifest) {
  const errors = [];
  if (!manifest || typeof manifest !== "object") {
    return { valid: false, errors: ["Manifest must be a JSON object"] };
  }
  for (const field of ["name", "front_man", "network"]) {
    if (typeof manifest[field] !== "string" || !manifest[field].trim()) {
      errors.push(`Missing required string field: ${field}`);
    }
  }
  if (manifest.allowed_peers !== undefined && !Array.isArray(manifest.allowed_peers)) {
    errors.push("allowed_peers must be an array of URLs");
  }
  return { valid: errors.length === 0, errors };
}

export function validateNetwork(network) {
  const errors = [];
  if (!network || typeof network !== "object") {
    return { valid: false, errors: ["Network definition must be a JSON object"] };
  }
  if (typeof network.front_man !== "string" || !network.front_man.trim()) {
    errors.push("Missing required string field: front_man");
  }
  if (!Array.isArray(network.agents) || network.agents.length === 0) {
    errors.push("Network must declare at least one agent");
  } else {
    const names = new Set();
    for (const agent of network.agents) {
      if (!agent.name || typeof agent.name !== "string") {
        errors.push("Every agent requires a string name");
        continue;
      }
      if (names.has(agent.name)) {
        errors.push(`Duplicate agent name: ${agent.name}`);
      }
      names.add(agent.name);
      if (!agent.description || !agent.instructions || !agent.input_schema) {
        errors.push(`Agent '${agent.name}' must define description, instructions, and input_schema`);
      }
    }
    if (network.front_man && !names.has(network.front_man)) {
      errors.push(`front_man '${network.front_man}' does not exist in agents[]`);
    }
    const adj = new Map();
    for (const agent of network.agents) {
      adj.set(agent.name, Array.isArray(agent.delegates) ? agent.delegates : []);
      for (const target of agent.delegates || []) {
        if (!names.has(target)) {
          errors.push(`Agent '${agent.name}' delegates to unknown agent '${target}'`);
        }
        if (target === agent.name) {
          errors.push(`Agent '${agent.name}' cannot delegate directly to itself`);
        }
      }
    }
    // Detect multi-hop delegation cycles via 3-color DFS (0=unvisited, 1=visiting, 2=done)
    const color = new Map();
    const hasCycle = (node) => {
      color.set(node, 1);
      for (const nxt of adj.get(node) || []) {
        if (!names.has(nxt) || nxt === node) continue;
        const state = color.get(nxt) || 0;
        if (state === 1) return true;
        if (state === 0 && hasCycle(nxt)) return true;
      }
      color.set(node, 2);
      return false;
    };
    for (const name of names) {
      if ((color.get(name) || 0) === 0 && hasCycle(name)) {
        errors.push("Agent delegation graph contains a cycle");
        break;
      }
    }
  }
  if (typeof network.max_steps !== "number" || network.max_steps < 1 || network.max_steps > 32) {
    errors.push("max_steps must be a number between 1 and 32");
  }
  return { valid: errors.length === 0, errors };
}

export class WwawBrowserRuntime {
  /**
   * @param {Object} params
   * @param {Object} params.manifest - Parsed agent-manifest.json
   * @param {Object} params.network - Parsed primary .network.json
   * @param {(url: string) => Promise<Object>} params.fetchJson - Loader for peer network definitions
   * @param {(req: Object) => Promise<boolean>} [params.onConsentRequest] - User-in-the-Loop consent hook
   * @param {Object} [params.byokConfig] - Transient memory-only BYOK config (optional)
   */
  constructor({
    manifest,
    network,
    fetchJson,
    onConsentRequest,
    byokConfig = null,
    fetchFn = globalThis.fetch,
  }) {
    const mCheck = validateManifest(manifest);
    if (!mCheck.valid) {
      throw new Error(`Invalid agent-manifest.json: ${mCheck.errors.join("; ")}`);
    }
    const nCheck = validateNetwork(network);
    if (!nCheck.valid) {
      throw new Error(`Invalid network definition: ${nCheck.errors.join("; ")}`);
    }
    this.manifest = manifest;
    this.network = network;
    this.fetchJson = fetchJson;
    this._fetchFn = fetchFn;
    this.agentsByName = new Map(network.agents.map((a) => [a.name, a]));
    this.consentGuard = new ConsentGuard({
      allowedPeers: manifest.allowed_peers || [],
      linkLabels: manifest.link_labels || {},
      onConsentRequest,
    });
    this.mcpBridge = new WebMcpBridge(this.consentGuard);

    // Keep BYOK credentials private in memory; never serialize in traces or share with peers.
    this._byok = byokConfig ? { ...byokConfig } : { mode: "local_deterministic" };
  }

  setByokConfig({ mode = "local_deterministic", endpoint = "", model = "", apiKey = "" }) {
    this._byok = {
      mode,
      endpoint: String(endpoint || "").trim(),
      model: String(model || "").trim(),
      apiKey: String(apiKey || "").trim(),
    };
  }

  getSafeProviderSummary() {
    return {
      mode: this._byok.mode,
      model: this._byok.model || "local-deterministic-v1",
      keyConfigured: Boolean(this._byok.apiKey),
    };
  }

  async runQuery(rawQuery, { requestPeerReview = false } = {}) {
    const query = String(rawQuery || "").trim();
    if (query.length < 3) {
      throw new RangeError("Query must be at least 3 characters long.");
    }

    const trace = [];
    let stepCount = 0;
    const maxSteps = this.network.max_steps;

    const recordStep = (agent, action, detail) => {
      stepCount += 1;
      if (stepCount > maxSteps) {
        throw new Error(`Execution halted: exceeded max_steps (${maxSteps})`);
      }
      trace.push({
        step: stepCount,
        agent,
        action,
        detail: redactSensitiveText(detail),
      });
    };

    const frontName = this.network.front_man;
    recordStep(frontName, "receive_query", `Received query: ${query}`);

    // Step 1: Front agent invokes read-only WebMCP tool
    const inspection = await this.mcpBridge.invoke("inspect_release_manifest", { query });
    const facts = inspection.result;
    recordStep(
      frontName,
      "webmcp_tool:inspect_release_manifest",
      `Parsed version=${facts.version}, preRelease=${facts.isPreRelease}, migration=${facts.hasMigration}, testPassRate=${facts.testPassRate}`
    );

    // Step 2: Delegate to dependency_auditor
    const depFindings = this._runDependencyAuditor(facts);
    recordStep("dependency_auditor", "audit_dependencies", depFindings.summary);

    // Step 3: Delegate to compliance_reviewer
    const compFindings = this._runComplianceReviewer(facts);
    recordStep("compliance_reviewer", "audit_compliance", compFindings.summary);

    // Step 4: Optional cross-network peer call guarded by User-in-the-Loop consent
    let peerAdvisory = null;
    const shouldConsultPeer =
      requestPeerReview ||
      /\bcross-network|peer|security advisory|payments?\b/i.test(query);

    if (shouldConsultPeer && this.manifest.allowed_peers?.length) {
      const peerUrl = this.manifest.allowed_peers[0];
      const consent = await this.consentGuard.authorizePeerCall({
        peerUrl,
        callerAgent: frontName,
        payloadSummary: `Release ${facts.version}; migration=${facts.hasMigration}; paymentBoundary=${facts.mentionsPayments}`,
      });

      if (consent.approved) {
        const peerNet = await this.fetchJson(peerUrl);
        const peerValid = validateNetwork(peerNet);
        if (!peerValid.valid) {
          throw new Error(`Peer network schema invalid: ${peerValid.errors.join("; ")}`);
        }
        peerAdvisory = this._executePeerSecurityAdvisor(peerNet, facts);
        recordStep(
          `${peerNet.network_name}/${peerNet.front_man}`,
          "cross_network_advisory",
          peerAdvisory.summary
        );
      } else {
        peerAdvisory = {
          status: "skipped_by_user_consent",
          posture: "UNVERIFIED",
          summary: `Peer review skipped (${consent.reason}).`,
          controls: [],
        };
        recordStep(frontName, "peer_consent_denied", peerAdvisory.summary);
      }
    }

    // Step 5: Optional BYOK OpenAI-compatible synthesis (only if visitor supplied their own key)
    let llmNarrative = null;
    if (this._byok.mode === "openai_compatible_byok") {
      if (this._byok.apiKey && this._byok.endpoint) {
        llmNarrative = await this._callByokSummary({ facts, depFindings, compFindings, peerAdvisory });
        recordStep(frontName, "byok_llm_synthesis", "Synthesized executive note via visitor BYOK provider.");
      } else {
        recordStep(
          frontName,
          "byok_fallback_local",
          "BYOK mode selected without endpoint/API key; fell back to local deterministic synthesis."
        );
      }
    }

    // Step 6: Synthesize Go / Conditional / Hold decision and CRUSE UI cards
    const blockers = [...depFindings.blockers, ...compFindings.blockers];
    const warnings = [
      ...depFindings.warnings,
      ...compFindings.warnings,
      ...(peerAdvisory?.controls || []),
    ];

    let decision = "GO";
    if (blockers.length > 0) {
      decision = "HOLD";
    } else if (warnings.length > 0) {
      decision = "GO_WITH_CONDITIONS";
    }

    const executiveSummary = redactSensitiveText(
      llmNarrative ||
        `Decision: ${decision} for release ${facts.version}. Blockers: ${blockers.length}, Conditions/Controls: ${warnings.length}.`
    );

    recordStep(frontName, "emit_decision", executiveSummary);

    return {
      network: this.manifest.name,
      frontAgent: frontName,
      provider: this.getSafeProviderSummary(),
      decision,
      executiveSummary,
      facts,
      blockers,
      warnings,
      peerAdvisory,
      trace,
      consentAudit: [...this.consentGuard.auditLog],
      cruseCards: [
        {
          type: "status_card",
          title: `Release Gate Decision: ${decision}`,
          badge: decision,
          fields: [
            { label: "Version", value: facts.version },
            { label: "Tests", value: facts.testPassRate !== null ? `${facts.testPassRate}%` : "Not reported" },
            { label: "Blockers", value: String(blockers.length) },
            { label: "Peer Security", value: peerAdvisory ? peerAdvisory.posture : "Not requested" },
          ],
        },
        {
          type: "checklist_table",
          title: "Verification Findings",
          rows: [
            ...blockers.map((b) => ({ severity: "BLOCKER", item: b })),
            ...warnings.map((w) => ({ severity: "CONDITION", item: w })),
            ...(blockers.length === 0 && warnings.length === 0
              ? [{ severity: "PASS", item: "All local release readiness checks passed." }]
              : []),
          ],
        },
      ],
    };
  }

  _runDependencyAuditor(facts) {
    const blockers = [];
    const warnings = [];
    if (facts.hasSkippedTests) {
      blockers.push("Integration or unit tests were skipped; restore full test execution before deploy.");
    }
    if (facts.invalidTestRatio) {
      blockers.push("Reported test pass ratio is invalid (passed > total or total = 0); re-verify CI report.");
    } else if (facts.testPassRate !== null && facts.testPassRate < 100) {
      blockers.push(`Test pass rate is ${facts.testPassRate}% (< 100%).`);
    }
    if (facts.isPreRelease) {
      warnings.push(`Pre-release tag (${facts.version}) detected; restrict rollout to staging or canary.`);
    }
    if (facts.hasMigration) {
      warnings.push("Database/schema migration flagged; verify backward-compatible expand/contract rollback.");
    }
    return {
      blockers,
      warnings,
      summary: `Dependency audit complete: ${blockers.length} blocker(s), ${warnings.length} warning(s).`,
    };
  }

  _runComplianceReviewer(facts) {
    const blockers = [];
    const warnings = [];
    if (facts.sensitiveLeakInInput) {
      blockers.push("Potential credential or financial identifier detected in release text; scrub immediately.");
    }
    if (facts.hasPendingRotation) {
      blockers.push("Pending token/secret rotation must finish before production promotion.");
    }
    if (facts.mentionsPayments) {
      warnings.push("Payment/checkout boundary touched; require dual sign-off and canary telemetry.");
    }
    return {
      blockers,
      warnings,
      summary: `Compliance review complete: ${blockers.length} blocker(s), ${warnings.length} warning(s).`,
    };
  }

  _executePeerSecurityAdvisor(peerNet, facts) {
    const controls = [
      `[${peerNet.front_man}] Pin container digests and verify SBOM provenance before deploy.`,
    ];
    if (facts.mentionsPayments) {
      controls.push(
        `[${peerNet.front_man}] Enforce strict egress allow-list and zero-trust PII scrubbing on payment telemetry.`
      );
    }
    if (facts.hasMigration) {
      controls.push(
        `[${peerNet.front_man}] Take pre-migration snapshot and rehearse point-in-time recovery.`
      );
    }
    return {
      status: "completed",
      posture: facts.hasSkippedTests || facts.hasPendingRotation ? "ELEVATED_RISK" : "HARDENED",
      summary: `Peer network '${peerNet.network_name}' returned ${controls.length} hardening control(s).`,
      controls,
    };
  }

  async _callByokSummary({ facts, depFindings, compFindings, peerAdvisory }) {
    let parsedUrl;
    try {
      parsedUrl = new URL(this._byok.endpoint);
    } catch {
      throw new Error("Invalid BYOK endpoint URL");
    }
    const isLocalhost =
      parsedUrl.hostname === "localhost" || parsedUrl.hostname === "127.0.0.1";
    if (parsedUrl.protocol !== "https:" && !(parsedUrl.protocol === "http:" && isLocalhost)) {
      throw new Error("BYOK endpoint must use HTTPS (or http://localhost for local development)");
    }

    const body = {
      model: this._byok.model || "gpt-4o-mini",
      messages: [
        {
          role: "system",
          content: "Summarize these release readiness findings in 2 concise sentences.",
        },
        {
          role: "user",
          content: JSON.stringify({
            version: facts.version,
            blockers: [...depFindings.blockers, ...compFindings.blockers],
            warnings: [...depFindings.warnings, ...compFindings.warnings],
            peerPosture: peerAdvisory?.posture || "none",
          }),
        },
      ],
      max_tokens: 120,
    };
    const resp = await this._fetchFn(parsedUrl.toString(), {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${this._byok.apiKey}`,
      },
      body: JSON.stringify(body),
    });
    if (!resp.ok) {
      throw new Error(`BYOK provider returned HTTP ${resp.status}`);
    }
    const data = await resp.json();
    const rawText = data?.choices?.[0]?.message?.content?.trim() || null;
    return rawText ? redactSensitiveText(rawText) : null;
  }
}
