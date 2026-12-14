/**
 * User-in-the-Loop Consent Guard & Zero-Trust Payload Sanitizer
 * for World Wide Agentic Web (WWAW) cross-network and WebMCP calls.
 */

const SENSITIVE_PATTERNS = [
  [/https?:\/\/[A-Za-z0-9]{12,}@[^/\s"']+\.sentry\.io(?::\d+)?\/\d+/gi, "[REDACTED_SENTRY_DSN]"],
  [/Bearer\s+[A-Za-z0-9._\-]{8,}/gi, "Bearer [REDACTED]"],
  [/\b(?:sk|pk|gh[pousr]|xox[baprs]|AIza|AKIA|sntrys)[-_A-Za-z0-9]{12,}\b/g, "[REDACTED_KEY]"],
  // IBAN (strict uppercase ISO-3166 country code + 2 check digits; avoids lowercase hex UUIDs)
  [
    /(?:(?:IBAN|iban)[\s:=#-]*|(?<![A-Za-z0-9]))[A-Z]{2}\d{2}(?:[\s-]?[A-Z0-9]{4}){2,7}(?:[\s-]?[A-Z0-9]{1,4})?\b/g,
    "[REDACTED_IBAN]",
  ],
  // Bank / account / card / Vietnamese STK identifiers (also matches bank_account=...)
  [
    /(?:bank[_\s-]?)?(?:account|acct|routing|card|swift|stk|so[_\s-]?tk)[_\s:=#-]*[0-9\- ]{8,24}\b/gi,
    "[REDACTED_FINANCIAL_ID]",
  ],
  [/\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b/g, "[REDACTED_CARD]"],
  [/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, "[REDACTED_EMAIL]"],
  [/(?:[A-Za-z]:\\Users\\[^\\\s"']+|\/Users\/[^/\s"']+|\/home\/[^/\s"']+)/g, "[REDACTED_LOCAL_PATH]"],
];

export function redactSensitiveText(input) {
  if (typeof input !== "string") return "";
  let out = input;
  for (const [pattern, replacement] of SENSITIVE_PATTERNS) {
    pattern.lastIndex = 0;
    out = out.replace(pattern, replacement);
  }
  return out;
}

export function redactObject(value) {
  if (typeof value === "string") return redactSensitiveText(value);
  if (Array.isArray(value)) return value.map((item) => redactObject(item));
  if (value && typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[redactSensitiveText(k)] = redactObject(v);
    }
    return out;
  }
  return value;
}

export function containsSensitivePattern(input) {
  if (typeof input !== "string") return false;
  return SENSITIVE_PATTERNS.some(([pattern]) => {
    pattern.lastIndex = 0;
    return pattern.test(input);
  });
}

export class ConsentGuard {
  /**
   * @param {Object} options
   * @param {string[]} options.allowedPeers - Allow-listed peer network URLs from agent-manifest.json
   * @param {Record<string, string>} options.linkLabels - Human-readable peer labels
   * @param {(request: Object) => Promise<boolean>} [options.onConsentRequest] - Explicit user consent handler
   */
  constructor({ allowedPeers = [], linkLabels = {}, onConsentRequest } = {}) {
    this.allowedPeers = new Set(allowedPeers);
    this.linkLabels = { ...linkLabels };
    // Default-deny if no explicit human consent callback is wired
    this.onConsentRequest =
      typeof onConsentRequest === "function" ? onConsentRequest : async () => false;
    this.auditLog = [];
  }

  /**
   * Enforce allow-list + explicit visitor consent before calling a peer network.
   */
  async authorizePeerCall({ peerUrl, callerAgent, payloadSummary }) {
    if (!this.allowedPeers.has(peerUrl)) {
      const record = {
        type: "peer_call",
        target: peerUrl,
        callerAgent,
        approved: false,
        reason: "Peer URL is not in manifest allowed_peers",
        timestamp: new Date().toISOString(),
      };
      this.auditLog.push(record);
      return record;
    }

    const sanitizedSummary = redactSensitiveText(payloadSummary);
    const label = this.linkLabels[peerUrl] || peerUrl;
    const approved = Boolean(
      await this.onConsentRequest({
        kind: "cross_network_call",
        target: peerUrl,
        label,
        callerAgent,
        payloadSummary: sanitizedSummary,
      })
    );

    const record = {
      type: "peer_call",
      target: peerUrl,
      label,
      callerAgent,
      approved,
      reason: approved ? "Explicitly approved by user" : "Denied by user",
      sanitizedPayload: sanitizedSummary,
      timestamp: new Date().toISOString(),
    };
    this.auditLog.push(record);
    return record;
  }

  /**
   * Enforce explicit consent for sensitive WebMCP actions.
   */
  async authorizeAction({ actionName, sensitivity, argumentsSummary }) {
    if (sensitivity === "read_only") {
      const record = {
        type: "webmcp_action",
        target: actionName,
        approved: true,
        reason: "Read-only local WebMCP action",
        timestamp: new Date().toISOString(),
      };
      this.auditLog.push(record);
      return record;
    }

    const approved = Boolean(
      await this.onConsentRequest({
        kind: "sensitive_action",
        target: actionName,
        label: `WebMCP Action: ${actionName}`,
        payloadSummary: redactSensitiveText(argumentsSummary || ""),
      })
    );

    const record = {
      type: "webmcp_action",
      target: actionName,
      approved,
      reason: approved ? "Explicitly approved by user" : "Denied by user",
      timestamp: new Date().toISOString(),
    };
    this.auditLog.push(record);
    return record;
  }
}
