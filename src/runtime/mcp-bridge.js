/**
 * Local WebMCP Action Bridge for browser-native agent tool execution.
 * Operates strictly inside the current tab with zero server dependencies.
 */

import { containsSensitivePattern, redactObject, redactSensitiveText } from "./consent-guard.js";

const SEMVER_RE = /\bv?(\d+\.\d+\.\d+(?:-[a-z0-9.]+)?)\b/i;
const TEST_RATIO_RE = /(\d+)\s*\/\s*(\d+)\s*tests?/i;

function hasPositiveFlag(text, positiveRe, negatedRe) {
  if (negatedRe.test(text)) {
    // Strip negated phrases before checking for an actual positive occurrence
    const stripped = text.replace(new RegExp(negatedRe.source, "gi"), " ");
    return positiveRe.test(stripped);
  }
  return positiveRe.test(text);
}

export class WebMcpBridge {
  constructor(consentGuard) {
    this.consentGuard = consentGuard;
    this.tools = new Map([
      [
        "inspect_release_manifest",
        {
          sensitivity: "read_only",
          execute: (args) => this._inspectReleaseManifest(args),
        },
      ],
      [
        "export_readiness_report",
        {
          sensitivity: "user_consent_required",
          execute: (args) => this._exportReadinessReport(args),
        },
      ],
    ]);
  }

  async invoke(toolName, args = {}) {
    const tool = this.tools.get(toolName);
    if (!tool) {
      throw new Error(`Unknown WebMCP tool: ${toolName}`);
    }
    const auth = await this.consentGuard.authorizeAction({
      actionName: toolName,
      sensitivity: tool.sensitivity,
      argumentsSummary: redactSensitiveText(JSON.stringify(args).slice(0, 240)),
    });
    if (!auth.approved) {
      return { ok: false, blocked: true, reason: auth.reason };
    }
    const result = await tool.execute(args);
    return { ok: true, blocked: false, result };
  }

  _inspectReleaseManifest({ query = "" }) {
    const text = String(query);
    const versionMatch = text.match(SEMVER_RE);
    const testMatch = text.match(TEST_RATIO_RE);
    const version = versionMatch ? versionMatch[1] : "unspecified";
    const isPreRelease = /-(?:rc|alpha|beta)/i.test(version);
    const hasMigration = hasPositiveFlag(
      text,
      /\bmigration\b|\bschema\b/i,
      /\b(?:no|0|zero|without)\s+(?:db\s+|database\s+)?(?:migrations?|schema\s+changes?)\b/i
    );
    const hasSkippedTests = hasPositiveFlag(
      text,
      /\bskipped?\b|\bdisabled?\b/i,
      /\b(?:no|0|zero|without)\s+(?:skipped?|disabled?)\s+(?:[a-z]+\s+)?tests?\b/i
    );
    const hasPendingRotation = hasPositiveFlag(
      text,
      /\bpending\b[^.,;\n]*\b(?:token|secret|key|rotation)\b/i,
      /\b(?:no|0|zero|without)\s+pending\b[^.,;\n]*\b(?:token|secret|key|rotation)s?\b/i
    );
    const mentionsPayments = /\bpayment|checkout|billing|financial\b/i.test(text);
    const sensitiveLeakInInput = containsSensitivePattern(text);

    let testPassRate = null;
    let invalidTestRatio = false;
    if (testMatch) {
      const passed = Number(testMatch[1]);
      const total = Number(testMatch[2]);
      if (total <= 0 || passed > total) {
        invalidTestRatio = true;
        testPassRate = 0;
      } else {
        testPassRate = Number(((passed / total) * 100).toFixed(1));
      }
    }

    return {
      version,
      isPreRelease,
      hasMigration,
      hasSkippedTests,
      hasPendingRotation,
      mentionsPayments,
      testPassRate,
      invalidTestRatio,
      sensitiveLeakInInput,
      sanitizedExcerpt: redactSensitiveText(text).slice(0, 180),
    };
  }

  _exportReadinessReport({ report = {} }) {
    const scrubbedReport = redactObject(report);
    return {
      format: "application/json",
      filename: `release-readiness-${Date.now()}.json`,
      content: JSON.stringify(scrubbedReport, null, 2),
    };
  }
}
