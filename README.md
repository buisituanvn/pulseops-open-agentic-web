# PulseOps — Open Agentic Release & Compliance Readiness Hub

An open-source, browser-native multi-agent web application conforming to the **World Wide Agentic Web (WWAW) Minimum Viable Specification** for the Cognizant × Devpost Open Agentic Web Challenge.

## WWAW MVP Spec Compliance

1. **Public Declarative Manifest & Networks (Data-Only JSON):**
   - `src/.well-known/agent-manifest.json` (canonical WWAW MVP discovery path, synced with `src/agent-manifest.json`) — Site-level manifest declaring `name`, `front_man`, `network`, `peer_policy`, `allowed_peers`, `link_labels`, WebMCP `actions`, and `sample_queries`.
   - `src/.nojekyll` — Ensures GitHub Pages serves the `.well-known/` directory without Jekyll filtering.
   - `src/networks/release-readiness.network.json` — Multi-agent graph (`release_coordinator`, `dependency_auditor`, `compliance_reviewer`) with JSON Schema inputs and `max_steps = 8`.
   - `src/networks/peer-security-advisor.network.json` — Independent peer network invoked only after explicit user consent.
2. **Zero-Backend Browser ES-Module Runtime (`src/runtime/`):**
   - `wwaw-runtime.js` — Schema validator, bounded multi-agent orchestrator, and CRUSE-style card generator.
   - `consent-guard.js` — Default-deny allow-list + User-in-the-Loop consent gate + Zero-Trust sensitive-data scrubber.
   - `mcp-bridge.js` — Local WebMCP tool bridge separating `read_only` actions from `user_consent_required` actions.
3. **Visitor-Controlled Inference (BYOK) & CORS Static Hosting:**
   - Runs immediately in **Local Deterministic** mode with zero API key needed, or accepts a visitor's own OpenAI-compatible key strictly in tab memory (never stored on disk, never sent to peer networks).
   - Ships with `src/vercel.json` and `src/_headers` exposing `Access-Control-Allow-Origin: *` for `.json` agent manifests.

## Run Locally & Test

```bash
# Run automated runtime & security test suite (Node.js 20+ / 24+)
node --test tests/wwaw-runtime.test.mjs

# Preview the static web app locally in Chrome/Edge
python -m http.server 8080 --directory src
# Open http://localhost:8080
```

## Deploy to GitHub Pages or Vercel (Zero Build Step)

- **GitHub Pages:** Point Pages root to `src/` (or copy `src/*` including `.nojekyll` and `.well-known/` to repo root) on your public GitHub repository.
- **Vercel:** Import the GitHub repo and set **Root Directory** to `src` — `vercel.json` automatically configures public CORS headers for `/.well-known/agent-manifest.json`, `/agent-manifest.json`, and `/networks/*.json`.

## License

Licensed under the [Apache License 2.0](./LICENSE).
