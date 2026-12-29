# DoraHacks Submission Pack: Stellar Hacks: Full Orbit

## Project Name
`stellar-agent-rail`

## Tagline (One-Liner)
Post-quantum hardened autonomous AI agent payment (HTTP 402 x402) and Horizon/Soroban preflight rail for Stellar: TypeScript SDK, 9-tool stdio MCP server, NIST FIPS 203/204 hybrid security layer, CLI, and live interactive workbench.

## Links
- **GitHub Repository:** `https://github.com/cy53rg/stellar-agent-rail`
- **Live Interactive Workbench (GitHub Pages):** `https://cy53rg.github.io/stellar-agent-rail/`
- **Playable Demo Walkthrough:** `https://cy53rg.github.io/stellar-agent-rail/#demo`
- **On-Chain Stellar Testnet Proof JSON:** `https://github.com/cy53rg/stellar-agent-rail/blob/main/docs/TESTNET_PROOF.json`
- **Live Verified Testnet Tx #1 (2.5 XLM x402 Market Oracle):** `https://stellar.expert/explorer/testnet/tx/03ec9393834c662f4ce396047282c62bd408f3679cb765e497a92952c3d8ed11`
- **Live Verified Testnet Tx #2 (1.25 XLM x402 Soroban Audit):** `https://stellar.expert/explorer/testnet/tx/d51d90e527b2025895a117f837931f241ab275a23f8e02f3d6a2abe7d929f2a3`

## Problem Statement
Autonomous AI agents are rapidly becoming first-class economic actors paying for APIs, data feeds, inference, and smart contract audits. Stellar's 5-second finality, sub-cent fees, and native multi-asset support (XLM, USDC, custom regulated assets) make it an ideal settlement network for agent commerce, yet developers currently lack two foundational building blocks:

1. **Pre-payment safety checks (Preflight):** Agents need programmatic verification before submitting funds on Stellar: Is the counterparty account funded? Does it have enough XLM base reserve headroom (`(2 + subentries + sponsoring - sponsored) * 0.5 XLM`)? Does it hold an authorized trustline for USDC with enough receiving capacity? Does the asset issuer have `auth_clawback_enabled` or `auth_required` flags? Are multi-sig thresholds satisfied?
2. **Standards-based API monetization (HTTP 402 x402):** API providers need drop-in middleware that issues deterministic HTTP `402 Payment Required` challenges cryptographically bound to Stellar's 28-byte `MEMO_TEXT`, builds SEP-0007 `web+stellar:pay` URIs, verifies settled transactions on Horizon using exact integer stroop math, and guarantees crash-safe replay protection.

## Solution Overview
`stellar-agent-rail` delivers a complete, production-structured TypeScript toolkit for Stellar AI agents:

- **Horizon & Soroban Preflight Engine (`src/horizon/preflight.ts`):** Live `preflightNetwork`, `preflightSorobanHealth`, `preflightStellarAccount`, and `preflightStellarAsset` producing structured `PASS / WARN / FAIL` verdicts across Testnet and Mainnet.
- **Stellar x402 Payment Rail (`src/x402/index.ts`):**
  - `createStellarX402Challenge` with deterministic 28-byte ASCII `MEMO_TEXT` (`x402:<23-hex>` SHA-256 binding) and SEP-0007 payment URIs.
  - `verifyStellarX402Payment` checking Horizon `/transactions/{hash}` and `/operations` (`payment`, `path_payment_strict_receive`, `path_payment_strict_send`, `create_account`) using `BigInt` stroop arithmetic and constant-time memo verification.
  - `FileReplayStore` using atomic temp-file + rename persistence to block replay attacks across process restarts.
  - `withStellarX402` standard Web Fetch middleware turning any API route into a Stellar-monetized agent endpoint.
- **9-Tool stdio MCP Server (`src/mcp/server.ts`):** Ready for Claude Desktop, Cursor, and autonomous agent frameworks (`stellar_preflight_network`, `stellar_preflight_account`, `stellar_preflight_asset`, `stellar_x402_challenge`, `stellar_x402_verify`, `stellar_build_payment_uri`, `stellar_soroban_health`, `stellar_pq_readiness`, `stellar_pq_attest_receipt`).
- **Post-Quantum Security & Cryptographic Agility (`src/pq/index.ts`, `cbom.json`):** Ships native NIST FIPS 203 (`X25519+ML-KEM-768` + `AES-256-GCM`) HNDL-resistant envelope encryption for sensitive settlement logs, hybrid NIST FIPS 204 (`Ed25519+ML-DSA-65`) receipt co-signing with compact 32-byte `SHA3-256` `X-PQ-Commitment` HTTP headers (staying strictly inside 8 KB header budgets), zero-dependency `WOTS-SHA3-256` hash-based fallback, deterministic `PASS / WARN / FAIL` Stellar quantum-readiness auditing, and a CI-verified CycloneDX 1.6 `cbom.json`.
- **CLI & Ephemeral Testnet Demo (`src/cli/index.ts`):** Run `stellar-agent-rail testnet-demo` to execute a full live Friendbot -> Preflight -> Signed Payment -> Horizon x402 Verification loop in one command.
- **Zero-Backend Interactive Workbench (`web/index.html`):** Hosted on GitHub Pages so judges can test live Horizon/Soroban telemetry, inspect accounts/USDC issuer risk, generate x402 challenges, and verify our live Testnet transactions directly in the browser.

## Live Stellar Testnet Verification Evidence
Executed against Stellar Testnet Protocol 30 (`horizon-testnet.stellar.org` and `soroban-testnet.stellar.org`):
- **Agent Payer Public Key:** `GAXYSXPV4MOPK5KZEOU6F36PJ6A5SJ2D43HCUAYOW4LKVIXTB6UYABWP`
- **Merchant Provider Public Key:** `GDNDEY53XPY36HM43D7QMPSODN6FPHHXWRWF4E26BCCUT7WQQGBHWSFF`
- **Tx #1:** `03ec9393834c662f4ce396047282c62bd408f3679cb765e497a92952c3d8ed11` (Ledger `#6489144`, `2.5000000 XLM`, Memo `x402:9b22dd9c640f4b9eb6b9e07`)
- **Tx #2:** `d51d90e527b2025895a117f837931f241ab275a23f8e02f3d6a2abe7d929f2a3` (Ledger `#6489145`, `1.2500000 XLM`, Memo `x402:83d36f574697b312aaab02c`)
- **Replay Protection Verified:** Re-submitting Tx #1 to `verifyStellarX402Payment` with `FileReplayStore` was deterministically rejected.
- **Web Fetch Middleware Verified:** Unpaid request returned `HTTP 402` with `WWW-Authenticate: X402`; retry with Tx #1 returned `HTTP 200` with `X-Payment-Verified: true`.

## Tech Stack
- TypeScript 5.8 (strict mode, ESM)
- `@stellar/stellar-sdk` v13
- `@modelcontextprotocol/sdk` v1.12 (`StdioServerTransport` + `InMemoryTransport` E2E tests)
- `zod` v3.24
- `vitest` v3.2 (26 passing unit + E2E tests including NIST FIPS 203/204 PQ tamper/downgrade/budget checks, TOCTOU concurrent replay lock, anti-memo-spoofing, and cross-resource challenge replay guards)
- GitHub Actions CI + GitHub Pages

## Team
MeshFrontLab (`cy53rg`)
