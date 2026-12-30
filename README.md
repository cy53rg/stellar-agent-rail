# stellar-agent-rail

[![CI](https://github.com/cy53rg/stellar-agent-rail/actions/workflows/ci.yml/badge.svg)](https://github.com/cy53rg/stellar-agent-rail/actions/workflows/ci.yml)
[![Pages](https://github.com/cy53rg/stellar-agent-rail/actions/workflows/pages.yml/badge.svg)](https://cy53rg.github.io/stellar-agent-rail/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Check a Stellar payment before an AI agent sends it, and charge agents for API calls once the payment has really arrived.

- **Who it is for:** developers whose agents pay in XLM or USDC, and API owners who want to charge per request.
- **Before paying:** checks that the account exists, can receive the asset, keeps its reserve. It also reports whether the issuer can freeze or claw back the asset.
- **Getting paid:** answers an unpaid request with HTTP 402, then unlocks it only when the matching payment is found on Stellar. With the replay store switched on, as in the API example below, a used payment is refused the second time.

## How to run

You need Node.js 24 or newer. No wallet, key or environment variable is required.

```bash
git clone https://github.com/cy53rg/stellar-agent-rail
cd stellar-agent-rail
npm ci
npm run build
node dist/cli/index.js testnet-demo
```

The last command creates two throwaway testnet accounts, checks them, issues a payment request, sends a real testnet payment and verifies it on Horizon. It prints a Stellar Expert link so you can confirm the payment yourself. `npm test` runs the 28 automated tests.

## What is finished and what is not

- **Works today on testnet:** account, trustline and issuer checks, payment requests, payment verification, replay protection, the command line tool, the 9 MCP tools and the browser workbench.
- **No Soroban contract:** this project uses Stellar payments and memos, so there is no contract ID. The transaction links below are the on-chain proof.
- **Runs off chain:** the post-quantum receipts are signed and checked in Node.js, not by the network. Stellar transactions are still signed with Ed25519.
- **Not done yet:** it is not published on npm, has not had an outside security audit, and has not been used with real money.

**Live Interactive Workbench:** [https://cy53rg.github.io/stellar-agent-rail/](https://cy53rg.github.io/stellar-agent-rail/)  
**Maintained by:** MeshFrontLab

## Why stellar-agent-rail?

Autonomous agents settling on Stellar face two critical failure modes that traditional wallet wrappers ignore:

1. **Pre-payment blind spots:** Sending XLM or USDC/USDT to an unfunded Stellar address, an account without an authorized trustline, an account near its trustline limit, a locked multi-sig account, or a clawback-flagged asset issuer leads to failed transactions, trapped funds, or silent compliance exposure.
2. **Unbound HTTP monetization:** APIs charging AI agents per call need deterministic HTTP `402 Payment Required` challenges bound cryptographically to Stellar's 28-byte `MEMO_TEXT`, exact integer stroop verification (`10_000_000` stroops = 1 unit, zero floating-point drift), and crash-safe replay protection across server restarts.

`stellar-agent-rail` solves both in a single strict TypeScript package.

## Live Stellar Testnet Proof (Verified On-Chain)

Every payment and preflight check in this repository was executed live against **Stellar Testnet** (`Protocol 30`, Horizon + Soroban RPC) via [`scripts/live-testnet-proof.mjs`](scripts/live-testnet-proof.mjs). Full public-only JSON telemetry is committed in [`docs/TESTNET_PROOF.json`](docs/TESTNET_PROOF.json).

| Artifact | Value / Status | Explorer Link |
| :--- | :--- | :--- |
| **Network Preflight** | `PASS` (Horizon ledger `#6489140`, Soroban RPC `healthy`) | `horizon-testnet.stellar.org` |
| **Agent Payer Account** | `GAXYSXPV4MOPK5KZEOU6F36PJ6A5SJ2D43HCUAYOW4LKVIXTB6UYABWP` | [Account on Stellar.Expert](https://stellar.expert/explorer/testnet/account/GAXYSXPV4MOPK5KZEOU6F36PJ6A5SJ2D43HCUAYOW4LKVIXTB6UYABWP) |
| **Merchant Provider Account** | `GDNDEY53XPY36HM43D7QMPSODN6FPHHXWRWF4E26BCCUT7WQQGBHWSFF` | [Account on Stellar.Expert](https://stellar.expert/explorer/testnet/account/GDNDEY53XPY36HM43D7QMPSODN6FPHHXWRWF4E26BCCUT7WQQGBHWSFF) |
| **Testnet USDC Preflight** | `PASS` (`centre.io`, 267,637 authorized holders) | [USDC on Stellar.Expert](https://stellar.expert/explorer/testnet/asset/USDC-GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5) |
| **Live Tx #1 (Market Oracle, 2.5 XLM)** | `03ec9393834c662f4ce396047282c62bd408f3679cb765e497a92952c3d8ed11` (Ledger `#6489144`, Memo `x402:9b22dd9c640f4b9eb6b9e07`, Replay Blocked: `true`) | [Tx #1 on Stellar.Expert](https://stellar.expert/explorer/testnet/tx/03ec9393834c662f4ce396047282c62bd408f3679cb765e497a92952c3d8ed11) |
| **Live Tx #2 (Soroban Audit, 1.25 XLM)** | `d51d90e527b2025895a117f837931f241ab275a23f8e02f3d6a2abe7d929f2a3` (Ledger `#6489145`, Memo `x402:83d36f574697b312aaab02c`) | [Tx #2 on Stellar.Expert](https://stellar.expert/explorer/testnet/tx/d51d90e527b2025895a117f837931f241ab275a23f8e02f3d6a2abe7d929f2a3) |
| **Web Fetch `withStellarX402` E2E** | Unpaid -> `HTTP 402`, Live Tx #1 Header -> `HTTP 200` (`X-Payment-Verified: true`) | Verified in `docs/TESTNET_PROOF.json` |

## Architecture

```
AI Agent / MCP Client (Claude, Cursor, Custom Agent)
        |
        +--> 9-Tool stdio MCP Server (src/mcp/server.ts)
        +--> TypeScript SDK & Web Fetch Middleware (src/x402/index.ts, src/horizon/preflight.ts)
        +--> CLI (src/cli/index.ts)
        |
        v
  [ Pre-Pay Guardrails ]                 [ HTTP 402 x402 Settlement Rail ]
  - Ed25519 StrKey validation            - Deterministic 28-byte MEMO_TEXT (x402:<23-hex>)
  - Exact XLM base reserve math          - SEP-0007 web+stellar:pay URI builder
  - USDC/custom trustline & headroom     - BigInt stroop operation summation
  - Clawback / auth_required flags       - Constant-time memo verification
  - Multi-sig signer threshold checks    - Crash-safe atomic FileReplayStore
        |                                        |
        +-------------------+--------------------+
                            v
       Stellar Horizon REST API + Soroban JSON-RPC (Testnet & Mainnet)
```

## Quick Start

```bash
npm install
npm run typecheck
npm run build
npm test
```

Run a fresh live ephemeral Stellar Testnet roundtrip (funds two fresh ephemeral accounts via Friendbot, runs preflight, submits a real x402 memo payment, and verifies it):

```bash
node dist/cli/index.js testnet-demo
```

## SDK Usage

### 1. Pre-Pay Account, Trustline & Asset Preflight

```ts
import {
  preflightNetwork,
  preflightStellarAccount,
  preflightStellarAsset
} from "stellar-agent-rail";

const net = await preflightNetwork({ network: "testnet" });
console.log(net.verdict, net.horizon?.latestLedger, net.soroban.status);

const account = await preflightStellarAccount({
  accountId: "GDNDEY53XPY36HM43D7QMPSODN6FPHHXWRWF4E26BCCUT7WQQGBHWSFF",
  network: "testnet",
  asset: "USDC",
  requiredAmount: "5.0000000",
  role: "recipient"
});
console.log(account.verdict, account.xlm.availableSpendable, account.assetCheck);

const usdc = await preflightStellarAsset({ asset: "USDC", network: "mainnet" });
console.log(usdc.verdict, usdc.homeDomain, usdc.riskFlags);
```

### 2. Monetize Any Web Fetch API Route with `withStellarX402`

```ts
import { FileReplayStore, withStellarX402 } from "stellar-agent-rail";

const replayStore = new FileReplayStore("./.stellar-x402-replay.json");

export const GET = withStellarX402(
  async (_request, receipt) => {
    return Response.json({
      signal: "BULLISH",
      settledTx: receipt.txHash,
      ledger: receipt.ledger
    });
  },
  {
    recipient: "GDNDEY53XPY36HM43D7QMPSODN6FPHHXWRWF4E26BCCUT7WQQGBHWSFF",
    amount: "0.25",
    asset: "USDC",
    network: "mainnet",
    replayStore
  }
);
```

## 9-Tool stdio MCP Server

Register in Claude Desktop, Cursor, or any MCP-compatible host:

```json
{
  "mcpServers": {
    "stellar-agent-rail": {
      "command": "node",
      "args": ["/path/to/stellar-agent-rail/dist/mcp/server.js"]
    }
  }
}
```

### Available MCP Tools

| Tool Name | Purpose |
| :--- | :--- |
| `stellar_preflight_network` | Live Horizon + Soroban RPC health, protocol version, passphrase, and ledger lag |
| `stellar_preflight_account` | Funding, exact XLM base reserve, trustline authorization/headroom, flags, multi-sig thresholds |
| `stellar_preflight_asset` | Issuer existence, `auth_required` / `auth_revocable` / `auth_clawback_enabled`, `home_domain`, holder count |
| `stellar_x402_challenge` | Issue HTTP 402 challenge bound to deterministic 28-byte `MEMO_TEXT` and SEP-0007 URI |
| `stellar_x402_verify` | Verify Stellar tx hash against Horizon (exact stroops, asset, memo, freshness, replay store) |
| `stellar_build_payment_uri` | Build standards-compliant SEP-0007 `web+stellar:pay` URIs |
| `stellar_soroban_health` | Query Soroban RPC `getHealth` and `getLatestLedger` |
| `stellar_pq_readiness` | Assess Post-Quantum readiness (`PASS / WARN / FAIL`), Ed25519 key exposure, HNDL posture, and payload budgets |
| `stellar_pq_attest_receipt` | Generate and verify NIST FIPS 204 hybrid `Ed25519+ML-DSA-65` (or `WOTS-SHA3-256`) receipts and 32-byte `SHA3-256` `pqCommitment` |

## CLI Reference

```bash
# Start stdio MCP server
node dist/cli/index.js serve

# Preflight Horizon + Soroban RPC
node dist/cli/index.js preflight-network --network testnet

# Preflight an account for USDC payout readiness
node dist/cli/index.js preflight-account GDNDEY53XPY36HM43D7QMPSODN6FPHHXWRWF4E26BCCUT7WQQGBHWSFF --network testnet --asset USDC --amount 10

# Inspect canonical USDC issuer flags and adoption
node dist/cli/index.js preflight-asset USDC --network mainnet

# Create an HTTP 402 x402 challenge
node dist/cli/index.js x402-challenge --recipient GDNDEY53XPY36HM43D7QMPSODN6FPHHXWRWF4E26BCCUT7WQQGBHWSFF --amount 2.5 --asset XLM --resource /api/v1/oracle

# Verify our recorded testnet payment from 28 December 2026.
# Payments older than one hour are refused by default, so this example allows one year.
node dist/cli/index.js x402-verify --tx 03ec9393834c662f4ce396047282c62bd408f3679cb765e497a92952c3d8ed11 --recipient GDNDEY53XPY36HM43D7QMPSODN6FPHHXWRWF4E26BCCUT7WQQGBHWSFF --amount 2.5 --memo x402:9b22dd9c640f4b9eb6b9e07 --network testnet --max-age 31536000
```

## Post-Quantum Security & Precision Guarantees

- **NIST FIPS 203/204 Hybrid Cryptography (`src/pq/index.ts`):** Native zero-dependency `X25519+ML-KEM-768` + `HKDF-SHA-256` + `AES-256-GCM` HNDL-resistant envelope encryption, hybrid `Ed25519+ML-DSA-65` x402 settlement receipt co-signing with 32-byte `SHA3-256` `pqCommitment` HTTP headers (`X-PQ-Commitment`, `X-Crypto-Version: 1`), and zero-dependency `WOTS-SHA3-256` hash-based fallback signatures.
- **Cryptographic Bill of Materials ([`cbom.json`](cbom.json)):** CycloneDX 1.6 inventory validated automatically in CI alongside 1-bit tamper rejection, algorithm-downgrade rejection, and cookie/HTTP-header payload-size budget assertions.
- **Zero floating-point math:** All XLM and credit asset amounts are converted to integer `BigInt` stroops (`1 unit = 10,000,000 stroops`).
- **Constant-time memo comparison:** Uses `node:crypto` `timingSafeEqual` on UTF-8 byte buffers.
- **Atomic crash-safe replay store:** `FileReplayStore` writes to a PID-scoped temporary file and atomically renames over the target JSON file so redeemed transaction hashes cannot be replayed after a crash or restart.
- **No secret keys persisted:** The live proof script and `testnet-demo` generate ephemeral keypairs strictly in memory and never log or write secret seeds.

## License

MIT License. Copyright (c) 2026 MeshFrontLab.
