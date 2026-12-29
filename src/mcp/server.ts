#!/usr/bin/env node
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import {
  preflightNetwork,
  preflightSorobanHealth,
  preflightStellarAccount,
  preflightStellarAsset,
  type FetchLike
} from "../horizon/preflight.js";
import {
  buildStellarPaymentUri,
  createStellarX402Challenge,
  MemoryReplayStore,
  verifyStellarX402Payment,
  type ReplayStore
} from "../x402/index.js";
import {
  checkPqPayloadBudget,
  detectPqCapabilities,
  evaluatePqReadiness,
  generateHybridSigningKeys,
  signHybridMlDsaReceipt,
  signHybridWotsReceipt,
  verifyHybridMlDsaReceipt,
  verifyHybridWotsReceipt
} from "../pq/index.js";

const networkSchema = z.enum(["testnet", "mainnet"]).default("testnet");

export interface StellarMcpServerOptions {
  fetchImpl?: FetchLike;
  replayStore?: ReplayStore;
  horizonUrl?: string;
  sorobanRpcUrl?: string;
}

export function createStellarMcpServer(options?: StellarMcpServerOptions): McpServer {
  const replayStore = options?.replayStore ?? new MemoryReplayStore();
  const fetchImpl = options?.fetchImpl;

  const server = new McpServer({
    name: "stellar-agent-rail",
    version: "0.2.0"
  });

  server.tool(
    "stellar_preflight_network",
    "Check live Stellar Horizon and Soroban RPC health, protocol version, passphrase, and ledger sync lag.",
    {
      network: networkSchema.describe("Stellar network: testnet or mainnet")
    },
    async ({ network }) => {
      const result = await preflightNetwork({
        network,
        horizonUrl: options?.horizonUrl,
        sorobanRpcUrl: options?.sorobanRpcUrl,
        fetchImpl
      });
      return {
        content: [{ type: "text", text: JSON.stringify(result, null, 2) }]
      };
    }
  );

  server.tool(
    "stellar_preflight_account",
    "Run pre-payment Stellar account verification: funding status, XLM base reserve headroom, asset trustline authorization, clawback flags, and multi-sig thresholds.",
    {
      accountId: z.string().describe("G-prefixed Stellar Ed25519 public key"),
      network: networkSchema.describe("Stellar network: testnet or mainnet"),
      asset: z
        .string()
        .optional()
        .describe("Optional asset to inspect: XLM, USDC, or CODE:GISSUER"),
      requiredAmount: z
        .string()
        .optional()
        .describe("Optional decimal payment amount to check against balance or trustline headroom"),
      role: z
        .enum(["payer", "recipient"])
        .default("recipient")
        .describe("Whether the account is paying or receiving")
    },
    async ({ accountId, network, asset, requiredAmount, role }) => {
      const result = await preflightStellarAccount({
        accountId,
        network,
        asset,
        requiredAmount,
        role,
        horizonUrl: options?.horizonUrl,
        fetchImpl
      });
      return {
        content: [{ type: "text", text: JSON.stringify(result, null, 2) }]
      };
    }
  );

  server.tool(
    "stellar_preflight_asset",
    "Inspect a Stellar asset and its issuer account for compliance/risk flags (auth_required, auth_revocable, auth_clawback_enabled), home_domain, and circulating holder count.",
    {
      asset: z.string().describe("Asset specifier: XLM, USDC, or CODE:GISSUER"),
      network: networkSchema.describe("Stellar network: testnet or mainnet")
    },
    async ({ asset, network }) => {
      const result = await preflightStellarAsset({
        asset,
        network,
        horizonUrl: options?.horizonUrl,
        fetchImpl
      });
      return {
        content: [{ type: "text", text: JSON.stringify(result, null, 2) }]
      };
    }
  );

  server.tool(
    "stellar_x402_challenge",
    "Create an HTTP 402 x402 payment challenge bound to a deterministic 28-byte Stellar MEMO_TEXT hash and SEP-0007 payment URI.",
    {
      recipient: z.string().describe("Merchant Stellar Ed25519 public key (G...)"),
      amount: z.string().describe("Decimal payment amount with up to 7 fractional digits"),
      asset: z.string().default("XLM").describe("Asset: XLM, USDC, or CODE:GISSUER"),
      resource: z.string().describe("Protected API path or resource identifier"),
      network: networkSchema.describe("Stellar network: testnet or mainnet"),
      ttlSeconds: z
        .number()
        .int()
        .min(1)
        .max(86400)
        .default(300)
        .describe("Challenge validity window in seconds")
    },
    async ({ recipient, amount, asset, resource, network, ttlSeconds }) => {
      const result = createStellarX402Challenge({
        recipient,
        amount,
        asset,
        resource,
        network,
        ttlSeconds
      });
      return {
        content: [{ type: "text", text: JSON.stringify(result, null, 2) }]
      };
    }
  );

  server.tool(
    "stellar_x402_verify",
    "Verify a Stellar transaction hash against Horizon for x402 settlement (memo binding, exact stroop amount, asset match, freshness, and replay protection).",
    {
      txHash: z.string().describe("64-character hex Stellar transaction hash"),
      recipient: z.string().describe("Expected recipient Stellar public key (G...)"),
      amount: z.string().describe("Minimum required decimal payment amount"),
      memo: z.string().describe("Expected 28-byte x402 text memo"),
      asset: z.string().default("XLM").describe("Expected asset: XLM, USDC, or CODE:GISSUER"),
      network: networkSchema.describe("Stellar network: testnet or mainnet"),
      maxLedgerAgeSeconds: z
        .number()
        .int()
        .min(10)
        .max(86400)
        .default(3600)
        .describe("Maximum allowed age of ledger confirmation in seconds")
    },
    async ({ txHash, recipient, amount, memo, asset, network, maxLedgerAgeSeconds }) => {
      const result = await verifyStellarX402Payment({
        txHash,
        recipient,
        amount,
        memo,
        asset,
        network,
        maxLedgerAgeSeconds,
        replayStore,
        horizonUrl: options?.horizonUrl,
        fetchImpl
      });
      return {
        content: [{ type: "text", text: JSON.stringify(result, null, 2) }]
      };
    }
  );

  server.tool(
    "stellar_build_payment_uri",
    "Build a standards-compliant SEP-0007 web+stellar:pay URI for agent wallets and human handoff.",
    {
      destination: z.string().describe("Destination Stellar public key (G...)"),
      amount: z.string().describe("Decimal payment amount"),
      asset: z.string().default("XLM").describe("Asset: XLM, USDC, or CODE:GISSUER"),
      memo: z.string().optional().describe("Optional UTF-8 text memo (max 28 bytes)"),
      message: z.string().optional().describe("Optional human-readable payment message"),
      network: networkSchema.describe("Stellar network: testnet or mainnet")
    },
    async ({ destination, amount, asset, memo, message, network }) => {
      const paymentUri = buildStellarPaymentUri({
        destination,
        amount,
        asset,
        memo,
        message,
        network
      });
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify({ destination, amount, asset, memo, network, paymentUri }, null, 2)
          }
        ]
      };
    }
  );

  server.tool(
    "stellar_soroban_health",
    "Query Stellar Soroban RPC getHealth and getLatestLedger to confirm smart contract RPC readiness.",
    {
      network: networkSchema.describe("Stellar network: testnet or mainnet")
    },
    async ({ network }) => {
      const result = await preflightSorobanHealth({
        network,
        sorobanRpcUrl: options?.sorobanRpcUrl,
        fetchImpl
      });
      return {
        content: [{ type: "text", text: JSON.stringify(result, null, 2) }]
      };
    }
  );

  server.tool(
    "stellar_pq_readiness",
    "Assess Post-Quantum (NIST FIPS 203/204) cryptographic readiness, Ed25519 key exposure, HNDL encryption posture, and migration milestones for a Stellar account or agent rail.",
    {
      accountId: z.string().describe("G-prefixed Stellar Ed25519 public key"),
      isSmartAccount: z.boolean().default(false).describe("Whether account uses Soroban smart account or rotatable multi-sig"),
      outboundTxCount: z.number().int().min(0).default(0).describe("Number of prior outbound transactions"),
      hasHybridReceipts: z.boolean().default(true).describe("Whether hybrid Ed25519+ML-DSA-65 receipts are active"),
      tlsHybridKex: z.boolean().default(true).describe("Whether TLS 1.3 X25519MLKEM768 is active")
    },
    async ({ accountId, isSmartAccount, outboundTxCount, hasHybridReceipts, tlsHybridKex }) => {
      const result = evaluatePqReadiness({
        address: accountId,
        isSmartAccount,
        outboundTxCount,
        hasHybridReceipts,
        hasCbom: true,
        tlsHybridKex
      });
      return {
        content: [{ type: "text", text: JSON.stringify(result, null, 2) }]
      };
    }
  );

  server.tool(
    "stellar_pq_attest_receipt",
    "Generate and self-verify a Post-Quantum settlement attestation (native Ed25519+ML-DSA-65 when supported, with zero-dependency Ed25519+WOTS+-SHA256 fallback) plus 32-byte SHA3-256 pqCommitment.",
    {
      txHash: z.string().describe("64-character hex Stellar transaction hash"),
      recipient: z.string().describe("Merchant Stellar public key (G...)"),
      amount: z.string().describe("Settled decimal amount"),
      asset: z.string().default("XLM").describe("Settled asset code"),
      network: networkSchema.describe("Stellar network: testnet or mainnet")
    },
    async ({ txHash, recipient, amount, asset, network }) => {
      const caps = detectPqCapabilities();
      const keys = generateHybridSigningKeys();
      const payload = { txHash, recipient, amount, asset, network };
      if (caps.nativeMlDsa65 && keys.mlDsa65) {
        const receipt = signHybridMlDsaReceipt(
          payload,
          keys.ed25519.privateKey,
          keys.mlDsa65.privateKey
        );
        const verified = verifyHybridMlDsaReceipt(
          receipt,
          keys.ed25519.publicKey,
          keys.mlDsa65.publicKey
        );
        const budget = checkPqPayloadBudget(receipt, 8192);
        return {
          content: [
            {
              type: "text",
              text: JSON.stringify(
                {
                  mode: "hybrid-ml-dsa-65",
                  verified,
                  cryptoVersion: receipt.cryptoVersion,
                  sigAlg: receipt.sigAlg,
                  pqCommitment: receipt.pqCommitment,
                  budget,
                  receipt
                },
                null,
                2
              )
            }
          ]
        };
      }
      const receipt = signHybridWotsReceipt(payload, keys.ed25519.privateKey, keys.wots);
      const verified = verifyHybridWotsReceipt(receipt, keys.ed25519.publicKey, keys.wots.publicKey);
      const budget = checkPqPayloadBudget(receipt, 8192);
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                mode: "hybrid-wots-sha256",
                verified,
                cryptoVersion: receipt.cryptoVersion,
                sigAlg: receipt.sigAlg,
                pqCommitment: receipt.pqCommitment,
                budget,
                receipt
              },
              null,
              2
            )
          }
        ]
      };
    }
  );

  return server;
}

export async function runStdioMcpServer(options?: StellarMcpServerOptions): Promise<void> {
  const server = createStellarMcpServer(options);
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

const isMain =
  process.argv[1] &&
  (process.argv[1].endsWith("server.js") || process.argv[1].endsWith("server.ts"));

if (isMain) {
  runStdioMcpServer().catch((err) => {
    console.error("Failed to start stellar-agent-rail MCP server:", err);
    process.exit(1);
  });
}
