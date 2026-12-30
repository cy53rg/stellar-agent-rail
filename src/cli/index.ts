#!/usr/bin/env node
import {
  Asset,
  BASE_FEE,
  Horizon,
  Keypair,
  Memo,
  Operation,
  TransactionBuilder
} from "@stellar/stellar-sdk";
import { getNetworkConfig, type StellarNetworkName } from "../config/networks.js";
import {
  preflightNetwork,
  preflightStellarAccount,
  preflightStellarAsset
} from "../horizon/preflight.js";
import { runStdioMcpServer } from "../mcp/server.js";
import {
  createStellarX402Challenge,
  MemoryReplayStore,
  verifyStellarX402Payment
} from "../x402/index.js";

function parseFlags(args: string[]): { positional: string[]; flags: Record<string, string> } {
  const positional: string[] = [];
  const flags: Record<string, string> = {};
  for (let i = 0; i < args.length; i += 1) {
    const token = args[i];
    if (token.startsWith("--")) {
      const key = token.slice(2);
      const next = args[i + 1];
      if (next && !next.startsWith("--")) {
        flags[key] = next;
        i += 1;
      } else {
        flags[key] = "true";
      }
    } else {
      positional.push(token);
    }
  }
  return { positional, flags };
}

function parseNetwork(raw?: string): StellarNetworkName {
  if (!raw || raw === "testnet") {
    return "testnet";
  }
  if (raw === "mainnet") {
    return "mainnet";
  }
  throw new Error(`Invalid --network "${raw}". Use "testnet" or "mainnet".`);
}

function printHelp(): void {
  console.log(`stellar-agent-rail CLI

Usage:
  stellar-agent-rail serve
  stellar-agent-rail preflight-network [--network testnet|mainnet]
  stellar-agent-rail preflight-account <accountId> [--network testnet|mainnet] [--asset XLM|USDC|CODE:ISSUER] [--amount 1.0] [--role payer|recipient]
  stellar-agent-rail preflight-asset <XLM|USDC|CODE:ISSUER> [--network testnet|mainnet]
  stellar-agent-rail x402-challenge --recipient <G...> --amount <decimal> [--asset XLM] [--resource /api/tool] [--network testnet|mainnet] [--ttl 300]
  stellar-agent-rail x402-verify --tx <hash> --recipient <G...> --amount <decimal> --memo <memo> [--asset XLM] [--network testnet|mainnet] [--max-age <seconds, default 3600>]
  stellar-agent-rail testnet-demo
`);
}

async function runTestnetDemo(): Promise<void> {
  const cfg = getNetworkConfig("testnet");
  const payer = Keypair.random();
  const merchant = Keypair.random();

  console.error("1. Funding two fresh ephemeral Stellar Testnet accounts via Friendbot...");
  const [f1, f2] = await Promise.all([
    fetch(`${cfg.friendbotUrl}?addr=${encodeURIComponent(payer.publicKey())}`),
    fetch(`${cfg.friendbotUrl}?addr=${encodeURIComponent(merchant.publicKey())}`)
  ]);
  if (!f1.ok || !f2.ok) {
    throw new Error(`Friendbot funding failed (HTTP ${f1.status} / ${f2.status}).`);
  }

  console.error("2. Running live Horizon account preflight...");
  const preflight = await preflightStellarAccount({
    accountId: payer.publicKey(),
    network: "testnet",
    asset: "XLM",
    requiredAmount: "1.5",
    role: "payer"
  });

  console.error("3. Issuing HTTP 402 x402 challenge...");
  const challenge = createStellarX402Challenge({
    recipient: merchant.publicKey(),
    amount: "1.5",
    asset: "XLM",
    resource: "/api/v1/demo-oracle",
    network: "testnet",
    ttlSeconds: 300
  });

  console.error("4. Submitting real signed Stellar Testnet transaction with 28-byte x402 memo...");
  const server = new Horizon.Server(cfg.horizonUrl);
  const sourceAccount = await server.loadAccount(payer.publicKey());
  const tx = new TransactionBuilder(sourceAccount, {
    fee: BASE_FEE,
    networkPassphrase: cfg.networkPassphrase
  })
    .addOperation(
      Operation.payment({
        destination: merchant.publicKey(),
        asset: Asset.native(),
        amount: challenge.amount
      })
    )
    .addMemo(Memo.text(challenge.memo))
    .setTimeout(60)
    .build();
  tx.sign(payer);

  const submitted = await server.submitTransaction(tx);
  const replayStore = new MemoryReplayStore();

  console.error("5. Verifying settlement receipt via verifyStellarX402Payment...");
  const verification = await verifyStellarX402Payment({
    txHash: submitted.hash,
    recipient: merchant.publicKey(),
    amount: challenge.amount,
    asset: "XLM",
    memo: challenge.memo,
    network: "testnet",
    challengeId: challenge.challengeId,
    expiresAt: challenge.expiresAt,
    replayStore
  });

  console.log(
    JSON.stringify(
      {
        network: "testnet",
        payerPublicKey: payer.publicKey(),
        merchantPublicKey: merchant.publicKey(),
        preflightVerdict: preflight.verdict,
        challenge: {
          challengeId: challenge.challengeId,
          memo: challenge.memo,
          amount: challenge.amount,
          paymentUri: challenge.paymentUri
        },
        verification
      },
      null,
      2
    )
  );
}

async function main(): Promise<void> {
  const [command, ...rest] = process.argv.slice(2);
  if (!command || command === "-h" || command === "--help") {
    printHelp();
    return;
  }

  const { positional, flags } = parseFlags(rest);

  switch (command) {
    case "serve": {
      await runStdioMcpServer();
      return;
    }
    case "preflight-network": {
      const result = await preflightNetwork({
        network: parseNetwork(flags.network)
      });
      console.log(JSON.stringify(result, null, 2));
      return;
    }
    case "preflight-account": {
      const accountId = positional[0] ?? flags.account;
      if (!accountId) {
        throw new Error("Missing <accountId> argument.");
      }
      const result = await preflightStellarAccount({
        accountId,
        network: parseNetwork(flags.network),
        asset: flags.asset,
        requiredAmount: flags.amount,
        role: flags.role === "payer" ? "payer" : "recipient"
      });
      console.log(JSON.stringify(result, null, 2));
      return;
    }
    case "preflight-asset": {
      const asset = positional[0] ?? flags.asset;
      if (!asset) {
        throw new Error("Missing <asset> argument.");
      }
      const result = await preflightStellarAsset({
        asset,
        network: parseNetwork(flags.network)
      });
      console.log(JSON.stringify(result, null, 2));
      return;
    }
    case "x402-challenge": {
      if (!flags.recipient || !flags.amount) {
        throw new Error("Required flags: --recipient <G...> --amount <decimal>");
      }
      const result = createStellarX402Challenge({
        recipient: flags.recipient,
        amount: flags.amount,
        asset: flags.asset ?? "XLM",
        resource: flags.resource ?? "/api/resource",
        network: parseNetwork(flags.network),
        ttlSeconds: flags.ttl ? Number(flags.ttl) : 300
      });
      console.log(JSON.stringify(result, null, 2));
      return;
    }
    case "x402-verify": {
      if (!flags.tx || !flags.recipient || !flags.amount || !flags.memo) {
        throw new Error(
          "Required flags: --tx <hash> --recipient <G...> --amount <decimal> --memo <memo>"
        );
      }
      const maxAge = flags["max-age"] === undefined ? undefined : Number(flags["max-age"]);
      if (maxAge !== undefined && !(Number.isSafeInteger(maxAge) && maxAge > 0)) {
        throw new Error("--max-age must be a whole number of seconds above zero.");
      }
      const result = await verifyStellarX402Payment({
        txHash: flags.tx,
        recipient: flags.recipient,
        amount: flags.amount,
        memo: flags.memo,
        asset: flags.asset ?? "XLM",
        network: parseNetwork(flags.network),
        maxLedgerAgeSeconds: maxAge
      });
      console.log(JSON.stringify(result, null, 2));
      return;
    }
    case "testnet-demo": {
      await runTestnetDemo();
      return;
    }
    default: {
      throw new Error(`Unknown command "${command}". Run with --help to list commands.`);
    }
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
