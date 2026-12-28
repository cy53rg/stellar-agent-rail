import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  Asset,
  BASE_FEE,
  Horizon,
  Keypair,
  Memo,
  Operation,
  TransactionBuilder
} from "@stellar/stellar-sdk";
import {
  FileReplayStore,
  createStellarX402Challenge,
  getNetworkConfig,
  preflightNetwork,
  preflightStellarAccount,
  preflightStellarAsset,
  verifyStellarX402Payment,
  withStellarX402
} from "../dist/index.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, "..");

async function fundViaFriendbot(publicKey, friendbotUrl) {
  const res = await fetch(`${friendbotUrl}?addr=${encodeURIComponent(publicKey)}`);
  if (!res.ok) {
    const body = await res.text().catch(() => "");
    throw new Error(`Friendbot failed for ${publicKey} (HTTP ${res.status}): ${body}`);
  }
  return res.json();
}

async function submitXlmPayment({ server, networkPassphrase, payerKeypair, destination, amount, memo }) {
  const sourceAccount = await server.loadAccount(payerKeypair.publicKey());
  const tx = new TransactionBuilder(sourceAccount, {
    fee: BASE_FEE,
    networkPassphrase
  })
    .addOperation(
      Operation.payment({
        destination,
        asset: Asset.native(),
        amount
      })
    )
    .addMemo(Memo.text(memo))
    .setTimeout(60)
    .build();
  tx.sign(payerKeypair);
  return server.submitTransaction(tx);
}

async function main() {
  const cfg = getNetworkConfig("testnet");
  const server = new Horizon.Server(cfg.horizonUrl);

  // Generate fresh ephemeral Stellar Testnet keypairs in memory only.
  // Secret keys are NEVER written to disk or printed to stdout.
  const agentPayer = Keypair.random();
  const merchantProvider = Keypair.random();

  console.log("1. Preflighting live Stellar Testnet Horizon + Soroban RPC...");
  const networkPreflight = await preflightNetwork({ network: "testnet" });
  console.log(
    `   Network verdict: ${networkPreflight.verdict} (Horizon ledger #${networkPreflight.horizon?.latestLedger}, Soroban status: ${networkPreflight.soroban.status})`
  );

  console.log("2. Funding two ephemeral Stellar Testnet accounts via Friendbot...");
  await Promise.all([
    fundViaFriendbot(agentPayer.publicKey(), cfg.friendbotUrl),
    fundViaFriendbot(merchantProvider.publicKey(), cfg.friendbotUrl)
  ]);
  console.log(`   Agent Payer (public):      ${agentPayer.publicKey()}`);
  console.log(`   Merchant Provider (public): ${merchantProvider.publicKey()}`);

  console.log("3. Running live Horizon account & Testnet USDC asset preflight...");
  const [payerPreflight, merchantPreflight, usdcPreflight] = await Promise.all([
    preflightStellarAccount({
      accountId: agentPayer.publicKey(),
      network: "testnet",
      asset: "XLM",
      requiredAmount: "5.0000000",
      role: "payer"
    }),
    preflightStellarAccount({
      accountId: merchantProvider.publicKey(),
      network: "testnet",
      asset: "XLM",
      role: "recipient"
    }),
    preflightStellarAsset({
      asset: "USDC",
      network: "testnet"
    })
  ]);
  console.log(
    `   Payer verdict: ${payerPreflight.verdict} | Merchant verdict: ${merchantPreflight.verdict} | Testnet USDC verdict: ${usdcPreflight.verdict}`
  );

  console.log("4. Executing live Stellar Testnet Transaction #1 (x402 Market Oracle Payment)...");
  const challenge1 = createStellarX402Challenge({
    recipient: merchantProvider.publicKey(),
    amount: "2.5000000",
    asset: "XLM",
    resource: "/api/v1/market-oracle",
    network: "testnet",
    ttlSeconds: 600,
    description: "x402 payment for Stellar Market Oracle query"
  });

  const submitted1 = await submitXlmPayment({
    server,
    networkPassphrase: cfg.networkPassphrase,
    payerKeypair: agentPayer,
    destination: merchantProvider.publicKey(),
    amount: challenge1.amount,
    memo: challenge1.memo
  });
  console.log(`   Tx #1 Hash: ${submitted1.hash} (ledger #${submitted1.ledger})`);

  console.log("5. Executing live Stellar Testnet Transaction #2 (x402 Soroban Audit Payment)...");
  const challenge2 = createStellarX402Challenge({
    recipient: merchantProvider.publicKey(),
    amount: "1.2500000",
    asset: "XLM",
    resource: "/api/v1/soroban-audit",
    network: "testnet",
    ttlSeconds: 600,
    description: "x402 payment for Soroban contract preflight audit"
  });

  const submitted2 = await submitXlmPayment({
    server,
    networkPassphrase: cfg.networkPassphrase,
    payerKeypair: agentPayer,
    destination: merchantProvider.publicKey(),
    amount: challenge2.amount,
    memo: challenge2.memo
  });
  console.log(`   Tx #2 Hash: ${submitted2.hash} (ledger #${submitted2.ledger})`);

  console.log("6. Verifying both live transactions via verifyStellarX402Payment + FileReplayStore...");
  const replayFilePath = resolve(repoRoot, ".stellar-replay-proof.json");
  const replayStore = new FileReplayStore(replayFilePath);

  const verify1 = await verifyStellarX402Payment({
    txHash: submitted1.hash,
    recipient: merchantProvider.publicKey(),
    amount: challenge1.amount,
    asset: "XLM",
    memo: challenge1.memo,
    network: "testnet",
    challengeId: challenge1.challengeId,
    expiresAt: challenge1.expiresAt,
    replayStore
  });

  const replayAttempt1 = await verifyStellarX402Payment({
    txHash: submitted1.hash,
    recipient: merchantProvider.publicKey(),
    amount: challenge1.amount,
    asset: "XLM",
    memo: challenge1.memo,
    network: "testnet",
    challengeId: challenge1.challengeId,
    expiresAt: challenge1.expiresAt,
    replayStore
  });

  const verify2 = await verifyStellarX402Payment({
    txHash: submitted2.hash,
    recipient: merchantProvider.publicKey(),
    amount: challenge2.amount,
    asset: "XLM",
    memo: challenge2.memo,
    network: "testnet",
    challengeId: challenge2.challengeId,
    expiresAt: challenge2.expiresAt,
    replayStore
  });

  if (!verify1.verified || !verify2.verified || replayAttempt1.verified) {
    throw new Error(
      `Live verification assertion failed: verify1=${verify1.verified}, verify2=${verify2.verified}, replayBlocked=${!replayAttempt1.verified}`
    );
  }

  console.log("7. Verifying Web Fetch withStellarX402 middleware live against Tx #1...");
  const middlewareHandler = withStellarX402(
    (_req, receipt) =>
      new Response(
        JSON.stringify({
          status: "delivered",
          oraclePriceUsd: "0.1425",
          settledTx: receipt.txHash,
          ledger: receipt.ledger
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      ),
    {
      recipient: merchantProvider.publicKey(),
      amount: challenge1.amount,
      asset: "XLM",
      network: "testnet"
    }
  );

  const unpaidRes = await middlewareHandler(new Request("https://rail.meshfrontlab.dev/api/v1/market-oracle"));
  const paidRes = await middlewareHandler(
    new Request("https://rail.meshfrontlab.dev/api/v1/market-oracle", {
      headers: {
        "X-Payment-Tx": submitted1.hash,
        "X-Payment-Memo": challenge1.memo
      }
    })
  );

  if (unpaidRes.status !== 402 || paidRes.status !== 200) {
    throw new Error(`Middleware check failed: unpaid=${unpaidRes.status}, paid=${paidRes.status}`);
  }

  const proof = {
    generatedAt: new Date().toISOString(),
    network: "testnet",
    horizonUrl: cfg.horizonUrl,
    sorobanRpcUrl: cfg.sorobanRpcUrl,
    networkPreflight: {
      verdict: networkPreflight.verdict,
      horizonVersion: networkPreflight.horizon?.horizonVersion,
      horizonLatestLedger: networkPreflight.horizon?.latestLedger,
      protocolVersion: networkPreflight.horizon?.protocolVersion,
      sorobanStatus: networkPreflight.soroban.status,
      sorobanLatestLedger: networkPreflight.soroban.latestLedger
    },
    accounts: {
      agentPayer: {
        publicKey: agentPayer.publicKey(),
        explorerUrl: payerPreflight.explorerUrl,
        preflightVerdict: payerPreflight.verdict,
        xlmBalanceBeforePayments: payerPreflight.xlm.balance,
        minReserve: payerPreflight.xlm.minReserve
      },
      merchantProvider: {
        publicKey: merchantProvider.publicKey(),
        explorerUrl: merchantPreflight.explorerUrl,
        preflightVerdict: merchantPreflight.verdict,
        xlmBalanceBeforePayments: merchantPreflight.xlm.balance
      }
    },
    testnetUsdcPreflight: {
      asset: usdcPreflight.asset.canonical,
      verdict: usdcPreflight.verdict,
      homeDomain: usdcPreflight.homeDomain,
      authorizedAccounts: usdcPreflight.authorizedAccounts,
      riskFlags: usdcPreflight.riskFlags,
      explorerUrl: usdcPreflight.explorerUrl
    },
    transactions: [
      {
        label: "x402 Market Oracle Payment",
        resource: challenge1.resource,
        challengeId: challenge1.challengeId,
        memo: challenge1.memo,
        amount: challenge1.amount,
        asset: challenge1.asset.canonical,
        txHash: verify1.txHash,
        ledger: verify1.ledger,
        createdAt: verify1.createdAt,
        verified: verify1.verified,
        replayBlockedOnSecondAttempt: !replayAttempt1.verified,
        explorerUrl: verify1.explorerUrl,
        paymentUri: challenge1.paymentUri
      },
      {
        label: "x402 Soroban Audit Payment",
        resource: challenge2.resource,
        challengeId: challenge2.challengeId,
        memo: challenge2.memo,
        amount: challenge2.amount,
        asset: challenge2.asset.canonical,
        txHash: verify2.txHash,
        ledger: verify2.ledger,
        createdAt: verify2.createdAt,
        verified: verify2.verified,
        explorerUrl: verify2.explorerUrl,
        paymentUri: challenge2.paymentUri
      }
    ],
    middlewareE2E: {
      unpaidHttpStatus: unpaidRes.status,
      verifiedHttpStatus: paidRes.status,
      verifiedHeader: paidRes.headers.get("X-Payment-Verified")
    }
  };

  const outPath = resolve(repoRoot, "docs", "TESTNET_PROOF.json");
  mkdirSync(dirname(outPath), { recursive: true });
  writeFileSync(outPath, JSON.stringify(proof, null, 2) + "\n", "utf8");
  console.log(`\nLive Stellar Testnet proof written to ${outPath}`);
  console.log(`Tx #1 Explorer: ${verify1.explorerUrl}`);
  console.log(`Tx #2 Explorer: ${verify2.explorerUrl}`);
}

main().catch((err) => {
  console.error("Live testnet proof failed:", err);
  process.exit(1);
});
