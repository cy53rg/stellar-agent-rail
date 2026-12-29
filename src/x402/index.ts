import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import {
  buildExplorerTxUrl,
  decimalToStroops,
  getNetworkConfig,
  parseAssetSpecifier,
  stroopsToDecimal,
  validateStellarPublicKey,
  type StellarAssetDescriptor,
  type StellarNetworkName
} from "../config/networks.js";
import type { FetchLike } from "../horizon/preflight.js";
import {
  signHybridMlDsaReceipt,
  signHybridWotsReceipt,
  type HybridMlDsaReceipt,
  type HybridWotsReceipt,
  type WotsKeyPair
} from "../pq/index.js";
import type { KeyObject } from "node:crypto";

export interface StellarPqSigner {
  ed25519: { publicKey: KeyObject; privateKey: KeyObject };
  mlDsa65: { publicKey: KeyObject; privateKey: KeyObject } | null;
  wots: WotsKeyPair;
}

export interface StellarX402ChallengeInput {
  recipient: string;
  amount: string;
  asset?: string;
  resource: string;
  network?: StellarNetworkName;
  ttlSeconds?: number;
  challengeId?: string;
  description?: string;
  nowMs?: number;
}

export interface StellarX402Challenge {
  version: "stellar-x402-v1";
  cryptoVersion: "1";
  sigAlg: "Ed25519+ML-DSA-65";
  challengeId: string;
  network: StellarNetworkName;
  networkPassphrase: string;
  resource: string;
  recipient: string;
  amount: string;
  amountStroops: string;
  asset: StellarAssetDescriptor;
  memo: string;
  memoType: "text";
  issuedAt: string;
  expiresAt: string;
  paymentUri: string;
  headers: {
    "WWW-Authenticate": string;
    "X-Payment-Required": string;
  };
}

export interface ReplayRecord {
  txHash: string;
  challengeId?: string;
  memo: string;
  verifiedAt: string;
  amount: string;
  asset: string;
}

export interface ReplayStore {
  has(txHash: string): boolean;
  record(entry: ReplayRecord): void;
  get(txHash: string): ReplayRecord | undefined;
  size(): number;
}

export class MemoryReplayStore implements ReplayStore {
  private readonly entries = new Map<string, ReplayRecord>();

  has(txHash: string): boolean {
    return this.entries.has(txHash.toLowerCase());
  }

  record(entry: ReplayRecord): void {
    this.entries.set(entry.txHash.toLowerCase(), {
      ...entry,
      txHash: entry.txHash.toLowerCase()
    });
  }

  get(txHash: string): ReplayRecord | undefined {
    return this.entries.get(txHash.toLowerCase());
  }

  size(): number {
    return this.entries.size;
  }
}

export class FileReplayStore implements ReplayStore {
  private readonly filePath: string;
  private entries: Record<string, ReplayRecord> = {};

  constructor(filePath: string) {
    this.filePath = filePath;
    this.load();
  }

  private load(): void {
    if (!existsSync(this.filePath)) {
      this.entries = {};
      return;
    }
    const raw = readFileSync(this.filePath, "utf8").trim();
    if (!raw) {
      this.entries = {};
      return;
    }
    const parsed = JSON.parse(raw) as Record<string, ReplayRecord>;
    this.entries = parsed && typeof parsed === "object" ? parsed : {};
  }

  private persist(): void {
    const dir = dirname(this.filePath);
    if (!existsSync(dir)) {
      mkdirSync(dir, { recursive: true });
    }
    const tmpPath = `${this.filePath}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`;
    writeFileSync(tmpPath, JSON.stringify(this.entries, null, 2) + "\n", "utf8");
    renameSync(tmpPath, this.filePath);
  }

  has(txHash: string): boolean {
    return Object.prototype.hasOwnProperty.call(this.entries, txHash.toLowerCase());
  }

  record(entry: ReplayRecord): void {
    const key = entry.txHash.toLowerCase();
    this.entries[key] = { ...entry, txHash: key };
    this.persist();
  }

  get(txHash: string): ReplayRecord | undefined {
    return this.entries[txHash.toLowerCase()];
  }

  size(): number {
    return Object.keys(this.entries).length;
  }
}

export interface StellarPaymentUriInput {
  destination: string;
  amount: string;
  asset?: string;
  memo?: string;
  message?: string;
  network?: StellarNetworkName;
}

export function buildStellarPaymentUri(input: StellarPaymentUriInput): string {
  if (!validateStellarPublicKey(input.destination)) {
    throw new Error(`Invalid Stellar destination public key: ${input.destination}`);
  }
  const network = input.network ?? "testnet";
  const cfg = getNetworkConfig(network);
  const asset = parseAssetSpecifier(input.asset ?? "XLM", network);
  const stroops = decimalToStroops(input.amount);
  if (stroops <= 0n) {
    throw new Error("Payment amount must be strictly greater than zero.");
  }

  const params = new URLSearchParams();
  params.set("destination", input.destination);
  params.set("amount", stroopsToDecimal(stroops));
  if (asset.type !== "native") {
    params.set("asset_code", asset.code);
    params.set("asset_issuer", asset.issuer!);
  }
  if (input.memo) {
    if (Buffer.byteLength(input.memo, "utf8") > 28) {
      throw new Error("Stellar text memo must not exceed 28 UTF-8 bytes.");
    }
    params.set("memo", input.memo);
    params.set("memo_type", "MEMO_TEXT");
  }
  if (input.message) {
    params.set("msg", input.message);
  }
  params.set("network_passphrase", cfg.networkPassphrase);
  return `web+stellar:pay?${params.toString()}`;
}

export function deriveChallengeMemo(params: {
  challengeId: string;
  resource: string;
  recipient: string;
  amountStroops: bigint;
  assetCanonical: string;
  network: StellarNetworkName;
}): string {
  const preimage = [
    "stellar-x402-v1",
    params.network,
    params.challengeId,
    params.resource,
    params.recipient,
    params.assetCanonical,
    params.amountStroops.toString()
  ].join("|");
  const digestHex = createHash("sha256").update(preimage, "utf8").digest("hex");
  // "x402:" (5 bytes) + 23 hex chars (23 bytes) = 28 bytes exact (Stellar MEMO_TEXT limit).
  return `x402:${digestHex.slice(0, 23)}`;
}

export function createStellarX402Challenge(
  input: StellarX402ChallengeInput
): StellarX402Challenge {
  if (!validateStellarPublicKey(input.recipient)) {
    throw new Error(`Invalid Stellar recipient public key: ${input.recipient}`);
  }
  const network = input.network ?? "testnet";
  const cfg = getNetworkConfig(network);
  const asset = parseAssetSpecifier(input.asset ?? "XLM", network);
  const amountStroops = decimalToStroops(input.amount);
  if (amountStroops <= 0n) {
    throw new Error("Challenge amount must be strictly greater than zero.");
  }

  const nowMs = input.nowMs ?? Date.now();
  const ttlSeconds = input.ttlSeconds ?? 300;
  if (ttlSeconds <= 0 || ttlSeconds > 86400) {
    throw new Error("ttlSeconds must be between 1 and 86400.");
  }

  const challengeId = input.challengeId ?? `stx_${randomBytes(12).toString("hex")}`;
  const formattedAmount = stroopsToDecimal(amountStroops);
  const memo = deriveChallengeMemo({
    challengeId,
    resource: input.resource,
    recipient: input.recipient,
    amountStroops,
    assetCanonical: asset.canonical,
    network
  });

  const issuedAt = new Date(nowMs).toISOString();
  const expiresAt = new Date(nowMs + ttlSeconds * 1000).toISOString();
  const paymentUri = buildStellarPaymentUri({
    destination: input.recipient,
    amount: formattedAmount,
    asset: asset.canonical,
    memo,
    message: input.description ?? `x402 payment for ${input.resource}`,
    network
  });

  const headerPayload = {
    version: "stellar-x402-v1",
    challengeId,
    network,
    recipient: input.recipient,
    amount: formattedAmount,
    asset: asset.canonical,
    memo,
    expiresAt,
    paymentUri
  };
  const encodedPayload = Buffer.from(JSON.stringify(headerPayload), "utf8").toString("base64url");

  return {
    version: "stellar-x402-v1",
    cryptoVersion: "1",
    sigAlg: "Ed25519+ML-DSA-65",
    challengeId,
    network,
    networkPassphrase: cfg.networkPassphrase,
    resource: input.resource,
    recipient: input.recipient,
    amount: formattedAmount,
    amountStroops: amountStroops.toString(),
    asset,
    memo,
    memoType: "text",
    issuedAt,
    expiresAt,
    paymentUri,
    headers: {
      "WWW-Authenticate": `X402 scheme="stellar", network="${network}", recipient="${input.recipient}", asset="${asset.canonical}", amount="${formattedAmount}", memo="${memo}", challengeId="${challengeId}"`,
      "X-Payment-Required": encodedPayload
    }
  };
}

export interface VerifyStellarX402Input {
  txHash: string;
  recipient: string;
  amount: string;
  memo: string;
  asset?: string;
  network?: StellarNetworkName;
  challengeId?: string;
  expiresAt?: string;
  maxLedgerAgeSeconds?: number;
  replayStore?: ReplayStore;
  horizonUrl?: string;
  fetchImpl?: FetchLike;
  nowMs?: number;
}

export interface StellarX402VerificationResult {
  verified: boolean;
  txHash: string;
  network: StellarNetworkName;
  explorerUrl: string;
  ledger?: number;
  createdAt?: string;
  payer?: string;
  recipient: string;
  asset: StellarAssetDescriptor;
  requiredAmount: string;
  paidAmount?: string;
  memo: string;
  pqReceipt?: HybridMlDsaReceipt | HybridWotsReceipt;
  pqCommitment?: string;
  reason?: string;
}

interface HorizonTransactionRecord {
  hash: string;
  ledger: number;
  created_at: string;
  source_account: string;
  successful: boolean;
  memo_type: string;
  memo?: string;
}

interface HorizonOperationRecord {
  id: string;
  type: string;
  transaction_successful: boolean;
  from?: string;
  to?: string;
  funder?: string;
  account?: string;
  starting_balance?: string;
  amount?: string;
  asset_type?: string;
  asset_code?: string;
  asset_issuer?: string;
}

function constantTimeStringEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) {
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

function operationMatchesAsset(
  op: HorizonOperationRecord,
  expected: StellarAssetDescriptor
): boolean {
  if (expected.type === "native") {
    return op.asset_type === "native" || op.type === "create_account";
  }
  return (
    op.asset_type !== "native" &&
    op.asset_code === expected.code &&
    op.asset_issuer === expected.issuer
  );
}

const inFlightVerifications = new WeakMap<ReplayStore, Set<string>>();

function getInFlightSet(store: ReplayStore): Set<string> {
  let set = inFlightVerifications.get(store);
  if (!set) {
    set = new Set<string>();
    inFlightVerifications.set(store, set);
  }
  return set;
}

export async function verifyStellarX402Payment(
  input: VerifyStellarX402Input
): Promise<StellarX402VerificationResult> {
  const network = input.network ?? "testnet";
  const cfg = getNetworkConfig(network, { horizonUrl: input.horizonUrl });
  const fetchImpl = input.fetchImpl ?? fetch;
  const asset = parseAssetSpecifier(input.asset ?? "XLM", network);
  const requiredStroops = decimalToStroops(input.amount);
  const requiredAmount = stroopsToDecimal(requiredStroops);
  const txHash = input.txHash.trim().toLowerCase();
  const explorerUrl = buildExplorerTxUrl(txHash, network);

  const fail = (reason: string, extra?: Partial<StellarX402VerificationResult>): StellarX402VerificationResult => ({
    verified: false,
    txHash,
    network,
    explorerUrl,
    recipient: input.recipient,
    asset,
    requiredAmount,
    memo: input.memo,
    reason,
    ...extra
  });

  if (requiredStroops <= 0n) {
    return fail("Required payment amount must be strictly greater than zero.");
  }
  if (!input.memo || Buffer.byteLength(input.memo, "utf8") > 28) {
    return fail("Expected Stellar MEMO_TEXT must be 1 to 28 UTF-8 bytes.");
  }
  if (!/^[a-f0-9]{64}$/.test(txHash)) {
    return fail("Invalid Stellar transaction hash format (expected 64 lowercase hex characters).");
  }
  if (!validateStellarPublicKey(input.recipient)) {
    return fail(`Invalid recipient Stellar public key: ${input.recipient}`);
  }
  if (input.replayStore?.has(txHash)) {
    return fail("Replay detected: transaction hash has already been redeemed.");
  }

  const inFlight = input.replayStore ? getInFlightSet(input.replayStore) : undefined;
  if (inFlight?.has(txHash)) {
    return fail("Concurrent replay detected: transaction verification is already in progress.");
  }
  inFlight?.add(txHash);

  try {

  const txRes = await fetchImpl(`${cfg.horizonUrl}/transactions/${txHash}`, {
    headers: { Accept: "application/json" }
  });
  if (txRes.status === 404) {
    return fail("Transaction not found on Stellar Horizon.");
  }
  if (!txRes.ok) {
    return fail(`Horizon transaction lookup failed (HTTP ${txRes.status}).`);
  }

  const tx = (await txRes.json()) as HorizonTransactionRecord;
  if (!tx.successful) {
    return fail("Transaction failed on Stellar ledger (successful=false).", {
      ledger: tx.ledger,
      createdAt: tx.created_at,
      payer: tx.source_account
    });
  }

  if (tx.memo_type !== "text" || typeof tx.memo !== "string") {
    return fail(`Expected MEMO_TEXT matching "${input.memo}", found memo_type="${tx.memo_type}".`, {
      ledger: tx.ledger,
      createdAt: tx.created_at,
      payer: tx.source_account
    });
  }

  if (!constantTimeStringEqual(tx.memo, input.memo)) {
    return fail(`Memo mismatch: transaction memo "${tx.memo}" does not match expected "${input.memo}".`, {
      ledger: tx.ledger,
      createdAt: tx.created_at,
      payer: tx.source_account
    });
  }

  const nowMs = input.nowMs ?? Date.now();
  const txTimeMs = Date.parse(tx.created_at);
  const maxAgeMs = (input.maxLedgerAgeSeconds ?? 3600) * 1000;
  if (!Number.isNaN(txTimeMs) && nowMs - txTimeMs > maxAgeMs) {
    return fail(
      `Transaction is stale (created at ${tx.created_at}, exceeds max age of ${input.maxLedgerAgeSeconds ?? 3600}s).`,
      {
        ledger: tx.ledger,
        createdAt: tx.created_at,
        payer: tx.source_account
      }
    );
  }

  if (input.expiresAt) {
    const expMs = Date.parse(input.expiresAt);
    // Allow 15s ledger close jitter past challenge expiry.
    if (!Number.isNaN(expMs) && !Number.isNaN(txTimeMs) && txTimeMs > expMs + 15_000) {
      return fail(`Transaction settled after challenge expiry (${input.expiresAt}).`, {
        ledger: tx.ledger,
        createdAt: tx.created_at,
        payer: tx.source_account
      });
    }
  }

  const opsRes = await fetchImpl(`${cfg.horizonUrl}/transactions/${txHash}/operations?limit=100`, {
    headers: { Accept: "application/json" }
  });
  if (!opsRes.ok) {
    return fail(`Horizon operations lookup failed (HTTP ${opsRes.status}).`, {
      ledger: tx.ledger,
      createdAt: tx.created_at,
      payer: tx.source_account
    });
  }

  const opsBody = (await opsRes.json()) as {
    _embedded?: { records?: HorizonOperationRecord[] };
  };
  const ops = opsBody._embedded?.records ?? [];

  let paidStroops = 0n;
  let payer = tx.source_account;

  for (const op of ops) {
    if (!op.transaction_successful) {
      continue;
    }

    if (
      op.type === "payment" ||
      op.type === "path_payment_strict_receive" ||
      op.type === "path_payment_strict_send"
    ) {
      if (op.to === input.recipient && operationMatchesAsset(op, asset) && op.amount) {
        paidStroops += decimalToStroops(op.amount);
        if (op.from) {
          payer = op.from;
        }
      }
    } else if (
      op.type === "create_account" &&
      asset.type === "native" &&
      op.account === input.recipient &&
      op.starting_balance
    ) {
      paidStroops += decimalToStroops(op.starting_balance);
      if (op.funder) {
        payer = op.funder;
      }
    }
  }

  const paidAmount = stroopsToDecimal(paidStroops);
  if (paidStroops < requiredStroops) {
    return fail(
      `Insufficient settlement amount: received ${paidAmount} ${asset.code}, required ${requiredAmount} ${asset.code}.`,
      {
        ledger: tx.ledger,
        createdAt: tx.created_at,
        payer,
        paidAmount
      }
    );
  }

  input.replayStore?.record({
    txHash,
    challengeId: input.challengeId,
    memo: input.memo,
    verifiedAt: new Date(nowMs).toISOString(),
    amount: paidAmount,
    asset: asset.canonical
  });

  return {
    verified: true,
    txHash,
    network,
    explorerUrl,
    ledger: tx.ledger,
    createdAt: tx.created_at,
    payer,
    recipient: input.recipient,
    asset,
    requiredAmount,
    paidAmount,
    memo: input.memo
  };
  } finally {
    inFlight?.delete(txHash);
  }
}

export interface WithStellarX402Options {
  recipient: string;
  amount: string;
  asset?: string;
  network?: StellarNetworkName;
  ttlSeconds?: number;
  maxLedgerAgeSeconds?: number;
  replayStore?: ReplayStore;
  horizonUrl?: string;
  fetchImpl?: FetchLike;
  description?: string;
  allowStatelessMemo?: boolean;
  pqSigner?: StellarPqSigner;
}

export type FetchHandler = (
  request: Request,
  receipt: StellarX402VerificationResult
) => Promise<Response> | Response;

function extractPaymentHeader(request: Request): { txHash?: string; challengeId?: string; memo?: string } {
  const directTx =
    request.headers.get("x-payment-tx") ??
    request.headers.get("x-stellar-tx") ??
    undefined;
  const challengeId = request.headers.get("x-payment-challenge-id") ?? undefined;
  const memo = request.headers.get("x-payment-memo") ?? undefined;

  if (directTx) {
    return { txHash: directTx.trim(), challengeId: challengeId?.trim(), memo: memo?.trim() };
  }

  const auth = request.headers.get("authorization");
  if (auth && auth.toLowerCase().startsWith("x402 ")) {
    const body = auth.slice(5);
    const txMatch = body.match(/tx=([a-fA-F0-9]{64})/);
    const cidMatch = body.match(/challengeId=([A-Za-z0-9_-]+)/);
    const memoMatch = body.match(/memo=([A-Za-z0-9:_-]+)/);
    return {
      txHash: txMatch?.[1],
      challengeId: cidMatch?.[1] ?? challengeId,
      memo: memoMatch?.[1] ?? memo
    };
  }

  return {};
}

export function withStellarX402(
  handler: FetchHandler,
  options: WithStellarX402Options
): (request: Request) => Promise<Response> {
  const replayStore = options.replayStore ?? new MemoryReplayStore();
  const activeChallenges = new Map<string, StellarX402Challenge>();

  return async (request: Request): Promise<Response> => {
    const now = Date.now();
    for (const [cid, ch] of activeChallenges.entries()) {
      const exp = Date.parse(ch.expiresAt);
      if (!Number.isNaN(exp) && now > exp + 60_000) {
        activeChallenges.delete(cid);
      }
    }

    const url = new URL(request.url);
    const resource = `${url.pathname}${url.search}`;
    const payment = extractPaymentHeader(request);

    if (!payment.txHash) {
      const challenge = createStellarX402Challenge({
        recipient: options.recipient,
        amount: options.amount,
        asset: options.asset,
        resource,
        network: options.network,
        ttlSeconds: options.ttlSeconds,
        description: options.description
      });
      activeChallenges.set(challenge.challengeId, challenge);

      return new Response(
        JSON.stringify({
          error: "payment_required",
          message: `Pay ${challenge.amount} ${challenge.asset.code} on Stellar ${challenge.network} with memo "${challenge.memo}" and retry with X-Payment-Tx and X-Payment-Challenge-Id headers.`,
          challenge
        }),
        {
          status: 402,
          headers: {
            "Content-Type": "application/json",
            "WWW-Authenticate": challenge.headers["WWW-Authenticate"],
            "X-Payment-Required": challenge.headers["X-Payment-Required"]
          }
        }
      );
    }

    const challenge = payment.challengeId ? activeChallenges.get(payment.challengeId) : undefined;
    if (challenge && challenge.resource !== resource) {
      return new Response(
        JSON.stringify({
          error: "challenge_resource_mismatch",
          message: `Challenge ${challenge.challengeId} was issued for "${challenge.resource}", not "${resource}".`
        }),
        {
          status: 402,
          headers: { "Content-Type": "application/json" }
        }
      );
    }

    const expectedMemo = challenge?.memo ?? (options.allowStatelessMemo ? payment.memo : undefined);

    if (!expectedMemo) {
      return new Response(
        JSON.stringify({
          error: "invalid_or_missing_challenge",
          message: "Provide a valid, active X-Payment-Challenge-Id returned by an HTTP 402 challenge."
        }),
        {
          status: 402,
          headers: { "Content-Type": "application/json" }
        }
      );
    }

    const verification = await verifyStellarX402Payment({
      txHash: payment.txHash,
      recipient: options.recipient,
      amount: options.amount,
      asset: options.asset,
      memo: expectedMemo,
      network: options.network,
      challengeId: challenge?.challengeId ?? payment.challengeId,
      expiresAt: challenge?.expiresAt,
      maxLedgerAgeSeconds: options.maxLedgerAgeSeconds,
      replayStore,
      horizonUrl: options.horizonUrl,
      fetchImpl: options.fetchImpl
    });

    if (!verification.verified) {
      return new Response(
        JSON.stringify({
          error: "payment_verification_failed",
          reason: verification.reason,
          verification
        }),
        {
          status: 402,
          headers: { "Content-Type": "application/json" }
        }
      );
    }

    if (challenge) {
      activeChallenges.delete(challenge.challengeId);
    }

    let finalVerification = verification;
    if (options.pqSigner) {
      const receiptPayload = {
        txHash: verification.txHash,
        network: verification.network,
        recipient: verification.recipient,
        paidAmount: verification.paidAmount ?? verification.requiredAmount,
        asset: verification.asset.canonical,
        memo: verification.memo,
        ledger: verification.ledger ?? 0
      };
      const pqReceipt = options.pqSigner.mlDsa65
        ? signHybridMlDsaReceipt(
            receiptPayload,
            options.pqSigner.ed25519.privateKey,
            options.pqSigner.mlDsa65.privateKey
          )
        : signHybridWotsReceipt(
            receiptPayload,
            options.pqSigner.ed25519.privateKey,
            options.pqSigner.wots
          );
      finalVerification = {
        ...verification,
        pqReceipt,
        pqCommitment: pqReceipt.pqCommitment
      };
    }

    const upstreamResponse = await handler(request, finalVerification);
    const headers = new Headers(upstreamResponse.headers);
    headers.set("X-Payment-Verified", "true");
    headers.set("X-Stellar-Tx", finalVerification.txHash);
    headers.set("X-Stellar-Network", finalVerification.network);
    headers.set("X-Crypto-Version", "1");
    if (finalVerification.pqCommitment) {
      headers.set("X-PQ-Commitment", finalVerification.pqCommitment);
    }

    return new Response(upstreamResponse.body, {
      status: upstreamResponse.status,
      statusText: upstreamResponse.statusText,
      headers
    });
  };
}
