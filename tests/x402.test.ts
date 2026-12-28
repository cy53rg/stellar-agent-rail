import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Keypair } from "@stellar/stellar-sdk";
import { describe, expect, it } from "vitest";
import {
  FileReplayStore,
  MemoryReplayStore,
  buildStellarPaymentUri,
  createStellarX402Challenge,
  verifyStellarX402Payment,
  withStellarX402,
  type FetchLike
} from "../src/index.js";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" }
  });
}

describe("Stellar x402 challenge & SEP-0007 URI", () => {
  const recipient = Keypair.random().publicKey();

  it("creates deterministic 28-byte ASCII x402 memo and valid SEP-0007 URI", () => {
    const c1 = createStellarX402Challenge({
      recipient,
      amount: "2.5",
      asset: "USDC",
      resource: "/api/v1/oracle",
      network: "testnet",
      challengeId: "stx_fixed_001",
      nowMs: 1_750_000_000_000
    });
    const c2 = createStellarX402Challenge({
      recipient,
      amount: "2.5000000",
      asset: "USDC",
      resource: "/api/v1/oracle",
      network: "testnet",
      challengeId: "stx_fixed_001",
      nowMs: 1_750_000_000_000
    });

    expect(c1.memo).toBe(c2.memo);
    expect(Buffer.byteLength(c1.memo, "utf8")).toBe(28);
    expect(c1.memo.startsWith("x402:")).toBe(true);
    expect(c1.paymentUri.startsWith("web+stellar:pay?")).toBe(true);
    expect(c1.paymentUri).toContain("asset_code=USDC");
    expect(c1.paymentUri).toContain(`destination=${recipient}`);
    expect(c1.headers["WWW-Authenticate"]).toContain('scheme="stellar"');
  });

  it("rejects memos exceeding 28 UTF-8 bytes in SEP-0007 builder", () => {
    expect(() =>
      buildStellarPaymentUri({
        destination: recipient,
        amount: "1",
        memo: "a".repeat(29)
      })
    ).toThrow(/28 UTF-8 bytes/);
  });
});

describe("Stellar x402 payment verification", () => {
  const payer = Keypair.random().publicKey();
  const recipient = Keypair.random().publicKey();
  const txHash = "a".repeat(64);
  const usdcIssuer = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";

  function makeHorizonMock(overrides?: {
    successful?: boolean;
    memo?: string;
    memoType?: string;
    createdAt?: string;
    ops?: unknown[];
  }): FetchLike {
    const nowIso = overrides?.createdAt ?? new Date().toISOString();
    return async (input) => {
      const url = String(input);
      if (url.endsWith(`/transactions/${txHash}`)) {
        return jsonResponse({
          hash: txHash,
          ledger: 999123,
          created_at: nowIso,
          source_account: payer,
          successful: overrides?.successful ?? true,
          memo_type: overrides?.memoType ?? "text",
          memo: overrides?.memo ?? "x402:1234567890abcdef1234567"
        });
      }
      if (url.includes(`/transactions/${txHash}/operations`)) {
        return jsonResponse({
          _embedded: {
            records: overrides?.ops ?? [
              {
                id: "1",
                type: "payment",
                transaction_successful: true,
                from: payer,
                to: recipient,
                amount: "2.5000000",
                asset_type: "native"
              }
            ]
          }
        });
      }
      return jsonResponse({ status: 404 }, 404);
    };
  }

  it("verifies a valid XLM payment and blocks replay on second attempt", async () => {
    const memo = "x402:1234567890abcdef1234567";
    const replayStore = new MemoryReplayStore();
    const fetchMock = makeHorizonMock({ memo });

    const first = await verifyStellarX402Payment({
      txHash,
      recipient,
      amount: "2.5",
      asset: "XLM",
      memo,
      network: "testnet",
      replayStore,
      fetchImpl: fetchMock
    });

    expect(first.verified).toBe(true);
    expect(first.paidAmount).toBe("2.5000000");
    expect(first.payer).toBe(payer);
    expect(first.ledger).toBe(999123);

    const replay = await verifyStellarX402Payment({
      txHash,
      recipient,
      amount: "2.5",
      asset: "XLM",
      memo,
      network: "testnet",
      replayStore,
      fetchImpl: fetchMock
    });

    expect(replay.verified).toBe(false);
    expect(replay.reason).toContain("Replay detected");
  });

  it("verifies USDC path_payment_strict_receive settlement", async () => {
    const memo = "x402:abcdef1234567890abcdef1";
    const fetchMock = makeHorizonMock({
      memo,
      ops: [
        {
          id: "2",
          type: "path_payment_strict_receive",
          transaction_successful: true,
          from: payer,
          to: recipient,
          amount: "5.0000000",
          asset_type: "credit_alphanum4",
          asset_code: "USDC",
          asset_issuer: usdcIssuer
        }
      ]
    });

    const res = await verifyStellarX402Payment({
      txHash,
      recipient,
      amount: "5.0",
      asset: "USDC",
      memo,
      network: "testnet",
      fetchImpl: fetchMock
    });

    expect(res.verified).toBe(true);
    expect(res.asset.code).toBe("USDC");
    expect(res.paidAmount).toBe("5.0000000");
  });

  it("rejects memo mismatch, underpayment, and stale transactions", async () => {
    const memo = "x402:1234567890abcdef1234567";

    const badMemo = await verifyStellarX402Payment({
      txHash,
      recipient,
      amount: "2.5",
      memo: "x402:fffffffffffffffffffffff",
      fetchImpl: makeHorizonMock({ memo })
    });
    expect(badMemo.verified).toBe(false);
    expect(badMemo.reason).toContain("Memo mismatch");

    const underpaid = await verifyStellarX402Payment({
      txHash,
      recipient,
      amount: "10.0",
      memo,
      fetchImpl: makeHorizonMock({ memo })
    });
    expect(underpaid.verified).toBe(false);
    expect(underpaid.reason).toContain("Insufficient settlement amount");

    const stale = await verifyStellarX402Payment({
      txHash,
      recipient,
      amount: "2.5",
      memo,
      maxLedgerAgeSeconds: 60,
      fetchImpl: makeHorizonMock({
        memo,
        createdAt: new Date(Date.now() - 120_000).toISOString()
      })
    });
    expect(stale.verified).toBe(false);
    expect(stale.reason).toContain("stale");
  });

  it("persists redeemed hashes across FileReplayStore reloads", () => {
    const dir = mkdtempSync(join(tmpdir(), "stellar-replay-"));
    try {
      const filePath = join(dir, "replay.json");
      const store1 = new FileReplayStore(filePath);
      expect(store1.has(txHash)).toBe(false);

      store1.record({
        txHash,
        memo: "x402:1234567890abcdef1234567",
        verifiedAt: new Date().toISOString(),
        amount: "2.5000000",
        asset: "XLM"
      });
      expect(store1.size()).toBe(1);

      const store2 = new FileReplayStore(filePath);
      expect(store2.has(txHash)).toBe(true);
      expect(store2.get(txHash)?.amount).toBe("2.5000000");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("guards Web Fetch routes with HTTP 402 -> verified 200 -> replay 402", async () => {
    let activeMemo = "";
    const fetchMock: FetchLike = async (input) => {
      const url = String(input);
      if (url.endsWith(`/transactions/${txHash}`)) {
        return jsonResponse({
          hash: txHash,
          ledger: 777111,
          created_at: new Date().toISOString(),
          source_account: payer,
          successful: true,
          memo_type: "text",
          memo: activeMemo
        });
      }
      return jsonResponse({
        _embedded: {
          records: [
            {
              id: "1",
              type: "payment",
              transaction_successful: true,
              from: payer,
              to: recipient,
              amount: "1.0000000",
              asset_type: "native"
            }
          ]
        }
      });
    };

    const guarded = withStellarX402(
      (_req, receipt) =>
        new Response(JSON.stringify({ ok: true, ledger: receipt.ledger }), {
          status: 200,
          headers: { "Content-Type": "application/json" }
        }),
      {
        recipient,
        amount: "1.0",
        asset: "XLM",
        network: "testnet",
        fetchImpl: fetchMock
      }
    );

    const res402 = await guarded(new Request("https://agent.example/api/oracle"));
    expect(res402.status).toBe(402);
    expect(res402.headers.get("WWW-Authenticate")).toContain('scheme="stellar"');
    const body402 = (await res402.json()) as {
      challenge: { challengeId: string; memo: string };
    };
    activeMemo = body402.challenge.memo;

    const res200 = await guarded(
      new Request("https://agent.example/api/oracle", {
        headers: {
          "X-Payment-Tx": txHash,
          "X-Payment-Challenge-Id": body402.challenge.challengeId
        }
      })
    );
    expect(res200.status).toBe(200);
    expect(res200.headers.get("X-Payment-Verified")).toBe("true");
    const body200 = (await res200.json()) as { ok: boolean; ledger: number };
    expect(body200.ok).toBe(true);
    expect(body200.ledger).toBe(777111);

    const replay402 = await guarded(
      new Request("https://agent.example/api/oracle", {
        headers: {
          "X-Payment-Tx": txHash,
          "X-Payment-Memo": activeMemo
        }
      })
    );
    expect(replay402.status).toBe(402);
  });

  it("blocks concurrent TOCTOU replay races on the same transaction hash", async () => {
    const memo = "x402:1234567890abcdef1234567";
    const replayStore = new MemoryReplayStore();
    const slowFetch: FetchLike = async (input) => {
      await new Promise((r) => setTimeout(r, 40));
      return makeHorizonMock({ memo })(input);
    };

    const [r1, r2] = await Promise.all([
      verifyStellarX402Payment({
        txHash,
        recipient,
        amount: "2.5",
        asset: "XLM",
        memo,
        network: "testnet",
        replayStore,
        fetchImpl: slowFetch
      }),
      verifyStellarX402Payment({
        txHash,
        recipient,
        amount: "2.5",
        asset: "XLM",
        memo,
        network: "testnet",
        replayStore,
        fetchImpl: slowFetch
      })
    ]);

    const verifiedCount = [r1, r2].filter((r) => r.verified).length;
    expect(verifiedCount).toBe(1);
    const rejected = [r1, r2].find((r) => !r.verified);
    expect(rejected?.reason).toContain("Concurrent replay detected");
  });

  it("rejects arbitrary X-Payment-Memo spoofing and cross-resource challenge reuse", async () => {
    const fetchMock = makeHorizonMock({ memo: "arbitrary-old-memo" });
    const guarded = withStellarX402(
      () => new Response(JSON.stringify({ ok: true }), { status: 200 }),
      {
        recipient,
        amount: "1.0",
        asset: "XLM",
        network: "testnet",
        fetchImpl: fetchMock
      }
    );

    // 1. Spoofing an arbitrary memo without a server-issued challengeId must fail.
    const spoofed = await guarded(
      new Request("https://agent.example/api/expensive", {
        headers: {
          "X-Payment-Tx": txHash,
          "X-Payment-Memo": "arbitrary-old-memo"
        }
      })
    );
    expect(spoofed.status).toBe(402);
    const spoofedBody = (await spoofed.json()) as { error: string };
    expect(spoofedBody.error).toBe("invalid_or_missing_challenge");

    // 2. Reusing a challenge issued for /api/ping on /api/expensive must fail.
    const ping402 = await guarded(new Request("https://agent.example/api/ping"));
    const pingBody = (await ping402.json()) as { challenge: { challengeId: string } };
    const crossResource = await guarded(
      new Request("https://agent.example/api/expensive", {
        headers: {
          "X-Payment-Tx": txHash,
          "X-Payment-Challenge-Id": pingBody.challenge.challengeId
        }
      })
    );
    expect(crossResource.status).toBe(402);
    const crossBody = (await crossResource.json()) as { error: string };
    expect(crossBody.error).toBe("challenge_resource_mismatch");
  });
});
