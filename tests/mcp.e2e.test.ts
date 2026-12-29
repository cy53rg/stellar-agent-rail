import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { Keypair } from "@stellar/stellar-sdk";
import { describe, expect, it } from "vitest";
import { createStellarMcpServer, type FetchLike } from "../src/index.js";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" }
  });
}

describe("MCP server E2E over InMemoryTransport", () => {
  it("lists all 9 Stellar tools (including PQ readiness and receipt attestation) and executes every tool cleanly", async () => {
    const accountId = Keypair.random().publicKey();
    const payer = Keypair.random().publicKey();
    const txHash = "b".repeat(64);
    let expectedMemo = "";

    const fetchMock: FetchLike = async (input, init) => {
      const url = String(input);
      if (url.includes("soroban-testnet")) {
        const body = JSON.parse(String(init?.body ?? "{}"));
        if (body.method === "getHealth") {
          return jsonResponse({
            jsonrpc: "2.0",
            id: 1,
            result: { status: "healthy", latestLedger: 700001 }
          });
        }
        return jsonResponse({
          jsonrpc: "2.0",
          id: 2,
          result: { sequence: 700001, protocolVersion: 22 }
        });
      }
      if (url.endsWith("horizon-testnet.stellar.org/")) {
        return jsonResponse({
          horizon_version: "2.31.0",
          core_version: "22.1.0",
          history_latest_ledger: 700000,
          core_latest_ledger: 700001,
          network_passphrase: "Test SDF Network ; September 2015",
          current_protocol_version: 22
        });
      }
      if (url.includes(`/accounts/${accountId}`)) {
        return jsonResponse({
          id: accountId,
          account_id: accountId,
          sequence: "10",
          subentry_count: 0,
          thresholds: { low_threshold: 0, med_threshold: 1, high_threshold: 1 },
          flags: {
            auth_required: false,
            auth_revocable: false,
            auth_immutable: false,
            auth_clawback_enabled: false
          },
          balances: [{ balance: "250.0000000", asset_type: "native" }],
          signers: [{ weight: 1, key: accountId, type: "ed25519_public_key" }]
        });
      }
      if (url.endsWith(`/transactions/${txHash}`)) {
        return jsonResponse({
          hash: txHash,
          ledger: 700001,
          created_at: new Date().toISOString(),
          source_account: payer,
          successful: true,
          memo_type: "text",
          memo: expectedMemo
        });
      }
      if (url.includes(`/transactions/${txHash}/operations`)) {
        return jsonResponse({
          _embedded: {
            records: [
              {
                id: "101",
                type: "payment",
                transaction_successful: true,
                from: payer,
                to: accountId,
                amount: "3.0000000",
                asset_type: "native"
              }
            ]
          }
        });
      }
      return jsonResponse({ status: 404 }, 404);
    };

    const server = createStellarMcpServer({ fetchImpl: fetchMock });
    const client = new Client({ name: "stellar-e2e-client", version: "1.0.0" });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();

    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);

    const { tools } = await client.listTools();
    const names = tools.map((t) => t.name).sort();
    expect(names).toEqual([
      "stellar_build_payment_uri",
      "stellar_pq_attest_receipt",
      "stellar_pq_readiness",
      "stellar_preflight_account",
      "stellar_preflight_asset",
      "stellar_preflight_network",
      "stellar_soroban_health",
      "stellar_x402_challenge",
      "stellar_x402_verify"
    ]);

    const callJson = async (name: string, args: Record<string, unknown>) => {
      const res = await client.callTool({ name, arguments: args });
      const content = res.content as Array<{ type: string; text: string }>;
      return JSON.parse(content[0].text);
    };

    const net = await callJson("stellar_preflight_network", { network: "testnet" });
    expect(net.verdict).toBe("PASS");

    const soroban = await callJson("stellar_soroban_health", { network: "testnet" });
    expect(soroban.verdict).toBe("PASS");
    expect(soroban.latestLedger).toBe(700001);

    const acc = await callJson("stellar_preflight_account", {
      accountId,
      network: "testnet",
      asset: "XLM",
      requiredAmount: "3.0",
      role: "payer"
    });
    expect(acc.verdict).toBe("PASS");

    const asset = await callJson("stellar_preflight_asset", {
      asset: "XLM",
      network: "testnet"
    });
    expect(asset.verdict).toBe("PASS");

    const challenge = await callJson("stellar_x402_challenge", {
      recipient: accountId,
      amount: "3.0",
      asset: "XLM",
      resource: "/api/v1/soroban-audit",
      network: "testnet"
    });
    expect(challenge.memo.startsWith("x402:")).toBe(true);
    expectedMemo = challenge.memo;

    const uri = await callJson("stellar_build_payment_uri", {
      destination: accountId,
      amount: "3.0",
      asset: "XLM",
      memo: expectedMemo,
      network: "testnet"
    });
    expect(uri.paymentUri).toContain("web+stellar:pay?");

    const verify = await callJson("stellar_x402_verify", {
      txHash,
      recipient: accountId,
      amount: "3.0",
      asset: "XLM",
      memo: expectedMemo,
      network: "testnet"
    });
    expect(verify.verified).toBe(true);
    expect(verify.paidAmount).toBe("3.0000000");

    const pqReadiness = await callJson("stellar_pq_readiness", {
      accountId,
      isSmartAccount: true,
      hasHybridReceipts: true,
      tlsHybridKex: true
    });
    expect(pqReadiness.pqReadiness).toBe("PASS");

    const pqAttest = await callJson("stellar_pq_attest_receipt", {
      txHash,
      recipient: accountId,
      amount: "3.0000000",
      asset: "XLM",
      network: "testnet"
    });
    expect(pqAttest.verified).toBe(true);
    expect(pqAttest.pqCommitment).toMatch(/^0x[a-f0-9]{64}$/);

    await client.close();
    await server.close();
  });
});
