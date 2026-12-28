import { Keypair } from "@stellar/stellar-sdk";
import { describe, expect, it } from "vitest";
import {
  decimalToStroops,
  parseAssetSpecifier,
  preflightNetwork,
  preflightSorobanHealth,
  preflightStellarAccount,
  preflightStellarAsset,
  stroopsToDecimal,
  validateStellarPublicKey,
  type FetchLike
} from "../src/index.js";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" }
  });
}

describe("config helpers", () => {
  it("validates Stellar Ed25519 public keys and rejects malformed strings", () => {
    const valid = Keypair.random().publicKey();
    expect(validateStellarPublicKey(valid)).toBe(true);
    expect(validateStellarPublicKey("GINVALID")).toBe(false);
    expect(validateStellarPublicKey("S" + "A".repeat(55))).toBe(false);
  });

  it("resolves canonical XLM, USDC, and custom CODE:ISSUER assets", () => {
    const issuer = Keypair.random().publicKey();
    expect(parseAssetSpecifier("XLM", "testnet").type).toBe("native");
    const testnetUsdc = parseAssetSpecifier("USDC", "testnet");
    expect(testnetUsdc.code).toBe("USDC");
    expect(testnetUsdc.issuer).toBe("GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5");

    const mainnetUsdc = parseAssetSpecifier("USDC", "mainnet");
    expect(mainnetUsdc.issuer).toBe("GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN");

    const custom = parseAssetSpecifier(`PYUSD:${issuer}`, "testnet");
    expect(custom.type).toBe("credit_alphanum12");
    expect(custom.code).toBe("PYUSD");
    expect(custom.issuer).toBe(issuer);
  });

  it("converts decimal strings to exact stroops without floating-point drift", () => {
    expect(decimalToStroops("0.0000001")).toBe(1n);
    expect(decimalToStroops("2.5")).toBe(25_000_000n);
    expect(decimalToStroops("123456.7890123")).toBe(1_234_567_890_123n);
    expect(stroopsToDecimal(25_000_000n)).toBe("2.5000000");
    expect(() => decimalToStroops("1.12345678")).toThrow();
    expect(() => decimalToStroops("-1.0")).toThrow();
  });
});

describe("network and Soroban preflight", () => {
  it("returns PASS when Horizon and Soroban RPC are healthy and in sync", async () => {
    const fetchMock: FetchLike = async (input, init) => {
      const url = String(input);
      if (url.includes("horizon-testnet.stellar.org")) {
        return jsonResponse({
          horizon_version: "2.31.0",
          core_version: "stellar-core 22.1.0",
          history_latest_ledger: 500100,
          core_latest_ledger: 500101,
          network_passphrase: "Test SDF Network ; September 2015",
          current_protocol_version: 22
        });
      }
      const body = JSON.parse(String(init?.body ?? "{}"));
      if (body.method === "getHealth") {
        return jsonResponse({
          jsonrpc: "2.0",
          id: 1,
          result: {
            status: "healthy",
            latestLedger: 500101,
            oldestLedger: 482821,
            ledgerRetentionWindow: 17280
          }
        });
      }
      return jsonResponse({
        jsonrpc: "2.0",
        id: 2,
        result: { sequence: 500101, protocolVersion: 22 }
      });
    };

    const result = await preflightNetwork({ network: "testnet", fetchImpl: fetchMock });
    expect(result.verdict).toBe("PASS");
    expect(result.horizon?.latestLedger).toBe(500100);
    expect(result.soroban.status).toBe("healthy");
    expect(result.soroban.protocolVersion).toBe(22);
  });

  it("returns FAIL when Soroban RPC is unreachable", async () => {
    const fetchMock: FetchLike = async () => jsonResponse({ error: { message: "down" } }, 503);
    const result = await preflightSorobanHealth({ network: "testnet", fetchImpl: fetchMock });
    expect(result.verdict).toBe("FAIL");
    expect(result.status).toBe("unreachable");
  });
});

describe("account preflight", () => {
  const accountId = Keypair.random().publicKey();
  const usdcIssuer = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";

  it("fails immediately on invalid Stellar public key", async () => {
    const res = await preflightStellarAccount({ accountId: "not-a-key" });
    expect(res.verdict).toBe("FAIL");
    expect(res.exists).toBe(false);
  });

  it("fails when account is unfunded (404 on Horizon)", async () => {
    const fetchMock: FetchLike = async () => jsonResponse({ status: 404 }, 404);
    const res = await preflightStellarAccount({
      accountId,
      network: "testnet",
      fetchImpl: fetchMock
    });
    expect(res.verdict).toBe("FAIL");
    expect(res.exists).toBe(false);
    expect(res.checks.some((c) => c.id === "account_funded" && c.status === "FAIL")).toBe(true);
  });

  it("passes a funded account with authorized USDC trustline and sufficient balance", async () => {
    const fetchMock: FetchLike = async () =>
      jsonResponse({
        id: accountId,
        account_id: accountId,
        sequence: "100001",
        subentry_count: 1,
        thresholds: { low_threshold: 0, med_threshold: 1, high_threshold: 1 },
        flags: {
          auth_required: false,
          auth_revocable: false,
          auth_immutable: false,
          auth_clawback_enabled: false
        },
        balances: [
          {
            balance: "100.0000000",
            selling_liabilities: "0.0000000",
            asset_type: "native"
          },
          {
            balance: "50.0000000",
            limit: "10000.0000000",
            buying_liabilities: "0.0000000",
            selling_liabilities: "0.0000000",
            asset_type: "credit_alphanum4",
            asset_code: "USDC",
            asset_issuer: usdcIssuer,
            is_authorized: true,
            is_clawback_enabled: false
          }
        ],
        signers: [{ weight: 1, key: accountId, type: "ed25519_public_key" }]
      });

    const res = await preflightStellarAccount({
      accountId,
      network: "testnet",
      asset: "USDC",
      requiredAmount: "25.0000000",
      role: "payer",
      fetchImpl: fetchMock
    });

    expect(res.verdict).toBe("PASS");
    expect(res.xlm.minReserve).toBe("1.5000000");
    expect(res.xlm.availableSpendable).toBe("98.5000000");
    expect(res.assetCheck?.hasTrustline).toBe(true);
    expect(res.assetCheck?.authorized).toBe(true);
  });

  it("fails when required USDC trustline is missing", async () => {
    const fetchMock: FetchLike = async () =>
      jsonResponse({
        id: accountId,
        account_id: accountId,
        sequence: "100001",
        subentry_count: 0,
        thresholds: { low_threshold: 0, med_threshold: 1, high_threshold: 1 },
        flags: {
          auth_required: false,
          auth_revocable: false,
          auth_immutable: false,
          auth_clawback_enabled: false
        },
        balances: [{ balance: "25.0000000", asset_type: "native" }],
        signers: [{ weight: 1, key: accountId, type: "ed25519_public_key" }]
      });

    const res = await preflightStellarAccount({
      accountId,
      network: "testnet",
      asset: "USDC",
      role: "recipient",
      fetchImpl: fetchMock
    });

    expect(res.verdict).toBe("FAIL");
    expect(res.assetCheck?.hasTrustline).toBe(false);
  });

  it("warns on clawback trustline and multi-sig signer configuration", async () => {
    const cosigner = Keypair.random().publicKey();
    const fetchMock: FetchLike = async () =>
      jsonResponse({
        id: accountId,
        account_id: accountId,
        sequence: "100002",
        subentry_count: 2,
        thresholds: { low_threshold: 1, med_threshold: 2, high_threshold: 2 },
        flags: {
          auth_required: false,
          auth_revocable: false,
          auth_immutable: false,
          auth_clawback_enabled: false
        },
        balances: [
          { balance: "20.0000000", asset_type: "native" },
          {
            balance: "10.0000000",
            limit: "1000.0000000",
            asset_type: "credit_alphanum4",
            asset_code: "USDC",
            asset_issuer: usdcIssuer,
            is_authorized: true,
            is_clawback_enabled: true
          }
        ],
        signers: [
          { weight: 1, key: accountId, type: "ed25519_public_key" },
          { weight: 1, key: cosigner, type: "ed25519_public_key" }
        ]
      });

    const res = await preflightStellarAccount({
      accountId,
      network: "testnet",
      asset: "USDC",
      role: "recipient",
      fetchImpl: fetchMock
    });

    expect(res.verdict).toBe("WARN");
    expect(res.checks.some((c) => c.id === "asset_trustline_clawback" && c.status === "WARN")).toBe(
      true
    );
    expect(res.checks.some((c) => c.id === "signer_thresholds" && c.status === "WARN")).toBe(true);
  });
});

describe("asset preflight", () => {
  it("flags clawback and auth_required issuer risk flags while reporting holder count", async () => {
    const issuer = Keypair.random().publicKey();
    const fetchMock: FetchLike = async (input) => {
      const url = String(input);
      if (url.includes(`/accounts/${issuer}`)) {
        return jsonResponse({
          id: issuer,
          account_id: issuer,
          sequence: "1",
          subentry_count: 0,
          home_domain: "example.org",
          thresholds: { low_threshold: 0, med_threshold: 1, high_threshold: 1 },
          flags: {
            auth_required: true,
            auth_revocable: true,
            auth_immutable: false,
            auth_clawback_enabled: true
          },
          balances: [{ balance: "10.0000000", asset_type: "native" }],
          signers: [{ weight: 1, key: issuer, type: "ed25519_public_key" }]
        });
      }
      return jsonResponse({
        _embedded: {
          records: [
            {
              asset_type: "credit_alphanum4",
              asset_code: "REGX",
              asset_issuer: issuer,
              accounts: { authorized: 42, authorized_to_maintain_liabilities: 0, unauthorized: 2 },
              balances: {
                authorized: "125000.0000000",
                authorized_to_maintain_liabilities: "0.0000000",
                unauthorized: "0.0000000"
              },
              flags: {
                auth_required: true,
                auth_revocable: true,
                auth_immutable: false,
                auth_clawback_enabled: true
              }
            }
          ]
        }
      });
    };

    const res = await preflightStellarAsset({
      asset: `REGX:${issuer}`,
      network: "testnet",
      fetchImpl: fetchMock
    });

    expect(res.verdict).toBe("WARN");
    expect(res.issuerExists).toBe(true);
    expect(res.homeDomain).toBe("example.org");
    expect(res.authorizedAccounts).toBe(42);
    expect(res.riskFlags).toContain("AUTH_CLAWBACK_ENABLED");
    expect(res.riskFlags).toContain("AUTH_REQUIRED");
  });

  it("passes native XLM immediately without external calls", async () => {
    const res = await preflightStellarAsset({ asset: "XLM", network: "mainnet" });
    expect(res.verdict).toBe("PASS");
    expect(res.issuerExists).toBe(true);
  });
});
