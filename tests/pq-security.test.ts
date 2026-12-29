import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  checkPqPayloadBudget,
  decryptHybridHndl,
  detectPqCapabilities,
  encryptHybridHndl,
  evaluatePqReadiness,
  generateHybridSigningKeys,
  generateWotsKeyPair,
  signHybridMlDsaReceipt,
  signHybridWotsReceipt,
  signWots,
  verifyHybridMlDsaReceipt,
  verifyHybridWotsReceipt,
  verifyWots,
} from "../src/pq/index.js";

describe("stellar-agent-rail post-quantum security", () => {
  it("detects runtime capabilities including WOTS+-SHA256", () => {
    const caps = detectPqCapabilities();
    expect(caps.wotsSha256).toBe(true);
    expect(typeof caps.nativeMlKem768).toBe("boolean");
    expect(typeof caps.nativeMlDsa65).toBe("boolean");
  });

  it("round-trips WOTS+-SHA256 and rejects 1-bit tamper", () => {
    const kp = generateWotsKeyPair();
    const msg = Buffer.from("stellar-agent-rail-wots-test");
    const sig = signWots(msg, kp);
    expect(verifyWots(msg, sig)).toBe(true);
    expect(verifyWots(Buffer.from("stellar-agent-rail-wots-tesT"), sig)).toBe(false);

    const sigBuf = Buffer.from(sig.signature, "base64");
    sigBuf[0] ^= 0x01;
    expect(verifyWots(msg, { ...sig, signature: sigBuf.toString("base64") })).toBe(false);
  });

  it("verifies hybrid Ed25519+WOTS+-SHA256 receipts and rejects tamper and downgrade", () => {
    const keys = generateHybridSigningKeys();
    const signed = signHybridWotsReceipt(
      { chain: "stellar-mainnet", amountAtomic: "100000" },
      keys.ed25519.privateKey,
      keys.wots
    );
    expect(verifyHybridWotsReceipt(signed, keys.ed25519.publicKey, keys.wots.publicKey)).toBe(true);
    expect(checkPqPayloadBudget(signed, 8192).withinBudget).toBe(true);

    const badEd = structuredClone(signed);
    const edBuf = Buffer.from(badEd.signatures.ed25519, "base64");
    edBuf[0] ^= 0x01;
    badEd.signatures.ed25519 = edBuf.toString("base64");
    expect(verifyHybridWotsReceipt(badEd, keys.ed25519.publicKey)).toBe(false);

    const badPq = structuredClone(signed);
    const pqBuf = Buffer.from(badPq.signatures.wotsSha256, "base64");
    pqBuf[0] ^= 0x01;
    badPq.signatures.wotsSha256 = pqBuf.toString("base64");
    expect(verifyHybridWotsReceipt(badPq, keys.ed25519.publicKey)).toBe(false);

    expect(
      verifyHybridWotsReceipt(
        { ...signed, sigAlg: "Ed25519" as unknown as "Ed25519+WOTS+-SHA256" },
        keys.ed25519.publicKey
      )
    ).toBe(false);
  });

  it("verifies native ML-KEM-768 and ML-DSA-65 hybrid flows when supported", () => {
    const caps = detectPqCapabilities();
    expect(caps.nativeMlKem768, "Node 24.7+ with OpenSSL 3.5+ native ML-KEM-768 is required").toBe(true);
    expect(caps.nativeMlDsa65, "Node 24.7+ with OpenSSL 3.5+ native ML-DSA-65 is required").toBe(true);

    const nativeC = crypto as unknown as {
      generateKeyPairSync(alg: string): { publicKey: crypto.KeyObject; privateKey: crypto.KeyObject };
    };
    const rx = crypto.generateKeyPairSync("x25519");
    const rm = nativeC.generateKeyPairSync("ml-kem-768");
    const pt = Buffer.from("stellar-hndl-archive-payload");
    const enc = encryptHybridHndl(pt, rx.publicKey, rm.publicKey);
    expect(decryptHybridHndl(enc, rx.privateKey, rm.privateKey)).toEqual(pt);

    const badCt = structuredClone(enc);
    const ctBuf = Buffer.from(badCt.ciphertext, "base64");
    ctBuf[0] ^= 0x01;
    badCt.ciphertext = ctBuf.toString("base64");
    expect(() => decryptHybridHndl(badCt, rx.privateKey, rm.privateKey)).toThrow();

    const downKem = structuredClone(enc);
    downKem.header.kemAlg = "X25519" as unknown as "X25519+ML-KEM-768";
    expect(() => decryptHybridHndl(downKem, rx.privateKey, rm.privateKey)).toThrow();

    const keys = generateHybridSigningKeys();
    const signed = signHybridMlDsaReceipt(
      { chain: "stellar-mainnet", paymentRef: "ref-1" },
      keys.ed25519.privateKey,
      keys.mlDsa65!.privateKey
    );
    expect(verifyHybridMlDsaReceipt(signed, keys.ed25519.publicKey, keys.mlDsa65!.publicKey)).toBe(
      true
    );
    const budget = checkPqPayloadBudget(signed, 8192);
    expect(budget.withinBudget).toBe(true);
    expect(budget.fitsCookie).toBe(false);

    const badPq = structuredClone(signed);
    const pqBuf = Buffer.from(badPq.signatures.mlDsa65, "base64");
    pqBuf[0] ^= 0x01;
    badPq.signatures.mlDsa65 = pqBuf.toString("base64");
    expect(verifyHybridMlDsaReceipt(badPq, keys.ed25519.publicKey, keys.mlDsa65!.publicKey)).toBe(
      false
    );
  });

  it("computes deterministic PASS, WARN, and FAIL verdicts", () => {
    expect(
      evaluatePqReadiness({
        isSmartAccount: true,
        hasHybridReceipts: true,
        hasCbom: true,
        tlsHybridKex: true,
      }).pqReadiness
    ).toBe("PASS");
    expect(
      evaluatePqReadiness({ outboundTxCount: 0, hasCbom: true, tlsHybridKex: true }).pqReadiness
    ).toBe("WARN");
    expect(
      evaluatePqReadiness({ outboundTxCount: 4, staticUpgradeAdmin: true }).pqReadiness
    ).toBe("FAIL");
  });

  it("ships a valid CycloneDX 1.6 cbom.json without weak algorithms", () => {
    const cbom = JSON.parse(fs.readFileSync(path.resolve(process.cwd(), "cbom.json"), "utf8"));
    expect(cbom.bomFormat).toBe("CycloneDX");
    expect(cbom.specVersion).toBe("1.6");
    expect(cbom.components.length).toBeGreaterThanOrEqual(5);
    expect(/SHA-1|MD5|RSA-1024|RSA-2048/i.test(JSON.stringify(cbom))).toBe(false);
  });
});
