// Zero-dependency Post-Quantum Cryptography (PQC) module for stellar-agent-rail.
// Supports native Node.js >= 24.7 (OpenSSL 3.5+) FIPS 203 (ML-KEM-768) and FIPS 204 (ML-DSA-65),
// plus pure-hash WOTS+-SHA256 fallback that works identically on Node 20, 22, 24, and 26.

import crypto, { type KeyObject } from "node:crypto";

const WOTS_W = 16;
const WOTS_N = 32;
const WOTS_L1 = 64;
const WOTS_L2 = 3;
const WOTS_L = WOTS_L1 + WOTS_L2;

const DEFAULT_CHAIN = "stellar-mainnet";

const MIGRATION_MILESTONES = {
  euPqcRoadmap: {
    inventoryAndPilots: "2026-12-31",
    highRiskCutover: "2030-12-31",
    fullTransition: "2035-12-31",
  },
  cloudflareTarget: "2027",
  usCnsa2: "accelerated pure-PQ federal and high-assurance transition",
} as const;

interface NativePqCrypto {
  generateKeyPairSync(alg: string): { publicKey: KeyObject; privateKey: KeyObject };
  encapsulate(publicKey: KeyObject): { ciphertext: Buffer; sharedKey: Buffer };
  decapsulate(privateKey: KeyObject, ciphertext: Buffer): Buffer;
}

const nativeCrypto = crypto as unknown as NativePqCrypto;

export interface PqCapabilities {
  nodeVersion: string;
  opensslVersion: string;
  nativeMlKem768: boolean;
  nativeMlDsa65: boolean;
  nativeSlhDsa: boolean;
  wotsSha256: true;
}

export interface WotsKeyPair {
  alg: "WOTS+-SHA256";
  pubSeed: string;
  publicKey: string;
  skElements: Buffer[];
}

export interface WotsSignature {
  alg: "WOTS+-SHA256";
  pubSeed: string;
  publicKey: string;
  signature: string;
}

export interface HybridWotsReceipt {
  cryptoVersion: "1";
  sigAlg: "Ed25519+WOTS+-SHA256";
  payload: string;
  wotsPubSeed: string;
  wotsPublicKey: string;
  signatures: {
    ed25519: string;
    wotsSha256: string;
  };
  pqCommitment: string;
}

export interface HybridMlDsaReceipt {
  cryptoVersion: "1";
  sigAlg: "Ed25519+ML-DSA-65";
  payload: string;
  signatures: {
    ed25519: string;
    mlDsa65: string;
  };
  pqCommitment: string;
}

export interface HybridHndlEnvelope {
  header: {
    cryptoVersion: "1";
    kemAlg: "X25519+ML-KEM-768";
    aead: "AES-256-GCM";
    kdf: "HKDF-SHA-256";
  };
  ephemeralX25519Pub: string;
  mlKemCiphertext: string;
  salt: string;
  iv: string;
  tag: string;
  ciphertext: string;
}

export interface PqReadinessInput {
  address?: string;
  chain?: string;
  outboundTxCount?: number;
  isSmartAccount?: boolean;
  staticUpgradeAdmin?: boolean;
  hardcodedEcrecoverOrBn254?: boolean;
  hasHybridReceipts?: boolean;
  hasCbom?: boolean;
  tlsHybridKex?: boolean;
}

export interface PqFinding {
  severity: "warn" | "error";
  code: string;
  message: string;
}

export interface PqReadinessReport {
  address: string | null;
  chain: string;
  score: number;
  pqReadiness: "PASS" | "WARN" | "FAIL";
  findings: PqFinding[];
  recommendations: string[];
  milestones: typeof MIGRATION_MILESTONES;
}

export interface PqPayloadBudgetResult {
  bytes: number;
  fitsCookie: boolean;
  fitsHttpHeader: boolean;
  withinBudget: boolean;
}

function canGenerateKeyPair(alg: string): boolean {
  try {
    nativeCrypto.generateKeyPairSync(alg);
    return true;
  } catch {
    return false;
  }
}

export function detectPqCapabilities(): PqCapabilities {
  const nativeMlKem768 =
    typeof nativeCrypto.encapsulate === "function" &&
    typeof nativeCrypto.decapsulate === "function" &&
    canGenerateKeyPair("ml-kem-768");
  const nativeMlDsa65 = canGenerateKeyPair("ml-dsa-65");
  const nativeSlhDsa = canGenerateKeyPair("slh-dsa-sha2-128s");

  return {
    nodeVersion: process.version,
    opensslVersion: process.versions.openssl || "unknown",
    nativeMlKem768,
    nativeMlDsa65,
    nativeSlhDsa,
    wotsSha256: true,
  };
}

function wotsChain(
  value: Buffer,
  startStep: number,
  steps: number,
  chainIndex: number,
  pubSeed: Buffer
): Buffer {
  let acc = Buffer.from(value);
  const idxBuf = Buffer.alloc(4);
  idxBuf.writeUInt32BE(chainIndex, 0);
  const stepBuf = Buffer.alloc(1);
  const prefix = Buffer.from("wots+");

  for (let s = startStep; s < startStep + steps; s += 1) {
    stepBuf.writeUInt8(s, 0);
    acc = crypto
      .createHash("sha256")
      .update(prefix)
      .update(pubSeed)
      .update(idxBuf)
      .update(stepBuf)
      .update(acc)
      .digest();
  }
  return acc;
}

function messageToWotsNibbles(message: Buffer | string): number[] {
  const msgBuf = Buffer.isBuffer(message) ? message : Buffer.from(message);
  const digest = crypto.createHash("sha256").update(msgBuf).digest();
  const digits: number[] = [];
  let checksum = 0;

  for (let i = 0; i < digest.length; i += 1) {
    const byte = digest[i]!;
    const hi = (byte >> 4) & 0x0f;
    const lo = byte & 0x0f;
    digits.push(hi, lo);
    checksum += WOTS_W - 1 - hi + (WOTS_W - 1 - lo);
  }

  digits.push((checksum >> 8) & 0x0f, (checksum >> 4) & 0x0f, checksum & 0x0f);
  return digits;
}

function deriveWotsSecretElement(seed: Buffer, pubSeed: Buffer, chainIndex: number): Buffer {
  const idxBuf = Buffer.alloc(4);
  idxBuf.writeUInt32BE(chainIndex, 0);
  return crypto.createHash("sha256").update(seed).update(pubSeed).update(idxBuf).digest();
}

function compressWotsPublicKey(pkElements: Buffer[], pubSeed: Buffer): string {
  const hasher = crypto.createHash("sha256").update(Buffer.from("wots+-pk")).update(pubSeed);
  for (const el of pkElements) {
    hasher.update(el);
  }
  return hasher.digest("hex");
}

export function generateWotsKeyPair(seed?: Buffer): WotsKeyPair {
  const secretSeed = seed ? Buffer.from(seed) : crypto.randomBytes(WOTS_N);
  if (secretSeed.length !== WOTS_N) {
    throw new Error(`WOTS+ seed must be ${WOTS_N} bytes`);
  }
  const pubSeed = crypto.randomBytes(WOTS_N);
  const skElements: Buffer[] = [];
  const pkElements: Buffer[] = [];

  for (let i = 0; i < WOTS_L; i += 1) {
    const sk = deriveWotsSecretElement(secretSeed, pubSeed, i);
    skElements.push(sk);
    pkElements.push(wotsChain(sk, 0, WOTS_W - 1, i, pubSeed));
  }

  return {
    alg: "WOTS+-SHA256",
    pubSeed: pubSeed.toString("hex"),
    publicKey: compressWotsPublicKey(pkElements, pubSeed),
    skElements,
  };
}

export function signWots(message: Buffer | string, keyPair: WotsKeyPair): WotsSignature {
  const pubSeed = Buffer.from(keyPair.pubSeed, "hex");
  const digits = messageToWotsNibbles(message);
  const sigChunks: Buffer[] = [];

  for (let i = 0; i < WOTS_L; i += 1) {
    sigChunks.push(wotsChain(keyPair.skElements[i]!, 0, digits[i]!, i, pubSeed));
  }

  return {
    alg: "WOTS+-SHA256",
    pubSeed: keyPair.pubSeed,
    publicKey: keyPair.publicKey,
    signature: Buffer.concat(sigChunks).toString("base64"),
  };
}

export function verifyWots(message: Buffer | string, sigObj: WotsSignature): boolean {
  try {
    if (!sigObj || sigObj.alg !== "WOTS+-SHA256") return false;
    const pubSeed = Buffer.from(sigObj.pubSeed, "hex");
    const sigBytes = Buffer.from(sigObj.signature, "base64");
    if (pubSeed.length !== WOTS_N || sigBytes.length !== WOTS_L * WOTS_N) return false;
    if (!/^[0-9a-f]{64}$/i.test(sigObj.publicKey)) return false;

    const digits = messageToWotsNibbles(message);
    const reconstructed: Buffer[] = [];
    for (let i = 0; i < WOTS_L; i += 1) {
      const start = digits[i]!;
      const chunk = sigBytes.subarray(i * WOTS_N, (i + 1) * WOTS_N);
      reconstructed.push(wotsChain(chunk, start, WOTS_W - 1 - start, i, pubSeed));
    }

    const candidateHex = compressWotsPublicKey(reconstructed, pubSeed);
    const a = Buffer.from(candidateHex, "hex");
    const b = Buffer.from(sigObj.publicKey, "hex");
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  } catch {
    return false;
  }
}

function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => canonicalJson(item)).join(",") + "]";
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(record[k])).join(",") + "}";
}

function sha3Commitment(bytes: Buffer): string {
  return "0x" + crypto.createHash("sha3-256").update(bytes).digest("hex");
}

export function generateHybridSigningKeys(): {
  ed25519: { publicKey: KeyObject; privateKey: KeyObject };
  mlDsa65: { publicKey: KeyObject; privateKey: KeyObject } | null;
  wots: WotsKeyPair;
} {
  const caps = detectPqCapabilities();
  const ed25519 = crypto.generateKeyPairSync("ed25519");
  const mlDsa65 = caps.nativeMlDsa65 ? nativeCrypto.generateKeyPairSync("ml-dsa-65") : null;
  const wots = generateWotsKeyPair();
  return { ed25519, mlDsa65, wots };
}

export function signHybridWotsReceipt(
  payload: unknown,
  edPrivateKey: KeyObject,
  wotsKeyPair: WotsKeyPair
): HybridWotsReceipt {
  const canonicalPayload = canonicalJson(payload);
  const envelope = {
    cryptoVersion: "1" as const,
    sigAlg: "Ed25519+WOTS+-SHA256" as const,
    payload: canonicalPayload,
  };
  const message = Buffer.from(JSON.stringify(envelope));
  const edSig = crypto.sign(null, message, edPrivateKey);
  const wotsSig = signWots(message, wotsKeyPair);
  const wotsSigBytes = Buffer.from(wotsSig.signature, "base64");

  return {
    ...envelope,
    wotsPubSeed: wotsSig.pubSeed,
    wotsPublicKey: wotsSig.publicKey,
    signatures: {
      ed25519: edSig.toString("base64"),
      wotsSha256: wotsSig.signature,
    },
    pqCommitment: sha3Commitment(wotsSigBytes),
  };
}

export function verifyHybridWotsReceipt(
  signed: HybridWotsReceipt,
  edPublicKey: KeyObject,
  expectedWotsPublicKey?: string
): boolean {
  try {
    if (!signed || signed.cryptoVersion !== "1" || signed.sigAlg !== "Ed25519+WOTS+-SHA256") {
      return false;
    }
    if (!signed.signatures?.ed25519 || !signed.signatures?.wotsSha256) return false;
    if (expectedWotsPublicKey && signed.wotsPublicKey !== expectedWotsPublicKey) return false;

    const message = Buffer.from(
      JSON.stringify({
        cryptoVersion: signed.cryptoVersion,
        sigAlg: signed.sigAlg,
        payload: signed.payload,
      })
    );
    const edOk = crypto.verify(
      null,
      message,
      edPublicKey,
      Buffer.from(signed.signatures.ed25519, "base64")
    );
    const wotsSigBytes = Buffer.from(signed.signatures.wotsSha256, "base64");
    const wotsOk = verifyWots(message, {
      alg: "WOTS+-SHA256",
      pubSeed: signed.wotsPubSeed,
      publicKey: signed.wotsPublicKey,
      signature: signed.signatures.wotsSha256,
    });
    const commitOk = signed.pqCommitment === sha3Commitment(wotsSigBytes);
    return edOk && wotsOk && commitOk;
  } catch {
    return false;
  }
}

export function signHybridMlDsaReceipt(
  payload: unknown,
  edPrivateKey: KeyObject,
  mlDsaPrivateKey: KeyObject
): HybridMlDsaReceipt {
  const canonicalPayload = canonicalJson(payload);
  const envelope = {
    cryptoVersion: "1" as const,
    sigAlg: "Ed25519+ML-DSA-65" as const,
    payload: canonicalPayload,
  };
  const message = Buffer.from(JSON.stringify(envelope));
  const edSig = crypto.sign(null, message, edPrivateKey);
  const mlDsaSig = crypto.sign(null, message, mlDsaPrivateKey);

  return {
    ...envelope,
    signatures: {
      ed25519: edSig.toString("base64"),
      mlDsa65: mlDsaSig.toString("base64"),
    },
    pqCommitment: sha3Commitment(mlDsaSig),
  };
}

export function verifyHybridMlDsaReceipt(
  signed: HybridMlDsaReceipt,
  edPublicKey: KeyObject,
  mlDsaPublicKey: KeyObject
): boolean {
  try {
    if (!signed || signed.cryptoVersion !== "1" || signed.sigAlg !== "Ed25519+ML-DSA-65") {
      return false;
    }
    if (!signed.signatures?.ed25519 || !signed.signatures?.mlDsa65) return false;

    const message = Buffer.from(
      JSON.stringify({
        cryptoVersion: signed.cryptoVersion,
        sigAlg: signed.sigAlg,
        payload: signed.payload,
      })
    );
    const edOk = crypto.verify(
      null,
      message,
      edPublicKey,
      Buffer.from(signed.signatures.ed25519, "base64")
    );
    const pqSigBuf = Buffer.from(signed.signatures.mlDsa65, "base64");
    const pqOk = crypto.verify(null, message, mlDsaPublicKey, pqSigBuf);
    const commitOk = signed.pqCommitment === sha3Commitment(pqSigBuf);
    return edOk && pqOk && commitOk;
  } catch {
    return false;
  }
}

export function encryptHybridHndl(
  plaintext: Buffer | string,
  recipientX25519Pub: KeyObject,
  recipientMlKemPub: KeyObject
): HybridHndlEnvelope {
  const plainBuf = Buffer.isBuffer(plaintext) ? plaintext : Buffer.from(plaintext);
  const ephX = crypto.generateKeyPairSync("x25519");
  const classicalSecret = crypto.diffieHellman({
    privateKey: ephX.privateKey,
    publicKey: recipientX25519Pub,
  });
  const { ciphertext: kemCt, sharedKey: pqSecret } = nativeCrypto.encapsulate(recipientMlKemPub);
  const header = {
    cryptoVersion: "1" as const,
    kemAlg: "X25519+ML-KEM-768" as const,
    aead: "AES-256-GCM" as const,
    kdf: "HKDF-SHA-256" as const,
  };
  const aad = Buffer.from(JSON.stringify(header));
  const salt = crypto.randomBytes(32);
  const ikm = Buffer.concat([classicalSecret, pqSecret]);
  const info = Buffer.concat([Buffer.from("meshfront-hybrid-kem-v1:"), aad]);
  const key = Buffer.from(crypto.hkdfSync("sha256", ikm, salt, info, 32));
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(plainBuf), cipher.final()]);
  const tag = cipher.getAuthTag();

  return {
    header,
    ephemeralX25519Pub: ephX.publicKey.export({ type: "spki", format: "der" }).toString("base64"),
    mlKemCiphertext: kemCt.toString("base64"),
    salt: salt.toString("base64"),
    iv: iv.toString("base64"),
    tag: tag.toString("base64"),
    ciphertext: ciphertext.toString("base64"),
  };
}

export function decryptHybridHndl(
  envelope: HybridHndlEnvelope,
  recipientX25519Priv: KeyObject,
  recipientMlKemPriv: KeyObject
): Buffer {
  if (
    !envelope?.header ||
    envelope.header.cryptoVersion !== "1" ||
    envelope.header.kemAlg !== "X25519+ML-KEM-768" ||
    envelope.header.aead !== "AES-256-GCM" ||
    envelope.header.kdf !== "HKDF-SHA-256"
  ) {
    throw new Error("Unsupported or downgraded crypto suite");
  }
  const aad = Buffer.from(JSON.stringify(envelope.header));
  const ephPub = crypto.createPublicKey({
    key: Buffer.from(envelope.ephemeralX25519Pub, "base64"),
    format: "der",
    type: "spki",
  });
  const classicalSecret = crypto.diffieHellman({
    privateKey: recipientX25519Priv,
    publicKey: ephPub,
  });
  const pqSecret = nativeCrypto.decapsulate(
    recipientMlKemPriv,
    Buffer.from(envelope.mlKemCiphertext, "base64")
  );
  const ikm = Buffer.concat([classicalSecret, pqSecret]);
  const info = Buffer.concat([Buffer.from("meshfront-hybrid-kem-v1:"), aad]);
  const key = Buffer.from(
    crypto.hkdfSync("sha256", ikm, Buffer.from(envelope.salt, "base64"), info, 32)
  );
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(envelope.iv, "base64"));
  decipher.setAAD(aad);
  decipher.setAuthTag(Buffer.from(envelope.tag, "base64"));
  return Buffer.concat([
    decipher.update(Buffer.from(envelope.ciphertext, "base64")),
    decipher.final(),
  ]);
}

export function evaluatePqReadiness(input: PqReadinessInput = {}): PqReadinessReport {
  const chain = input.chain ?? DEFAULT_CHAIN;
  const outboundTxCount = Number(input.outboundTxCount ?? 0);
  const isSmartAccount = Boolean(input.isSmartAccount);
  const staticUpgradeAdmin = Boolean(input.staticUpgradeAdmin);
  const hardcodedEcrecoverOrBn254 = Boolean(input.hardcodedEcrecoverOrBn254);
  const hasHybridReceipts = Boolean(input.hasHybridReceipts);
  const hasCbom = Boolean(input.hasCbom);
  const tlsHybridKex = Boolean(input.tlsHybridKex);

  const findings: PqFinding[] = [];
  const recommendations: string[] = [];
  let score = 40;

  if (isSmartAccount) {
    score += 20;
  } else {
    // Stellar G... public keys directly encode raw Ed25519 public keys.
    score -= outboundTxCount > 0 ? 25 : 10;
    findings.push({
      severity: !hasHybridReceipts && outboundTxCount > 0 ? "error" : "warn",
      code: "EXPOSED_ED25519_PUBLIC_KEY",
      message: `Stellar G... address on ${chain} directly encodes a raw Ed25519 public key (outbound tx count: ${outboundTxCount}).`,
    });
    recommendations.push(
      "Use Soroban smart-account/multi-sig key rotation and migrate toward PQ-capable custom account authentication."
    );
  }

  if (staticUpgradeAdmin) {
    score -= 30;
    findings.push({
      severity: "error",
      code: "STATIC_UPGRADE_ADMIN",
      message: "Non-rotatable static Stellar/Soroban signer or admin authority detected.",
    });
    recommendations.push(
      "Configure rotatable multi-sig thresholds or Soroban timelocked admin governance."
    );
  }

  if (hardcodedEcrecoverOrBn254) {
    score -= 15;
    findings.push({
      severity: hasHybridReceipts ? "warn" : "error",
      code: "HARDCODED_CLASSICAL_PRIMITIVE",
      message: "Hardcoded classical Ed25519/secp256k1/pairing verification lacks cryptographic agility.",
    });
    recommendations.push(
      "Abstract verification to support Soroban custom account PQ schemes (ML-DSA / WOTS+) and hybrid receipts."
    );
  }

  if (hasHybridReceipts) {
    score += 20;
  } else {
    findings.push({
      severity: "warn",
      code: "MISSING_HYBRID_RECEIPTS",
      message: "Off-chain audit/payment receipts are not yet dual-signed with a post-quantum scheme.",
    });
    recommendations.push(
      "Enable hybrid Ed25519+ML-DSA-65 (or Ed25519+WOTS+-SHA256 fallback) envelopes with SHA3-256 commitments."
    );
  }

  if (hasCbom) {
    score += 10;
  } else {
    findings.push({
      severity: "warn",
      code: "MISSING_CBOM",
      message: "No CycloneDX 1.6 cbom.json cryptographic inventory reported.",
    });
    recommendations.push(
      "Maintain a machine-readable CycloneDX 1.6 cbom.json cataloging algorithms and HNDL risks."
    );
  }

  if (tlsHybridKex) {
    score += 10;
  } else {
    findings.push({
      severity: "warn",
      code: "TLS_CLASSICAL_ONLY",
      message: "TLS 1.3 hybrid key exchange (X25519MLKEM768) is not confirmed.",
    });
    recommendations.push(
      "Enable TLS 1.3 X25519MLKEM768 (RFC 10024) on APIs and edge proxies to mitigate HNDL risk."
    );
  }

  score = Math.max(0, Math.min(100, score));
  const hasErrors = findings.some((f) => f.severity === "error");
  const pqReadiness = hasErrors ? "FAIL" : score >= 80 ? "PASS" : "WARN";

  return {
    address: input.address ?? null,
    chain,
    score,
    pqReadiness,
    findings,
    recommendations,
    milestones: MIGRATION_MILESTONES,
  };
}

export function checkPqPayloadBudget(
  envelope: unknown,
  maxBytes = 8192
): PqPayloadBudgetResult {
  const bytes = Buffer.byteLength(JSON.stringify(envelope), "utf8");
  return {
    bytes,
    fitsCookie: bytes <= 4096,
    fitsHttpHeader: bytes <= 8192,
    withinBudget: bytes <= maxBytes,
  };
}
