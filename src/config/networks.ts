import { Networks, StrKey } from "@stellar/stellar-sdk";

export type StellarNetworkName = "testnet" | "mainnet";

export interface StellarAssetDescriptor {
  type: "native" | "credit_alphanum4" | "credit_alphanum12";
  code: string;
  issuer?: string;
  canonical: string;
}

export interface StellarNetworkConfig {
  name: StellarNetworkName;
  label: string;
  networkPassphrase: string;
  horizonUrl: string;
  sorobanRpcUrl: string;
  explorerBaseUrl: string;
  friendbotUrl?: string;
  baseReserveXlm: number;
  baseFeeStroops: number;
  knownAssets: Record<string, { code: string; issuer: string; label: string }>;
}

export const STROOPS_PER_UNIT = 10_000_000n;

export const STELLAR_NETWORKS: Record<StellarNetworkName, StellarNetworkConfig> = {
  testnet: {
    name: "testnet",
    label: "Stellar Testnet",
    networkPassphrase: Networks.TESTNET,
    horizonUrl: "https://horizon-testnet.stellar.org",
    sorobanRpcUrl: "https://soroban-testnet.stellar.org",
    explorerBaseUrl: "https://stellar.expert/explorer/testnet",
    friendbotUrl: "https://friendbot.stellar.org",
    baseReserveXlm: 0.5,
    baseFeeStroops: 100,
    knownAssets: {
      USDC: {
        code: "USDC",
        issuer: "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5",
        label: "Circle Testnet USDC"
      }
    }
  },
  mainnet: {
    name: "mainnet",
    label: "Stellar Public Mainnet",
    networkPassphrase: Networks.PUBLIC,
    horizonUrl: "https://horizon.stellar.org",
    sorobanRpcUrl: "https://mainnet.sorobanrpc.com",
    explorerBaseUrl: "https://stellar.expert/explorer/public",
    baseReserveXlm: 0.5,
    baseFeeStroops: 100,
    knownAssets: {
      USDC: {
        code: "USDC",
        issuer: "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN",
        label: "Circle USDC (Stellar Mainnet)"
      }
    }
  }
};

export function getNetworkConfig(
  network: StellarNetworkName = "testnet",
  overrides?: { horizonUrl?: string; sorobanRpcUrl?: string }
): StellarNetworkConfig {
  const base = STELLAR_NETWORKS[network];
  if (!base) {
    throw new Error(`Unsupported Stellar network: ${String(network)}`);
  }
  return {
    ...base,
    horizonUrl: (overrides?.horizonUrl ?? base.horizonUrl).replace(/\/+$/, ""),
    sorobanRpcUrl: (overrides?.sorobanRpcUrl ?? base.sorobanRpcUrl).replace(/\/+$/, "")
  };
}

export function validateStellarPublicKey(address: string): boolean {
  if (typeof address !== "string" || address.length !== 56 || !address.startsWith("G")) {
    return false;
  }
  return StrKey.isValidEd25519PublicKey(address);
}

export function parseAssetSpecifier(
  spec: string,
  network: StellarNetworkName = "testnet"
): StellarAssetDescriptor {
  const trimmed = spec.trim();
  if (!trimmed) {
    throw new Error("Asset specifier must not be empty");
  }

  const upper = trimmed.toUpperCase();
  if (upper === "XLM" || upper === "NATIVE") {
    return {
      type: "native",
      code: "XLM",
      canonical: "XLM"
    };
  }

  const config = getNetworkConfig(network);
  if (!trimmed.includes(":") && config.knownAssets[upper]) {
    const known = config.knownAssets[upper];
    return {
      type: known.code.length <= 4 ? "credit_alphanum4" : "credit_alphanum12",
      code: known.code,
      issuer: known.issuer,
      canonical: `${known.code}:${known.issuer}`
    };
  }

  const parts = trimmed.split(":");
  if (parts.length !== 2) {
    throw new Error(
      `Invalid asset specifier "${spec}". Expected "XLM", "USDC", or "CODE:GISSUER..."`
    );
  }

  const [code, issuer] = parts;
  if (!/^[A-Za-z0-9]{1,12}$/.test(code)) {
    throw new Error(`Invalid Stellar asset code "${code}". Must be 1-12 alphanumeric characters.`);
  }
  if (!validateStellarPublicKey(issuer)) {
    throw new Error(`Invalid Stellar asset issuer public key "${issuer}".`);
  }

  return {
    type: code.length <= 4 ? "credit_alphanum4" : "credit_alphanum12",
    code,
    issuer,
    canonical: `${code}:${issuer}`
  };
}

export function decimalToStroops(amount: string | number): bigint {
  const raw = typeof amount === "number" ? amount.toFixed(7) : amount.trim();
  if (!/^\d+(\.\d{1,7})?$/.test(raw)) {
    throw new Error(
      `Invalid Stellar decimal amount "${amount}". Expected a non-negative number with up to 7 decimal places.`
    );
  }
  const [wholePart, fracPart = ""] = raw.split(".");
  const paddedFrac = fracPart.padEnd(7, "0");
  return BigInt(wholePart) * STROOPS_PER_UNIT + BigInt(paddedFrac);
}

export function stroopsToDecimal(stroops: bigint): string {
  const negative = stroops < 0n;
  const abs = negative ? -stroops : stroops;
  const whole = abs / STROOPS_PER_UNIT;
  const frac = (abs % STROOPS_PER_UNIT).toString().padStart(7, "0");
  return `${negative ? "-" : ""}${whole.toString()}.${frac}`;
}

export function buildExplorerAccountUrl(
  accountId: string,
  network: StellarNetworkName = "testnet"
): string {
  return `${getNetworkConfig(network).explorerBaseUrl}/account/${accountId}`;
}

export function buildExplorerTxUrl(
  txHash: string,
  network: StellarNetworkName = "testnet"
): string {
  return `${getNetworkConfig(network).explorerBaseUrl}/tx/${txHash}`;
}

export function buildExplorerAssetUrl(
  asset: StellarAssetDescriptor,
  network: StellarNetworkName = "testnet"
): string {
  const base = getNetworkConfig(network).explorerBaseUrl;
  if (asset.type === "native") {
    return `${base}/asset/XLM`;
  }
  return `${base}/asset/${asset.code}-${asset.issuer}`;
}
