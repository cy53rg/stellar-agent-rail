import {
  buildExplorerAccountUrl,
  buildExplorerAssetUrl,
  decimalToStroops,
  getNetworkConfig,
  parseAssetSpecifier,
  stroopsToDecimal,
  validateStellarPublicKey,
  type StellarAssetDescriptor,
  type StellarNetworkName
} from "../config/networks.js";

export type FetchLike = typeof fetch;
export type PreflightVerdict = "PASS" | "WARN" | "FAIL";

export interface PreflightCheck {
  id: string;
  label: string;
  status: PreflightVerdict;
  detail: string;
}

export interface HorizonRootResponse {
  horizon_version: string;
  core_version: string;
  history_latest_ledger: number;
  history_elder_ledger?: number;
  core_latest_ledger: number;
  network_passphrase: string;
  current_protocol_version: number;
  supported_protocol_version?: number;
}

export interface HorizonBalanceRecord {
  balance: string;
  limit?: string;
  buying_liabilities?: string;
  selling_liabilities?: string;
  asset_type: string;
  asset_code?: string;
  asset_issuer?: string;
  is_authorized?: boolean;
  is_authorized_to_maintain_liabilities?: boolean;
  is_clawback_enabled?: boolean;
}

export interface HorizonAccountRecord {
  id: string;
  account_id: string;
  sequence: string;
  subentry_count: number;
  home_domain?: string;
  num_sponsoring?: number;
  num_sponsored?: number;
  thresholds: {
    low_threshold: number;
    med_threshold: number;
    high_threshold: number;
  };
  flags: {
    auth_required: boolean;
    auth_revocable: boolean;
    auth_immutable: boolean;
    auth_clawback_enabled: boolean;
  };
  balances: HorizonBalanceRecord[];
  signers: Array<{
    weight: number;
    key: string;
    type: string;
  }>;
}

export interface HorizonAssetRecord {
  asset_type: string;
  asset_code: string;
  asset_issuer: string;
  accounts: {
    authorized: number;
    authorized_to_maintain_liabilities: number;
    unauthorized: number;
  };
  balances: {
    authorized: string;
    authorized_to_maintain_liabilities: string;
    unauthorized: string;
  };
  flags: {
    auth_required: boolean;
    auth_revocable: boolean;
    auth_immutable: boolean;
    auth_clawback_enabled: boolean;
  };
  _links?: {
    toml?: { href?: string };
  };
}

export interface SorobanHealthResult {
  network: StellarNetworkName;
  rpcUrl: string;
  verdict: PreflightVerdict;
  status: string;
  latestLedger?: number;
  oldestLedger?: number;
  ledgerRetentionWindow?: number;
  protocolVersion?: number;
  latencyMs: number;
  checks: PreflightCheck[];
}

export interface NetworkPreflightResult {
  network: StellarNetworkName;
  verdict: PreflightVerdict;
  horizonUrl: string;
  sorobanRpcUrl: string;
  horizon?: {
    horizonVersion: string;
    coreVersion: string;
    latestLedger: number;
    coreLatestLedger: number;
    protocolVersion: number;
    networkPassphrase: string;
    latencyMs: number;
  };
  soroban: SorobanHealthResult;
  checks: PreflightCheck[];
}

export interface AccountPreflightOptions {
  accountId: string;
  network?: StellarNetworkName;
  asset?: string;
  requiredAmount?: string;
  role?: "payer" | "recipient";
  horizonUrl?: string;
  fetchImpl?: FetchLike;
}

export interface AccountPreflightResult {
  network: StellarNetworkName;
  accountId: string;
  role: "payer" | "recipient";
  exists: boolean;
  verdict: PreflightVerdict;
  explorerUrl: string;
  xlm: {
    balance: string;
    sellingLiabilities: string;
    minReserve: string;
    availableSpendable: string;
    subentryCount: number;
  };
  assetCheck?: {
    asset: StellarAssetDescriptor;
    hasTrustline: boolean;
    authorized: boolean;
    clawbackEnabled: boolean;
    balance: string;
    limit?: string;
    remainingReceiveCapacity?: string;
  };
  flags?: HorizonAccountRecord["flags"];
  signers?: {
    count: number;
    totalWeight: number;
    masterWeight: number;
    thresholds: HorizonAccountRecord["thresholds"];
  };
  checks: PreflightCheck[];
  summary: string;
}

export interface AssetPreflightOptions {
  asset: string;
  network?: StellarNetworkName;
  horizonUrl?: string;
  fetchImpl?: FetchLike;
}

export interface AssetPreflightResult {
  network: StellarNetworkName;
  asset: StellarAssetDescriptor;
  verdict: PreflightVerdict;
  explorerUrl: string;
  issuerExists: boolean;
  homeDomain?: string;
  authorizedAccounts?: number;
  authorizedSupply?: string;
  flags?: HorizonAccountRecord["flags"];
  riskFlags: string[];
  checks: PreflightCheck[];
  summary: string;
}

function combineVerdict(checks: PreflightCheck[]): PreflightVerdict {
  if (checks.some((c) => c.status === "FAIL")) {
    return "FAIL";
  }
  if (checks.some((c) => c.status === "WARN")) {
    return "WARN";
  }
  return "PASS";
}

async function fetchJson<T>(
  url: string,
  fetchImpl: FetchLike,
  init?: RequestInit
): Promise<{ ok: boolean; status: number; data?: T; errorText?: string; latencyMs: number }> {
  const start = Date.now();
  try {
    const response = await fetchImpl(url, {
      ...init,
      headers: {
        Accept: "application/json",
        ...(init?.headers ?? {})
      }
    });
    const latencyMs = Date.now() - start;
    if (!response.ok) {
      const text = await response.text().catch(() => "");
      return { ok: false, status: response.status, errorText: text, latencyMs };
    }
    const data = (await response.json()) as T;
    return { ok: true, status: response.status, data, latencyMs };
  } catch (error) {
    return {
      ok: false,
      status: 0,
      errorText: error instanceof Error ? error.message : String(error),
      latencyMs: Date.now() - start
    };
  }
}

export async function preflightSorobanHealth(options?: {
  network?: StellarNetworkName;
  sorobanRpcUrl?: string;
  fetchImpl?: FetchLike;
}): Promise<SorobanHealthResult> {
  const network = options?.network ?? "testnet";
  const cfg = getNetworkConfig(network, { sorobanRpcUrl: options?.sorobanRpcUrl });
  const fetchImpl = options?.fetchImpl ?? fetch;
  const checks: PreflightCheck[] = [];

  const healthRes = await fetchJson<{
    result?: {
      status?: string;
      latestLedger?: number;
      oldestLedger?: number;
      ledgerRetentionWindow?: number;
    };
    error?: { message?: string };
  }>(cfg.sorobanRpcUrl, fetchImpl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getHealth" })
  });

  if (!healthRes.ok || !healthRes.data?.result) {
    checks.push({
      id: "soroban_rpc_reachable",
      label: "Soroban RPC getHealth",
      status: "FAIL",
      detail: `Soroban RPC unreachable or returned error (HTTP ${healthRes.status}): ${healthRes.data?.error?.message ?? healthRes.errorText ?? "unknown error"}`
    });
    return {
      network,
      rpcUrl: cfg.sorobanRpcUrl,
      verdict: "FAIL",
      status: "unreachable",
      latencyMs: healthRes.latencyMs,
      checks
    };
  }

  const health = healthRes.data.result;
  const statusStr = health.status ?? "unknown";
  const isHealthy = statusStr.toLowerCase() === "healthy";

  checks.push({
    id: "soroban_rpc_reachable",
    label: "Soroban RPC getHealth",
    status: isHealthy ? "PASS" : "WARN",
    detail: `Status is "${statusStr}" (${healthRes.latencyMs}ms)`
  });

  let latestLedger = health.latestLedger;
  let protocolVersion: number | undefined;

  const ledgerRes = await fetchJson<{
    result?: { sequence?: number; protocolVersion?: number };
  }>(cfg.sorobanRpcUrl, fetchImpl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "getLatestLedger" })
  });

  if (ledgerRes.ok && ledgerRes.data?.result) {
    latestLedger = ledgerRes.data.result.sequence ?? latestLedger;
    protocolVersion = ledgerRes.data.result.protocolVersion;
    checks.push({
      id: "soroban_latest_ledger",
      label: "Soroban latest ledger",
      status: "PASS",
      detail: `Ledger #${latestLedger ?? "unknown"}${protocolVersion !== undefined ? ` (protocol v${protocolVersion})` : ""}`
    });
  } else {
    checks.push({
      id: "soroban_latest_ledger",
      label: "Soroban latest ledger",
      status: "WARN",
      detail: "getLatestLedger unavailable; using getHealth ledger metadata"
    });
  }

  return {
    network,
    rpcUrl: cfg.sorobanRpcUrl,
    verdict: combineVerdict(checks),
    status: statusStr,
    latestLedger,
    oldestLedger: health.oldestLedger,
    ledgerRetentionWindow: health.ledgerRetentionWindow,
    protocolVersion,
    latencyMs: healthRes.latencyMs,
    checks
  };
}

export async function preflightNetwork(options?: {
  network?: StellarNetworkName;
  horizonUrl?: string;
  sorobanRpcUrl?: string;
  fetchImpl?: FetchLike;
}): Promise<NetworkPreflightResult> {
  const network = options?.network ?? "testnet";
  const cfg = getNetworkConfig(network, {
    horizonUrl: options?.horizonUrl,
    sorobanRpcUrl: options?.sorobanRpcUrl
  });
  const fetchImpl = options?.fetchImpl ?? fetch;
  const checks: PreflightCheck[] = [];

  const [horizonRes, soroban] = await Promise.all([
    fetchJson<HorizonRootResponse>(`${cfg.horizonUrl}/`, fetchImpl),
    preflightSorobanHealth({
      network,
      sorobanRpcUrl: cfg.sorobanRpcUrl,
      fetchImpl
    })
  ]);

  let horizonInfo: NetworkPreflightResult["horizon"];
  if (!horizonRes.ok || !horizonRes.data) {
    checks.push({
      id: "horizon_reachable",
      label: "Horizon API reachability",
      status: "FAIL",
      detail: `Horizon root failed (HTTP ${horizonRes.status}): ${horizonRes.errorText ?? "unknown error"}`
    });
  } else {
    const data = horizonRes.data;
    horizonInfo = {
      horizonVersion: data.horizon_version,
      coreVersion: data.core_version,
      latestLedger: data.history_latest_ledger,
      coreLatestLedger: data.core_latest_ledger,
      protocolVersion: data.current_protocol_version,
      networkPassphrase: data.network_passphrase,
      latencyMs: horizonRes.latencyMs
    };

    checks.push({
      id: "horizon_reachable",
      label: "Horizon API reachability",
      status: "PASS",
      detail: `Horizon ${data.horizon_version} at ledger #${data.history_latest_ledger} (${horizonRes.latencyMs}ms)`
    });

    const passphraseOk = data.network_passphrase === cfg.networkPassphrase;
    checks.push({
      id: "network_passphrase",
      label: "Network passphrase match",
      status: passphraseOk ? "PASS" : "FAIL",
      detail: passphraseOk
        ? `Matched "${cfg.networkPassphrase}"`
        : `Mismatch: expected "${cfg.networkPassphrase}", got "${data.network_passphrase}"`
    });

    const ledgerLag = Math.abs(data.core_latest_ledger - data.history_latest_ledger);
    checks.push({
      id: "horizon_sync_lag",
      label: "Horizon ledger sync lag",
      status: ledgerLag <= 5 ? "PASS" : ledgerLag <= 30 ? "WARN" : "FAIL",
      detail: `Core #${data.core_latest_ledger}, Horizon #${data.history_latest_ledger} (lag: ${ledgerLag} ledgers)`
    });
  }

  for (const sCheck of soroban.checks) {
    checks.push(sCheck);
  }

  return {
    network,
    verdict: combineVerdict(checks),
    horizonUrl: cfg.horizonUrl,
    sorobanRpcUrl: cfg.sorobanRpcUrl,
    horizon: horizonInfo,
    soroban,
    checks
  };
}

export async function preflightStellarAccount(
  options: AccountPreflightOptions
): Promise<AccountPreflightResult> {
  const network = options.network ?? "testnet";
  const role = options.role ?? "recipient";
  const cfg = getNetworkConfig(network, { horizonUrl: options.horizonUrl });
  const fetchImpl = options.fetchImpl ?? fetch;
  const explorerUrl = buildExplorerAccountUrl(options.accountId, network);
  const checks: PreflightCheck[] = [];

  if (!validateStellarPublicKey(options.accountId)) {
    checks.push({
      id: "valid_ed25519_key",
      label: "Valid Stellar Ed25519 public key",
      status: "FAIL",
      detail: `"${options.accountId}" is not a valid G-prefixed Stellar Ed25519 public key.`
    });
    return {
      network,
      accountId: options.accountId,
      role,
      exists: false,
      verdict: "FAIL",
      explorerUrl,
      xlm: {
        balance: "0.0000000",
        sellingLiabilities: "0.0000000",
        minReserve: "1.0000000",
        availableSpendable: "0.0000000",
        subentryCount: 0
      },
      checks,
      summary: "Invalid Stellar public key format."
    };
  }

  checks.push({
    id: "valid_ed25519_key",
    label: "Valid Stellar Ed25519 public key",
    status: "PASS",
    detail: "Valid StrKey Ed25519 G-address"
  });

  const accRes = await fetchJson<HorizonAccountRecord>(
    `${cfg.horizonUrl}/accounts/${options.accountId}`,
    fetchImpl
  );

  if (accRes.status === 404) {
    checks.push({
      id: "account_funded",
      label: "Account exists on ledger",
      status: "FAIL",
      detail:
        "Account is unfunded (HTTP 404). Must be created with a create_account operation of at least 1.0 XLM before receiving credit assets or signing."
    });
    return {
      network,
      accountId: options.accountId,
      role,
      exists: false,
      verdict: "FAIL",
      explorerUrl,
      xlm: {
        balance: "0.0000000",
        sellingLiabilities: "0.0000000",
        minReserve: "1.0000000",
        availableSpendable: "0.0000000",
        subentryCount: 0
      },
      checks,
      summary: `Account ${options.accountId} does not exist on ${cfg.label}.`
    };
  }

  if (!accRes.ok || !accRes.data) {
    checks.push({
      id: "account_funded",
      label: "Account exists on ledger",
      status: "FAIL",
      detail: `Horizon query failed (HTTP ${accRes.status}): ${accRes.errorText ?? "unknown error"}`
    });
    return {
      network,
      accountId: options.accountId,
      role,
      exists: false,
      verdict: "FAIL",
      explorerUrl,
      xlm: {
        balance: "0.0000000",
        sellingLiabilities: "0.0000000",
        minReserve: "1.0000000",
        availableSpendable: "0.0000000",
        subentryCount: 0
      },
      checks,
      summary: `Horizon lookup error for ${options.accountId}.`
    };
  }

  const acc = accRes.data;
  checks.push({
    id: "account_funded",
    label: "Account exists on ledger",
    status: "PASS",
    detail: `Active account with sequence ${acc.sequence} and ${acc.subentry_count} subentries`
  });

  const nativeEntry = acc.balances.find((b) => b.asset_type === "native");
  const nativeStroops = decimalToStroops(nativeEntry?.balance ?? "0");
  const sellingLiabStroops = decimalToStroops(nativeEntry?.selling_liabilities ?? "0");
  const subentrySlots =
    2 + (acc.subentry_count ?? 0) + (acc.num_sponsoring ?? 0) - (acc.num_sponsored ?? 0);
  const reserveUnits = Math.max(2, subentrySlots);
  const baseReserveStroops = decimalToStroops(cfg.baseReserveXlm.toFixed(7));
  const minReserveStroops = BigInt(reserveUnits) * baseReserveStroops;
  const spendableStroops =
    nativeStroops - sellingLiabStroops - minReserveStroops > 0n
      ? nativeStroops - sellingLiabStroops - minReserveStroops
      : 0n;

  const lowHeadroomThreshold = decimalToStroops("0.5000000");
  checks.push({
    id: "xlm_reserve_headroom",
    label: "XLM base reserve headroom",
    status:
      spendableStroops === 0n
        ? role === "payer"
          ? "FAIL"
          : "WARN"
        : spendableStroops < lowHeadroomThreshold
          ? "WARN"
          : "PASS",
    detail: `Balance ${stroopsToDecimal(nativeStroops)} XLM, min reserve ${stroopsToDecimal(minReserveStroops)} XLM, spendable ${stroopsToDecimal(spendableStroops)} XLM`
  });

  const masterSigner = acc.signers.find((s) => s.key === acc.account_id);
  const masterWeight = masterSigner?.weight ?? 0;
  const totalWeight = acc.signers.reduce((sum, s) => sum + s.weight, 0);
  const medThreshold = acc.thresholds.med_threshold;

  if (totalWeight < medThreshold) {
    checks.push({
      id: "signer_thresholds",
      label: "Signer weight vs medium threshold",
      status: role === "payer" ? "FAIL" : "WARN",
      detail: `Total signer weight (${totalWeight}) is below med_threshold (${medThreshold}); account cannot authorize payments.`
    });
  } else if (masterWeight === 0 && acc.signers.length === 1) {
    checks.push({
      id: "signer_thresholds",
      label: "Signer weight vs medium threshold",
      status: role === "payer" ? "FAIL" : "WARN",
      detail: "Master key weight is 0 with no additional signers; account is permanently locked."
    });
  } else if (acc.signers.length > 1 || medThreshold > masterWeight) {
    checks.push({
      id: "signer_thresholds",
      label: "Signer weight vs medium threshold",
      status: "WARN",
      detail: `Multi-sig configured (${acc.signers.length} signers, total weight ${totalWeight}, med_threshold ${medThreshold}, master weight ${masterWeight}).`
    });
  } else {
    checks.push({
      id: "signer_thresholds",
      label: "Signer weight vs medium threshold",
      status: "PASS",
      detail: `Single-sig ready (master weight ${masterWeight}, med_threshold ${medThreshold}).`
    });
  }

  if (acc.flags.auth_clawback_enabled || acc.flags.auth_revocable || acc.flags.auth_required) {
    checks.push({
      id: "account_auth_flags",
      label: "Account authorization flags",
      status: "WARN",
      detail: `Account has flags set: auth_required=${acc.flags.auth_required}, auth_revocable=${acc.flags.auth_revocable}, auth_clawback_enabled=${acc.flags.auth_clawback_enabled}`
    });
  } else {
    checks.push({
      id: "account_auth_flags",
      label: "Account authorization flags",
      status: "PASS",
      detail: "Standard open account flags (no clawback or revocation flags)"
    });
  }

  let assetCheck: AccountPreflightResult["assetCheck"];
  if (options.asset) {
    const assetDesc = parseAssetSpecifier(options.asset, network);
    const reqStroops = options.requiredAmount ? decimalToStroops(options.requiredAmount) : 0n;

    if (assetDesc.type === "native") {
      assetCheck = {
        asset: assetDesc,
        hasTrustline: true,
        authorized: true,
        clawbackEnabled: false,
        balance: stroopsToDecimal(nativeStroops)
      };

      if (role === "payer" && reqStroops > 0n) {
        const feeBuffer = BigInt(cfg.baseFeeStroops * 10);
        const canCover = spendableStroops >= reqStroops + feeBuffer;
        checks.push({
          id: "asset_balance_sufficiency",
          label: "XLM payment balance check",
          status: canCover ? "PASS" : "FAIL",
          detail: canCover
            ? `Spendable ${stroopsToDecimal(spendableStroops)} XLM covers ${stroopsToDecimal(reqStroops)} XLM plus network fee buffer`
            : `Insufficient spendable XLM (${stroopsToDecimal(spendableStroops)} XLM) for required ${stroopsToDecimal(reqStroops)} XLM`
        });
      }
    } else {
      const trustline = acc.balances.find(
        (b) => b.asset_code === assetDesc.code && b.asset_issuer === assetDesc.issuer
      );

      if (!trustline) {
        assetCheck = {
          asset: assetDesc,
          hasTrustline: false,
          authorized: false,
          clawbackEnabled: false,
          balance: "0.0000000"
        };
        checks.push({
          id: "asset_trustline",
          label: `${assetDesc.code} trustline presence`,
          status: "FAIL",
          detail: `Missing trustline for ${assetDesc.canonical}. Account must submit a changeTrust operation before holding or receiving ${assetDesc.code}.`
        });
      } else {
        const balStroops = decimalToStroops(trustline.balance);
        const limitStroops = trustline.limit ? decimalToStroops(trustline.limit) : undefined;
        const buyingLiab = decimalToStroops(trustline.buying_liabilities ?? "0");
        const sellingLiab = decimalToStroops(trustline.selling_liabilities ?? "0");
        const remainingCap =
          limitStroops !== undefined
            ? limitStroops - balStroops - buyingLiab > 0n
              ? limitStroops - balStroops - buyingLiab
              : 0n
            : undefined;
        const isAuthorized = trustline.is_authorized !== false;
        const isClawback = trustline.is_clawback_enabled === true;

        assetCheck = {
          asset: assetDesc,
          hasTrustline: true,
          authorized: isAuthorized,
          clawbackEnabled: isClawback,
          balance: stroopsToDecimal(balStroops),
          limit: limitStroops !== undefined ? stroopsToDecimal(limitStroops) : undefined,
          remainingReceiveCapacity:
            remainingCap !== undefined ? stroopsToDecimal(remainingCap) : undefined
        };

        checks.push({
          id: "asset_trustline",
          label: `${assetDesc.code} trustline presence`,
          status: isAuthorized ? "PASS" : "FAIL",
          detail: isAuthorized
            ? `Authorized trustline for ${assetDesc.code} (balance ${stroopsToDecimal(balStroops)}, limit ${assetCheck.limit ?? "unlimited"})`
            : `Trustline for ${assetDesc.code} exists but is NOT authorized by issuer.`
        });

        if (isClawback) {
          checks.push({
            id: "asset_trustline_clawback",
            label: `${assetDesc.code} trustline clawback flag`,
            status: "WARN",
            detail: `Clawback is enabled on this ${assetDesc.code} trustline; issuer retains clawback authority.`
          });
        }

        if (reqStroops > 0n) {
          if (role === "payer") {
            const availAsset = balStroops - sellingLiab > 0n ? balStroops - sellingLiab : 0n;
            const ok = availAsset >= reqStroops;
            checks.push({
              id: "asset_balance_sufficiency",
              label: `${assetDesc.code} payer balance check`,
              status: ok ? "PASS" : "FAIL",
              detail: ok
                ? `Available ${stroopsToDecimal(availAsset)} ${assetDesc.code} covers required ${stroopsToDecimal(reqStroops)} ${assetDesc.code}`
                : `Insufficient ${assetDesc.code} balance (${stroopsToDecimal(availAsset)}) for required ${stroopsToDecimal(reqStroops)}`
            });
          } else if (remainingCap !== undefined) {
            const ok = remainingCap >= reqStroops;
            checks.push({
              id: "asset_receive_headroom",
              label: `${assetDesc.code} recipient trustline headroom`,
              status: ok ? "PASS" : "FAIL",
              detail: ok
                ? `Remaining trustline headroom ${stroopsToDecimal(remainingCap)} ${assetDesc.code} can receive ${stroopsToDecimal(reqStroops)} ${assetDesc.code}`
                : `Trustline limit exceeded: only ${stroopsToDecimal(remainingCap)} ${assetDesc.code} headroom left for ${stroopsToDecimal(reqStroops)} ${assetDesc.code}`
            });
          }
        }
      }
    }
  }

  const verdict = combineVerdict(checks);
  const summary =
    verdict === "PASS"
      ? `Account ${options.accountId} passed all Stellar ${role} preflight checks on ${cfg.label}.`
      : verdict === "WARN"
        ? `Account ${options.accountId} is usable on ${cfg.label} with warnings.`
        : `Account ${options.accountId} failed one or more Stellar ${role} preflight checks on ${cfg.label}.`;

  return {
    network,
    accountId: options.accountId,
    role,
    exists: true,
    verdict,
    explorerUrl,
    xlm: {
      balance: stroopsToDecimal(nativeStroops),
      sellingLiabilities: stroopsToDecimal(sellingLiabStroops),
      minReserve: stroopsToDecimal(minReserveStroops),
      availableSpendable: stroopsToDecimal(spendableStroops),
      subentryCount: acc.subentry_count
    },
    assetCheck,
    flags: acc.flags,
    signers: {
      count: acc.signers.length,
      totalWeight,
      masterWeight,
      thresholds: acc.thresholds
    },
    checks,
    summary
  };
}

export async function preflightStellarAsset(
  options: AssetPreflightOptions
): Promise<AssetPreflightResult> {
  const network = options.network ?? "testnet";
  const cfg = getNetworkConfig(network, { horizonUrl: options.horizonUrl });
  const fetchImpl = options.fetchImpl ?? fetch;
  const asset = parseAssetSpecifier(options.asset, network);
  const explorerUrl = buildExplorerAssetUrl(asset, network);
  const checks: PreflightCheck[] = [];
  const riskFlags: string[] = [];

  if (asset.type === "native") {
    checks.push({
      id: "native_xlm",
      label: "Native Stellar Lumens (XLM)",
      status: "PASS",
      detail: "Native protocol asset requires no trustline and has zero issuer counterparty risk."
    });
    return {
      network,
      asset,
      verdict: "PASS",
      explorerUrl,
      issuerExists: true,
      riskFlags,
      checks,
      summary: "Native XLM has no issuer counterparty or trustline restrictions."
    };
  }

  const issuer = asset.issuer!;
  const [issuerRes, assetRes] = await Promise.all([
    fetchJson<HorizonAccountRecord>(`${cfg.horizonUrl}/accounts/${issuer}`, fetchImpl),
    fetchJson<{ _embedded?: { records?: HorizonAssetRecord[] } }>(
      `${cfg.horizonUrl}/assets?asset_code=${encodeURIComponent(asset.code)}&asset_issuer=${encodeURIComponent(issuer)}`,
      fetchImpl
    )
  ]);

  if (!issuerRes.ok || !issuerRes.data) {
    checks.push({
      id: "issuer_exists",
      label: "Issuer account exists",
      status: "FAIL",
      detail: `Issuer ${issuer} not found on ${cfg.label} (HTTP ${issuerRes.status}).`
    });
    return {
      network,
      asset,
      verdict: "FAIL",
      explorerUrl,
      issuerExists: false,
      riskFlags: ["ISSUER_NOT_FOUND"],
      checks,
      summary: `Issuer account ${issuer} does not exist on ${cfg.label}.`
    };
  }

  const issuerAcc = issuerRes.data;
  const flags = issuerAcc.flags;

  checks.push({
    id: "issuer_exists",
    label: "Issuer account exists",
    status: "PASS",
    detail: `Issuer ${issuer} active on ${cfg.label}${issuerAcc.home_domain ? ` (home_domain: ${issuerAcc.home_domain})` : ""}`
  });

  if (flags.auth_clawback_enabled) {
    riskFlags.push("AUTH_CLAWBACK_ENABLED");
  }
  if (flags.auth_revocable) {
    riskFlags.push("AUTH_REVOCABLE");
  }
  if (flags.auth_required) {
    riskFlags.push("AUTH_REQUIRED");
  }

  checks.push({
    id: "issuer_control_flags",
    label: "Issuer control and compliance flags",
    status: flags.auth_clawback_enabled || flags.auth_required ? "WARN" : "PASS",
    detail: `auth_required=${flags.auth_required}, auth_revocable=${flags.auth_revocable}, auth_clawback_enabled=${flags.auth_clawback_enabled}, auth_immutable=${flags.auth_immutable}`
  });

  checks.push({
    id: "issuer_home_domain",
    label: "Issuer stellar.toml home domain",
    status: issuerAcc.home_domain ? "PASS" : "WARN",
    detail: issuerAcc.home_domain
      ? `Published home_domain "${issuerAcc.home_domain}"`
      : "No home_domain set on issuer account; SEP-0001 verification metadata missing."
  });

  const record = assetRes.data?._embedded?.records?.[0];
  let authorizedAccounts: number | undefined;
  let authorizedSupply: string | undefined;

  if (record) {
    authorizedAccounts = record.accounts.authorized;
    authorizedSupply = record.balances.authorized;
    checks.push({
      id: "asset_liquidity_footprint",
      label: "Asset adoption and authorized supply",
      status: authorizedAccounts > 0 ? "PASS" : "WARN",
      detail: `${authorizedAccounts} authorized holder accounts with ${authorizedSupply} ${asset.code} circulating`
    });
  } else {
    checks.push({
      id: "asset_liquidity_footprint",
      label: "Asset adoption and authorized supply",
      status: "WARN",
      detail: `No active Horizon /assets index record found for ${asset.canonical}`
    });
  }

  const verdict = combineVerdict(checks);
  const summary =
    verdict === "PASS"
      ? `Asset ${asset.canonical} passed issuer and adoption preflight on ${cfg.label}.`
      : verdict === "WARN"
        ? `Asset ${asset.canonical} is active on ${cfg.label} with risk/compliance flags (${riskFlags.join(", ") || "metadata notice"}).`
        : `Asset ${asset.canonical} failed preflight on ${cfg.label}.`;

  return {
    network,
    asset,
    verdict,
    explorerUrl,
    issuerExists: true,
    homeDomain: issuerAcc.home_domain,
    authorizedAccounts,
    authorizedSupply,
    flags,
    riskFlags,
    checks,
    summary
  };
}
