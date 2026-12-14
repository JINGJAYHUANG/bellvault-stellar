import * as sdk from '@stellar/stellar-sdk';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';

export interface DeploymentTx {
  label: string;
  method: string;
  hash: string;
  ledger: number;
  closeTimeMs: number | null;
  closeTimeIsoMs: string | null;
  explorerUrl: string;
  returnValue: unknown;
}

export interface DeploymentReceipt {
  project: string;
  network: string;
  rpcUrl: string;
  protocolVersion: number;
  protocolCodename: string;
  deployedAt: string;
  contractId: string;
  contractExplorerUrl: string;
  wasmSha256: string;
  wasmBytes: number;
  tokenContractId: string;
  tokenSymbol: string;
  accounts: {
    owner: string;
    agent: string;
    provider: string;
    vaultMuxedRoute7001: string;
    providerMuxedJob1: string;
  };
  guardianMlDsa44: {
    algorithm: string;
    context: string;
    publicKeyBytes: number;
    signatureBytes: number;
    publicKeySha256Hex: string;
  };
  policy: {
    maxPerJobStroops: string;
    windowCapStroops: string;
    windowLedgers: number;
  };
  transactions: DeploymentTx[];
  liveSimulationProofs: {
    exceedsPerJobCapError: string | null;
    exceedsWindowCapError: string | null;
    classicalOwnerUnpauseBlockedError: string | null;
  };
  snapshotMetrics: Record<string, string | number | boolean>;
  snapshotJobs: Array<Record<string, unknown>>;
}

export interface LiveVaultState {
  connected: boolean;
  error: string | null;
  latestLedger: number;
  protocolVersion: number;
  latestCloseTimeMs: number | null;
  latestCloseIsoMs: string | null;
  sacBalance: bigint;
  route7001Total: bigint;
  config: {
    owner: string;
    agent: string;
    token: string;
    guardianPkHashHex: string;
    maxPerJob: bigint;
    windowCap: bigint;
    windowLedgers: number;
  };
  metrics: {
    freeBalance: bigint;
    escrowedBalance: bigint;
    totalDeposited: bigint;
    totalPaid: bigint;
    totalRebated: bigint;
    jobsOpened: number;
    jobsSettled: number;
    jobsReclaimed: number;
    windowStartLedger: number;
    windowSpent: bigint;
    paused: boolean;
    guardianLocked: boolean;
    guardianNonce: number;
  };
  jobs: LiveJob[];
}

export interface LiveJob {
  jobId: number;
  provider: string;
  amount: bigint;
  openedLedger: number;
  openedTs: number;
  targetLedgers: number;
  maxLedgers: number;
  minPayoutBps: number;
  expiryLedger: number;
  status: string;
  settledLedger: number;
  elapsedLedgers: number;
  elapsedSecs: number;
  payoutBps: number;
  providerPayout: bigint;
  vaultRebate: bigint;
}

function bytesToHex(bytes: Uint8Array | number[] | string): string {
  if (typeof bytes === 'string') return bytes;
  const arr = bytes instanceof Uint8Array ? bytes : Uint8Array.from(bytes);
  return Array.from(arr, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function normalizeStatus(status: unknown): string {
  if (typeof status === 'string') {
    if (status === '0') return 'Open';
    if (status === '1') return 'Settled';
    if (status === '2') return 'Reclaimed';
    return status;
  }
  if (Array.isArray(status) && status.length > 0) return normalizeStatus(status[0]);
  if (typeof status === 'number') return ['Open', 'Settled', 'Reclaimed'][status] ?? String(status);
  return String(status ?? 'Unknown');
}

function normalizeJob(raw: Record<string, unknown>): LiveJob {
  return {
    jobId: Number(raw.job_id ?? 0),
    provider: String(raw.provider ?? ''),
    amount: BigInt(String(raw.amount ?? 0)),
    openedLedger: Number(raw.opened_ledger ?? 0),
    openedTs: Number(raw.opened_ts ?? 0),
    targetLedgers: Number(raw.target_ledgers ?? 0),
    maxLedgers: Number(raw.max_ledgers ?? 1),
    minPayoutBps: Number(raw.min_payout_bps ?? 0),
    expiryLedger: Number(raw.expiry_ledger ?? 0),
    status: normalizeStatus(raw.status),
    settledLedger: Number(raw.settled_ledger ?? 0),
    elapsedLedgers: Number(raw.elapsed_ledgers ?? 0),
    elapsedSecs: Number(raw.elapsed_secs ?? 0),
    payoutBps: Number(raw.payout_bps ?? 0),
    providerPayout: BigInt(String(raw.provider_payout ?? 0)),
    vaultRebate: BigInt(String(raw.vault_rebate ?? 0)),
  };
}

const MAX_U64 = 0xffff_ffff_ffff_ffffn;

/** Encodes a real Protocol 30 CAP-84 W... Muxed Contract Address in the browser (strict u64 bounds). */
export function encodeMuxedContractRoute(contractId: string, routeId: bigint): string {
  if (routeId < 0n || routeId > MAX_U64) {
    throw new RangeError('routeId must be an unsigned 64-bit integer (0..18446744073709551615)');
  }
  const raw40 = new Uint8Array(40);
  raw40.set(sdk.StrKey.decodeContract(contractId), 0);
  new DataView(raw40.buffer).setBigUint64(32, routeId, false);
  return sdk.StrKey.encodeMuxedContract(raw40);
}

async function simulateView(
  server: sdk.rpc.Server,
  account: sdk.Account,
  contractId: string,
  method: string,
  args: sdk.xdr.ScVal[] = [],
): Promise<unknown> {
  const contract = new sdk.Contract(contractId);
  const tx = new sdk.TransactionBuilder(account, {
    fee: sdk.BASE_FEE,
    networkPassphrase: sdk.Networks.TESTNET,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(30)
    .build();
  const sim = await server.simulateTransaction(tx);
  if (sdk.rpc.Api.isSimulationError(sim)) {
    throw new Error(`${method}: ${sim.error}`);
  }
  return sdk.scValToNative(sim.result!.retval);
}

async function fetchLedgerCloseMs(rpcUrl: string, sequence: number): Promise<number | null> {
  try {
    const res = await fetch(rpcUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'getLedgers',
        params: { startLedger: sequence, pagination: { limit: 1 }, xdrFormat: 'json' },
      }),
    });
    const json = (await res.json()) as {
      result?: {
        ledgers?: Array<{
          headerJson?: {
            header?: { scp_value?: { ext?: { signed_ms?: { close_time_ms?: string } } } };
            scp_value?: { ext?: { signed_ms?: { close_time_ms?: string } } };
          };
        }>;
      };
    };
    const entry = json?.result?.ledgers?.[0];
    const hdr = entry?.headerJson?.header ?? entry?.headerJson;
    const msStr = hdr?.scp_value?.ext?.signed_ms?.close_time_ms ?? null;
    return msStr ? Number(msStr) : null;
  } catch {
    return null;
  }
}

export async function fetchLiveVaultState(receipt: DeploymentReceipt): Promise<LiveVaultState> {
  const server = new sdk.rpc.Server(receipt.rpcUrl);
  const latest = await server.getLatestLedger();
  const latestSeq = Number(latest.sequence);
  const latestCloseTimeMs = await fetchLedgerCloseMs(receipt.rpcUrl, latestSeq);
  const latestCloseIsoMs = latestCloseTimeMs ? new Date(latestCloseTimeMs).toISOString() : null;

  const account = await server.getAccount(receipt.accounts.owner);
  const [cfgRaw, metricsRaw, jobsRaw, routeRaw, sacRaw] = await Promise.all([
    simulateView(server, account, receipt.contractId, 'get_config'),
    simulateView(server, account, receipt.contractId, 'get_metrics'),
    simulateView(server, account, receipt.contractId, 'list_recent_jobs', [
      sdk.nativeToScVal(12, { type: 'u32' }),
    ]),
    simulateView(server, account, receipt.contractId, 'get_route_total', [
      sdk.nativeToScVal(7001n, { type: 'u64' }),
    ]),
    simulateView(server, account, receipt.tokenContractId, 'balance', [
      sdk.Address.fromString(receipt.contractId).toScVal(),
    ]),
  ]);

  const cfg = cfgRaw as Record<string, unknown>;
  const m = metricsRaw as Record<string, unknown>;
  const jobs = Array.isArray(jobsRaw)
    ? jobsRaw.map((j) => normalizeJob(j as Record<string, unknown>))
    : [];

  return {
    connected: true,
    error: null,
    latestLedger: Number(latest.sequence),
    protocolVersion: Number(latest.protocolVersion),
    latestCloseTimeMs,
    latestCloseIsoMs,
    sacBalance: BigInt(String(sacRaw ?? 0)),
    route7001Total: BigInt(String(routeRaw ?? 0)),
    config: {
      owner: String(cfg.owner ?? receipt.accounts.owner),
      agent: String(cfg.agent ?? receipt.accounts.agent),
      token: String(cfg.token ?? receipt.tokenContractId),
      guardianPkHashHex: bytesToHex(cfg.guardian_pk_hash as Uint8Array),
      maxPerJob: BigInt(String(cfg.max_per_job ?? receipt.policy.maxPerJobStroops)),
      windowCap: BigInt(String(cfg.window_cap ?? receipt.policy.windowCapStroops)),
      windowLedgers: Number(cfg.window_ledgers ?? receipt.policy.windowLedgers),
    },
    metrics: {
      freeBalance: BigInt(String(m.free_balance ?? 0)),
      escrowedBalance: BigInt(String(m.escrowed_balance ?? 0)),
      totalDeposited: BigInt(String(m.total_deposited ?? 0)),
      totalPaid: BigInt(String(m.total_paid ?? 0)),
      totalRebated: BigInt(String(m.total_rebated ?? 0)),
      jobsOpened: Number(m.jobs_opened ?? 0),
      jobsSettled: Number(m.jobs_settled ?? 0),
      jobsReclaimed: Number(m.jobs_reclaimed ?? 0),
      windowStartLedger: Number(m.window_start_ledger ?? 0),
      windowSpent: BigInt(String(m.window_spent ?? 0)),
      paused: Boolean(m.paused),
      guardianLocked: Boolean(m.guardian_locked),
      guardianNonce: Number(m.guardian_nonce ?? 0),
    },
    jobs,
  };
}

export interface PqLabResult {
  pkBytes: number;
  sigBytes: number;
  payloadBytes: number;
  validVerified: boolean;
  tamperedRejected: boolean;
  elapsedMs: number;
  pkPrefixHex: string;
  sigPrefixHex: string;
}

/** Runs real NIST FIPS 204 ML-DSA-44 keygen + canonical BellVault signing + tamper check in-browser. */
export async function runBrowserMlDsa44Lab(
  contractId: string,
  action: number,
  nonce: number,
): Promise<PqLabResult> {
  const t0 = performance.now();
  const kp = ml_dsa44.keygen();
  const prefix = new TextEncoder().encode('BELLVAULT:V1:');
  const netDigest = new Uint8Array(
    await crypto.subtle.digest('SHA-256', new TextEncoder().encode(sdk.Networks.TESTNET)),
  );
  const contractRaw = sdk.StrKey.decodeContract(contractId);
  const meta = new Uint8Array(12);
  const dv = new DataView(meta.buffer);
  dv.setUint32(0, action, false);
  dv.setBigUint64(4, BigInt(nonce), false);

  const payload = new Uint8Array(prefix.length + 32 + 32 + 12);
  payload.set(prefix, 0);
  payload.set(netDigest, prefix.length);
  payload.set(contractRaw, prefix.length + 32);
  payload.set(meta, prefix.length + 64);

  const ctx = new TextEncoder().encode('bellvault.cap87.guardian.v1');
  const sig = ml_dsa44.sign(payload, kp.secretKey, { context: ctx });
  const validVerified = ml_dsa44.verify(sig, payload, kp.publicKey, { context: ctx });

  const tampered = new Uint8Array(sig);
  tampered[0] ^= 0xff;
  const tamperedRejected = !ml_dsa44.verify(tampered, payload, kp.publicKey, { context: ctx });

  return {
    pkBytes: kp.publicKey.length,
    sigBytes: sig.length,
    payloadBytes: payload.length,
    validVerified,
    tamperedRejected,
    elapsedMs: Math.round((performance.now() - t0) * 10) / 10,
    pkPrefixHex: bytesToHex(kp.publicKey.slice(0, 16)),
    sigPrefixHex: bytesToHex(sig.slice(0, 16)),
  };
}
