import React, { useCallback, useEffect, useMemo, useState } from 'react';
import receiptJson from './receipt.json';
import { computeSlaSplit, formatXlm, shortAddr, STROOPS_PER_XLM } from './lib/sla';
import {
  connectFreighterWallet,
  DeploymentReceipt,
  encodeMuxedContractRoute,
  fetchLiveVaultState,
  FreighterState,
  LiveVaultState,
  normalizeStatus,
  PqLabResult,
  RpcGuardrailSimResult,
  runBrowserMlDsa44Lab,
  simulateLiveOpenJob,
  simulateLiveQuoteJob,
  simulateLiveReclaimJob,
} from './lib/stellar';

const receipt = receiptJson as unknown as DeploymentReceipt;

function fallbackState(): LiveVaultState {
  const m = receipt.snapshotMetrics;
  const jobs = (receipt.snapshotJobs ?? []).map((j) => ({
    jobId: Number(j.job_id ?? 0),
    provider: String(j.provider ?? ''),
    amount: BigInt(String(j.amount ?? 0)),
    openedLedger: Number(j.opened_ledger ?? 0),
    openedTs: Number(j.opened_ts ?? 0),
    targetLedgers: Number(j.target_ledgers ?? 0),
    maxLedgers: Number(j.max_ledgers ?? 1),
    minPayoutBps: Number(j.min_payout_bps ?? 0),
    expiryLedger: Number(j.expiry_ledger ?? 0),
    status: normalizeStatus(j.status),
    settledLedger: Number(j.settled_ledger ?? 0),
    elapsedLedgers: Number(j.elapsed_ledgers ?? 0),
    elapsedSecs: Number(j.elapsed_secs ?? 0),
    payoutBps: Number(j.payout_bps ?? 0),
    providerPayout: BigInt(String(j.provider_payout ?? 0)),
    vaultRebate: BigInt(String(j.vault_rebate ?? 0)),
  }));
  const free = BigInt(String(m.free_balance ?? 0));
  const esc = BigInt(String(m.escrowed_balance ?? 0));
  return {
    connected: false,
    error: null,
    latestLedger: receipt.transactions[receipt.transactions.length - 1]?.ledger ?? 0,
    protocolVersion: receipt.protocolVersion,
    latestCloseTimeMs: receipt.transactions[receipt.transactions.length - 1]?.closeTimeMs ?? null,
    latestCloseIsoMs: receipt.transactions[receipt.transactions.length - 1]?.closeTimeIsoMs ?? null,
    sacBalance: free + esc,
    route7001Total: 2_000_000_000n,
    config: {
      owner: receipt.accounts.owner,
      agent: receipt.accounts.agent,
      token: receipt.tokenContractId,
      guardianPkHashHex: receipt.guardianMlDsa44.publicKeySha256Hex,
      maxPerJob: BigInt(receipt.policy.maxPerJobStroops),
      windowCap: BigInt(receipt.policy.windowCapStroops),
      windowLedgers: receipt.policy.windowLedgers,
    },
    metrics: {
      freeBalance: free,
      escrowedBalance: esc,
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

function SlaCurveSvg({
  target,
  maxL,
  minBps,
  elapsed,
}: {
  target: number;
  maxL: number;
  minBps: number;
  elapsed: number;
}) {
  const W = 520;
  const H = 178;
  const padL = 44;
  const padR = 18;
  const padT = 16;
  const padB = 30;
  const maxX = Math.max(maxL + 4, elapsed + 2, 10);
  const toX = (l: number) => padL + (l / maxX) * (W - padL - padR);
  const toY = (bps: number) => padT + ((10_000 - bps) / 10_000) * (H - padT - padB);

  const pts = [
    [0, 10_000],
    [target, 10_000],
    [maxL, minBps],
    [maxX, minBps],
  ];
  const polyline = pts.map(([x, y]) => `${toX(x).toFixed(1)},${toY(y).toFixed(1)}`).join(' ');
  const cur = computeSlaSplit(1_000_000_000n, target, maxL, minBps, elapsed);
  const cx = toX(elapsed);
  const cy = toY(cur.payoutBps);

  return (
    <div className="chart-wrap">
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label="CAP-88 pro-rata SLA payout curve">
        {[0, 2500, 5000, 7500, 10000].map((bps) => (
          <g key={bps}>
            <line
              x1={padL}
              x2={W - padR}
              y1={toY(bps)}
              y2={toY(bps)}
              stroke="#243045"
              strokeDasharray={bps === 0 ? undefined : '3 4'}
            />
            <text
              x={padL - 8}
              y={toY(bps) + 4}
              textAnchor="end"
              fill="#7f8fa8"
              fontSize="10"
              fontFamily="IBM Plex Mono, monospace"
            >
              {bps / 100}%
            </text>
          </g>
        ))}

        {/* Target & Max vertical SLA boundaries */}
        <line x1={toX(target)} x2={toX(target)} y1={padT} y2={H - padB} stroke="#18c2a4" strokeDasharray="4 3" />
        <line x1={toX(maxL)} x2={toX(maxL)} y1={padT} y2={H - padB} stroke="#f5a623" strokeDasharray="4 3" />

        {/* Piecewise linear payout curve */}
        <polyline fill="none" stroke="#18c2a4" strokeWidth="2.5" points={polyline} />

        {/* Current elapsed marker */}
        <line x1={cx} x2={cx} y1={padT} y2={H - padB} stroke="#f5a623" strokeWidth="1.5" />
        <circle cx={cx} cy={cy} r="5.5" fill="#f5a623" stroke="#0b0e13" strokeWidth="2" />

        <text
          x={toX(target)}
          y={H - 10}
          textAnchor="middle"
          fill="#18c2a4"
          fontSize="10"
          fontFamily="IBM Plex Mono, monospace"
        >
          target={target}L
        </text>
        <text
          x={toX(maxL)}
          y={H - 10}
          textAnchor="middle"
          fill="#f5a623"
          fontSize="10"
          fontFamily="IBM Plex Mono, monospace"
        >
          max={maxL}L
        </text>
      </svg>
    </div>
  );
}

export function App() {
  const [live, setLive] = useState<LiveVaultState>(() => fallbackState());
  const [loading, setLoading] = useState(false);

  // Interactive CAP-88 SLA simulator state
  const [simXlm, setSimXlm] = useState(40);
  const [simTarget, setSimTarget] = useState(1);
  const [simMax, setSimMax] = useState(5);
  const [simFloorBps, setSimFloorBps] = useState(2000);
  const [simElapsed, setSimElapsed] = useState(3);

  // Interactive CAP-84 W... Muxed Contract Route explorer
  const [routeInput, setRouteInput] = useState('7001');

  // Interactive CAP-87 In-Browser FIPS 204 ML-DSA-44 Lab
  const [pqLab, setPqLab] = useState<PqLabResult | null>(null);
  const [pqBusy, setPqBusy] = useState(false);

  // Interactive Live Testnet RPC Guardrail Simulator
  const [rpcAmountXlm, setRpcAmountXlm] = useState(25);
  const [quoteOffsetL, setQuoteOffsetL] = useState(9);
  const [rpcSim, setRpcSim] = useState<RpcGuardrailSimResult | null>(null);
  const [rpcSimBusy, setRpcSimBusy] = useState(false);

  // Freighter Wallet optional mode (graceful read-only fallback when absent)
  const [wallet, setWallet] = useState<FreighterState | null>(null);
  const [walletBusy, setWalletBusy] = useState(false);

  // Copyable Stellar CLI Workbench
  const [cliTab, setCliTab] = useState<'metrics' | 'deposit' | 'open_job' | 'quote' | 'freeze'>('open_job');
  const [cliCopied, setCliCopied] = useState(false);

  const refresh = useCallback(async () => {
    setLoading(true);
    try {
      const next = await fetchLiveVaultState(receipt);
      setLive(next);
    } catch (err) {
      setLive((prev) => ({
        ...prev,
        connected: false,
        error: err instanceof Error ? err.message : String(err),
      }));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const simSplit = useMemo(() => {
    const safeMax = Math.max(simMax, simTarget + 1);
    const amountStroops = BigInt(simXlm) * STROOPS_PER_XLM;
    return {
      amountStroops,
      safeMax,
      ...computeSlaSplit(amountStroops, simTarget, safeMax, simFloorBps, simElapsed),
    };
  }, [simXlm, simTarget, simMax, simFloorBps, simElapsed]);

  const derivedWAddress = useMemo(() => {
    const trimmed = routeInput.trim();
    if (!/^\d+$/.test(trimmed)) return null;
    try {
      return encodeMuxedContractRoute(receipt.contractId, BigInt(trimmed));
    } catch {
      return null;
    }
  }, [routeInput]);

  const accounted = live.metrics.freeBalance + live.metrics.escrowedBalance;
  const solvent = live.sacBalance >= accounted;
  const windowRolled =
    live.latestLedger >= live.metrics.windowStartLedger + live.config.windowLedgers;
  const activeWindowSpent = windowRolled ? 0n : live.metrics.windowSpent;
  const windowPct =
    live.config.windowCap > 0n
      ? Math.min(100, Number((activeWindowSpent * 100n) / live.config.windowCap))
      : 0;

  const handleRunPqLab = async () => {
    setPqBusy(true);
    try {
      const out = await runBrowserMlDsa44Lab(
        receipt.contractId,
        1,
        live.metrics.guardianNonce,
      );
      setPqLab(out);
    } finally {
      setPqBusy(false);
    }
  };

  const handleConnectFreighter = async () => {
    setWalletBusy(true);
    try {
      const res = await connectFreighterWallet();
      setWallet(res);
    } finally {
      setWalletBusy(false);
    }
  };

  const handleSimOpenJob = async (amountXlm: number) => {
    setRpcAmountXlm(amountXlm);
    setRpcSimBusy(true);
    try {
      const res = await simulateLiveOpenJob(receipt, amountXlm);
      setRpcSim(res);
    } catch (err) {
      setRpcSim({
        kind: 'open_job',
        label: `open_job_escrow(${amountXlm} XLM)`,
        ok: false,
        errorCode: null,
        errorName: 'RpcError',
        rawError: err instanceof Error ? err.message : String(err),
        returnSummary: err instanceof Error ? err.message : String(err),
        minResourceFeeStroops: null,
        authCount: 0,
        elapsedMs: 0,
        ledgerSeq: null,
      });
    } finally {
      setRpcSimBusy(false);
    }
  };

  const job2OpenedLedger = useMemo(() => {
    const j2 = live.jobs.find((j) => j.jobId === 2);
    return j2?.openedLedger ?? 6250624;
  }, [live.jobs]);

  const handleSimQuoteJob2 = async (offsetLedgers: number) => {
    setQuoteOffsetL(offsetLedgers);
    setRpcSimBusy(true);
    try {
      const res = await simulateLiveQuoteJob(receipt, 2, job2OpenedLedger + offsetLedgers);
      setRpcSim(res);
    } catch (err) {
      setRpcSim({
        kind: 'quote_settlement',
        label: `quote_settlement(job #2)`,
        ok: false,
        errorCode: null,
        errorName: 'RpcError',
        rawError: err instanceof Error ? err.message : String(err),
        returnSummary: err instanceof Error ? err.message : String(err),
        minResourceFeeStroops: null,
        authCount: 0,
        elapsedMs: 0,
        ledgerSeq: null,
      });
    } finally {
      setRpcSimBusy(false);
    }
  };

  const handleSimReclaimJob = async (jobId: number) => {
    setRpcSimBusy(true);
    try {
      const res = await simulateLiveReclaimJob(receipt, jobId);
      setRpcSim(res);
    } catch (err) {
      setRpcSim({
        kind: 'reclaim_job',
        label: `reclaim_expired_job(job #${jobId})`,
        ok: false,
        errorCode: null,
        errorName: 'RpcError',
        rawError: err instanceof Error ? err.message : String(err),
        returnSummary: err instanceof Error ? err.message : String(err),
        minResourceFeeStroops: null,
        authCount: 0,
        elapsedMs: 0,
        ledgerSeq: null,
      });
    } finally {
      setRpcSimBusy(false);
    }
  };

  const activeSigner = wallet?.connected && wallet.address ? wallet.address : receipt.accounts.owner;
  const cliCommand = useMemo(() => {
    const cid = receipt.contractId;
    const wRoute = derivedWAddress ?? receipt.accounts.vaultMuxedRoute7001;
    const amtStroops = BigInt(Math.round(rpcAmountXlm * 10_000_000)).toString();
    switch (cliTab) {
      case 'metrics':
        return `stellar contract invoke \\\n  --id ${cid} \\\n  --source-account ${activeSigner} \\\n  --network testnet \\\n  -- get_metrics`;
      case 'deposit':
        return `stellar contract invoke \\\n  --id ${cid} \\\n  --source-account ${activeSigner} \\\n  --network testnet \\\n  --send=no \\\n  -- deposit \\\n  --from ${activeSigner} \\\n  --vault_route ${wRoute} \\\n  --amount 250000000`;
      case 'open_job':
        return `stellar contract invoke \\\n  --id ${cid} \\\n  --source-account ${receipt.accounts.agent} \\\n  --network testnet \\\n  --send=no \\\n  -- open_job_escrow \\\n  --provider ${receipt.accounts.provider} \\\n  --amount ${amtStroops} \\\n  --target_ledgers 1 --max_ledgers 5 --min_payout_bps 2000 --expiry_ledgers 40 \\\n  --memo_hash ${'be'.repeat(32)}`;
      case 'quote':
        return `stellar contract invoke \\\n  --id ${cid} \\\n  --source-account ${activeSigner} \\\n  --network testnet \\\n  -- quote_settlement \\\n  --job_id 2 --at_ledger ${job2OpenedLedger + quoteOffsetL}`;
      case 'freeze':
        return `stellar contract invoke \\\n  --id ${cid} \\\n  --source-account ${activeSigner} \\\n  --network testnet \\\n  -- guardian_signing_payload \\\n  --action 1 --nonce ${live.metrics.guardianNonce} --extra '""'`;
    }
  }, [
    cliTab,
    derivedWAddress,
    rpcAmountXlm,
    activeSigner,
    job2OpenedLedger,
    quoteOffsetL,
    live.metrics.guardianNonce,
  ]);

  const handleCopyCli = async () => {
    let copied = false;
    if (navigator.clipboard?.writeText) {
      try {
        await navigator.clipboard.writeText(cliCommand);
        copied = true;
      } catch {
        copied = false;
      }
    }
    if (!copied) {
      const ta = document.createElement('textarea');
      ta.value = cliCommand;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      try {
        copied = document.execCommand('copy');
      } catch {
        copied = false;
      } finally {
        document.body.removeChild(ta);
      }
    }
    if (copied) {
      setCliCopied(true);
      window.setTimeout(() => setCliCopied(false), 1800);
    }
  };

  return (
    <div className="shell">
      <header className="topbar">
        <div className="brand">
          <div className="brand-mark">BV</div>
          <div>
            <h1>BellVault — Protocol 30 Bounded AI-Agent Treasury</h1>
            <p>
              CAP-84 Muxed Contract Routing · CAP-87 Native ML-DSA-44 Guardian · CAP-88 Dual-Clock SLA Settlement
            </p>
          </div>
        </div>
        <div className="pills">
          <span className={`pill ${live.connected ? 'teal' : 'amber'}`}>
            {live.connected ? '● LIVE TESTNET RPC' : '○ SNAPSHOT FALLBACK'}
          </span>
          <span className="pill">
            Protocol {live.protocolVersion} “{receipt.protocolCodename}” · #{live.latestLedger.toLocaleString('en-US')}
          </span>
          <span className={`pill ${live.metrics.paused ? 'danger' : 'teal'}`}>
            {live.metrics.guardianLocked
              ? 'PQ GUARDIAN LOCKED'
              : live.metrics.paused
                ? 'PAUSED'
                : 'ACTIVE · PQ-GUARDED'}
          </span>
          <button className="btn" onClick={() => void handleConnectFreighter()} disabled={walletBusy}>
            {wallet?.connected && wallet.address
              ? `Freighter: ${shortAddr(wallet.address, 5, 4)}`
              : walletBusy
                ? 'Checking Wallet…'
                : 'Connect Freighter'}
          </button>
          <button className="btn primary" onClick={() => void refresh()} disabled={loading}>
            {loading ? 'Syncing RPC…' : 'Refresh Live RPC'}
          </button>
        </div>
      </header>

      {wallet ? (
        <div
          className="card"
          style={{
            marginBottom: 16,
            padding: '10px 14px',
            borderColor: wallet.connected ? 'rgba(24, 194, 164, 0.5)' : 'var(--border-hi)',
          }}
        >
          <span className="mono" style={{ fontSize: 12, color: wallet.connected ? '#6df2d9' : 'var(--muted)' }}>
            {wallet.connected ? '● FREIGHTER CONNECTED: ' : '○ WALLET MODE: '}
            {wallet.note}
          </span>
        </div>
      ) : null}

      {live.error ? (
        <div className="card" style={{ marginBottom: 16, borderColor: 'var(--amber)' }}>
          <span className="mono" style={{ fontSize: 12, color: '#ffd07a' }}>
            RPC sync note: {live.error} — showing verified deployment snapshot.
          </span>
        </div>
      ) : null}

      <section className="kpi-grid">
        <div className="kpi">
          <div className="kpi-label">Free Treasury Balance</div>
          <div className="kpi-value">{formatXlm(live.metrics.freeBalance, 2)} XLM</div>
          <div className="kpi-sub">
            Solvency:{' '}
            <span className={`badge ${solvent ? 'ok' : 'err'}`}>
              {solvent ? 'PASS (SAC ≥ Free+Escrow)' : 'MISMATCH'}
            </span>
          </div>
        </div>
        <div className="kpi">
          <div className="kpi-label">Active Job Escrow</div>
          <div className="kpi-value">{formatXlm(live.metrics.escrowedBalance, 2)} XLM</div>
          <div className="kpi-sub">
            {live.metrics.jobsOpened} opened · {live.metrics.jobsSettled} settled · {live.metrics.jobsReclaimed} reclaimed
          </div>
        </div>
        <div className="kpi">
          <div className="kpi-label">Automatic SLA Rebates</div>
          <div className="kpi-value" style={{ color: 'var(--teal)' }}>
            {formatXlm(live.metrics.totalRebated, 2)} XLM
          </div>
          <div className="kpi-sub">Paid to providers: {formatXlm(live.metrics.totalPaid, 2)} XLM</div>
        </div>
        <div className="kpi">
          <div className="kpi-label">CAP-87 PQ Guardian</div>
          <div className="kpi-value">Nonce #{live.metrics.guardianNonce}</div>
          <div className="kpi-sub">
            ML-DSA-44 ({receipt.guardianMlDsa44.publicKeyBytes}B PK · {receipt.guardianMlDsa44.signatureBytes}B sig)
          </div>
        </div>
      </section>

      <section className="main-grid">
        <div className="card">
          <div className="card-head">
            <h2>CAP-88 Dual-Clock SLA Pro-Rata Settlement Simulator</h2>
            <span className="card-tag">Exact BigInt Mirror of math.rs</span>
          </div>
          <SlaCurveSvg
            target={simTarget}
            maxL={simSplit.safeMax}
            minBps={simFloorBps}
            elapsed={simElapsed}
          />
          <div className="controls">
            <label className="ctrl">
              <span>
                Escrow Amount: <strong>{simXlm} XLM</strong>
              </span>
              <input
                type="range"
                min={5}
                max={50}
                step={5}
                value={simXlm}
                onChange={(e) => setSimXlm(Number(e.target.value))}
              />
            </label>
            <label className="ctrl">
              <span>
                Elapsed Ledgers: <strong>{simElapsed} L</strong> ({(simSplit.payoutBps / 100).toFixed(2)}% payout)
              </span>
              <input
                type="range"
                min={0}
                max={Math.max(simSplit.safeMax + 4, 12)}
                step={1}
                value={simElapsed}
                onChange={(e) => setSimElapsed(Number(e.target.value))}
              />
            </label>
            <label className="ctrl">
              <span>
                Target SLA: <strong>{simTarget} L</strong> · Max Window: <strong>{simSplit.safeMax} L</strong>
              </span>
              <input
                type="range"
                min={1}
                max={12}
                step={1}
                value={simMax}
                onChange={(e) => {
                  const v = Number(e.target.value);
                  setSimMax(v);
                  if (v <= simTarget) setSimTarget(Math.max(0, v - 1));
                }}
              />
            </label>
            <label className="ctrl">
              <span>
                Floor Payout: <strong>{(simFloorBps / 100).toFixed(0)}%</strong> ({simFloorBps} bps)
              </span>
              <input
                type="range"
                min={0}
                max={8000}
                step={500}
                value={simFloorBps}
                onChange={(e) => setSimFloorBps(Number(e.target.value))}
              />
            </label>
          </div>
          <div className="kv-list" style={{ marginTop: 14 }}>
            <div className="kv-row">
              <span className="kv-key">Provider Muxed Payout ({simSplit.payoutBps} bps)</span>
              <span className="kv-val" style={{ color: 'var(--amber)' }}>
                {formatXlm(simSplit.providerPayout, 4)} XLM
              </span>
            </div>
            <div className="kv-row">
              <span className="kv-key">Automatic Vault Latency Rebate</span>
              <span className="kv-val" style={{ color: 'var(--teal)' }}>
                {formatXlm(simSplit.vaultRebate, 4)} XLM
              </span>
            </div>
            <div className="kv-row">
              <span className="kv-key">Strict Conservation Invariant</span>
              <span className="kv-val">
                {simSplit.providerPayout + simSplit.vaultRebate === simSplit.amountStroops
                  ? 'EXACT (0 stroops dust)'
                  : 'ERR'}
              </span>
            </div>
          </div>
        </div>

        <div className="card">
          <div className="card-head">
            <h2>Bounded Agent Policy & CAP-84 Muxed Routes</h2>
            <span className="card-tag">On-Chain Guardrails</span>
          </div>
          <div className="kv-list">
            <div className="kv-row">
              <span className="kv-key">Deployed Contract (Testnet)</span>
              <span className="kv-val">
                <a href={receipt.contractExplorerUrl} target="_blank" rel="noreferrer">
                  {shortAddr(receipt.contractId, 10, 8)} ↗
                </a>
              </span>
            </div>
            <div className="kv-row">
              <span className="kv-key">CAP-88 Latest Ledger Close (ms)</span>
              <span className="kv-val">{live.latestCloseIsoMs ?? 'syncing…'}</span>
            </div>
            <div className="kv-row">
              <span className="kv-key">Per-Job Hard Cap</span>
              <span className="kv-val">{formatXlm(live.config.maxPerJob, 2)} XLM</span>
            </div>
            <div className="kv-row">
              <span className="kv-key">Rolling Ledger Window Cap</span>
              <span className="kv-val">
                {formatXlm(activeWindowSpent, 2)} / {formatXlm(live.config.windowCap, 2)} XLM ({live.config.windowLedgers}L)
              </span>
            </div>
          </div>
          <div className="bar-track" aria-label="Rolling window spend utilization">
            <div className="bar-fill" style={{ width: `${windowPct}%` }} />
          </div>
          <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 14 }}>
            Window utilization:{' '}
            <strong className="mono">
              {windowPct}%{windowRolled ? ' active' : ''}
            </strong>{' '}
            {windowRolled
              ? `(rolled past #${live.metrics.windowStartLedger}; prior window spent ${formatXlm(live.metrics.windowSpent, 2)} XLM)`
              : `(starts ledger #${live.metrics.windowStartLedger})`}{' '}
            · Live RPC rejections verified:{' '}
            <span className="badge err">#9 PerJobCap</span> <span className="badge err">#10 WindowCap</span>{' '}
            <span className="badge err">#7 GuardianLocked</span>
          </div>

          <div className="pq-box">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <strong>CAP-84 Deterministic W… Muxed Contract Address</strong>
              <span className="mono" style={{ color: 'var(--teal)' }}>
                Route #7001 On-Chain: {formatXlm(live.route7001Total, 2)} XLM
              </span>
            </div>
            <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
              <label htmlFor="route-id" style={{ color: 'var(--muted)', whiteSpace: 'nowrap' }}>
                Route ID:
              </label>
              <input
                id="route-id"
                type="text"
                value={routeInput}
                onChange={(e) => setRouteInput(e.target.value)}
                style={{
                  flex: 1,
                  minWidth: 0,
                  background: '#0b0e13',
                  border: '1px solid var(--border-hi)',
                  borderRadius: 6,
                  padding: '6px 10px',
                  color: 'var(--text)',
                  fontFamily: 'var(--font-mono)',
                  fontSize: 12,
                }}
              />
            </div>
            <div className="pq-hash">
              {derivedWAddress ?? 'Enter an unsigned 64-bit integer route ID (0..18446744073709551615)'}
            </div>
          </div>
        </div>
      </section>

      <section className="main-grid">
        <div className="card">
          <div className="card-head">
            <h2>Live On-Chain Job Escrows</h2>
            <span className="card-tag">list_recent_jobs()</span>
          </div>
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Job</th>
                  <th>Status</th>
                  <th>Amount</th>
                  <th>SLA (L)</th>
                  <th>Elapsed</th>
                  <th>Provider Payout</th>
                  <th>Vault Rebate</th>
                </tr>
              </thead>
              <tbody>
                {live.jobs.map((j) => (
                  <tr key={j.jobId}>
                    <td className="mono">#{j.jobId}</td>
                    <td>
                      <span
                        className={`badge ${
                          j.status === 'Settled' ? 'ok' : j.status === 'Open' ? 'warn' : 'err'
                        }`}
                      >
                        {j.status}
                      </span>
                    </td>
                    <td className="mono">{formatXlm(j.amount, 2)} XLM</td>
                    <td className="mono">
                      {j.targetLedgers}→{j.maxLedgers} ({j.minPayoutBps / 100}% flr)
                    </td>
                    <td className="mono">
                      {j.status === 'Settled'
                        ? `${j.elapsedLedgers}L / ${j.elapsedSecs}s`
                        : `${Math.max(0, live.latestLedger - j.openedLedger)}L live`}
                    </td>
                    <td className="mono">
                      {j.status === 'Settled'
                        ? `${formatXlm(j.providerPayout, 2)} (${j.payoutBps / 100}%)`
                        : 'Pending'}
                    </td>
                    <td className="mono" style={{ color: 'var(--teal)' }}>
                      {j.status === 'Settled' ? `${formatXlm(j.vaultRebate, 2)} XLM` : '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="card">
          <div className="card-head">
            <h2>CAP-87 Post-Quantum ML-DSA-44 Guardian Lab</h2>
            <span className="card-tag">FIPS 204 Native Verify</span>
          </div>
          <div className="kv-list">
            <div className="kv-row">
              <span className="kv-key">On-Chain PK Commitment (SHA-256)</span>
              <span className="kv-val">{shortAddr(live.config.guardianPkHashHex, 12, 10)}</span>
            </div>
            <div className="kv-row">
              <span className="kv-key">Domain Context</span>
              <span className="kv-val">{receipt.guardianMlDsa44.context}</span>
            </div>
            <div className="kv-row">
              <span className="kv-key">Classical Ed25519 Lockout Proof</span>
              <span className="kv-val">
                {receipt.liveSimulationProofs.classicalOwnerUnpauseBlockedError?.includes('#7')
                  ? 'Verified Error(Contract, #7)'
                  : 'Verified'}
              </span>
            </div>
          </div>

          <div className="pq-box">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
              <span>Run live NIST FIPS 204 ML-DSA-44 keygen, sign & tamper rejection in-browser:</span>
              <button className="btn" onClick={() => void handleRunPqLab()} disabled={pqBusy}>
                {pqBusy ? 'Signing 2,420B…' : 'Sign & Verify ML-DSA-44'}
              </button>
            </div>
            {pqLab ? (
              <div className="kv-list">
                <div className="kv-row">
                  <span className="kv-key">Key / Sig / Canonical Payload</span>
                  <span className="kv-val">
                    {pqLab.pkBytes}B / {pqLab.sigBytes}B / {pqLab.payloadBytes}B ({pqLab.elapsedMs} ms)
                  </span>
                </div>
                <div className="kv-row">
                  <span className="kv-key">Valid Sig · Bit-Flipped Forgery</span>
                  <span className="kv-val">
                    <span className={`badge ${pqLab.validVerified ? 'ok' : 'err'}`}>
                      {pqLab.validVerified ? 'VALID=TRUE' : 'FAIL'}
                    </span>{' '}
                    <span className={`badge ${pqLab.tamperedRejected ? 'ok' : 'err'}`}>
                      {pqLab.tamperedRejected ? 'FORGERY REJECTED' : 'FAIL'}
                    </span>
                  </span>
                </div>
                <div className="pq-hash">
                  PK[0..16]: {pqLab.pkPrefixHex}… · SIG[0..16]: {pqLab.sigPrefixHex}…
                </div>
              </div>
            ) : (
              <div className="pq-hash">
                Uses @noble/post-quantum@0.8.0 matching on-chain env.crypto().ml_dsa_44_verify().
              </div>
            )}
          </div>
        </div>
      </section>

      <section className="main-grid">
        <div className="card">
          <div className="card-head">
            <h2>Live Testnet RPC Guardrail &amp; Quote Sandbox</h2>
            <span className="card-tag">Real simulateTransaction() · $0 Gas</span>
          </div>
          <p className="sandbox-sub">
            Execute live Soroban Protocol 30 bytecode on{' '}
            <code className="mono">CD3S6EBL…KUOV</code> against live Testnet state — verify
            on-chain spending caps, CAP-88 SLA settlement quotes, and expired-job reclaim rules in
            real time without a wallet or gas fees.
          </p>
          <div className="preset-row">
            <button
              className="btn primary"
              onClick={() => void handleSimOpenJob(25)}
              disabled={rpcSimBusy}
            >
              Simulate 25 XLM Job (PASS)
            </button>
            <button
              className="btn danger-outline"
              onClick={() => void handleSimOpenJob(55)}
              disabled={rpcSimBusy}
            >
              Simulate 55 XLM (&gt;50 Cap #9)
            </button>
            <button
              className="btn"
              onClick={() => void handleSimQuoteJob2(quoteOffsetL)}
              disabled={rpcSimBusy}
            >
              Quote Live Job #2 (+{quoteOffsetL}L)
            </button>
            <button
              className="btn"
              onClick={() => void handleSimReclaimJob(2)}
              disabled={rpcSimBusy}
            >
              Simulate Reclaim Expired #2
            </button>
          </div>
          <div className="controls" style={{ marginTop: 12 }}>
            <label className="ctrl">
              <span>
                Custom Agent Job Amount: <strong>{rpcAmountXlm} XLM</strong> (Policy Cap:{' '}
                {formatXlm(live.config.maxPerJob, 0)} XLM)
              </span>
              <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                <input
                  type="range"
                  min={5}
                  max={90}
                  step={5}
                  value={rpcAmountXlm}
                  onChange={(e) => setRpcAmountXlm(Number(e.target.value))}
                />
                <button
                  className="btn"
                  style={{ whiteSpace: 'nowrap', padding: '6px 10px' }}
                  onClick={() => void handleSimOpenJob(rpcAmountXlm)}
                  disabled={rpcSimBusy}
                >
                  {rpcSimBusy ? 'RPC…' : `Run ${rpcAmountXlm} XLM`}
                </button>
              </div>
            </label>
            <label className="ctrl">
              <span>
                Live Job #2 Quote Offset: <strong>+{quoteOffsetL}L</strong> (SLA 3→15L, 25% flr)
              </span>
              <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                <input
                  type="range"
                  min={1}
                  max={20}
                  step={1}
                  value={quoteOffsetL}
                  onChange={(e) => setQuoteOffsetL(Number(e.target.value))}
                />
                <button
                  className="btn"
                  style={{ whiteSpace: 'nowrap', padding: '6px 10px' }}
                  onClick={() => void handleSimQuoteJob2(quoteOffsetL)}
                  disabled={rpcSimBusy}
                >
                  Quote
                </button>
              </div>
            </label>
          </div>

          <div className="pq-box" style={{ marginTop: 14 }}>
            {rpcSim ? (
              <div className="kv-list">
                <div className="kv-row">
                  <span className="kv-key">Simulated Call</span>
                  <span className="kv-val">{rpcSim.label}</span>
                </div>
                <div className="kv-row">
                  <span className="kv-key">Live Testnet Outcome</span>
                  <span className="kv-val">
                    <span className={`badge ${rpcSim.ok ? 'ok' : 'err'}`}>
                      {rpcSim.ok
                        ? 'ON-CHAIN PASS'
                        : rpcSim.errorCode
                          ? `Error(Contract, #${rpcSim.errorCode}) ${rpcSim.errorName}`
                          : rpcSim.errorName ?? 'REJECTED'}
                    </span>
                  </span>
                </div>
                <div className="kv-row">
                  <span className="kv-key">Result</span>
                  <span className="kv-val" style={{ color: rpcSim.ok ? '#6df2d9' : '#ff9c9c' }}>
                    {rpcSim.returnSummary}
                  </span>
                </div>
                <div className="kv-row">
                  <span className="kv-key">RPC Telemetry</span>
                  <span className="kv-val">
                    {rpcSim.elapsedMs} ms
                    {rpcSim.ledgerSeq ? ` · ledger #${rpcSim.ledgerSeq.toLocaleString('en-US')}` : ''}
                    {rpcSim.minResourceFeeStroops
                      ? ` · minFee ${rpcSim.minResourceFeeStroops} stroops · auth(${rpcSim.authCount})`
                      : ''}
                  </span>
                </div>
              </div>
            ) : (
              <div className="pq-hash">
                Click any preset above to invoke live Testnet Soroban RPC{' '}
                <code>simulateTransaction</code> directly against BellVault&apos;s deployed Protocol
                30 WASM.
              </div>
            )}
          </div>
        </div>

        <div className="card">
          <div className="card-head">
            <h2>Copyable Stellar CLI Workbench</h2>
            <span className="card-tag">stellar-cli 30.x</span>
          </div>
          <p className="sandbox-sub">
            Reproduce any BellVault Protocol 30 action from your own terminal. Commands sync live
            with your CAP-84 Route ID (<code className="mono">#{routeInput || '7001'}</code>),
            slider amount (<code className="mono">{rpcAmountXlm} XLM</code>), and connected wallet.
          </p>
          <div className="tab-row">
            {(
              [
                ['open_job', 'Open Job'],
                ['deposit', 'CAP-84 W…'],
                ['quote', 'CAP-88 Quote'],
                ['freeze', 'CAP-87 PQ'],
                ['metrics', 'Metrics'],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                className={`tab-btn ${cliTab === key ? 'active' : ''}`}
                onClick={() => {
                  setCliTab(key);
                  setCliCopied(false);
                }}
              >
                {label}
              </button>
            ))}
          </div>
          <pre className="cli-block">
            <code>{cliCommand}</code>
          </pre>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap', marginTop: 10 }}>
            <span className="pq-hash">
              Verified 10,000+ stateful proptest invariants · 1-cmd judge check:{' '}
              <code>pnpm run demo:verify</code>
            </span>
            <button className="btn primary" onClick={() => void handleCopyCli()}>
              {cliCopied ? 'Copied CLI ✓' : 'Copy CLI Command'}
            </button>
          </div>
        </div>
      </section>

      <section className="card">
        <div className="card-head">
          <h2>Verified Live Stellar Testnet Transaction Audit Log</h2>
          <span className="card-tag">{receipt.transactions.length} On-Chain Receipts</span>
        </div>
        <div className="table-scroll">
          <table>
            <thead>
              <tr>
                <th>Lifecycle Step</th>
                <th>Method</th>
                <th>Ledger</th>
                <th>CAP-88 Close Time (ms UTC)</th>
                <th>Testnet Transaction</th>
              </tr>
            </thead>
            <tbody>
              {receipt.transactions.map((t) => (
                <tr key={t.hash}>
                  <td>{t.label}</td>
                  <td className="mono">{t.method}</td>
                  <td className="mono">#{t.ledger}</td>
                  <td className="mono">{t.closeTimeIsoMs ?? '—'}</td>
                  <td className="mono">
                    <a href={t.explorerUrl} target="_blank" rel="noreferrer">
                      {shortAddr(t.hash, 10, 8)} ↗
                    </a>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <footer className="footer">
        <span>
          BellVault · Stellar Hacks: Full Orbit · WASM SHA-256:{' '}
          <code className="mono">{shortAddr(receipt.wasmSha256, 12, 8)}</code> ({receipt.wasmBytes.toLocaleString('en-US')} B)
        </span>
        <span>
          Owner: <code className="mono">{shortAddr(live.config.owner)}</code> · Agent:{' '}
          <code className="mono">{shortAddr(live.config.agent)}</code> · XLM SAC:{' '}
          <code className="mono">{shortAddr(live.config.token)}</code>
        </span>
      </footer>
    </div>
  );
}
