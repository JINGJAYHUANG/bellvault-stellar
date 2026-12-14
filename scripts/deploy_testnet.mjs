#!/usr/bin/env node
/**
 * BellVault — Live Stellar Testnet (Protocol 30 "Bell") Deployment & Lifecycle Proof Script
 *
 * - Generates fresh ephemeral Testnet keypairs (Ed25519 owner/agent/provider + FIPS 204 ML-DSA-44 guardian).
 * - Stores secret keys ONLY inside gitignored `.local-keys/testnet-keys.json` (NEVER committed).
 * - Funds accounts via $0.00 Friendbot, deploys compiled BellVault WASM, executes 7 real Testnet TXs
 *   exercising CAP-84 (W... & M... muxed transfers), CAP-87 (native ML-DSA-44 post-quantum freeze/unfreeze),
 *   CAP-88 (dual-clock pro-rata SLA latency rebate + millisecond ledger close times), and bounded policy proofs.
 * - Writes public-only receipt to `receipts/testnet_deployment.json` and `web/src/receipt.json`.
 */

import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as sdk from '@stellar/stellar-sdk';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(__dirname, '..');
const RPC_URL = 'https://soroban-testnet.stellar.org';
const NETWORK_PASSPHRASE = sdk.Networks.TESTNET;
const NATIVE_XLM_SAC = 'CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC';
const GUARDIAN_CONTEXT = new TextEncoder().encode('bellvault.cap87.guardian.v1');
const WASM_PATH = resolve(ROOT, 'target/wasm32v1-none/release/bellvault.wasm');
const KEYS_PATH = resolve(ROOT, '.local-keys/testnet-keys.json');
const RECEIPT_PATH = resolve(ROOT, 'receipts/testnet_deployment.json');
const WEB_RECEIPT_PATH = resolve(ROOT, 'web/src/receipt.json');

const server = new sdk.rpc.Server(RPC_URL);

function encodeMuxedContractId(contractId, routeIdBigInt) {
  const raw40 = new Uint8Array(40);
  raw40.set(sdk.StrKey.decodeContract(contractId), 0);
  new DataView(raw40.buffer).setBigUint64(32, BigInt(routeIdBigInt), false);
  return sdk.StrKey.encodeMuxedContract(raw40);
}

function encodeMuxedAccountId(gAddress, muxIdBigInt) {
  return new sdk.MuxedAccount(new sdk.Account(gAddress, '0'), String(muxIdBigInt)).accountId();
}

function scAddressVal(strkey) {
  return sdk.Address.fromString(strkey).toScVal();
}

function scBytesVal(uint8) {
  return sdk.xdr.ScVal.scvBytes(Buffer.from(uint8));
}

function scI128Val(big) {
  return sdk.nativeToScVal(BigInt(big), { type: 'i128' });
}

function scU32Val(n) {
  return sdk.nativeToScVal(Number(n), { type: 'u32' });
}

function scU64Val(n) {
  return sdk.nativeToScVal(BigInt(n), { type: 'u64' });
}

async function fundFriendbot(pubKey) {
  const url = `https://friendbot.stellar.org/?addr=${encodeURIComponent(pubKey)}`;
  const res = await fetch(url);
  if (!res.ok) {
    const body = await res.text();
    if (!body.includes('createAccountAlreadyExist')) {
      throw new Error(`Friendbot failed for ${pubKey}: HTTP ${res.status} ${body.slice(0, 200)}`);
    }
  }
}

async function sleep(ms) {
  await new Promise((r) => setTimeout(r, ms));
}

async function getLedgerCloseMs(ledgerSeq) {
  try {
    const res = await fetch(RPC_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'getLedgers',
        params: { startLedger: Number(ledgerSeq), pagination: { limit: 1 }, xdrFormat: 'json' },
      }),
    }).then((r) => r.json());
    const entry = res?.result?.ledgers?.[0];
    if (!entry) return null;
    const hdr = entry.headerJson?.header ?? entry.headerJson;
    const msStr = hdr?.scp_value?.ext?.signed_ms?.close_time_ms;
    const secStr = hdr?.scp_value?.close_time ?? entry.ledgerCloseTime;
    return {
      ledger: Number(ledgerSeq),
      closeTimeSec: secStr ? Number(secStr) : null,
      closeTimeMs: msStr ? Number(msStr) : null,
      isoMs: msStr ? new Date(Number(msStr)).toISOString() : null,
    };
  } catch {
    return { ledger: Number(ledgerSeq), closeTimeSec: null, closeTimeMs: null, isoMs: null };
  }
}

async function waitForTx(hash, timeoutMs = 60_000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const res = await server.getTransaction(hash);
    if (res.status === 'SUCCESS') return res;
    if (res.status === 'FAILED') {
      throw new Error(`Transaction ${hash} FAILED on Testnet`);
    }
    await sleep(1500);
  }
  throw new Error(`Timed out waiting for tx ${hash}`);
}

async function invokeWrite({ contractId, method, args, signers, label }) {
  const primary = signers[0];
  const account = await server.getAccount(primary.publicKey());
  const contract = new sdk.Contract(contractId);
  const tx = new sdk.TransactionBuilder(account, {
    fee: sdk.BASE_FEE,
    networkPassphrase: NETWORK_PASSPHRASE,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(60)
    .build();

  const sim = await server.simulateTransaction(tx);
  if (sdk.rpc.Api.isSimulationError(sim)) {
    throw new Error(`[${label}] Simulation failed: ${sim.error}`);
  }
  const assembled = sdk.rpc.assembleTransaction(tx, sim).build();
  assembled.sign(...signers);
  const sent = await server.sendTransaction(assembled);
  if (sent.status === 'ERROR') {
    throw new Error(`[${label}] sendTransaction ERROR: ${JSON.stringify(sent.errorResult)}`);
  }
  const confirmed = await waitForTx(sent.hash);
  const timing = await getLedgerCloseMs(confirmed.ledger);
  let returnValue = null;
  if (confirmed.returnValue) {
    try {
      returnValue = sdk.scValToNative(confirmed.returnValue);
    } catch {
      returnValue = null;
    }
  }
  console.log(
    `✔ ${label}: hash=${sent.hash} ledger=${confirmed.ledger} cap88_ms=${timing?.isoMs ?? 'n/a'}`,
  );
  return {
    label,
    method,
    hash: sent.hash,
    ledger: Number(confirmed.ledger),
    closeTimeMs: timing?.closeTimeMs ?? null,
    closeTimeIsoMs: timing?.isoMs ?? null,
    explorerUrl: `https://stellar.expert/explorer/testnet/tx/${sent.hash}`,
    returnValue: serializeBigInt(returnValue),
  };
}

async function simulateRead({ contractId, sourcePubKey, method, args }) {
  const account = await server.getAccount(sourcePubKey);
  const contract = new sdk.Contract(contractId);
  const tx = new sdk.TransactionBuilder(account, {
    fee: sdk.BASE_FEE,
    networkPassphrase: NETWORK_PASSPHRASE,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(30)
    .build();
  return server.simulateTransaction(tx);
}

function serializeBigInt(val) {
  if (typeof val === 'bigint') return val.toString();
  if (val instanceof Uint8Array || Buffer.isBuffer(val)) return Buffer.from(val).toString('hex');
  if (Array.isArray(val)) return val.map(serializeBigInt);
  if (val && typeof val === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(val)) out[k] = serializeBigInt(v);
    return out;
  }
  return val;
}

async function main() {
  if (!existsSync(WASM_PATH)) {
    throw new Error(`Compiled WASM not found at ${WASM_PATH}. Run "stellar contract build" first.`);
  }
  const wasmBytes = readFileSync(WASM_PATH);
  const wasmSha256 = createHash('sha256').update(wasmBytes).digest('hex');

  const latest = await server.getLatestLedger();
  console.log(`Live Stellar Testnet: protocol=${latest.protocolVersion}, ledger=${latest.sequence}`);
  if (latest.protocolVersion < 30) {
    throw new Error(`Expected Protocol 30 ("Bell"), got ${latest.protocolVersion}`);
  }

  // Generate fresh ephemeral Testnet keys (never committed; saved strictly under .local-keys/)
  mkdirSync(dirname(KEYS_PATH), { recursive: true });
  const ownerKp = sdk.Keypair.random();
  const agentKp = sdk.Keypair.random();
  const providerKp = sdk.Keypair.random();
  const pqKp = ml_dsa44.keygen();
  const guardianPkHash = createHash('sha256').update(pqKp.publicKey).digest();

  writeFileSync(
    KEYS_PATH,
    JSON.stringify(
      {
        warning: 'EPHEMERAL TESTNET KEYS ONLY — NEVER COMMIT THIS FILE',
        createdAt: new Date().toISOString(),
        owner: { publicKey: ownerKp.publicKey(), secretKey: ownerKp.secret() },
        agent: { publicKey: agentKp.publicKey(), secretKey: agentKp.secret() },
        provider: { publicKey: providerKp.publicKey(), secretKey: providerKp.secret() },
        guardianMlDsa44: {
          publicKeyHex: Buffer.from(pqKp.publicKey).toString('hex'),
          secretKeyHex: Buffer.from(pqKp.secretKey).toString('hex'),
          publicKeySha256Hex: guardianPkHash.toString('hex'),
        },
      },
      null,
      2,
    ),
    { mode: 0o600 },
  );

  console.log('Funding owner, agent, and provider via $0.00 Friendbot...');
  await Promise.all([
    fundFriendbot(ownerKp.publicKey()),
    fundFriendbot(agentKp.publicKey()),
    fundFriendbot(providerKp.publicKey()),
  ]);
  await sleep(2500);

  // Deploy compiled WASM using stellar CLI 30.0.1 with local env CA
  const env = {
    ...process.env,
    PATH: `${process.env.HOME}/.cargo/bin:${process.env.PATH ?? ''}`,
    ...(process.env.CURL_CA_BUNDLE
      ? { CARGO_HTTP_CAINFO: process.env.CURL_CA_BUNDLE, SSL_CERT_FILE: process.env.CURL_CA_BUNDLE }
      : {}),
  };

  console.log('Deploying BellVault WASM to Stellar Testnet...');
  const deployOut = execFileSync(
    'stellar',
    [
      'contract',
      'deploy',
      '--wasm',
      WASM_PATH,
      '--source-account',
      ownerKp.secret(),
      '--network',
      'testnet',
    ],
    { env, encoding: 'utf8' },
  ).trim();
  const contractId = deployOut.split(/\s+/).find((tok) => /^C[A-Z2-7]{55}$/.test(tok));
  if (!contractId) {
    throw new Error(`Could not parse deployed Contract ID from output: ${deployOut}`);
  }
  console.log(`✔ Deployed BellVault Contract ID: ${contractId}`);

  const vaultMuxedRoute7001 = encodeMuxedContractId(contractId, 7001n);
  const providerMuxedJob1 = encodeMuxedAccountId(providerKp.publicKey(), 1n);
  console.log(`  CAP-84 W... Vault Deposit Route (#7001): ${vaultMuxedRoute7001}`);
  console.log(`  CAP-84 M... Provider Payout Route (#1):  ${providerMuxedJob1}`);

  const transactions = [];

  // TX 1: initialize(owner, agent, token, guardian_pk_hash, max_per_job=50 XLM, window_cap=80 XLM, window_ledgers=60)
  transactions.push(
    await invokeWrite({
      contractId,
      method: 'initialize',
      args: [
        scAddressVal(ownerKp.publicKey()),
        scAddressVal(agentKp.publicKey()),
        scAddressVal(NATIVE_XLM_SAC),
        scBytesVal(guardianPkHash),
        scI128Val(500_000_000n), // 50 XLM max_per_job
        scI128Val(800_000_000n), // 80 XLM window_cap
        scU32Val(60), // 60-ledger rolling window
      ],
      signers: [ownerKp],
      label: '1. Initialize BellVault + Bounded Policy + CAP-87 ML-DSA-44 Guardian Hash',
    }),
  );

  // TX 2: deposit 200 XLM via CAP-84 W... muxed contract route #7001
  transactions.push(
    await invokeWrite({
      contractId,
      method: 'deposit',
      args: [
        scAddressVal(ownerKp.publicKey()),
        scAddressVal(vaultMuxedRoute7001),
        scI128Val(2_000_000_000n), // 200 XLM
      ],
      signers: [ownerKp],
      label: '2. CAP-84 Muxed Contract Deposit (200 XLM -> W... Route #7001)',
    }),
  );

  // TX 3: Agent opens Job #1 (40 XLM, target=1 ledger, max=5 ledgers, floor=20% [2000 bps], expiry=40 ledgers)
  const memo1 = createHash('sha256').update('inference-job:claude-verify-batch-001').digest();
  transactions.push(
    await invokeWrite({
      contractId,
      method: 'open_job_escrow',
      args: [
        scAddressVal(providerKp.publicKey()),
        scI128Val(400_000_000n), // 40 XLM
        scU32Val(1), // target_ledgers = 1
        scU32Val(5), // max_ledgers = 5 (linear decay over ledgers 2..5)
        scU32Val(2_000), // min_payout_bps = 2000 (20% floor)
        scU32Val(40), // expiry_ledgers = 40
        scBytesVal(memo1),
      ],
      signers: [agentKp],
      label: '3. Agent Opens Bounded Job Escrow #1 (40 XLM, SLA target 1..5 ledgers)',
    }),
  );

  // Wait ~12 seconds so at least 2 Testnet ledgers elapse (demonstrating REAL pro-rata SLA rebate on-chain!)
  console.log('Waiting ~12s for 2+ Testnet ledgers to elapse before pro-rata SLA settlement...');
  await sleep(12_000);

  // TX 4: Settle Job #1 with CAP-84 M... muxed provider address (id=1) & CAP-88 dual-clock pro-rata rebate
  transactions.push(
    await invokeWrite({
      contractId,
      method: 'settle_job',
      args: [
        scAddressVal(agentKp.publicKey()),
        scU64Val(1n),
        scAddressVal(providerMuxedJob1),
      ],
      signers: [agentKp],
      label: '4. CAP-88 Dual-Clock Pro-Rata SLA Settlement + CAP-84 M... Payout (Job #1)',
    }),
  );

  // TX 5: Agent opens Job #2 (35 XLM, remains active/escrowed so judges see live escrowed balance!)
  const memo2 = createHash('sha256').update('inference-job:realtime-risk-scorer-002').digest();
  transactions.push(
    await invokeWrite({
      contractId,
      method: 'open_job_escrow',
      args: [
        scAddressVal(providerKp.publicKey()),
        scI128Val(350_000_000n), // 35 XLM
        scU32Val(3),
        scU32Val(15),
        scU32Val(2_500),
        scU32Val(120),
        scBytesVal(memo2),
      ],
      signers: [agentKp],
      label: '5. Agent Opens Active Job Escrow #2 (35 XLM, Live Escrowed Balance)',
    }),
  );

  // Live On-Chain Policy Rejection Proofs (RPC simulations against live deployed contract!)
  const simPerJobReject = await simulateRead({
    contractId,
    sourcePubKey: agentKp.publicKey(),
    method: 'open_job_escrow',
    args: [
      scAddressVal(providerKp.publicKey()),
      scI128Val(550_000_000n), // 55 XLM > 50 XLM max_per_job -> Error(Contract, #9)
      scU32Val(2),
      scU32Val(10),
      scU32Val(2_000),
      scU32Val(30),
      scBytesVal(memo2),
    ],
  });
  const simWindowReject = await simulateRead({
    contractId,
    sourcePubKey: agentKp.publicKey(),
    method: 'open_job_escrow',
    args: [
      scAddressVal(providerKp.publicKey()),
      scI128Val(100_000_000n), // 40 + 35 + 10 = 85 XLM > 80 XLM window_cap -> Error(Contract, #10)
      scU32Val(2),
      scU32Val(10),
      scU32Val(2_000),
      scU32Val(30),
      scBytesVal(memo2),
    ],
  });
  console.log('✔ On-chain policy rejection simulations:', {
    perJobCapError: simPerJobReject.error ?? 'unexpected ok',
    windowCapError: simWindowReject.error ?? 'unexpected ok',
  });

  // TX 6: CAP-87 Native Post-Quantum ML-DSA-44 Emergency Freeze (nonce = 0)
  const payloadFreezeSim = await simulateRead({
    contractId,
    sourcePubKey: ownerKp.publicKey(),
    method: 'guardian_signing_payload',
    args: [scU32Val(1), scU64Val(0n), scBytesVal(new Uint8Array(0))],
  });
  if (sdk.rpc.Api.isSimulationError(payloadFreezeSim)) {
    throw new Error(`guardian_signing_payload(freeze) failed: ${payloadFreezeSim.error}`);
  }
  const freezeMsgBytes = Uint8Array.from(sdk.scValToNative(payloadFreezeSim.result.retval));
  const freezeSig = ml_dsa44.sign(freezeMsgBytes, pqKp.secretKey, { context: GUARDIAN_CONTEXT });
  transactions.push(
    await invokeWrite({
      contractId,
      method: 'guardian_freeze',
      args: [scBytesVal(pqKp.publicKey), scBytesVal(freezeSig), scU64Val(0n)],
      signers: [ownerKp],
      label: '6. CAP-87 Post-Quantum ML-DSA-44 Guardian Emergency Freeze (nonce=0)',
    }),
  );

  // Verify classical Ed25519 owner CANNOT unpause while guardian_locked (Error(Contract, #7))
  const simOwnerUnpauseBlocked = await simulateRead({
    contractId,
    sourcePubKey: ownerKp.publicKey(),
    method: 'owner_unpause',
    args: [],
  });
  console.log(
    '✔ Classical Ed25519 owner_unpause blocked while PQ-frozen:',
    simOwnerUnpauseBlocked.error ?? 'unexpected ok',
  );

  // TX 7: CAP-87 Native Post-Quantum ML-DSA-44 Unfreeze (nonce = 1)
  const payloadUnfreezeSim = await simulateRead({
    contractId,
    sourcePubKey: ownerKp.publicKey(),
    method: 'guardian_signing_payload',
    args: [scU32Val(2), scU64Val(1n), scBytesVal(new Uint8Array(0))],
  });
  if (sdk.rpc.Api.isSimulationError(payloadUnfreezeSim)) {
    throw new Error(`guardian_signing_payload(unfreeze) failed: ${payloadUnfreezeSim.error}`);
  }
  const unfreezeMsgBytes = Uint8Array.from(sdk.scValToNative(payloadUnfreezeSim.result.retval));
  const unfreezeSig = ml_dsa44.sign(unfreezeMsgBytes, pqKp.secretKey, {
    context: GUARDIAN_CONTEXT,
  });
  transactions.push(
    await invokeWrite({
      contractId,
      method: 'guardian_unfreeze',
      args: [scBytesVal(pqKp.publicKey), scBytesVal(unfreezeSig), scU64Val(1n)],
      signers: [ownerKp],
      label: '7. CAP-87 Post-Quantum ML-DSA-44 Guardian Unfreeze (nonce=1)',
    }),
  );

  // Snapshot live post-deploy contract state for receipt
  const metricsSim = await simulateRead({
    contractId,
    sourcePubKey: ownerKp.publicKey(),
    method: 'get_metrics',
    args: [],
  });
  const jobsSim = await simulateRead({
    contractId,
    sourcePubKey: ownerKp.publicKey(),
    method: 'list_recent_jobs',
    args: [scU32Val(10)],
  });
  const finalMetrics = serializeBigInt(sdk.scValToNative(metricsSim.result.retval));
  const finalJobs = serializeBigInt(sdk.scValToNative(jobsSim.result.retval));

  const receipt = {
    project: 'BellVault',
    network: 'Stellar Testnet',
    rpcUrl: RPC_URL,
    protocolVersion: latest.protocolVersion,
    protocolCodename: 'Bell',
    deployedAt: new Date().toISOString(),
    contractId,
    contractExplorerUrl: `https://stellar.expert/explorer/testnet/contract/${contractId}`,
    wasmSha256,
    wasmBytes: wasmBytes.length,
    tokenContractId: NATIVE_XLM_SAC,
    tokenSymbol: 'XLM',
    accounts: {
      owner: ownerKp.publicKey(),
      agent: agentKp.publicKey(),
      provider: providerKp.publicKey(),
      vaultMuxedRoute7001,
      providerMuxedJob1,
    },
    guardianMlDsa44: {
      algorithm: 'NIST FIPS 204 ML-DSA-44 (Protocol 30 CAP-87)',
      context: 'bellvault.cap87.guardian.v1',
      publicKeyBytes: pqKp.publicKey.length,
      signatureBytes: freezeSig.length,
      publicKeySha256Hex: guardianPkHash.toString('hex'),
    },
    policy: {
      maxPerJobStroops: '500000000',
      windowCapStroops: '800000000',
      windowLedgers: 60,
    },
    transactions,
    liveSimulationProofs: {
      exceedsPerJobCapError: simPerJobReject.error ?? null,
      exceedsWindowCapError: simWindowReject.error ?? null,
      classicalOwnerUnpauseBlockedError: simOwnerUnpauseBlocked.error ?? null,
    },
    snapshotMetrics: finalMetrics,
    snapshotJobs: finalJobs,
  };

  mkdirSync(dirname(RECEIPT_PATH), { recursive: true });
  writeFileSync(RECEIPT_PATH, `${JSON.stringify(receipt, null, 2)}\n`);
  writeFileSync(WEB_RECEIPT_PATH, `${JSON.stringify(receipt, null, 2)}\n`);

  console.log(`\n✅ Saved public Testnet deployment receipt -> ${RECEIPT_PATH}`);
  console.log(`   Contract ID:  ${contractId}`);
  console.log(`   Transactions: ${transactions.length} verified SUCCESS on live Testnet`);
  console.log(`   Metrics:      ${JSON.stringify(finalMetrics)}`);
}

main().catch((err) => {
  console.error('Deployment failed:', err);
  process.exit(1);
});
