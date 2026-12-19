# BellVault — Protocol 30 Bounded AI-Agent Treasury & Sub-Second SLA Escrow on Stellar

**Live Links:** [Live Testnet Console (Cloudflare Pages)](https://bellvault-stellar.pages.dev/) · [1080p Demo Video (YouTube)](https://www.youtube.com/watch?v=8vbVKsAhXcE) · [Stellar Testnet Contract Explorer](https://stellar.expert/explorer/testnet/contract/CD3S6EBLYFZUDPSRZIIYQZ4VRNFDEEGYFMP5256GCDMWNESQ6TMAKUOV)

**BellVault** is a deterministic on-chain treasury, bounded spending-policy engine, and latency-verified SLA settlement vault built specifically for **Stellar Protocol 30 ("Bell")**.

Autonomous AI agents increasingly pay third-party inference, oracle, and data providers per call — yet giving an agent a hot key creates three failure modes: unbounded spend loops, paying 100% for degraded/slow responses, and classical key compromise. BellVault solves all three natively on Soroban Protocol 30 with zero external oracles, zero floating-point math, and zero mock transactions.

---

## Protocol 30 ("Bell") Primitives Used On-Chain

| Primitive | CAP | How BellVault Uses It |
| --- | --- | --- |
| **Muxed Contract & Account Routing** | **CAP-84** | One singleton vault contract accepts deposits addressed to deterministic `W...` muxed contract routes (`deposit` verifies `vault_route.address() == current_contract_address()` and tracks per-route totals while SAC `transfer` emits native `to_muxed_id`), and settles provider payouts to job-tagged `M...` / `W...` muxed addresses (`provider_dest.id() == Some(job_id)`). |
| **Native Post-Quantum `ML-DSA-44` Guardian** | **CAP-87** | Stores only the 32-byte `SHA-256` commitment of a 1,312-byte NIST FIPS 204 `ML-DSA-44` guardian public key in instance storage. `guardian_freeze`, `guardian_unfreeze`, and `guardian_rotate_key` verify 2,420-byte post-quantum signatures natively via `env.crypto().ml_dsa_44_verify(&pk, &msg, &sig, &ctx)` over domain-separated canonical payloads (`BELLVAULT:V1: \|\| network_id \|\| contract_id \|\| action \|\| nonce`). When frozen by the post-quantum guardian (`guardian_locked = true`), **even a compromised classical Ed25519 owner key is blocked (`Error(Contract, #7)`) from unpausing or altering policy**. |
| **Sub-Second Ledger-Safe Dual-Clock SLA Math** | **CAP-88** | Because Protocol 30 sub-second ledgers can share identical whole-second `env.ledger().timestamp()` values while `env.ledger().sequence()` strictly increments, BellVault evaluates both rolling spend windows and linear pro-rata SLA latency rebates using strictly monotonic ledger sequences alongside whole-second timestamps (`saturating_sub`, checked integer math, exact conservation `provider_payout + vault_rebate == amount`), while decoding true CAP-88 millisecond `signed_ms.close_time_ms` ledger headers off-chain in the live Testnet console and judge verifier. |

---

## Architecture

```
  Owner (Ed25519) ── deposit(W... route #7001) ──▶ [ BellVault Singleton Contract ] ◀── Native XLM SAC
                                                          │                 ▲
  AI Agent (Ed25519) ─ open_job_escrow() ──▶ [ Rolling Ledger Window ]      │ Automatic SLA
                       (max_per_job & window_cap)         │                 │ Latency Rebate
                                                          ▼                 │
  Agent / Owner ──── settle_job(M... #job_id) ──▶ [ CAP-88 Pro-Rata Split ]─┴──▶ Provider (M... #job_id)

  Post-Quantum Guardian (NIST FIPS 204 ML-DSA-44)
       └── guardian_freeze / unfreeze / rotate_key (env.crypto().ml_dsa_44_verify)
           └── Sets guardian_locked=true (locks out classical Ed25519 owner_unpause & update_policy!)
```

---

## Live Stellar Testnet Deployment Receipt (Protocol 30 "Bell")

All addresses, contract state, and transactions below are live on **Stellar Testnet** (`https://soroban-testnet.stellar.org`, verified `protocolVersion = 30`):

- **Contract ID:** [`CD3S6EBLYFZUDPSRZIIYQZ4VRNFDEEGYFMP5256GCDMWNESQ6TMAKUOV`](https://stellar.expert/explorer/testnet/contract/CD3S6EBLYFZUDPSRZIIYQZ4VRNFDEEGYFMP5256GCDMWNESQ6TMAKUOV)
- **Optimized WASM SHA-256 (`26,414` bytes, `wasm32v1-none`):** `bbdd6f9a3b58c4077dd159a59c6471a5e90116d1ba9d3fdc72232a5f49dcf8f1`
- **Native XLM SAC (Testnet):** `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC`
- **CAP-84 `W...` Vault Deposit Route (`#7001`):** `WD3S6EBLYFZUDPSRZIIYQZ4VRNFDEEGYFMP5256GCDMWNESQ6TMAKAAAAAAAAAA3LFL22`
- **CAP-84 `M...` Provider Payout Route (`#1`):** `MA2VXBH2X5M5JFZSIJIDBEXGR5Z55Z3I2XLHU33WQK4C3M2L2SAVUAAAAAAAAAAAAF3CE`
- **CAP-87 Guardian `ML-DSA-44` PK Commitment (`SHA-256`):** recorded in [`receipts/testnet_deployment.json`](./receipts/testnet_deployment.json)

### Verified Live Testnet Transactions (`7/7 SUCCESS`)

| # | Lifecycle Proof | Method | Ledger | CAP-88 Close Time (ms UTC) | Explorer Link |
| --- | --- | --- | --- | --- | --- |
| 1 | Initialize vault, bounded policy (`50 XLM/job`, `80 XLM/60L`), & ML-DSA-44 PK hash | `initialize` | `#6250618` | `2026-12-14T19:32:23.211Z` | [`b8a5bfd1…`](https://stellar.expert/explorer/testnet/tx/b8a5bfd14e7ce9c9fbf8b2e8e5dace448c860fb5d5e55e1f60dcfc155b7a8a8a) |
| 2 | CAP-84 `W...` Muxed Contract Deposit (`200 XLM -> Route #7001`) | `deposit` | `#6250619` | `2026-12-14T19:32:28.211Z` | [`5518fc55…`](https://stellar.expert/explorer/testnet/tx/5518fc550b3d7cd85ff6d19129c22a3ef1be52d7af00daa10867117abc1f46ca) |
| 3 | Agent opens bounded Job Escrow `#1` (`40 XLM`, SLA `1..5L`, `20%` floor) | `open_job_escrow` | `#6250620` | `2026-12-14T19:32:33.211Z` | [`a6db4173…`](https://stellar.expert/explorer/testnet/tx/a6db41731f1bf7b121a3a97afb19058a02aaef0fd0bb79708274d895f1d7a7e1) |
| 4 | CAP-88 Dual-Clock Pro-Rata SLA Settlement + CAP-84 `M...` Payout (`3L` elapsed -> `60%` = `24 XLM` paid, `16 XLM` rebated!) | `settle_job` | `#6250623` | `2026-12-14T19:32:48.211Z` | [`4e5634bf…`](https://stellar.expert/explorer/testnet/tx/4e5634bf4e35626be1cea478d442b2d7bbb9fbbf246c243588596e0e123cf8b3) |
| 5 | Agent opens active Job Escrow `#2` (`35 XLM`, live escrowed balance) | `open_job_escrow` | `#6250624` | `2026-12-14T19:32:53.211Z` | [`0823f557…`](https://stellar.expert/explorer/testnet/tx/0823f5578338d5de3987f6e4172e1cf09506b61c2ac45cc6ebdb3adc8532eb0e) |
| 6 | CAP-87 Native Post-Quantum `ML-DSA-44` Guardian Emergency Freeze (`nonce=0`, `2,420B` sig) | `guardian_freeze` | `#6250625` | `2026-12-14T19:32:58.211Z` | [`9dfee9d6…`](https://stellar.expert/explorer/testnet/tx/9dfee9d698c064ca915c8c978e3638bcc85ebffdc4ef112fdd200ceb20cc877f) |
| 7 | CAP-87 Native Post-Quantum `ML-DSA-44` Guardian Unfreeze (`nonce=1`, `2,420B` sig) | `guardian_unfreeze` | `#6250626` | `2026-12-14T19:33:03.211Z` | [`1cce5224…`](https://stellar.expert/explorer/testnet/tx/1cce522426d716bd0899d2b6c268b7118e5d5803755e4f9901bf2a58ba3f0b83) |

**Live RPC Guardrail Rejection Proofs (recorded in `receipts/testnet_deployment.json`):**
- Agent requesting `55 XLM > 50 XLM` per-job cap -> **`HostError: Error(Contract, #9)` (`ExceedsPerJobCap`)**
- Agent exceeding `80 XLM` rolling ledger window -> **`HostError: Error(Contract, #10)` (`ExceedsWindowCap`)**
- Classical Ed25519 owner calling `owner_unpause` while PQ-frozen -> **`HostError: Error(Contract, #7)` (`GuardianLocked`)**

---

## 1-Command Judge Verification

Clone the repository and run the end-to-end verification suite (requires Rust + `wasm32v1-none`, `stellar-cli 30.x`, Node `>= 22`, and `pnpm`):

```bash
pnpm install
pnpm run demo:verify
```

`pnpm run demo:verify` automatically:
1. Runs **13 Rust unit, cryptographic, & stateful `proptest` fuzz tests** (`cargo test`, including real NIST FIPS 204 `ML-DSA-44` verification, **10,000+ stateful Soroban host transitions** hammering solvency/conservation/caps/PQ-lockout invariants, and 2,000+ randomized SLA/window math cases).
2. Rebuilds the optimized `wasm32v1-none` contract (`stellar contract build`) and verifies byte-for-byte **SHA-256 parity (`local == receipt == live on-chain`)**.
3. Typechecks and builds the React/TypeScript live-Testnet web console (`pnpm --dir web build`) featuring the interactive **Live Testnet RPC Guardrail & Quote Sandbox**, **Freighter Wallet** integration (with automatic read-only fallback), **CAP-88 SLA curve simulator**, **CAP-84 `W...` route explorer**, **in-browser FIPS 204 `ML-DSA-44` lab**, and **Copyable Stellar CLI Workbench**.
4. Queries live **`https://soroban-testnet.stellar.org`** to verify Protocol 30 status, confirm all **7 Testnet TX hashes** (`SUCCESS` + live CAP-88 millisecond close times), and assert the live on-chain vault solvency invariant (`SAC balance >= free_balance + escrowed_balance`).

To run the live-Testnet web console locally:
```bash
pnpm run web:dev
```

---

## Repository Structure

```
contracts/bellvault/src/
  ├── lib.rs         # BellVault Soroban contract (19 exported functions, CAP-84/87/88, TTL hygiene)
  ├── math.rs        # Pure checked-integer SLA linear decay & rolling ledger window math
  ├── types.rs       # Config, metrics, JobEscrow, SettlementQuote, typed ContractError & events
  ├── test.rs        # 11 unit, cryptographic, auth, & property-sweep tests
  └── fuzz_tests.rs  # proptest 10,000+ stateful Soroban host transitions & 2,000 math invariant cases
scripts/
  ├── deploy_testnet.mjs     # Ephemeral Testnet keygen, Friendbot funding, deploy & 7 live TX proofs
  └── verify_submission.mjs  # 1-command judge verifier (`pnpm run demo:verify`)
receipts/
  └── testnet_deployment.json # Public-only verified Testnet receipt (0 secret keys)
web/                         # Vite + React + TypeScript live-Testnet RPC console, sandbox, CLI workbench & PQ lab
```
