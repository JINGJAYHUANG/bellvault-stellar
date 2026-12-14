# BellVault Engineering Guide

## Overview
BellVault is a Soroban smart contract (`contracts/bellvault`) and live Stellar Testnet console (`web/`) built on Stellar Protocol 30 ("Bell").

## Core Protocol 30 Primitives
- **CAP-84 Muxed Contract Addresses (`W...`) & Muxed Accounts (`M...`)**: `deposit` routes deposits to the singleton contract via `MuxedAddress` (`to_muxed_id`), and `settle_job` pays providers via job-tagged muxed destinations.
- **CAP-87 Native Post-Quantum `ML-DSA-44`**: `guardian_freeze`, `guardian_unfreeze`, and `guardian_rotate_key` verify 2,420-byte NIST FIPS 204 signatures via `env.crypto().ml_dsa_44_verify` over domain-separated canonical payloads (`network_id`, `contract_id`, `action`, `nonce`).
- **CAP-88 Sub-Second Ledger Safety**: On-chain SLA curves and rolling windows use strictly monotonic `env.ledger().sequence()` alongside whole-second `env.ledger().timestamp()`, while off-chain tooling decodes millisecond `close_time_ms` from Protocol 30 ledger headers.

## Verification Commands
```bash
cargo test
stellar contract build
pnpm run demo:verify
```

## Security Rules
- Never commit secret keys (`.local-keys/` is gitignored).
- Never use floating-point arithmetic in contract settlement math (`contracts/bellvault/src/math.rs`).
- Keep `guardian_locked` strictly unlockable only via valid `ML-DSA-44` guardian signatures.
