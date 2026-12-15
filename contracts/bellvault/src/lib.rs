#![no_std]

pub mod math;
pub mod types;

use soroban_sdk::{
    contract, contractimpl, token, xdr::ToXdr, Address, Bytes, BytesN, Env, MuxedAddress, Vec,
};

use crate::math::{apply_window_spend, compute_sla_split};
use crate::types::{
    ContractError, DataKey, DepositEvent, GuardianActionEvent, JobEscrow, JobOpenedEvent,
    JobReclaimedEvent, JobSettledEvent, JobStatus, SettlementQuote, VaultConfig, VaultMetrics,
    ACTION_FREEZE, ACTION_ROTATE_GUARDIAN, ACTION_UNFREEZE, GUARDIAN_CONTEXT, INSTANCE_TTL_BUMP,
    INSTANCE_TTL_THRESHOLD, MAX_BPS, PAYLOAD_PREFIX, PERSISTENT_TTL_BUMP, PERSISTENT_TTL_THRESHOLD,
};

#[contract]
pub struct BellVaultContract;

#[contractimpl]
impl BellVaultContract {
    /// Initializes the singleton BellVault treasury, bounded AI-agent policy,
    /// and CAP-87 post-quantum ML-DSA-44 guardian key commitment (SHA-256 of 1,312-byte PK).
    #[allow(clippy::too_many_arguments)]
    pub fn initialize(
        env: Env,
        owner: Address,
        agent: Address,
        token: Address,
        guardian_pk_hash: BytesN<32>,
        max_per_job: i128,
        window_cap: i128,
        window_ledgers: u32,
    ) -> Result<(), ContractError> {
        if env.storage().instance().has(&DataKey::Config) {
            return Err(ContractError::AlreadyInitialized);
        }
        owner.require_auth();
        validate_policy(max_per_job, window_cap, window_ledgers)?;

        let cfg = VaultConfig {
            owner,
            agent,
            token,
            guardian_pk_hash,
            max_per_job,
            window_cap,
            window_ledgers,
        };
        let metrics = VaultMetrics {
            free_balance: 0,
            escrowed_balance: 0,
            total_deposited: 0,
            total_paid: 0,
            total_rebated: 0,
            jobs_opened: 0,
            jobs_settled: 0,
            jobs_reclaimed: 0,
            window_start_ledger: env.ledger().sequence(),
            window_spent: 0,
            paused: false,
            guardian_locked: false,
            guardian_nonce: 0,
        };

        env.storage().instance().set(&DataKey::Config, &cfg);
        env.storage().instance().set(&DataKey::Metrics, &metrics);
        bump_instance(&env);
        Ok(())
    }

    /// Funds the treasury using a CAP-84 MuxedAddress (`W...` muxed contract address or plain `C...`).
    /// When `vault_route` carries a muxed route ID (`Some(route_id)`), the SAC token transfer emits
    /// `to_muxed_id` natively and BellVault tracks per-route deposit totals on-chain.
    pub fn deposit(
        env: Env,
        from: Address,
        vault_route: MuxedAddress,
        amount: i128,
    ) -> Result<i128, ContractError> {
        if amount <= 0 {
            return Err(ContractError::InvalidAmount);
        }
        from.require_auth();
        let cfg = read_config(&env)?;
        if vault_route.address() != env.current_contract_address() {
            return Err(ContractError::InvalidMuxedTarget);
        }

        let mut metrics = read_metrics(&env)?;
        let token_client = token::Client::new(&env, &cfg.token);
        token_client.transfer(&from, &vault_route, &amount);

        metrics.free_balance = metrics
            .free_balance
            .checked_add(amount)
            .ok_or(ContractError::MathOverflow)?;
        metrics.total_deposited = metrics
            .total_deposited
            .checked_add(amount)
            .ok_or(ContractError::MathOverflow)?;
        env.storage().instance().set(&DataKey::Metrics, &metrics);

        let route_id = vault_route.id();
        if let Some(rid) = route_id {
            let key = DataKey::RouteTotal(rid);
            let prev: i128 = env.storage().persistent().get(&key).unwrap_or(0);
            let next = prev
                .checked_add(amount)
                .ok_or(ContractError::MathOverflow)?;
            env.storage().persistent().set(&key, &next);
            bump_persistent(&env, &key);
        }
        bump_instance(&env);

        DepositEvent {
            from,
            amount,
            route_id,
            muxed_strkey: vault_route.to_strkey(),
            free_balance: metrics.free_balance,
        }
        .publish(&env);

        Ok(metrics.free_balance)
    }

    /// Opens a bounded AI-agent job escrow with CAP-88 dual-clock SLA thresholds.
    /// Enforces `!paused`, `max_per_job`, rolling ledger `window_cap`, and free treasury solvency.
    #[allow(clippy::too_many_arguments)]
    pub fn open_job_escrow(
        env: Env,
        provider: Address,
        amount: i128,
        target_ledgers: u32,
        max_ledgers: u32,
        min_payout_bps: u32,
        expiry_ledgers: u32,
        memo_hash: BytesN<32>,
    ) -> Result<u64, ContractError> {
        let cfg = read_config(&env)?;
        cfg.agent.require_auth();

        let mut metrics = read_metrics(&env)?;
        if metrics.paused {
            return Err(ContractError::VaultPaused);
        }
        if amount <= 0 {
            return Err(ContractError::InvalidAmount);
        }
        if amount > cfg.max_per_job {
            return Err(ContractError::ExceedsPerJobCap);
        }
        if max_ledgers <= target_ledgers || min_payout_bps > MAX_BPS || expiry_ledgers < max_ledgers
        {
            return Err(ContractError::InvalidSlaBounds);
        }
        if metrics.free_balance < amount {
            return Err(ContractError::InsufficientFreeBalance);
        }

        let now_ledger = env.ledger().sequence();
        let now_ts = env.ledger().timestamp();
        let (next_start, next_spent) = apply_window_spend(
            now_ledger,
            metrics.window_start_ledger,
            metrics.window_spent,
            cfg.window_ledgers,
            cfg.window_cap,
            amount,
        )?;

        let job_id = metrics
            .jobs_opened
            .checked_add(1)
            .ok_or(ContractError::MathOverflow)?;
        let expiry_ledger = now_ledger
            .checked_add(expiry_ledgers)
            .ok_or(ContractError::MathOverflow)?;

        metrics.window_start_ledger = next_start;
        metrics.window_spent = next_spent;
        metrics.free_balance = metrics
            .free_balance
            .checked_sub(amount)
            .ok_or(ContractError::MathOverflow)?;
        metrics.escrowed_balance = metrics
            .escrowed_balance
            .checked_add(amount)
            .ok_or(ContractError::MathOverflow)?;
        metrics.jobs_opened = job_id;

        let job = JobEscrow {
            job_id,
            provider: provider.clone(),
            amount,
            opened_ledger: now_ledger,
            opened_ts: now_ts,
            target_ledgers,
            max_ledgers,
            min_payout_bps,
            expiry_ledger,
            memo_hash,
            status: JobStatus::Open,
            settled_ledger: 0,
            settled_ts: 0,
            elapsed_ledgers: 0,
            elapsed_secs: 0,
            payout_bps: 0,
            provider_payout: 0,
            vault_rebate: 0,
        };

        let job_key = DataKey::Job(job_id);
        env.storage().persistent().set(&job_key, &job);
        bump_persistent(&env, &job_key);
        env.storage().instance().set(&DataKey::Metrics, &metrics);
        bump_instance(&env);

        JobOpenedEvent {
            job_id,
            provider,
            amount,
            target_ledgers,
            max_ledgers,
            min_payout_bps,
            expiry_ledger,
            opened_ledger: now_ledger,
        }
        .publish(&env);

        Ok(job_id)
    }

    /// Settles an open job escrow using CAP-88 dual-clock elapsed latency and CAP-84 muxed payout.
    /// Splits `amount` deterministically into `provider_payout` (sent to `provider_dest`) and
    /// `vault_rebate` (automatically returned to `free_balance`).
    pub fn settle_job(
        env: Env,
        caller: Address,
        job_id: u64,
        provider_dest: MuxedAddress,
    ) -> Result<SettlementQuote, ContractError> {
        let cfg = read_config(&env)?;
        if caller != cfg.agent && caller != cfg.owner {
            return Err(ContractError::Unauthorized);
        }
        caller.require_auth();

        let mut metrics = read_metrics(&env)?;
        if metrics.paused {
            return Err(ContractError::VaultPaused);
        }

        let job_key = DataKey::Job(job_id);
        let mut job: JobEscrow = env
            .storage()
            .persistent()
            .get(&job_key)
            .ok_or(ContractError::JobNotFound)?;
        if job.status != JobStatus::Open {
            return Err(ContractError::JobNotOpen);
        }
        if provider_dest.address() != job.provider {
            return Err(ContractError::InvalidMuxedTarget);
        }
        if let Some(mid) = provider_dest.id() {
            if mid != job_id {
                return Err(ContractError::MuxedIdMismatch);
            }
        }

        let now_ledger = env.ledger().sequence();
        let now_ts = env.ledger().timestamp();
        let elapsed_ledgers = now_ledger.saturating_sub(job.opened_ledger);
        let elapsed_secs = now_ts.saturating_sub(job.opened_ts);

        let (payout_bps, provider_payout, vault_rebate) = compute_sla_split(
            job.amount,
            job.target_ledgers,
            job.max_ledgers,
            job.min_payout_bps,
            elapsed_ledgers,
        )?;

        if provider_payout > 0 {
            let token_client = token::Client::new(&env, &cfg.token);
            token_client.transfer(&env.current_contract_address(), &provider_dest, &provider_payout);
        }

        metrics.escrowed_balance = metrics
            .escrowed_balance
            .checked_sub(job.amount)
            .ok_or(ContractError::MathOverflow)?;
        metrics.free_balance = metrics
            .free_balance
            .checked_add(vault_rebate)
            .ok_or(ContractError::MathOverflow)?;
        metrics.total_paid = metrics
            .total_paid
            .checked_add(provider_payout)
            .ok_or(ContractError::MathOverflow)?;
        metrics.total_rebated = metrics
            .total_rebated
            .checked_add(vault_rebate)
            .ok_or(ContractError::MathOverflow)?;
        metrics.jobs_settled = metrics
            .jobs_settled
            .checked_add(1)
            .ok_or(ContractError::MathOverflow)?;

        job.status = JobStatus::Settled;
        job.settled_ledger = now_ledger;
        job.settled_ts = now_ts;
        job.elapsed_ledgers = elapsed_ledgers;
        job.elapsed_secs = elapsed_secs;
        job.payout_bps = payout_bps;
        job.provider_payout = provider_payout;
        job.vault_rebate = vault_rebate;

        env.storage().persistent().set(&job_key, &job);
        bump_persistent(&env, &job_key);
        env.storage().instance().set(&DataKey::Metrics, &metrics);
        bump_instance(&env);

        JobSettledEvent {
            job_id,
            provider: job.provider,
            provider_muxed_id: provider_dest.id(),
            elapsed_ledgers,
            elapsed_secs,
            payout_bps,
            provider_payout,
            vault_rebate,
        }
        .publish(&env);

        Ok(SettlementQuote {
            job_id,
            elapsed_ledgers,
            payout_bps,
            provider_payout,
            vault_rebate,
        })
    }

    /// Reclaims 100% of an expired unsettled job escrow back to the vault's free balance.
    /// While paused, the owner may still reclaim expired escrows so funds are never stranded.
    pub fn reclaim_expired_job(
        env: Env,
        caller: Address,
        job_id: u64,
    ) -> Result<i128, ContractError> {
        let cfg = read_config(&env)?;
        if caller != cfg.agent && caller != cfg.owner {
            return Err(ContractError::Unauthorized);
        }
        caller.require_auth();

        let mut metrics = read_metrics(&env)?;
        if metrics.paused && caller != cfg.owner {
            return Err(ContractError::VaultPaused);
        }

        let job_key = DataKey::Job(job_id);
        let mut job: JobEscrow = env
            .storage()
            .persistent()
            .get(&job_key)
            .ok_or(ContractError::JobNotFound)?;
        if job.status != JobStatus::Open {
            return Err(ContractError::JobNotOpen);
        }
        let now_ledger = env.ledger().sequence();
        if now_ledger < job.expiry_ledger {
            return Err(ContractError::JobNotExpired);
        }

        metrics.escrowed_balance = metrics
            .escrowed_balance
            .checked_sub(job.amount)
            .ok_or(ContractError::MathOverflow)?;
        metrics.free_balance = metrics
            .free_balance
            .checked_add(job.amount)
            .ok_or(ContractError::MathOverflow)?;
        metrics.total_rebated = metrics
            .total_rebated
            .checked_add(job.amount)
            .ok_or(ContractError::MathOverflow)?;
        metrics.jobs_reclaimed = metrics
            .jobs_reclaimed
            .checked_add(1)
            .ok_or(ContractError::MathOverflow)?;

        job.status = JobStatus::Reclaimed;
        job.settled_ledger = now_ledger;
        job.settled_ts = env.ledger().timestamp();
        job.elapsed_ledgers = now_ledger.saturating_sub(job.opened_ledger);
        job.elapsed_secs = env.ledger().timestamp().saturating_sub(job.opened_ts);
        job.vault_rebate = job.amount;

        env.storage().persistent().set(&job_key, &job);
        bump_persistent(&env, &job_key);
        env.storage().instance().set(&DataKey::Metrics, &metrics);
        bump_instance(&env);

        JobReclaimedEvent {
            job_id,
            reclaimed_amount: job.amount,
            ledger: now_ledger,
        }
        .publish(&env);

        Ok(job.amount)
    }

    /// Owner operational withdrawal of unencumbered `free_balance` (never touches `escrowed_balance`).
    pub fn withdraw_free(
        env: Env,
        to: MuxedAddress,
        amount: i128,
    ) -> Result<i128, ContractError> {
        if amount <= 0 {
            return Err(ContractError::InvalidAmount);
        }
        let cfg = read_config(&env)?;
        cfg.owner.require_auth();

        let mut metrics = read_metrics(&env)?;
        if metrics.paused {
            return Err(ContractError::VaultPaused);
        }
        if metrics.free_balance < amount {
            return Err(ContractError::InsufficientFreeBalance);
        }

        metrics.free_balance = metrics
            .free_balance
            .checked_sub(amount)
            .ok_or(ContractError::MathOverflow)?;
        let token_client = token::Client::new(&env, &cfg.token);
        token_client.transfer(&env.current_contract_address(), &to, &amount);

        env.storage().instance().set(&DataKey::Metrics, &metrics);
        bump_instance(&env);
        Ok(metrics.free_balance)
    }

    /// Owner updates agent spending caps and rolling ledger window.
    pub fn update_policy(
        env: Env,
        max_per_job: i128,
        window_cap: i128,
        window_ledgers: u32,
    ) -> Result<(), ContractError> {
        let mut cfg = read_config(&env)?;
        cfg.owner.require_auth();
        let metrics = read_metrics(&env)?;
        if metrics.guardian_locked {
            return Err(ContractError::GuardianLocked);
        }
        validate_policy(max_per_job, window_cap, window_ledgers)?;

        cfg.max_per_job = max_per_job;
        cfg.window_cap = window_cap;
        cfg.window_ledgers = window_ledgers;
        env.storage().instance().set(&DataKey::Config, &cfg);
        bump_instance(&env);
        Ok(())
    }

    /// Owner operational pause (does not set `guardian_locked`).
    pub fn owner_pause(env: Env) -> Result<(), ContractError> {
        let cfg = read_config(&env)?;
        cfg.owner.require_auth();
        let mut metrics = read_metrics(&env)?;
        metrics.paused = true;
        env.storage().instance().set(&DataKey::Metrics, &metrics);
        bump_instance(&env);
        Ok(())
    }

    /// Owner unpause — explicitly blocked if the vault was frozen by the CAP-87 post-quantum guardian!
    pub fn owner_unpause(env: Env) -> Result<(), ContractError> {
        let cfg = read_config(&env)?;
        cfg.owner.require_auth();
        let mut metrics = read_metrics(&env)?;
        if metrics.guardian_locked {
            return Err(ContractError::GuardianLocked);
        }
        metrics.paused = false;
        env.storage().instance().set(&DataKey::Metrics, &metrics);
        bump_instance(&env);
        Ok(())
    }

    /// CAP-87 Post-Quantum ML-DSA-44 Emergency Freeze.
    /// Verifies `sha256(pk) == config.guardian_pk_hash`, replay-proof `nonce`, and calls
    /// native Protocol 30 `env.crypto().ml_dsa_44_verify(...)`. Locks out even classical Ed25519 keys.
    pub fn guardian_freeze(
        env: Env,
        pk: BytesN<1312>,
        sig: BytesN<2420>,
        nonce: u64,
    ) -> Result<u64, ContractError> {
        let cfg = read_config(&env)?;
        let mut metrics = read_metrics(&env)?;
        verify_guardian_sig(&env, &cfg, &metrics, ACTION_FREEZE, nonce, &Bytes::new(&env), &pk, &sig)?;

        metrics.guardian_nonce = metrics
            .guardian_nonce
            .checked_add(1)
            .ok_or(ContractError::MathOverflow)?;
        metrics.paused = true;
        metrics.guardian_locked = true;
        env.storage().instance().set(&DataKey::Metrics, &metrics);
        bump_instance(&env);

        GuardianActionEvent {
            action: ACTION_FREEZE,
            nonce,
            paused: true,
            guardian_locked: true,
            ledger: env.ledger().sequence(),
        }
        .publish(&env);

        Ok(metrics.guardian_nonce)
    }

    /// CAP-87 Post-Quantum ML-DSA-44 Unfreeze — clears both `paused` and `guardian_locked`.
    pub fn guardian_unfreeze(
        env: Env,
        pk: BytesN<1312>,
        sig: BytesN<2420>,
        nonce: u64,
    ) -> Result<u64, ContractError> {
        let cfg = read_config(&env)?;
        let mut metrics = read_metrics(&env)?;
        verify_guardian_sig(
            &env,
            &cfg,
            &metrics,
            ACTION_UNFREEZE,
            nonce,
            &Bytes::new(&env),
            &pk,
            &sig,
        )?;

        metrics.guardian_nonce = metrics
            .guardian_nonce
            .checked_add(1)
            .ok_or(ContractError::MathOverflow)?;
        metrics.paused = false;
        metrics.guardian_locked = false;
        env.storage().instance().set(&DataKey::Metrics, &metrics);
        bump_instance(&env);

        GuardianActionEvent {
            action: ACTION_UNFREEZE,
            nonce,
            paused: false,
            guardian_locked: false,
            ledger: env.ledger().sequence(),
        }
        .publish(&env);

        Ok(metrics.guardian_nonce)
    }

    /// CAP-87 Post-Quantum ML-DSA-44 Guardian Key Rotation.
    pub fn guardian_rotate_key(
        env: Env,
        pk: BytesN<1312>,
        sig: BytesN<2420>,
        nonce: u64,
        new_pk_hash: BytesN<32>,
    ) -> Result<u64, ContractError> {
        let mut cfg = read_config(&env)?;
        let mut metrics = read_metrics(&env)?;
        let extra = Bytes::from_array(&env, &new_pk_hash.to_array());
        verify_guardian_sig(
            &env,
            &cfg,
            &metrics,
            ACTION_ROTATE_GUARDIAN,
            nonce,
            &extra,
            &pk,
            &sig,
        )?;

        cfg.guardian_pk_hash = new_pk_hash;
        metrics.guardian_nonce = metrics
            .guardian_nonce
            .checked_add(1)
            .ok_or(ContractError::MathOverflow)?;
        env.storage().instance().set(&DataKey::Config, &cfg);
        env.storage().instance().set(&DataKey::Metrics, &metrics);
        bump_instance(&env);

        GuardianActionEvent {
            action: ACTION_ROTATE_GUARDIAN,
            nonce,
            paused: metrics.paused,
            guardian_locked: metrics.guardian_locked,
            ledger: env.ledger().sequence(),
        }
        .publish(&env);

        Ok(metrics.guardian_nonce)
    }

    // ---------------- Read-Only Introspection Views ----------------

    pub fn get_config(env: Env) -> Result<VaultConfig, ContractError> {
        read_config(&env)
    }

    pub fn get_metrics(env: Env) -> Result<VaultMetrics, ContractError> {
        read_metrics(&env)
    }

    pub fn get_job(env: Env, job_id: u64) -> Option<JobEscrow> {
        env.storage().persistent().get(&DataKey::Job(job_id))
    }

    pub fn get_route_total(env: Env, route_id: u64) -> i128 {
        env.storage()
            .persistent()
            .get(&DataKey::RouteTotal(route_id))
            .unwrap_or(0)
    }

    /// Returns up to `limit` most recent jobs (newest first, capped at 50) for live RPC dashboards.
    pub fn list_recent_jobs(env: Env, limit: u32) -> Result<Vec<JobEscrow>, ContractError> {
        let metrics = read_metrics(&env)?;
        let cap = limit.min(50) as u64;
        let mut out = Vec::new(&env);
        let mut id = metrics.jobs_opened;
        let mut count = 0u64;
        while id > 0 && count < cap {
            if let Some(job) = env.storage().persistent().get::<DataKey, JobEscrow>(&DataKey::Job(id)) {
                out.push_back(job);
                count += 1;
            }
            id -= 1;
        }
        Ok(out)
    }

    /// Deterministic on-chain settlement quote for any target ledger sequence.
    pub fn quote_settlement(
        env: Env,
        job_id: u64,
        at_ledger: u32,
    ) -> Result<SettlementQuote, ContractError> {
        let job: JobEscrow = env
            .storage()
            .persistent()
            .get(&DataKey::Job(job_id))
            .ok_or(ContractError::JobNotFound)?;
        let elapsed_ledgers = at_ledger.saturating_sub(job.opened_ledger);
        let (payout_bps, provider_payout, vault_rebate) = compute_sla_split(
            job.amount,
            job.target_ledgers,
            job.max_ledgers,
            job.min_payout_bps,
            elapsed_ledgers,
        )?;
        Ok(SettlementQuote {
            job_id,
            elapsed_ledgers,
            payout_bps,
            provider_payout,
            vault_rebate,
        })
    }

    /// Returns the exact canonical bytes signed by the CAP-87 ML-DSA-44 guardian key.
    /// Format: `BELLVAULT:V1:` (13B) || `network_id` (32B) || `contract_raw_id` (32B)
    ///         || `action_be` (4B) || `nonce_be` (8B) || `extra`.
    pub fn guardian_signing_payload(env: Env, action: u32, nonce: u64, extra: Bytes) -> Bytes {
        build_guardian_payload(&env, action, nonce, &extra)
    }
}

fn validate_policy(
    max_per_job: i128,
    window_cap: i128,
    window_ledgers: u32,
) -> Result<(), ContractError> {
    if max_per_job <= 0 || window_cap < max_per_job || window_ledgers == 0 {
        return Err(ContractError::InvalidPolicy);
    }
    Ok(())
}

fn read_config(env: &Env) -> Result<VaultConfig, ContractError> {
    env.storage()
        .instance()
        .get(&DataKey::Config)
        .ok_or(ContractError::NotInitialized)
}

fn read_metrics(env: &Env) -> Result<VaultMetrics, ContractError> {
    env.storage()
        .instance()
        .get(&DataKey::Metrics)
        .ok_or(ContractError::NotInitialized)
}

fn bump_instance(env: &Env) {
    env.storage()
        .instance()
        .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_BUMP);
}

fn bump_persistent(env: &Env, key: &DataKey) {
    env.storage()
        .persistent()
        .extend_ttl(key, PERSISTENT_TTL_THRESHOLD, PERSISTENT_TTL_BUMP);
}

fn build_guardian_payload(env: &Env, action: u32, nonce: u64, extra: &Bytes) -> Bytes {
    let mut msg = Bytes::from_slice(env, PAYLOAD_PREFIX);
    msg.append(&Bytes::from_array(env, &env.ledger().network_id().to_array()));

    // ScVal::Address(ScAddress::Contract([u8; 32])) encodes the raw 32-byte contract ID as its trailing 32 bytes.
    let contract_xdr = env.current_contract_address().to_xdr(env);
    let len = contract_xdr.len();
    let contract_raw = contract_xdr.slice(len - 32..len);
    msg.append(&contract_raw);

    msg.append(&Bytes::from_array(env, &action.to_be_bytes()));
    msg.append(&Bytes::from_array(env, &nonce.to_be_bytes()));
    if !extra.is_empty() {
        msg.append(extra);
    }
    msg
}

#[allow(clippy::too_many_arguments)]
fn verify_guardian_sig(
    env: &Env,
    cfg: &VaultConfig,
    metrics: &VaultMetrics,
    action: u32,
    nonce: u64,
    extra: &Bytes,
    pk: &BytesN<1312>,
    sig: &BytesN<2420>,
) -> Result<(), ContractError> {
    let pk_bytes = Bytes::from_array(env, &pk.to_array());
    let pk_hash: BytesN<32> = env.crypto().sha256(&pk_bytes).into();
    if pk_hash != cfg.guardian_pk_hash {
        return Err(ContractError::InvalidGuardianKey);
    }
    if nonce != metrics.guardian_nonce {
        return Err(ContractError::InvalidNonce);
    }
    let msg = build_guardian_payload(env, action, nonce, extra);
    let ctx = Bytes::from_slice(env, GUARDIAN_CONTEXT);
    env.crypto().ml_dsa_44_verify(pk, &msg, sig, &ctx);
    Ok(())
}

#[cfg(test)]
mod fuzz_tests;
#[cfg(test)]
mod test;
