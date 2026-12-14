extern crate std;

use crate::math::compute_sla_split;
use crate::types::{
    ContractError, JobStatus, ACTION_FREEZE, ACTION_ROTATE_GUARDIAN, ACTION_UNFREEZE,
    GUARDIAN_CONTEXT, MAX_BPS,
};
use crate::{BellVaultContract, BellVaultContractClient};
use fips204::ml_dsa_44;
use fips204::traits::{KeyGen, SerDes, Signer};
use soroban_sdk::testutils::{Address as _, Ledger as _, MuxedAddress as _};
use soroban_sdk::{token, Address, Bytes, BytesN, Env, MuxedAddress};
use std::string::ToString;
use std::vec::Vec as StdVec;

struct Harness<'a> {
    env: Env,
    vault_id: Address,
    client: BellVaultContractClient<'a>,
    token_id: Address,
    token: token::Client<'a>,
    owner: Address,
    agent: Address,
    provider: Address,
    guardian_sk: ml_dsa_44::PrivateKey,
    guardian_pk_bytes: BytesN<1312>,
    guardian_pk_hash: BytesN<32>,
}

fn setup<'a>() -> Harness<'a> {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|l| {
        l.sequence_number = 1000;
        l.timestamp = 1_797_264_000;
    });

    let token_admin = Address::generate(&env);
    let sac = env.register_stellar_asset_contract_v2(token_admin.clone());
    let token_id = sac.address();
    let sac_admin = token::StellarAssetClient::new(&env, &token_id);

    let owner = Address::generate(&env);
    let agent = Address::generate(&env);
    let provider = Address::generate(&env);
    sac_admin.mint(&owner, &10_000_000_000i128); // 1,000 XLM in stroops

    let (guardian_pk, guardian_sk) = ml_dsa_44::KG::try_keygen().expect("ml_dsa_44 keygen");
    let pk_arr: [u8; 1312] = guardian_pk.clone().into_bytes();
    let guardian_pk_bytes = BytesN::from_array(&env, &pk_arr);
    let guardian_pk_hash: BytesN<32> = env
        .crypto()
        .sha256(&Bytes::from_array(&env, &pk_arr))
        .into();

    let vault_id = env.register(BellVaultContract, ());
    let client = BellVaultContractClient::new(&env, &vault_id);
    client.initialize(
        &owner,
        &agent,
        &token_id,
        &guardian_pk_hash,
        &1_000_000_000i128, // max_per_job: 100 XLM
        &2_000_000_000i128, // window_cap: 200 XLM
        &20u32,             // window_ledgers: 20 ledgers
    );

    // Leak env reference cleanly inside test harness via client bound to env
    // Note: Soroban test client holds cloned Env handle, so return safely:
    Harness {
        client: BellVaultContractClient::new(&env, &vault_id),
        token: token::Client::new(&env, &token_id),
        env,
        vault_id,
        token_id,
        owner,
        agent,
        provider,
        guardian_sk,
        guardian_pk_bytes,
        guardian_pk_hash,
    }
}

fn sign_guardian(
    env: &Env,
    client: &BellVaultContractClient,
    sk: &ml_dsa_44::PrivateKey,
    action: u32,
    nonce: u64,
    extra: &Bytes,
) -> BytesN<2420> {
    let payload = client.guardian_signing_payload(&action, &nonce, extra);
    let mut raw = StdVec::with_capacity(payload.len() as usize);
    for i in 0..payload.len() {
        raw.push(payload.get(i).unwrap());
    }
    let sig_arr = sk
        .try_sign(&raw, GUARDIAN_CONTEXT)
        .expect("ml_dsa_44 sign");
    BytesN::from_array(env, &sig_arr)
}

#[test]
fn test_cap84_muxed_deposit_and_invalid_muxed_target_rejected() {
    let h = setup();
    let muxed_vault = MuxedAddress::new(h.vault_id.clone(), 7001u64);
    assert!(
        muxed_vault.to_strkey().to_string().starts_with('W'),
        "CAP-84 muxed contract address must start with W"
    );

    let free = h.client.deposit(&h.owner, &muxed_vault, &5_000_000_000);
    assert_eq!(free, 5_000_000_000);
    assert_eq!(h.client.get_route_total(&7001), 5_000_000_000);
    assert_eq!(h.token.balance(&h.vault_id), 5_000_000_000);

    // Reject a muxed address pointing at another address
    let wrong_muxed = MuxedAddress::new(h.provider.clone(), 7001u64);
    let err = h
        .client
        .try_deposit(&h.owner, &wrong_muxed, &100_000)
        .unwrap_err()
        .unwrap();
    assert_eq!(err, ContractError::InvalidMuxedTarget);
}

#[test]
fn test_bounded_agent_policy_and_rolling_ledger_window_reset() {
    let h = setup();
    let muxed_vault = MuxedAddress::new(h.vault_id.clone(), 100u64);
    h.client.deposit(&h.owner, &muxed_vault, &5_000_000_000);
    let memo = BytesN::from_array(&h.env, &[0xAB; 32]);

    // Exceeds per-job cap (100 XLM) -> rejected
    let err = h
        .client
        .try_open_job_escrow(&h.provider, &1_000_000_001, &5, &15, &2_000, &30, &memo)
        .unwrap_err()
        .unwrap();
    assert_eq!(err, ContractError::ExceedsPerJobCap);

    // Open 2 jobs of 100 XLM each = 200 XLM (hits window cap cleanly)
    let j1 = h
        .client
        .open_job_escrow(&h.provider, &1_000_000_000, &5, &15, &2_000, &30, &memo);
    let j2 = h
        .client
        .open_job_escrow(&h.provider, &1_000_000_000, &5, &15, &2_000, &30, &memo);
    assert_eq!((j1, j2), (1, 2));

    // Third job within same 20-ledger window (even with same CAP-88 timestamp!) -> ExceedsWindowCap
    h.env.ledger().with_mut(|l| {
        l.sequence_number += 1;
        // Intentionally keep l.timestamp identical (Protocol 30 sub-second consecutive ledger!)
    });
    let err = h
        .client
        .try_open_job_escrow(&h.provider, &100_000, &5, &15, &2_000, &30, &memo)
        .unwrap_err()
        .unwrap();
    assert_eq!(err, ContractError::ExceedsWindowCap);

    // Advance past 20 ledgers -> rolling ledger window resets cleanly
    h.env.ledger().with_mut(|l| {
        l.sequence_number += 19;
    });
    let j3 = h
        .client
        .open_job_escrow(&h.provider, &500_000_000, &5, &15, &2_000, &30, &memo);
    assert_eq!(j3, 3);
    let m = h.client.get_metrics();
    assert_eq!(m.window_spent, 500_000_000);
    assert_eq!(m.free_balance + m.escrowed_balance, h.token.balance(&h.vault_id));
}

#[test]
fn test_cap88_dual_clock_pro_rata_sla_settlement_and_muxed_payout() {
    let h = setup();
    let muxed_vault = MuxedAddress::new(h.vault_id.clone(), 42u64);
    h.client.deposit(&h.owner, &muxed_vault, &3_000_000_000);
    let memo = BytesN::from_array(&h.env, &[0x11; 32]);

    // target = 4 ledgers, max = 14 ledgers (span = 10), min_payout_bps = 2000 (20%)
    let j1 = h
        .client
        .open_job_escrow(&h.provider, &1_000_000_000, &4, &14, &2_000, &30, &memo);

    // Advance 9 ledgers (overdue = 5 of 10 -> 50% of 8000 bps penalty = 4000 bps -> 6000 bps payout!)
    // Keep same timestamp delta of only 2 seconds to verify CAP-88 sub-second safety!
    h.env.ledger().with_mut(|l| {
        l.sequence_number += 9;
        l.timestamp += 2;
    });

    // Reject wrong muxed job_id on provider destination
    let wrong_id_dest = MuxedAddress::new(h.provider.clone(), 999u64);
    let err = h
        .client
        .try_settle_job(&h.agent, &j1, &wrong_id_dest)
        .unwrap_err()
        .unwrap();
    assert_eq!(err, ContractError::MuxedIdMismatch);

    // Settle with matching muxed destination (id == job_id == 1)
    let provider_dest = MuxedAddress::new(h.provider.clone(), j1);
    let quote = h.client.quote_settlement(&j1, &h.env.ledger().sequence());
    assert_eq!(quote.payout_bps, 6_000);
    assert_eq!(quote.provider_payout, 600_000_000);
    assert_eq!(quote.vault_rebate, 400_000_000);

    let receipt = h.client.settle_job(&h.agent, &j1, &provider_dest);
    assert_eq!(receipt, quote);
    assert_eq!(h.token.balance(&h.provider), 600_000_000);
    assert_eq!(h.token.balance(&h.vault_id), 2_400_000_000);

    let m = h.client.get_metrics();
    assert_eq!(m.free_balance, 2_400_000_000);
    assert_eq!(m.escrowed_balance, 0);
    assert_eq!(m.total_paid, 600_000_000);
    assert_eq!(m.total_rebated, 400_000_000);

    let stored = h.client.get_job(&j1).unwrap();
    assert_eq!(stored.status, JobStatus::Settled);
    assert_eq!(stored.elapsed_ledgers, 9);
    assert_eq!(stored.elapsed_secs, 2);

    // Double settle must fail cleanly
    let err = h
        .client
        .try_settle_job(&h.agent, &j1, &provider_dest)
        .unwrap_err()
        .unwrap();
    assert_eq!(err, ContractError::JobNotOpen);
}

#[test]
fn test_cap87_post_quantum_guardian_freeze_locks_out_classical_owner_and_unfreezes() {
    let h = setup();
    let muxed_vault = MuxedAddress::new(h.vault_id.clone(), 9u64);
    h.client.deposit(&h.owner, &muxed_vault, &2_000_000_000);
    let empty = Bytes::new(&h.env);

    // 1. Real FIPS 204 ML-DSA-44 Guardian Emergency Freeze (nonce = 0)
    let sig_freeze = sign_guardian(&h.env, &h.client, &h.guardian_sk, ACTION_FREEZE, 0, &empty);
    let next_nonce = h
        .client
        .guardian_freeze(&h.guardian_pk_bytes, &sig_freeze, &0);
    assert_eq!(next_nonce, 1);

    let m = h.client.get_metrics();
    assert!(m.paused);
    assert!(m.guardian_locked);

    // 2. Replay of nonce 0 MUST fail
    let replay_err = h
        .client
        .try_guardian_freeze(&h.guardian_pk_bytes, &sig_freeze, &0)
        .unwrap_err()
        .unwrap();
    assert_eq!(replay_err, ContractError::InvalidNonce);

    // 3. Compromised classical Ed25519 owner CANNOT unpause or mutate policy while guardian_locked
    let unpause_err = h.client.try_owner_unpause().unwrap_err().unwrap();
    assert_eq!(unpause_err, ContractError::GuardianLocked);
    let policy_err = h
        .client
        .try_update_policy(&500_000_000, &1_000_000_000, &10)
        .unwrap_err()
        .unwrap();
    assert_eq!(policy_err, ContractError::GuardianLocked);

    // 4. Agent cannot open escrow while frozen
    let memo = BytesN::from_array(&h.env, &[0x22; 32]);
    let paused_err = h
        .client
        .try_open_job_escrow(&h.provider, &100_000, &2, &10, &0, &20, &memo)
        .unwrap_err()
        .unwrap();
    assert_eq!(paused_err, ContractError::VaultPaused);

    // 5. Wrong ML-DSA-44 public key rejected with InvalidGuardianKey
    let (other_pk, other_sk) = ml_dsa_44::KG::try_keygen().expect("other keygen");
    let other_pk_bytes = BytesN::from_array(&h.env, &other_pk.into_bytes());
    let other_sig = sign_guardian(&h.env, &h.client, &other_sk, ACTION_UNFREEZE, 1, &empty);
    let key_err = h
        .client
        .try_guardian_unfreeze(&other_pk_bytes, &other_sig, &1)
        .unwrap_err()
        .unwrap();
    assert_eq!(key_err, ContractError::InvalidGuardianKey);

    // 6. Valid ML-DSA-44 Guardian Unfreeze (nonce = 1) restores vault cleanly
    let sig_unfreeze = sign_guardian(&h.env, &h.client, &h.guardian_sk, ACTION_UNFREEZE, 1, &empty);
    let nonce2 = h
        .client
        .guardian_unfreeze(&h.guardian_pk_bytes, &sig_unfreeze, &1);
    assert_eq!(nonce2, 2);
    assert!(!h.client.get_metrics().paused);
    assert!(!h.client.get_metrics().guardian_locked);

    // 7. Guardian Key Rotation (nonce = 2) switches authority to new ML-DSA-44 key
    let (new_pk, new_sk) = ml_dsa_44::KG::try_keygen().expect("new keygen");
    let new_pk_arr = new_pk.into_bytes();
    let new_pk_bytes = BytesN::from_array(&h.env, &new_pk_arr);
    let new_pk_hash: BytesN<32> = h
        .env
        .crypto()
        .sha256(&Bytes::from_array(&h.env, &new_pk_arr))
        .into();
    let extra_hash = Bytes::from_array(&h.env, &new_pk_hash.to_array());
    let sig_rot = sign_guardian(
        &h.env,
        &h.client,
        &h.guardian_sk,
        ACTION_ROTATE_GUARDIAN,
        2,
        &extra_hash,
    );
    let nonce3 = h
        .client
        .guardian_rotate_key(&h.guardian_pk_bytes, &sig_rot, &2, &new_pk_hash);
    assert_eq!(nonce3, 3);

    // Old guardian key now rejected; new ML-DSA-44 key succeeds!
    let sig_new_freeze = sign_guardian(&h.env, &h.client, &new_sk, ACTION_FREEZE, 3, &empty);
    assert_eq!(
        h.client.guardian_freeze(&new_pk_bytes, &sig_new_freeze, &3),
        4
    );
}

#[test]
#[should_panic]
fn test_cap87_forged_mldsa44_signature_reverts_on_chain() {
    let h = setup();
    let empty = Bytes::new(&h.env);
    let sig = sign_guardian(&h.env, &h.client, &h.guardian_sk, ACTION_FREEZE, 0, &empty);
    let mut forged = sig.to_array();
    forged[0] ^= 0xFF; // Flip bits in valid ML-DSA-44 signature
    h.client.guardian_freeze(
        &h.guardian_pk_bytes,
        &BytesN::from_array(&h.env, &forged),
        &0,
    );
}

#[test]
fn test_reclaim_expired_job_and_owner_withdraw_free_preserves_escrow_solvency() {
    let h = setup();
    let muxed_vault = MuxedAddress::new(h.vault_id.clone(), 55u64);
    h.client.deposit(&h.owner, &muxed_vault, &1_500_000_000);
    let memo = BytesN::from_array(&h.env, &[0x33; 32]);

    let j1 = h
        .client
        .open_job_escrow(&h.provider, &1_000_000_000, &2, &8, &1_000, &15, &memo);

    // Owner CANNOT withdraw into escrowed funds (only 500M free)
    let err = h
        .client
        .try_withdraw_free(&MuxedAddress::from(h.owner.clone()), &600_000_000)
        .unwrap_err()
        .unwrap();
    assert_eq!(err, ContractError::InsufficientFreeBalance);

    // Cannot reclaim before expiry_ledger
    let err = h
        .client
        .try_reclaim_expired_job(&h.owner, &j1)
        .unwrap_err()
        .unwrap();
    assert_eq!(err, ContractError::JobNotExpired);

    // Guardian freezes vault -> agent blocked from reclaiming, but owner can still reclaim expired escrow!
    let empty = Bytes::new(&h.env);
    let sig = sign_guardian(&h.env, &h.client, &h.guardian_sk, ACTION_FREEZE, 0, &empty);
    h.client.guardian_freeze(&h.guardian_pk_bytes, &sig, &0);

    h.env.ledger().with_mut(|l| {
        l.sequence_number += 15;
    });
    assert_eq!(
        h.client
            .try_reclaim_expired_job(&h.agent, &j1)
            .unwrap_err()
            .unwrap(),
        ContractError::VaultPaused
    );

    let reclaimed = h.client.reclaim_expired_job(&h.owner, &j1);
    assert_eq!(reclaimed, 1_000_000_000);
    let m = h.client.get_metrics();
    assert_eq!(m.free_balance, 1_500_000_000);
    assert_eq!(m.escrowed_balance, 0);
    assert_eq!(h.client.get_job(&j1).unwrap().status, JobStatus::Reclaimed);

    // Unfreeze, then owner withdraws full free balance cleanly
    let sig2 = sign_guardian(&h.env, &h.client, &h.guardian_sk, ACTION_UNFREEZE, 1, &empty);
    h.client.guardian_unfreeze(&h.guardian_pk_bytes, &sig2, &1);
    let left = h
        .client
        .withdraw_free(&MuxedAddress::from(h.owner.clone()), &1_500_000_000);
    assert_eq!(left, 0);
    assert_eq!(h.token.balance(&h.vault_id), 0);
}

#[test]
fn test_reinit_rejected_and_recent_jobs_ordering() {
    let h = setup();
    let err = h
        .client
        .try_initialize(
            &h.owner,
            &h.agent,
            &h.token_id,
            &h.guardian_pk_hash,
            &100,
            &200,
            &5,
        )
        .unwrap_err()
        .unwrap();
    assert_eq!(err, ContractError::AlreadyInitialized);

    let muxed_vault = MuxedAddress::new(h.vault_id.clone(), 1u64);
    h.client.deposit(&h.owner, &muxed_vault, &1_000_000_000);
    let memo = BytesN::from_array(&h.env, &[0x44; 32]);
    for _ in 0..3 {
        h.client
            .open_job_escrow(&h.provider, &100_000, &2, &10, &0, &20, &memo);
    }
    let recent = h.client.list_recent_jobs(&2);
    assert_eq!(recent.len(), 2);
    assert_eq!(recent.get(0).unwrap().job_id, 3);
    assert_eq!(recent.get(1).unwrap().job_id, 2);
}

#[test]
fn test_unauthorized_caller_cannot_settle_or_reclaim_and_invalid_bounds_rejected() {
    let h = setup();
    let muxed_vault = MuxedAddress::new(h.vault_id.clone(), 5u64);
    h.client.deposit(&h.owner, &muxed_vault, &2_000_000_000);
    let memo = BytesN::from_array(&h.env, &[0x55; 32]);

    // Invalid SLA bounds: max_ledgers <= target_ledgers, min_payout_bps > 10_000, expiry < max_ledgers
    assert_eq!(
        h.client
            .try_open_job_escrow(&h.provider, &100_000, &10, &10, &0, &20, &memo)
            .unwrap_err()
            .unwrap(),
        ContractError::InvalidSlaBounds
    );
    assert_eq!(
        h.client
            .try_open_job_escrow(&h.provider, &100_000, &2, &10, &10_001, &20, &memo)
            .unwrap_err()
            .unwrap(),
        ContractError::InvalidSlaBounds
    );
    assert_eq!(
        h.client
            .try_open_job_escrow(&h.provider, &100_000, &2, &10, &0, &9, &memo)
            .unwrap_err()
            .unwrap(),
        ContractError::InvalidSlaBounds
    );
    assert_eq!(
        h.client
            .try_open_job_escrow(&h.provider, &0, &2, &10, &0, &20, &memo)
            .unwrap_err()
            .unwrap(),
        ContractError::InvalidAmount
    );

    let j1 = h
        .client
        .open_job_escrow(&h.provider, &500_000_000, &3, &10, &1_000, &20, &memo);

    // Random stranger and provider themselves CANNOT unilaterally call settle_job or reclaim_expired_job
    let stranger = Address::generate(&h.env);
    let dest = MuxedAddress::new(h.provider.clone(), j1);
    assert_eq!(
        h.client
            .try_settle_job(&stranger, &j1, &dest)
            .unwrap_err()
            .unwrap(),
        ContractError::Unauthorized
    );
    assert_eq!(
        h.client
            .try_settle_job(&h.provider, &j1, &dest)
            .unwrap_err()
            .unwrap(),
        ContractError::Unauthorized
    );
    assert_eq!(
        h.client
            .try_reclaim_expired_job(&stranger, &j1)
            .unwrap_err()
            .unwrap(),
        ContractError::Unauthorized
    );
    // Provider destination address mismatch rejected
    let wrong_dest = MuxedAddress::new(stranger.clone(), j1);
    assert_eq!(
        h.client
            .try_settle_job(&h.agent, &j1, &wrong_dest)
            .unwrap_err()
            .unwrap(),
        ContractError::InvalidMuxedTarget
    );
}

#[test]
fn test_owner_operational_pause_unpause_and_policy_update() {
    let h = setup();
    let muxed_vault = MuxedAddress::new(h.vault_id.clone(), 8u64);
    h.client.deposit(&h.owner, &muxed_vault, &1_000_000_000);

    // Owner pause halts agent & withdrawals; owner_unpause restores cleanly when NOT guardian_locked
    h.client.owner_pause();
    assert!(h.client.get_metrics().paused);
    assert!(!h.client.get_metrics().guardian_locked);
    assert_eq!(
        h.client
            .try_withdraw_free(&MuxedAddress::from(h.owner.clone()), &100_000)
            .unwrap_err()
            .unwrap(),
        ContractError::VaultPaused
    );

    h.client.owner_unpause();
    assert!(!h.client.get_metrics().paused);

    // Invalid policy rejected; valid policy update succeeds
    assert_eq!(
        h.client
            .try_update_policy(&500, &400, &10)
            .unwrap_err()
            .unwrap(),
        ContractError::InvalidPolicy
    );
    h.client.update_policy(&250_000_000, &500_000_000, &12);
    let cfg = h.client.get_config();
    assert_eq!(cfg.max_per_job, 250_000_000);
    assert_eq!(cfg.window_cap, 500_000_000);
    assert_eq!(cfg.window_ledgers, 12);
}

#[test]
fn test_guardian_signing_payload_domain_separation() {
    let h = setup();
    let empty = Bytes::new(&h.env);
    let p_freeze = h.client.guardian_signing_payload(&ACTION_FREEZE, &0, &empty);
    let p_unfreeze = h.client.guardian_signing_payload(&ACTION_UNFREEZE, &0, &empty);
    let p_nonce1 = h.client.guardian_signing_payload(&ACTION_FREEZE, &1, &empty);
    // Exact canonical size: 13 (prefix) + 32 (network_id) + 32 (contract_id) + 4 (action) + 8 (nonce) = 89 bytes
    assert_eq!(p_freeze.len(), 89);
    assert_ne!(p_freeze, p_unfreeze, "action tag must domain-separate payloads");
    assert_ne!(p_freeze, p_nonce1, "nonce must domain-separate payloads");

    // Cross-contract replay protection: second contract produces distinct signing payload
    let vault2 = h.env.register(BellVaultContract, ());
    let client2 = BellVaultContractClient::new(&h.env, &vault2);
    let p_other_contract = client2.guardian_signing_payload(&ACTION_FREEZE, &0, &empty);
    assert_ne!(p_freeze, p_other_contract, "contract ID must domain-separate payloads");
}

#[test]
fn test_property_sla_conservation_and_monotonicity_sweep() {
    let amounts = [1i128, 7, 999, 10_000, 123_456_789, 10_000_000_000_000];
    let floors = [0u32, 1_500, 5_000, 9_999, MAX_BPS];
    let spans = [(0u32, 1u32), (3, 10), (5, 25), (10, 100)];

    for &amount in &amounts {
        for &floor in &floors {
            for &(target, max_l) in &spans {
                let mut prev_bps = MAX_BPS;
                for elapsed in 0..=(max_l + 5) {
                    let (bps, payout, rebate) =
                        compute_sla_split(amount, target, max_l, floor, elapsed).expect("valid");
                    assert_eq!(payout + rebate, amount, "exact conservation violated");
                    assert!(payout >= 0 && payout <= amount);
                    assert!(rebate >= 0 && rebate <= amount);
                    assert!(bps <= prev_bps, "payout_bps must be monotonically non-increasing");
                    assert!(bps >= floor && bps <= MAX_BPS);
                    if elapsed <= target {
                        assert_eq!(bps, MAX_BPS);
                    }
                    if elapsed >= max_l {
                        assert_eq!(bps, floor);
                    }
                    prev_bps = bps;
                }
            }
        }
    }
}
