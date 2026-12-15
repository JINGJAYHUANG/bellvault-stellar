extern crate std;

use crate::math::{apply_window_spend, compute_sla_split};
use crate::types::{
    ContractError, JobStatus, ACTION_FREEZE, ACTION_UNFREEZE, GUARDIAN_CONTEXT, MAX_BPS,
};
use crate::{BellVaultContract, BellVaultContractClient};
use fips204::ml_dsa_44;
use fips204::traits::{KeyGen, SerDes, Signer};
use proptest::prelude::*;
use soroban_sdk::testutils::{Address as _, EnvTestConfig, Ledger as _, MuxedAddress as _};
use soroban_sdk::{token, Address, Bytes, BytesN, Env, MuxedAddress};
use std::sync::OnceLock;
use std::vec;
use std::vec::Vec as StdVec;

/// Pre-generated FIPS 204 ML-DSA-44 keypair shared across stateful fuzz cases so 10,000+
/// transitions verify real 2,420-byte post-quantum signatures in a few seconds.
fn shared_pq_keypair() -> &'static ([u8; 1312], ml_dsa_44::PrivateKey) {
    static KP: OnceLock<([u8; 1312], ml_dsa_44::PrivateKey)> = OnceLock::new();
    KP.get_or_init(|| {
        let (pk, sk) = ml_dsa_44::KG::try_keygen().expect("ml_dsa_44 keygen");
        (pk.into_bytes(), sk)
    })
}

fn sign_guardian_action(
    env: &Env,
    client: &BellVaultContractClient,
    sk: &ml_dsa_44::PrivateKey,
    action: u32,
    nonce: u64,
) -> BytesN<2420> {
    let empty = Bytes::new(env);
    let payload = client.guardian_signing_payload(&action, &nonce, &empty);
    let mut raw = StdVec::with_capacity(payload.len() as usize);
    for i in 0..payload.len() {
        raw.push(payload.get(i).unwrap());
    }
    let sig_arr = sk
        .try_sign(&raw, GUARDIAN_CONTEXT)
        .expect("ml_dsa_44 sign");
    BytesN::from_array(env, &sig_arr)
}

#[derive(Clone, Debug)]
enum FuzzAction {
    Deposit {
        route_id: u64,
        amount: i128,
    },
    OpenJob {
        amount: i128,
        target: u32,
        span: u32,
        min_bps: u32,
        extra_expiry: u32,
    },
    SettleJob {
        job_pick: usize,
        mismatch_mux: bool,
    },
    ReclaimJob {
        job_pick: usize,
        as_owner: bool,
    },
    WithdrawFree {
        amount: i128,
    },
    AdvanceLedger {
        delta_seq: u32,
        same_second: bool,
    },
    OwnerPause,
    OwnerUnpause,
    GuardianFreeze {
        bad_nonce: bool,
    },
    GuardianUnfreeze,
    UpdatePolicy {
        max_per_job: i128,
        window_extra: i128,
        window_ledgers: u32,
    },
}

fn action_strategy() -> impl Strategy<Value = FuzzAction> {
    prop_oneof![
        4 => (1u64..=9999u64, 1_000_000i128..=800_000_000i128)
            .prop_map(|(route_id, amount)| FuzzAction::Deposit { route_id, amount }),
        6 => (
            1_000_000i128..=700_000_000i128,
            0u32..=5u32,
            1u32..=12u32,
            0u32..=MAX_BPS,
            0u32..=15u32,
        ).prop_map(|(amount, target, span, min_bps, extra_expiry)| FuzzAction::OpenJob {
            amount,
            target,
            span,
            min_bps,
            extra_expiry,
        }),
        5 => (0usize..=12usize, any::<bool>())
            .prop_map(|(job_pick, mismatch_mux)| FuzzAction::SettleJob { job_pick, mismatch_mux }),
        3 => (0usize..=12usize, any::<bool>())
            .prop_map(|(job_pick, as_owner)| FuzzAction::ReclaimJob { job_pick, as_owner }),
        3 => (1_000_000i128..=500_000_000i128)
            .prop_map(|amount| FuzzAction::WithdrawFree { amount }),
        5 => (1u32..=25u32, any::<bool>())
            .prop_map(|(delta_seq, same_second)| FuzzAction::AdvanceLedger { delta_seq, same_second }),
        1 => Just(FuzzAction::OwnerPause),
        2 => Just(FuzzAction::OwnerUnpause),
        2 => any::<bool>().prop_map(|bad_nonce| FuzzAction::GuardianFreeze { bad_nonce }),
        2 => Just(FuzzAction::GuardianUnfreeze),
        1 => (
            50_000_000i128..=600_000_000i128,
            0i128..=600_000_000i128,
            5u32..=40u32,
        ).prop_map(|(max_per_job, window_extra, window_ledgers)| FuzzAction::UpdatePolicy {
            max_per_job,
            window_extra,
            window_ledgers,
        }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 400,
        failure_persistence: None,
        .. ProptestConfig::default()
    })]

    /// Stateful Property Fuzzer: 400 random sequences x 26..=30 transitions (~11,200 real Soroban
    /// host transitions) proving solvency, exact stroop conservation, bounded agent caps,
    /// CAP-84 muxed routing integrity, CAP-88 same-second ledger safety, and CAP-87 PQ lockout.
    #[test]
    fn fuzz_bellvault_10k_stateful_transitions(
        actions in prop::collection::vec(action_strategy(), 26..=30)
    ) {
        let env = Env::new_with_config(EnvTestConfig {
            capture_snapshot_at_drop: false,
        });
        env.mock_all_auths();
        env.ledger().with_mut(|l| {
            l.sequence_number = 5_000;
            l.timestamp = 1_797_300_000;
        });

        let token_admin = Address::generate(&env);
        let sac = env.register_stellar_asset_contract_v2(token_admin);
        let token_id = sac.address();
        let sac_admin = token::StellarAssetClient::new(&env, &token_id);
        let token = token::Client::new(&env, &token_id);

        let owner = Address::generate(&env);
        let agent = Address::generate(&env);
        let provider = Address::generate(&env);
        sac_admin.mint(&owner, &100_000_000_000i128);

        let (pk_arr, sk) = shared_pq_keypair();
        let pk_bytes = BytesN::from_array(&env, pk_arr);
        let pk_hash: BytesN<32> = env.crypto().sha256(&Bytes::from_array(&env, pk_arr)).into();

        let vault_id = env.register(BellVaultContract, ());
        let client = BellVaultContractClient::new(&env, &vault_id);
        client.initialize(
            &owner,
            &agent,
            &token_id,
            &pk_hash,
            &500_000_000i128,
            &900_000_000i128,
            &20u32,
        );

        // Shadow accounting model
        let mut shadow_withdrawn = 0i128;
        let mut opened_job_ids: StdVec<u64> = StdVec::new();
        let memo = BytesN::from_array(&env, &[0x7A; 32]);

        for action in actions {
            let m_before = client.get_metrics();
            let cfg_before = client.get_config();

            match action {
                FuzzAction::Deposit { route_id, amount } => {
                    let route = MuxedAddress::new(vault_id.clone(), route_id);
                    let res = client.try_deposit(&owner, &route, &amount);
                    prop_assert!(res.is_ok());
                }
                FuzzAction::OpenJob {
                    amount,
                    target,
                    span,
                    min_bps,
                    extra_expiry,
                } => {
                    let max_l = target.saturating_add(span);
                    let expiry = max_l.saturating_add(extra_expiry);
                    let res = client.try_open_job_escrow(
                        &provider,
                        &amount,
                        &target,
                        &max_l,
                        &min_bps,
                        &expiry,
                        &memo,
                    );
                    if m_before.paused {
                        prop_assert_eq!(res.unwrap_err().unwrap(), ContractError::VaultPaused);
                    } else if amount > cfg_before.max_per_job {
                        prop_assert_eq!(res.unwrap_err().unwrap(), ContractError::ExceedsPerJobCap);
                    } else if m_before.free_balance < amount {
                        prop_assert_eq!(
                            res.unwrap_err().unwrap(),
                            ContractError::InsufficientFreeBalance
                        );
                    } else if let Ok(Ok(jid)) = res {
                        opened_job_ids.push(jid);
                        let m_after = client.get_metrics();
                        prop_assert!(m_after.window_spent <= cfg_before.window_cap);
                    } else if let Err(Ok(err)) = res {
                        prop_assert_eq!(err, ContractError::ExceedsWindowCap);
                    } else {
                        prop_assert!(false, "unexpected open_job_escrow result: {:?}", res);
                    }
                }
                FuzzAction::SettleJob {
                    job_pick,
                    mismatch_mux,
                } => {
                    if !opened_job_ids.is_empty() {
                        let jid = opened_job_ids[job_pick % opened_job_ids.len()];
                        let job_before = client.get_job(&jid).unwrap();
                        let mux_id = if mismatch_mux { jid.wrapping_add(1) } else { jid };
                        let dest = MuxedAddress::new(provider.clone(), mux_id);
                        let res = client.try_settle_job(&agent, &jid, &dest);

                        if m_before.paused {
                            prop_assert_eq!(res.unwrap_err().unwrap(), ContractError::VaultPaused);
                        } else if job_before.status != JobStatus::Open {
                            prop_assert_eq!(res.unwrap_err().unwrap(), ContractError::JobNotOpen);
                        } else if mismatch_mux {
                            prop_assert_eq!(
                                res.unwrap_err().unwrap(),
                                ContractError::MuxedIdMismatch
                            );
                        } else {
                            let quote = res.unwrap().unwrap();
                            // Exact stroop conservation on every settlement!
                            prop_assert_eq!(
                                quote.provider_payout + quote.vault_rebate,
                                job_before.amount
                            );
                            prop_assert!(quote.provider_payout >= 0 && quote.vault_rebate >= 0);
                            prop_assert!(quote.payout_bps >= job_before.min_payout_bps);
                            prop_assert!(quote.payout_bps <= MAX_BPS);
                        }
                    }
                }
                FuzzAction::ReclaimJob { job_pick, as_owner } => {
                    if !opened_job_ids.is_empty() {
                        let jid = opened_job_ids[job_pick % opened_job_ids.len()];
                        let job_before = client.get_job(&jid).unwrap();
                        let caller = if as_owner { &owner } else { &agent };
                        let res = client.try_reclaim_expired_job(caller, &jid);
                        let now_seq = env.ledger().sequence();

                        if m_before.paused && !as_owner {
                            prop_assert_eq!(res.unwrap_err().unwrap(), ContractError::VaultPaused);
                        } else if job_before.status != JobStatus::Open {
                            prop_assert_eq!(res.unwrap_err().unwrap(), ContractError::JobNotOpen);
                        } else if now_seq < job_before.expiry_ledger {
                            prop_assert_eq!(
                                res.unwrap_err().unwrap(),
                                ContractError::JobNotExpired
                            );
                        } else {
                            prop_assert_eq!(res.unwrap().unwrap(), job_before.amount);
                        }
                    }
                }
                FuzzAction::WithdrawFree { amount } => {
                    let res = client.try_withdraw_free(&MuxedAddress::from(owner.clone()), &amount);
                    if m_before.paused {
                        prop_assert_eq!(res.unwrap_err().unwrap(), ContractError::VaultPaused);
                    } else if m_before.free_balance < amount {
                        prop_assert_eq!(
                            res.unwrap_err().unwrap(),
                            ContractError::InsufficientFreeBalance
                        );
                    } else {
                        prop_assert!(res.is_ok());
                        shadow_withdrawn += amount;
                    }
                }
                FuzzAction::AdvanceLedger {
                    delta_seq,
                    same_second,
                } => {
                    env.ledger().with_mut(|l| {
                        l.sequence_number = l.sequence_number.saturating_add(delta_seq);
                        if !same_second {
                            l.timestamp = l.timestamp.saturating_add(delta_seq as u64);
                        }
                    });
                }
                FuzzAction::OwnerPause => {
                    prop_assert!(client.try_owner_pause().is_ok());
                    prop_assert!(client.get_metrics().paused);
                }
                FuzzAction::OwnerUnpause => {
                    let res = client.try_owner_unpause();
                    if m_before.guardian_locked {
                        // CRITICAL PQ INVARIANT: Classical owner NEVER unlocks PQ-frozen vault!
                        prop_assert_eq!(res.unwrap_err().unwrap(), ContractError::GuardianLocked);
                        prop_assert!(client.get_metrics().paused);
                        prop_assert!(client.get_metrics().guardian_locked);
                    } else {
                        prop_assert!(res.is_ok());
                        prop_assert!(!client.get_metrics().paused);
                    }
                }
                FuzzAction::GuardianFreeze { bad_nonce } => {
                    let nonce = if bad_nonce {
                        m_before.guardian_nonce.wrapping_add(1)
                    } else {
                        m_before.guardian_nonce
                    };
                    let sig = sign_guardian_action(&env, &client, sk, ACTION_FREEZE, nonce);
                    let res = client.try_guardian_freeze(&pk_bytes, &sig, &nonce);
                    if bad_nonce {
                        prop_assert_eq!(res.unwrap_err().unwrap(), ContractError::InvalidNonce);
                    } else {
                        prop_assert_eq!(res.unwrap().unwrap(), m_before.guardian_nonce + 1);
                        let m_after = client.get_metrics();
                        prop_assert!(m_after.paused && m_after.guardian_locked);
                    }
                }
                FuzzAction::GuardianUnfreeze => {
                    let nonce = m_before.guardian_nonce;
                    let sig = sign_guardian_action(&env, &client, sk, ACTION_UNFREEZE, nonce);
                    let next = client.guardian_unfreeze(&pk_bytes, &sig, &nonce);
                    prop_assert_eq!(next, nonce + 1);
                    let m_after = client.get_metrics();
                    prop_assert!(!m_after.paused && !m_after.guardian_locked);
                }
                FuzzAction::UpdatePolicy {
                    max_per_job,
                    window_extra,
                    window_ledgers,
                } => {
                    let window_cap = max_per_job + window_extra;
                    let res = client.try_update_policy(&max_per_job, &window_cap, &window_ledgers);
                    if m_before.guardian_locked {
                        prop_assert_eq!(res.unwrap_err().unwrap(), ContractError::GuardianLocked);
                    } else {
                        prop_assert!(res.is_ok());
                    }
                }
            }

            // GLOBAL INVARIANTS ASSERTED AFTER EVERY SINGLE STATE TRANSITION:
            let m = client.get_metrics();
            let cfg = client.get_config();
            let sac_bal = token.balance(&vault_id);

            // (1) Exact Vault Solvency: SAC balance == free_balance + escrowed_balance
            prop_assert!(m.free_balance >= 0 && m.escrowed_balance >= 0);
            prop_assert_eq!(sac_bal, m.free_balance + m.escrowed_balance);

            // (2) Global Stroop Conservation: total_deposited == free + escrowed + paid + withdrawn
            prop_assert_eq!(
                m.total_deposited,
                m.free_balance + m.escrowed_balance + m.total_paid + shadow_withdrawn
            );

            // (3) Provider Token Balance == total_paid
            prop_assert_eq!(token.balance(&provider), m.total_paid);

            // (4) Policy consistency
            prop_assert!(cfg.max_per_job > 0 && cfg.window_cap >= cfg.max_per_job && cfg.window_ledgers > 0);
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 2000,
        failure_persistence: None,
        .. ProptestConfig::default()
    })]

    /// 2,000-case pure arithmetic proptest hammering checked integer SLA splits & rolling windows
    /// across extreme i128 amounts and u32 saturation boundaries.
    #[test]
    fn fuzz_pure_sla_and_window_math_2000_cases(
        amount in 1i128..=1_000_000_000_000_000i128,
        target in 0u32..=10_000u32,
        span in 1u32..=10_000u32,
        min_bps in 0u32..=MAX_BPS,
        e1 in 0u32..=25_000u32,
        e2 in 0u32..=25_000u32,
        win_start in 0u32..=u32::MAX - 10_000u32,
        win_len in 1u32..=5_000u32,
        win_delta in 0u32..=10_000u32,
    ) {
        let max_l = target + span;
        let (lo_e, hi_e) = if e1 <= e2 { (e1, e2) } else { (e2, e1) };
        let (bps1, pay1, reb1) = compute_sla_split(amount, target, max_l, min_bps, lo_e).unwrap();
        let (bps2, pay2, reb2) = compute_sla_split(amount, target, max_l, min_bps, hi_e).unwrap();

        prop_assert_eq!(pay1 + reb1, amount);
        prop_assert_eq!(pay2 + reb2, amount);
        prop_assert!(bps2 <= bps1);
        prop_assert!(pay2 <= pay1);
        prop_assert!(reb2 >= reb1);

        let cur = win_start.saturating_add(win_delta);
        let cap = amount.saturating_mul(2);
        let (next_start, next_spent) = apply_window_spend(cur, win_start, amount, win_len, cap, amount).unwrap();
        if win_delta >= win_len {
            prop_assert_eq!(next_start, cur);
            prop_assert_eq!(next_spent, amount);
        } else {
            prop_assert_eq!(next_start, win_start);
            prop_assert_eq!(next_spent, amount * 2);
        }
    }
}
