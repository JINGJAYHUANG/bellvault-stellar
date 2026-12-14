use crate::types::{ContractError, MAX_BPS};

/// Pure deterministic CAP-88 ledger-safe pro-rata SLA settlement calculator.
///
/// Guarantees exact conservation: `provider_payout + vault_rebate == amount`
/// with checked integer arithmetic (zero floats, zero rounding leakage).
pub fn compute_sla_split(
    amount: i128,
    target_ledgers: u32,
    max_ledgers: u32,
    min_payout_bps: u32,
    elapsed_ledgers: u32,
) -> Result<(u32, i128, i128), ContractError> {
    if amount <= 0 {
        return Err(ContractError::InvalidAmount);
    }
    if max_ledgers <= target_ledgers || min_payout_bps > MAX_BPS {
        return Err(ContractError::InvalidSlaBounds);
    }

    let payout_bps = if elapsed_ledgers <= target_ledgers {
        MAX_BPS
    } else if elapsed_ledgers >= max_ledgers {
        min_payout_bps
    } else {
        let overdue = (elapsed_ledgers - target_ledgers) as u64;
        let span = (max_ledgers - target_ledgers) as u64;
        let penalty_range = (MAX_BPS - min_payout_bps) as u64;
        let penalty = overdue
            .checked_mul(penalty_range)
            .ok_or(ContractError::MathOverflow)?
            / span;
        MAX_BPS.saturating_sub(penalty as u32)
    };

    let provider_payout = amount
        .checked_mul(payout_bps as i128)
        .ok_or(ContractError::MathOverflow)?
        / (MAX_BPS as i128);
    let vault_rebate = amount
        .checked_sub(provider_payout)
        .ok_or(ContractError::MathOverflow)?;

    Ok((payout_bps, provider_payout, vault_rebate))
}

/// Evaluates and advances the rolling ledger-based agent spend window.
/// Using strictly monotonic `ledger_sequence` makes the cap immune to CAP-88
/// sub-second consecutive ledgers that share the same whole-second `timestamp()`.
pub fn apply_window_spend(
    current_ledger: u32,
    window_start_ledger: u32,
    window_spent: i128,
    window_ledgers: u32,
    window_cap: i128,
    amount: i128,
) -> Result<(u32, i128), ContractError> {
    if window_ledgers == 0 || window_cap <= 0 {
        return Err(ContractError::InvalidPolicy);
    }
    let elapsed = current_ledger.saturating_sub(window_start_ledger);
    let (next_start, base_spent) = if elapsed >= window_ledgers {
        (current_ledger, 0i128)
    } else {
        (window_start_ledger, window_spent)
    };
    let next_spent = base_spent
        .checked_add(amount)
        .ok_or(ContractError::MathOverflow)?;
    if next_spent > window_cap {
        return Err(ContractError::ExceedsWindowCap);
    }
    Ok((next_start, next_spent))
}
