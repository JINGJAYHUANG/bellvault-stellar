export const MAX_BPS = 10_000n;
export const STROOPS_PER_XLM = 10_000_000n;

export interface SlaSplit {
  payoutBps: number;
  providerPayout: bigint;
  vaultRebate: bigint;
}

/**
 * Exact BigInt mirror of `contracts/bellvault/src/math.rs::compute_sla_split`.
 * Guarantees `providerPayout + vaultRebate === amount` with zero floating-point drift.
 */
export function computeSlaSplit(
  amount: bigint,
  targetLedgers: number,
  maxLedgers: number,
  minPayoutBps: number,
  elapsedLedgers: number,
): SlaSplit {
  if (amount <= 0n || maxLedgers <= targetLedgers || minPayoutBps < 0 || minPayoutBps > 10_000) {
    return { payoutBps: 0, providerPayout: 0n, vaultRebate: amount > 0n ? amount : 0n };
  }

  let payoutBpsBig: bigint;
  if (elapsedLedgers <= targetLedgers) {
    payoutBpsBig = MAX_BPS;
  } else if (elapsedLedgers >= maxLedgers) {
    payoutBpsBig = BigInt(minPayoutBps);
  } else {
    const overdue = BigInt(elapsedLedgers - targetLedgers);
    const span = BigInt(maxLedgers - targetLedgers);
    const penaltyRange = MAX_BPS - BigInt(minPayoutBps);
    const penalty = (overdue * penaltyRange) / span;
    payoutBpsBig = MAX_BPS - penalty;
  }

  const providerPayout = (amount * payoutBpsBig) / MAX_BPS;
  const vaultRebate = amount - providerPayout;
  return {
    payoutBps: Number(payoutBpsBig),
    providerPayout,
    vaultRebate,
  };
}

export function formatXlm(stroops: bigint | string | number, decimals = 4): string {
  const raw = typeof stroops === 'bigint' ? stroops : BigInt(stroops ?? 0);
  const neg = raw < 0n;
  const abs = neg ? -raw : raw;
  const whole = abs / STROOPS_PER_XLM;
  const frac = abs % STROOPS_PER_XLM;
  if (decimals <= 0) {
    return `${neg ? '-' : ''}${whole.toLocaleString('en-US')}`;
  }
  const fracStr = frac.toString().padStart(7, '0').slice(0, decimals);
  return `${neg ? '-' : ''}${whole.toLocaleString('en-US')}.${fracStr}`;
}

export function shortAddr(addr: string, head = 6, tail = 6): string {
  if (!addr || addr.length <= head + tail + 3) return addr;
  return `${addr.slice(0, head)}…${addr.slice(-tail)}`;
}
