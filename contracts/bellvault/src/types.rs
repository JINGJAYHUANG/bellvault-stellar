use soroban_sdk::{contracterror, contractevent, contracttype, Address, BytesN, String};

/// Maximum basis points (100.00%).
pub const MAX_BPS: u32 = 10_000;

/// CAP-87 guardian action tags for domain-separated ML-DSA-44 signing payloads.
pub const ACTION_FREEZE: u32 = 1;
pub const ACTION_UNFREEZE: u32 = 2;
pub const ACTION_ROTATE_GUARDIAN: u32 = 3;

/// Fixed domain-separation context string for CAP-87 ML-DSA-44 verification (<= 255 bytes).
pub const GUARDIAN_CONTEXT: &[u8] = b"bellvault.cap87.guardian.v1";

/// Canonical payload prefix for CAP-87 ML-DSA-44 messages.
pub const PAYLOAD_PREFIX: &[u8] = b"BELLVAULT:V1:";

/// Storage TTL constants (~30 days bump at ~5s/ledger or safe Protocol 30 cadence).
pub const INSTANCE_TTL_THRESHOLD: u32 = 17_280;
pub const INSTANCE_TTL_BUMP: u32 = 518_400;
pub const PERSISTENT_TTL_THRESHOLD: u32 = 17_280;
pub const PERSISTENT_TTL_BUMP: u32 = 518_400;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum ContractError {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    InvalidAmount = 3,
    InvalidPolicy = 4,
    InvalidSlaBounds = 5,
    VaultPaused = 6,
    GuardianLocked = 7,
    Unauthorized = 8,
    ExceedsPerJobCap = 9,
    ExceedsWindowCap = 10,
    InsufficientFreeBalance = 11,
    InvalidMuxedTarget = 12,
    MuxedIdMismatch = 13,
    JobNotFound = 14,
    JobNotOpen = 15,
    JobNotExpired = 16,
    InvalidGuardianKey = 17,
    InvalidNonce = 18,
    MathOverflow = 19,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataKey {
    Config,
    Metrics,
    Job(u64),
    RouteTotal(u64),
}

#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum JobStatus {
    Open = 0,
    Settled = 1,
    Reclaimed = 2,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultConfig {
    pub owner: Address,
    pub agent: Address,
    pub token: Address,
    /// SHA-256 hash of the 1,312-byte NIST FIPS 204 ML-DSA-44 guardian public key.
    pub guardian_pk_hash: BytesN<32>,
    /// Maximum stroops an AI agent may lock into a single job escrow.
    pub max_per_job: i128,
    /// Maximum cumulative stroops the AI agent may open within `window_ledgers`.
    pub window_cap: i128,
    /// Rolling window duration in strictly monotonic ledgers (CAP-88 sub-second safe).
    pub window_ledgers: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultMetrics {
    pub free_balance: i128,
    pub escrowed_balance: i128,
    pub total_deposited: i128,
    pub total_paid: i128,
    pub total_rebated: i128,
    pub jobs_opened: u64,
    pub jobs_settled: u64,
    pub jobs_reclaimed: u64,
    pub window_start_ledger: u32,
    pub window_spent: i128,
    pub paused: bool,
    pub guardian_locked: bool,
    pub guardian_nonce: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JobEscrow {
    pub job_id: u64,
    pub provider: Address,
    pub amount: i128,
    /// CAP-88 dual-clock opening markers (strict ledger sequence + whole-second timestamp).
    pub opened_ledger: u32,
    pub opened_ts: u64,
    /// Full payout (10,000 bps) if settled within `target_ledgers`.
    pub target_ledgers: u32,
    /// Linearly decays to `min_payout_bps` at `max_ledgers`.
    pub max_ledgers: u32,
    /// Floor payout in basis points (0..=10_000) when elapsed >= max_ledgers.
    pub min_payout_bps: u32,
    /// Ledger sequence after which an unsettled job can be reclaimed 100% to the vault.
    pub expiry_ledger: u32,
    pub memo_hash: BytesN<32>,
    pub status: JobStatus,
    pub settled_ledger: u32,
    pub settled_ts: u64,
    pub elapsed_ledgers: u32,
    pub elapsed_secs: u64,
    pub payout_bps: u32,
    pub provider_payout: i128,
    pub vault_rebate: i128,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SettlementQuote {
    pub job_id: u64,
    pub elapsed_ledgers: u32,
    pub payout_bps: u32,
    pub provider_payout: i128,
    pub vault_rebate: i128,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DepositEvent {
    #[topic]
    pub from: Address,
    pub amount: i128,
    pub route_id: Option<u64>,
    pub muxed_strkey: String,
    pub free_balance: i128,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JobOpenedEvent {
    #[topic]
    pub job_id: u64,
    #[topic]
    pub provider: Address,
    pub amount: i128,
    pub target_ledgers: u32,
    pub max_ledgers: u32,
    pub min_payout_bps: u32,
    pub expiry_ledger: u32,
    pub opened_ledger: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JobSettledEvent {
    #[topic]
    pub job_id: u64,
    #[topic]
    pub provider: Address,
    pub provider_muxed_id: Option<u64>,
    pub elapsed_ledgers: u32,
    pub elapsed_secs: u64,
    pub payout_bps: u32,
    pub provider_payout: i128,
    pub vault_rebate: i128,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JobReclaimedEvent {
    #[topic]
    pub job_id: u64,
    pub reclaimed_amount: i128,
    pub ledger: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GuardianActionEvent {
    #[topic]
    pub action: u32,
    pub nonce: u64,
    pub paused: bool,
    pub guardian_locked: bool,
    pub ledger: u32,
}
