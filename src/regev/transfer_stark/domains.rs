//! Proof domains, the purposes they separate, and the security levels a proof can be made at.

use super::*;

pub const CHANNEL_TX_ZKP_DOMAIN: u32 = 0x494d435a;
/// Domain word for E-2 channelUpdateZKP: "IMU2" (`CHANNEL_UPDATE_ZKP_DOMAIN_V2`, detail2 §N-4,
/// TM-6/TM-15). The v1 "IMUZ" (0x494d555a) domain is RETIRED (multitoken Phase 2b): the E-2
/// public values gained the base `token_index` as their own extra PV, so the preimage was
/// re-versioned per TM-15. The v1 value stays pinned in the repo-wide non-collision test
/// (`constants::tests::all_domain_constants_pairwise_distinct`), so no future tag can collide
/// with historic v1 transcripts.
/// RETIRED (2026-10-15): the witnessed E-2 purpose is no longer a live purpose; the word stays
/// reserved so it can never be reused, and the test-only E-2 tooling still absorbs it.
pub const CHANNEL_UPDATE_ZKP_DOMAIN: u32 = crate::constants::CHANNEL_UPDATE_ZKP_DOMAIN_V2;
/// Domain word for E-3 withdrawClaimZKP ("IMWZ").
pub const WITHDRAW_CLAIM_ZKP_DOMAIN: u32 = 0x494d575a;
/// Domain word for the balance-refresh proof ("IMRF").
pub const BALANCE_REFRESH_ZKP_DOMAIN: u32 = 0x494d5246;
/// Domain word for the decryption-based channel transfer ("IMDS"): the E-1 statement with the
/// `before` leg opened by decryption under the sender's secret key (see the module docs).
pub const CHANNEL_TX_DECRYPTED_ZKP_DOMAIN: u32 = 0x494d4453;
/// Domain word for the decryption-based channel update ("IMDU"): the E-2 statement with the
/// `before` leg opened by decryption under the sender's secret key (see the module docs).
pub const CHANNEL_UPDATE_DECRYPTED_ZKP_DOMAIN: u32 = 0x494d4455;

// SECURITY: every domain word must be < REGEV_Q so that `F::from_u32(domain)` is injective and
// two purposes can never collide in the transcript. "IM.." words are ~0x494d_0000 ≈ 1.23e9,
// well below q = 2_013_265_921.
pub(super) const _: () = {
    assert!(CHANNEL_TX_ZKP_DOMAIN < super::super::params::REGEV_Q);
    assert!(CHANNEL_UPDATE_ZKP_DOMAIN < super::super::params::REGEV_Q);
    assert!(WITHDRAW_CLAIM_ZKP_DOMAIN < super::super::params::REGEV_Q);
    assert!(BALANCE_REFRESH_ZKP_DOMAIN < super::super::params::REGEV_Q);
    assert!(CHANNEL_TX_DECRYPTED_ZKP_DOMAIN < super::super::params::REGEV_Q);
    assert!(CHANNEL_UPDATE_DECRYPTED_ZKP_DOMAIN < super::super::params::REGEV_Q);
};

/// The LIVE lattice-proof purposes of detail2 §E-4: `ChannelTxDecrypted` (E-1b) and
/// `ChannelUpdateDecrypted` (E-2b) — the E-1 / E-2 statements proved by
/// [`DecryptedDualKeyAir`] with the `before` leg opened by decryption — plus `WithdrawClaim`
/// (E-3) and `BalanceRefresh` (§B-3).
///
/// SECURITY (2026-10-15 adversarial review): the witnessed purposes `ChannelTx` (E-1, domain
/// "IMCZ") and `ChannelUpdate` (E-2, "IMU2") are RETIRED and deliberately absent from this
/// enum, so no relying party can even name them. Their AIRs opened `before` by an encryption
/// witness under the public `(a, b)` without binding `b = a·s + e_pk`, which let a degenerate
/// registered key open the canonical zero ciphertext to any amount. The provers and verifiers
/// survive only as `#[cfg(test)]` adversarial tooling; their domain words stay reserved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegevProofPurpose {
    WithdrawClaim,
    BalanceRefresh,
    ChannelTxDecrypted,
    ChannelUpdateDecrypted,
}

impl RegevProofPurpose {
    /// The transcript domain word bound into every proof of this purpose.
    pub const fn domain(self) -> u32 {
        match self {
            Self::WithdrawClaim => WITHDRAW_CLAIM_ZKP_DOMAIN,
            Self::BalanceRefresh => BALANCE_REFRESH_ZKP_DOMAIN,
            Self::ChannelTxDecrypted => CHANNEL_TX_DECRYPTED_ZKP_DOMAIN,
            Self::ChannelUpdateDecrypted => CHANNEL_UPDATE_DECRYPTED_ZKP_DOMAIN,
        }
    }
}

/// STARK parameter strength.
///
/// SECURITY: both levels use the **hiding** (zero-knowledge) config — they differ only in FRI
/// query count. `Test` uses `zk_test_config()` (8 queries, 1-bit grinding) and is NOT secure; it
/// exists so the suite stays fast while still exercising the same hiding machinery as production.
/// `Production` uses `zk_config()` (42 queries at rate 1/4, 16-bit grinding, ~100-bit conjectured
/// security). The level is chosen by the verifier, never read from the proof.
///
/// SECURITY (why hiding at all): plain FRI is **not** zero-knowledge. Each query opens a full row
/// of the committed LDE, so a proof with `Q` queries publishes `Q` evaluations of every trace
/// column — including `DEC_S` (the secret key) and `DEC_BIT` (the secret balance). `DEC_BIT` has
/// only 64 unknown entries (the amount bits; the remaining coefficients are zero under the D1
/// encoding), so any `Q > 64` makes the system overdetermined and the balance falls out by linear
/// algebra. That holds at every ring dimension, so it cannot be fixed by tuning `REGEV_N`. Keeping
/// the secret columns `Kind::Local` (see the module docs) stops them being *published* as
/// evaluations but does nothing about the query openings; only a hiding PCS closes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegevSecurityLevel {
    Test,
    Production,
}

impl RegevSecurityLevel {
    pub(super) fn config(self) -> RegevZkStarkConfig {
        match self {
            Self::Test => zk_test_config(),
            Self::Production => zk_config(),
        }
    }

    /// The FRI spec behind [`Self::config`] (`zk_test_config` / `zk_config`); the test
    /// `zk_margin::level_spec_matches_the_config` keeps the two in step.
    pub(super) const fn fri_spec(self) -> ZkFriSpec {
        match self {
            Self::Test => ZkFriSpec::TEST,
            Self::Production => ZkFriSpec::PRODUCTION,
        }
    }

    /// The smallest trace height that is zero-knowledge at this level.
    ///
    /// SECURITY (Immunefi #104925 / #104944): hiding is a property of the PAIR (FRI spec, trace
    /// height), not of the config alone. The hiding PCS blinds every column of a height-`h`
    /// trace with `h` random rows, and a proof publishes `2 * num_queries + 2 * 4` base-field
    /// evaluations of each column: per FRI query one raw LDE row plus (through the quotient
    /// chunks, which recompose to a function of the row and its successor) one next-row image,
    /// and the two out-of-domain openings at `zeta` and `g * zeta`, 4 base-field relations
    /// each. Once the published evaluations reach the number of blinding rows the column is
    /// determined and the witness falls out by linear algebra. The bound returned here is twice
    /// that count (Production: `2 * (2 * 42 + 8) = 184`; Test: `2 * (2 * 8 + 8) = 48`).
    ///
    /// Every STARK of this module is one instance of one of two heights, both checked against
    /// this bound at compile time below: `REGEV_N = 2048` (all four live Regev purposes; their
    /// permutation and quotient matrices have the same height) and `HASH_SIG_HEIGHT = 256`.
    /// [`prove_one`] re-checks at run time, and the PCS itself refuses to commit or to verify
    /// a shorter trace.
    pub const fn min_zk_trace_height(self) -> usize {
        self.fri_spec().min_zk_trace_height()
    }
}

// SECURITY (Immunefi #104925 / #104944): fail closed at COMPILE time if a trace height of this
// module does not clear the zero-knowledge bound of either level (`HASH_SIG_HEIGHT` carries the
// same assertions next to its definition).
pub(super) const _: () = {
    assert!(REGEV_N >= RegevSecurityLevel::Production.min_zk_trace_height());
    assert!(REGEV_N >= RegevSecurityLevel::Test.min_zk_trace_height());
    // The margin is real: the Production bound is twice the published evaluations.
    assert!(RegevSecurityLevel::Production.min_zk_trace_height() == 184);
};
