//! Plonky3 STARK statements for the Regev payment-channel layer (detail2.md §E; phase P2a:
//! §E-1 channelTxZKP and §E-2 channelUpdateZKP; phase P2b: §E-3 withdrawClaimZKP and the §B-3
//! balance-refresh proof).
//!
//! E-1/E-2 are *dual-key* extensions of the upstream `regev_plonky3::transfer` AIR
//! (single shared public key, 3 ciphertexts): the trace carries TWO public-key column pairs
//! `(a_s, b_s)` (sender) and `(a_r, b_r)` (recipient), and each ciphertext's ring identities are
//! bound to one of the two pairs. E-3 and the refresh proof are built on a shared *decryption
//! core* (key binding + decryption identity + digit extraction + digit→bit normalization, see
//! below).
//!
//! # Statements
//!
//! SECURITY (2026-10-15 adversarial review): the witnessed E-1 / E-2 AIRs below carry NO key
//! binding — `before` is opened by an encryption witness under whatever `(a, b)` the sender
//! registered, so a degenerate key (`(0, Δ·1)`: `r = -m` opens the zero ciphertext to every
//! `m`) proves any balance. They are RETIRED as live purposes and kept ONLY as `#[cfg(test)]`
//! adversarial tooling (`adversarial::{degenerate_pk, forged_zero_opening}` and the gate tests
//! that use them); relying parties accept the decrypted purposes alone
//! (`state_update_verifier::verify_decrypted_transfer_proof`).
//!
//! **E-1 ChannelTx ([`DualKeyTransferAir`], 3 ciphertexts — test-only):** `before` and `after` are
//! well-formed encryptions under the SENDER key, `enc_amount` is a well-formed encryption under
//! the RECIPIENT key, and the plaintexts satisfy `before = after + amount` over the integers via
//! a ripple-carry adder on the message-bit columns (underflow is constitutively impossible: all
//! three plaintexts are committed bit vectors, hence non-negative, and the final carry is
//! constrained to zero).
//!
//! **E-2 ChannelUpdate ([`ChannelUpdateAir`], 4 ciphertexts — test-only):** `before`, `after`,
//! `sender_delta` are well-formed under the SENDER key, `receiver_delta` is well-formed under
//! the RECIPIENT key, `before = after + sender_delta` (same carry chain), and **both deltas
//! encrypt exactly the PUBLIC `amount`**: the message evaluations `m(z)` of both delta
//! ciphertexts are published, and the verifier recomputes `eval(encode_amount(amount), z)` and
//! requires equality (see the soundness note below).
//!
//! **E-3 WithdrawClaim ([`DecryptionAir`], 1 ciphertext):** "`ct` decrypts to the PUBLIC
//! `amount` under the secret key behind the public `(a, b)`". The secret key `s` (ternary), the
//! pk noise `e_pk` (CBD(2)), the decryption value column `v`, the per-coefficient digits and the
//! centered rounding noise are private witnesses; see the decryption-core section below for the
//! exact constraint system, the rounding convention and the no-wrap/carry-bound analyses.
//!
//! **BalanceRefresh ([`RefreshAir`], 2 ciphertexts):** "`old_ct` and `new_ct` encrypt the same
//! (hidden) plaintext under the same key, and `new_ct` is a fresh well-formed encryption". One
//! combined instance: the decryption core decodes `old_ct`'s digits and normalizes them into a
//! bit column `m`, and that very column is the message of the encryption constraints for
//! `new_ct` — the plaintext-equality link is structural and fully in-circuit. The bit column is
//! range-bound to u64 in the AIR (row counter + selector, as in the decrypted AIRs below).
//!
//! **Decrypted send / update ([`DecryptedDualKeyAir`], refresh-free spend):** the same
//! public statement as E-1 (`before`/`after` under the SENDER key, `enc_amount` under the
//! RECIPIENT key, `before = after + amount`), but the `before` leg is opened by DECRYPTION —
//! the decryption core (key binding + decryption identity + digit extraction + normalization)
//! runs on `before` under the sender's secret key, and its normalized bit column IS `m_before`
//! of the ripple-carry conservation chain. `after` and `enc_amount` remain fresh well-formed
//! encryptions (E-1's ring identities, with their own message columns). The sender therefore
//! needs no encryption witness for `before`: a slot that accumulated homomorphic additions
//! (deposits, received transfers) is spendable directly, without a prior balance refresh. The
//! same AIR in its E-2 shape (`after`, `sender_delta`, `receiver_delta`, both deltas' message
//! evaluations published and pinned to the PUBLIC amount exactly as in E-2) is the refresh-free
//! inter-channel debit. Every plaintext of the statement — `m_before` and each fresh block's
//! message — is range-bound to u64 in the AIR (a row counter and a selector column zero the
//! message bits on rows `>= 64`), so a slot whose plaintext is at or above 2^64 cannot be
//! debited and no debit can mint a credit or a remainder that a u64 reader cannot open.
//!
//! SECURITY (why this adds no assumption): the `before` opening is exactly the decryption core
//! the E-3 withdraw claim and the balance refresh already rely on, with the same
//! `MAX_HOMO_ADDS_BEFORE_REFRESH` noise budget (the rounding/uniqueness analysis in the
//! decryption-core section applies verbatim). `after` is a fresh encryption, so every send
//! resets the sender slot's digits and noise, exactly as a refresh would. The three message
//! columns stay `Kind::Local` (the balance and the amount are secret); only the public
//! polynomials `(a_s, b_s, a_r, b_r)` and the six ciphertext halves are published.
//!
//! SECURITY (refresh privacy — deviation from the batch-of-two design): the alternative
//! construction (two batch instances sharing the evaluation challenge `z`, each PUBLISHING its
//! bit-column evaluation so the verifier can compare them) is *sound* — `z` is shared across all
//! instances of one `prove_batch` and both columns commit before `z` — but it leaks: a published
//! `m(z)` of a SECRET balance is a plaintext-confirmation oracle (enumerate candidate amounts
//! `A`, compare `eval(encode_amount(A), z)`; upstream's privacy note warns about exactly this
//! dictionary attack on low-entropy messages). The combined AIR keeps the bit column
//! `Kind::Local`, publishes only public-polynomial evaluations, and needs no cross-instance
//! comparison at all.
//!
//! # Fiat-Shamir transcript analysis (threat model F2-A)
//!
//! Upstream `stark::prove_batch` / `verify_batch` (vendored p3-batch-stark with the
//! `EvalGadget` evaluation argument) absorb, in order: (1) instance count and per-instance
//! binding data (degrees, width, quotient chunk count), (2) the **main trace commitment**,
//! (3) **all public values**, (4) preprocessed widths; only then is the shared evaluation
//! challenge `z` sampled, followed by the permutation commitment + published evaluations,
//! `alpha`, the quotient commitment, `zeta`, and the FRI challenges inside `pcs.open`/`verify`.
//!
//! SECURITY: the public values (including our purpose domain word and, for E-2, the public
//! amount) are therefore absorbed BEFORE `z`, `alpha`, `zeta` and every FRI challenge — there is
//! no F2-A gap. The only proof data an adversarial prover can choose *after* seeing `z` are the
//! permutation (Horner) trace and the published `expected_cumulated` evaluations; both are fully
//! pinned relative to the already-committed main trace: the Horner transition/last-row
//! constraints force each auxiliary column to be the running evaluation of its main-trace
//! expression at `z`, the first-row constraint pins the published value to that column, and
//! `alpha`/`zeta` are sampled only after the permutation commitment and the published values are
//! absorbed, so they cannot be adapted to the constraint check either. The outer binding is then
//! the verifier RECOMPUTING the public polynomials' evaluations at `z` from the claimed
//! statement (the very statement whose public values it absorbed) and comparing them with the
//! published values — by Schwartz-Zippel, agreement at the post-commitment challenge `z` implies
//! the committed columns equal the claimed public polynomials except with probability
//! `< n / |EF| ≈ 2^-113` (n = 2048, quartic BabyBear extension).
//!
//! # Purpose domain separation (threat model F2-B)
//!
//! SECURITY: the first public value of every instance is the purpose domain word
//! (`CHANNEL_TX_ZKP_DOMAIN`, ...). Public values are absorbed into the Fiat-Shamir challenger
//! before any challenge is drawn, and the VERIFIER rebuilds the public-value vector itself from
//! the purpose it expects (each `verify_*` function hardcodes its own domain constant) — it
//! never reads the domain from the proof. A proof generated under a different purpose therefore
//! replays into a diverged transcript: the verifier's `z`/`alpha`/`zeta`/FRI challenges differ
//! from the prover's, so the PCS opening verification and the constraint check fail (and the
//! recomputed evaluations at the verifier's `z` mismatch the published ones). On top of the
//! transcript binding, [`RealRegevProofVerifier::verify`] independently rejects any
//! purpose/statement-variant mismatch before doing any proof work, and the E-1/E-2 AIRs also
//! differ structurally (trace width, public-value count, published-evaluation count).
//!
//! # Public-amount binding soundness (threat model F2-C, E-2 only)
//!
//! SECURITY: each delta's message column `m` is committed in the main trace (boolean-constrained
//! per row) BEFORE `z` is sampled. Its evaluation `m(z)` is published via the same
//! `Kind::Global` evaluation-argument machinery as the ciphertext polynomials, and
//! [`verify_channel_update`] recomputes `eval(encode_amount(amount), z)` from the PUBLIC amount
//! and requires equality for BOTH deltas. Interpreting the committed column as the coefficient
//! vector of a degree-<128 polynomial, equality with the public encoding polynomial at the
//! post-commitment random point `z` pins the full coefficient vector (Schwartz-Zippel error
//! `< 128 / |EF| ≈ 2^-117`) — including bits 64..128, which `encode_amount` fixes to zero. This
//! simultaneously forces `sender_delta` plaintext == `receiver_delta` plaintext == `amount`.
//! Publishing `m(z)` for the deltas leaks nothing: in E-2 the amount is public by design
//! (detail2 §E-2), so the delta message polynomial is already public information.

#[allow(unused_imports)]
// DebugConstraintBuilder bound is exercised by debug builds of prove_batch.
use p3_air_05::DebugConstraintBuilder;
use p3_air_05::{
    Air, AirBuilder, BaseAir, ExtensionBuilder, PermutationAirBuilder, WindowAccess,
    symbolic::{BaseEntry, SymbolicAirBuilder, SymbolicExpression, SymbolicVariable},
};
use p3_batch_stark::{
    common::{CommonData, ProverData},
    config::StarkGenericConfig as _,
    proof::BatchProof,
    prover::StarkInstance,
};
use p3_field_05::{Field, PrimeCharacteristicRing, PrimeField32};
use p3_lookup::{
    LookupAir,
    folder::{ProverConstraintFolderWithLookups, VerifierConstraintFolderWithLookups},
    lookup_traits::{Kind, Lookup},
};
use p3_matrix_05::{Matrix as _, dense::RowMajorMatrix};
use regev_plonky3::{
    Challenge, RegevZkStarkConfig,
    config::{CHALLENGE_DIMENSION, ZkFriSpec, zk_config, zk_test_config},
    regev::{
        Ciphertext as UpstreamCiphertext, EncryptionWitness, F, PublicKey as UpstreamPublicKey,
        centered_to_field, field_to_centered,
    },
    stark,
};

use super::{
    encrypt::{
        AmountWitness, RegevCiphertext, RegevError, decrypt_amount, encode_amount, encrypt_amount,
        to_upstream_ct, to_upstream_pk,
    },
    keys::{RegevPk, RegevSk},
    params::{REGEV_N, REGEV_PLAIN_BITS, REGEV_Q, channel_regev_params},
};

// ---------------------------------------------------------------------------
// Purpose domains
// ---------------------------------------------------------------------------

/// Domain word for E-1 channelTxZKP ("IMCZ").
/// RETIRED (2026-10-15): the witnessed E-1 purpose is no longer a live purpose; the word stays
/// reserved so it can never be reused, and the test-only E-1 tooling still absorbs it.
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
const _: () = {
    assert!(CHANNEL_TX_ZKP_DOMAIN < super::params::REGEV_Q);
    assert!(CHANNEL_UPDATE_ZKP_DOMAIN < super::params::REGEV_Q);
    assert!(WITHDRAW_CLAIM_ZKP_DOMAIN < super::params::REGEV_Q);
    assert!(BALANCE_REFRESH_ZKP_DOMAIN < super::params::REGEV_Q);
    assert!(CHANNEL_TX_DECRYPTED_ZKP_DOMAIN < super::params::REGEV_Q);
    assert!(CHANNEL_UPDATE_DECRYPTED_ZKP_DOMAIN < super::params::REGEV_Q);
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
    fn config(self) -> RegevZkStarkConfig {
        match self {
            Self::Test => zk_test_config(),
            Self::Production => zk_config(),
        }
    }

    /// The FRI spec behind [`Self::config`] (`zk_test_config` / `zk_config`); the test
    /// `zk_margin::level_spec_matches_the_config` keeps the two in step.
    const fn fri_spec(self) -> ZkFriSpec {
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
const _: () = {
    assert!(REGEV_N >= RegevSecurityLevel::Production.min_zk_trace_height());
    assert!(REGEV_N >= RegevSecurityLevel::Test.min_zk_trace_height());
    // The margin is real: the Production bound is twice the published evaluations.
    assert!(RegevSecurityLevel::Production.min_zk_trace_height() == 184);
};

// ---------------------------------------------------------------------------
// Column layout (shared by both AIRs)
// ---------------------------------------------------------------------------
//
// Main columns:
//   a_s b_s a_r b_r | c1 c2 r e1u e1v e2u e2v m k1 k2 |×num_cts | carry
//
// Aux (permutation) columns, in lookup order:
//   a_s b_s a_r b_r (exposed) | c1 c2 (exposed) r e1 e2 m k1 k2 |×num_cts
// (`m` is additionally exposed for the ciphertexts flagged in `AirShape::expose_m`.)

#[cfg(test)]
const COL_A_S: usize = 0;
#[cfg(test)]
const COL_B_S: usize = 1;
#[cfg(test)]
const COL_A_R: usize = 2;
#[cfg(test)]
const COL_B_R: usize = 3;
#[cfg(test)]
const NUM_KEY_COLS: usize = 4;

/// Per-ciphertext main columns (same order as upstream `transfer.rs`).
const CT_COLS: usize = 10;
const OFF_C1: usize = 0;
const OFF_C2: usize = 1;
const OFF_R: usize = 2;
const OFF_E1U: usize = 3;
const OFF_E1V: usize = 4;
const OFF_E2U: usize = 5;
const OFF_E2V: usize = 6;
const OFF_M: usize = 7;
const OFF_K1: usize = 8;
const OFF_K2: usize = 9;

#[cfg(test)]
const fn ct_base(j: usize) -> usize {
    NUM_KEY_COLS + j * CT_COLS
}

// Aux (permutation) column layout: 4 key evaluations, then 8 per ciphertext. The aux index of
// each lookup equals its position in `dual_key_lookups`, so this layout is pinned by the
// lookup order there.
#[cfg(test)]
const AUX_A_S: usize = 0;
#[cfg(test)]
const AUX_B_S: usize = 1;
#[cfg(test)]
const AUX_A_R: usize = 2;
#[cfg(test)]
const AUX_B_R: usize = 3;
#[cfg(test)]
const NUM_KEY_AUX: usize = 4;
const CT_AUX: usize = 8;
const AOFF_C1: usize = 0;
const AOFF_C2: usize = 1;
const AOFF_R: usize = 2;
const AOFF_E1: usize = 3;
const AOFF_E2: usize = 4;
const AOFF_M: usize = 5;
const AOFF_K1: usize = 6;
const AOFF_K2: usize = 7;

#[cfg(test)]
const fn aux_base(j: usize) -> usize {
    NUM_KEY_AUX + j * CT_AUX
}

/// Static shape of a dual-key statement: how many ciphertexts, which of them bind to the
/// recipient key pair, which message evaluations are published, and which three ciphertexts the
/// ripple-carry conservation chain runs over.
#[cfg(test)]
#[derive(Clone, Copy, Debug)]
struct AirShape {
    num_cts: usize,
    /// `true` → ciphertext `j`'s ring identities use `(a_r, b_r)` instead of `(a_s, b_s)`.
    recipient_ct: &'static [bool],
    /// `true` → ciphertext `j`'s message evaluation `m(z)` is published (`Kind::Global`).
    expose_m: &'static [bool],
    /// Conservation chain roles: `before = after + delta` over message bits.
    carry_before: usize,
    carry_delta: usize,
    carry_after: usize,
}

#[cfg(test)]
impl AirShape {
    const fn carry_col(&self) -> usize {
        NUM_KEY_COLS + self.num_cts * CT_COLS
    }

    const fn num_cols(&self) -> usize {
        self.carry_col() + 1
    }

    /// `[domain] ++ extra ++ a_s ++ b_s ++ a_r ++ b_r ++ (c1, c2)×num_cts`.
    const fn num_public_values(&self, n: usize, num_extra: usize) -> usize {
        1 + num_extra + (NUM_KEY_COLS + 2 * self.num_cts) * n
    }

    /// Number of published (`Kind::Global`) evaluations, in lookup order.
    fn num_published_evals(&self) -> usize {
        NUM_KEY_AUX + 2 * self.num_cts + self.expose_m.iter().filter(|&&e| e).count()
    }
}

/// E-1 ciphertext order: `before` (sender), `enc_amount` (recipient), `after` (sender).
#[cfg(test)]
const E1_SHAPE: AirShape = AirShape {
    num_cts: 3,
    recipient_ct: &[false, true, false],
    expose_m: &[false, false, false],
    carry_before: 0,
    carry_delta: 1,
    carry_after: 2,
};

/// E-2 ciphertext order: `before` (sender), `after` (sender), `sender_delta` (sender),
/// `receiver_delta` (recipient). Conservation: `before = after + sender_delta`.
#[cfg(test)]
const E2_SHAPE: AirShape = AirShape {
    num_cts: 4,
    recipient_ct: &[false, false, false, true],
    expose_m: &[false, false, true, true],
    carry_before: 0,
    carry_delta: 2,
    carry_after: 1,
};

/// Number of 16-bit amount limbs absorbed as public values (E-2 and E-3).
const AMOUNT_LIMB_PVS: usize = 4;

/// Number of extra public values (after the domain word) for E-2: the public amount as four
/// 16-bit limbs PLUS the base `token_index` as its own PV (detail2 §N-4, TM-6 — bound under the
/// "IMU2" domain so every E-2 transcript commits WHICH base token the update moves; the AIR
/// itself is unchanged, the binding is transcript-level like the domain word).
const E2_NUM_EXTRA_PVS: usize = AMOUNT_LIMB_PVS + 1;

// ---------------------------------------------------------------------------
// Shared AIR logic
// ---------------------------------------------------------------------------

/// The evaluation arguments (lookups) of a dual-key AIR, in the order that fixes both the aux
/// column layout and the order of the published evaluations.
#[cfg(test)]
fn dual_key_lookups<Fld: Field>(shape: &AirShape) -> Vec<Lookup<Fld>> {
    let main_var = |col: usize| SymbolicVariable::<Fld>::new(BaseEntry::Main { offset: 0 }, col);
    let col = |c: usize| -> Vec<Vec<SymbolicExpression<Fld>>> { vec![vec![main_var(c).into()]] };
    let diff = |u: usize, v: usize| -> Vec<Vec<SymbolicExpression<Fld>>> {
        vec![vec![main_var(u) - main_var(v)]]
    };

    let mut specs: Vec<(Kind, Vec<Vec<SymbolicExpression<Fld>>>)> = vec![
        (Kind::Global("eval:a_s".to_string()), col(COL_A_S)),
        (Kind::Global("eval:b_s".to_string()), col(COL_B_S)),
        (Kind::Global("eval:a_r".to_string()), col(COL_A_R)),
        (Kind::Global("eval:b_r".to_string()), col(COL_B_R)),
    ];
    for j in 0..shape.num_cts {
        let base = ct_base(j);
        let m_kind = if shape.expose_m[j] {
            // SECURITY: publishing m(z) is only sound privacy-wise when the plaintext is public
            // by design (E-2 deltas, whose plaintext is the public amount).
            Kind::Global(format!("eval:m:ct{j}"))
        } else {
            Kind::Local
        };
        specs.extend([
            (Kind::Global(format!("eval:c1:ct{j}")), col(base + OFF_C1)),
            (Kind::Global(format!("eval:c2:ct{j}")), col(base + OFF_C2)),
            (Kind::Local, col(base + OFF_R)),
            (Kind::Local, diff(base + OFF_E1U, base + OFF_E1V)),
            (Kind::Local, diff(base + OFF_E2U, base + OFF_E2V)),
            (m_kind, col(base + OFF_M)),
            (Kind::Local, col(base + OFF_K1)),
            (Kind::Local, col(base + OFF_K2)),
        ]);
    }

    specs
        .into_iter()
        .enumerate()
        .map(|(aux, (kind, element_exprs))| Lookup {
            kind,
            element_exprs,
            multiplicities_exprs: vec![],
            columns: vec![aux],
        })
        .collect()
}

/// Constraint body shared by both AIRs: per-ciphertext smallness, the ripple-carry conservation
/// chain, and the ring identities at the shared evaluation point `z` (each ciphertext bound to
/// its key pair per `shape.recipient_ct`).
#[cfg(test)]
fn eval_dual_key<AB>(builder: &mut AB, n: usize, delta_scale: AB::F, shape: &AirShape)
where
    AB: PermutationAirBuilder,
{
    let main = builder.main();
    let local: &[AB::Var] = main.current_slice();
    let next: &[AB::Var] = main.next_slice();

    // --- Per-ciphertext smallness (same constraints as upstream RegevEncAir) ----------------
    for j in 0..shape.num_cts {
        let base = ct_base(j);

        let r: AB::Expr = local[base + OFF_R].into();
        builder.assert_zero(r.clone() * (r.clone() - AB::Expr::ONE) * (r + AB::Expr::ONE));

        for off in [OFF_E1U, OFF_E1V, OFF_E2U, OFF_E2V] {
            let x: AB::Expr = local[base + off].into();
            builder.assert_zero(x.clone() * (x.clone() - AB::Expr::ONE) * (x - AB::Expr::TWO));
        }

        let m: AB::Expr = local[base + OFF_M].into();
        builder.assert_bool(m);
    }

    // --- Ripple-carry conservation: before = after + delta ----------------------------------
    // SECURITY: the last-row form forces the final carry to zero, so the equation holds over
    // the integers — `delta` can never exceed `before` (underflow impossible, detail2 §E-1.2).
    let m_before: AB::Expr = local[ct_base(shape.carry_before) + OFF_M].into();
    let m_delta: AB::Expr = local[ct_base(shape.carry_delta) + OFF_M].into();
    let m_after: AB::Expr = local[ct_base(shape.carry_after) + OFF_M].into();
    let carry: AB::Expr = local[shape.carry_col()].into();
    let carry_next: AB::Expr = next[shape.carry_col()].into();

    builder.assert_bool(carry.clone());
    builder.when_first_row().assert_zero(carry.clone());

    let lhs = m_after + m_delta + carry - m_before;
    // after[i] + delta[i] + c[i] − before[i] = 2·c[i+1]
    builder
        .when_transition()
        .assert_zero(lhs.clone() - carry_next * AB::Expr::TWO);
    // Final carry must be zero: the equation holds over the integers.
    builder.when_last_row().assert_zero(lhs);

    // --- Ring identities at the random point z (one pair per ciphertext) --------------------
    let perm = builder.permutation();
    let s = |aux: usize| -> AB::ExprEF {
        perm.current(aux)
            .expect("permutation trace too narrow")
            .into()
    };

    let z: AB::ExprEF = builder.permutation_randomness()[0].into();
    let mut zn = z;
    for _ in 0..n.trailing_zeros() {
        zn = zn.clone() * zn;
    }
    let zn1 = zn + AB::ExprEF::ONE;

    for j in 0..shape.num_cts {
        // SECURITY: the key-pair selection is what makes the statement dual-key — `enc_amount`
        // (E-1) / `receiver_delta` (E-2) must be well-formed under the RECIPIENT key.
        let (key_a, key_b) = if shape.recipient_ct[j] {
            (AUX_A_R, AUX_B_R)
        } else {
            (AUX_A_S, AUX_B_S)
        };
        let ab = aux_base(j);

        // c1(z) = a(z)·r(z) + e1(z) − (z^n + 1)·k1(z)
        let eq1 = s(key_a) * s(ab + AOFF_R) + s(ab + AOFF_E1)
            - s(ab + AOFF_C1)
            - zn1.clone() * s(ab + AOFF_K1);
        builder.when_first_row().assert_zero_ext(eq1);

        // c2(z) = b(z)·r(z) + e2(z) + Δ·m(z) − (z^n + 1)·k2(z)
        let eq2 = s(key_b) * s(ab + AOFF_R)
            + s(ab + AOFF_E2)
            + s(ab + AOFF_M) * AB::Expr::from(delta_scale)
            - s(ab + AOFF_C2)
            - zn1.clone() * s(ab + AOFF_K2);
        builder.when_first_row().assert_zero_ext(eq2);
    }
}

// ---------------------------------------------------------------------------
// E-1: DualKeyTransferAir (channelTxZKP)
// ---------------------------------------------------------------------------

/// AIR for one E-1 channel transfer: `before`/`after` well-formed under the sender key,
/// `enc_amount` well-formed under the recipient key, `before = after + amount` over the
/// integers (ripple carry, no underflow).
#[cfg(test)]
#[derive(Clone, Debug)]
pub struct DualKeyTransferAir<Fld> {
    pub n: usize,
    pub delta_scale: Fld,
}

#[cfg(test)]
impl<Fld: Field> DualKeyTransferAir<Fld> {
    pub fn new(n: usize, delta_scale: Fld) -> Self {
        assert!(n.is_power_of_two());
        Self { n, delta_scale }
    }
}

#[cfg(test)]
impl<Fld: Field> BaseAir<Fld> for DualKeyTransferAir<Fld> {
    fn width(&self) -> usize {
        E1_SHAPE.num_cols()
    }

    fn num_public_values(&self) -> usize {
        E1_SHAPE.num_public_values(self.n, 0)
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        vec![E1_SHAPE.carry_col()]
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

#[cfg(test)]
impl<Fld: Field> LookupAir<Fld> for DualKeyTransferAir<Fld> {
    fn get_lookups(&mut self) -> Vec<Lookup<Fld>> {
        dual_key_lookups(&E1_SHAPE)
    }
}

#[cfg(test)]
impl<AB> Air<AB> for DualKeyTransferAir<AB::F>
where
    AB: PermutationAirBuilder,
{
    fn eval(&self, builder: &mut AB) {
        eval_dual_key(builder, self.n, self.delta_scale, &E1_SHAPE);
    }
}

// ---------------------------------------------------------------------------
// E-2: ChannelUpdateAir (channelUpdateZKP)
// ---------------------------------------------------------------------------

/// AIR for one E-2 channel update: `before`/`after`/`sender_delta` well-formed under the sender
/// key, `receiver_delta` well-formed under the recipient key, `before = after + sender_delta`
/// (ripple carry), and both deltas' message evaluations published so the verifier can pin them
/// to the public amount.
#[cfg(test)]
#[derive(Clone, Debug)]
pub struct ChannelUpdateAir<Fld> {
    pub n: usize,
    pub delta_scale: Fld,
}

#[cfg(test)]
impl<Fld: Field> ChannelUpdateAir<Fld> {
    pub fn new(n: usize, delta_scale: Fld) -> Self {
        assert!(n.is_power_of_two());
        Self { n, delta_scale }
    }
}

#[cfg(test)]
impl<Fld: Field> BaseAir<Fld> for ChannelUpdateAir<Fld> {
    fn width(&self) -> usize {
        E2_SHAPE.num_cols()
    }

    fn num_public_values(&self) -> usize {
        E2_SHAPE.num_public_values(self.n, E2_NUM_EXTRA_PVS)
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        vec![E2_SHAPE.carry_col()]
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

#[cfg(test)]
impl<Fld: Field> LookupAir<Fld> for ChannelUpdateAir<Fld> {
    fn get_lookups(&mut self) -> Vec<Lookup<Fld>> {
        dual_key_lookups(&E2_SHAPE)
    }
}

#[cfg(test)]
impl<AB> Air<AB> for ChannelUpdateAir<AB::F>
where
    AB: PermutationAirBuilder,
{
    fn eval(&self, builder: &mut AB) {
        eval_dual_key(builder, self.n, self.delta_scale, &E2_SHAPE);
    }
}

// ---------------------------------------------------------------------------
// Trace and public-value construction
// ---------------------------------------------------------------------------

/// Build the trace of one dual-key instance. The caller has already validated the witnesses
/// (`check_amount_witness` + conservation), so the asserts here are unreachable defense.
#[cfg(test)]
fn generate_dual_key_trace(
    shape: &AirShape,
    sender_pk: &UpstreamPublicKey,
    recipient_pk: &UpstreamPublicKey,
    cts: &[&UpstreamCiphertext],
    wits: &[&EncryptionWitness],
) -> RowMajorMatrix<F> {
    let n = sender_pk.a.len();
    let width = shape.num_cols();
    let mut values = F::zero_vec(n * width);
    for i in 0..n {
        let row = &mut values[i * width..(i + 1) * width];
        row[COL_A_S] = sender_pk.a[i];
        row[COL_B_S] = sender_pk.b[i];
        row[COL_A_R] = recipient_pk.a[i];
        row[COL_B_R] = recipient_pk.b[i];
        for (j, (ct, w)) in cts.iter().zip(wits).enumerate() {
            let base = ct_base(j);
            row[base + OFF_C1] = ct.c1[i];
            row[base + OFF_C2] = ct.c2[i];
            row[base + OFF_R] = centered_to_field(w.r[i] as i64);
            row[base + OFF_E1U] = F::from_u8(w.e1u[i]);
            row[base + OFF_E1V] = F::from_u8(w.e1v[i]);
            row[base + OFF_E2U] = F::from_u8(w.e2u[i]);
            row[base + OFF_E2V] = F::from_u8(w.e2v[i]);
            row[base + OFF_M] = F::from_u8(w.m[i]);
            row[base + OFF_K1] = w.k1[i];
            row[base + OFF_K2] = w.k2[i];
        }
    }

    // Ripple-carry chain for before = after + delta over the shape's roles.
    let (wb, wd, wa) = (
        wits[shape.carry_before],
        wits[shape.carry_delta],
        wits[shape.carry_after],
    );
    let carry_col = shape.carry_col();
    let mut carry = 0u8;
    for i in 0..n {
        values[i * width + carry_col] = F::from_u8(carry);
        let sum = wa.m[i] + wd.m[i] + carry;
        let out = sum as i16 - wb.m[i] as i16;
        assert!(
            out == 0 || out == 2,
            "dual-key witness inconsistent at bit {i}: before != after + delta"
        );
        carry = (out / 2) as u8;
    }
    assert_eq!(
        carry, 0,
        "dual-key witness inconsistent: after + delta overflows n bits"
    );

    RowMajorMatrix::new(values, width)
}

/// Public values of one dual-key instance:
/// `[domain] ++ extra ++ a_s ++ b_s ++ a_r ++ b_r ++ (c1, c2)×num_cts`.
///
/// SECURITY: the purpose domain word comes first and `extra` (the E-2 amount limbs) directly
/// after, so every transcript absorbs the purpose and the full public statement before any
/// challenge is sampled (see module docs, F2-A/F2-B).
#[cfg(test)]
fn dual_key_public_values(
    domain: u32,
    extra: &[F],
    sender_pk: &UpstreamPublicKey,
    recipient_pk: &UpstreamPublicKey,
    cts: &[&UpstreamCiphertext],
) -> Vec<F> {
    let n = sender_pk.a.len();
    let mut pv = Vec::with_capacity(1 + extra.len() + (NUM_KEY_COLS + 2 * cts.len()) * n);
    pv.push(F::from_u32(domain));
    pv.extend_from_slice(extra);
    pv.extend_from_slice(&sender_pk.a);
    pv.extend_from_slice(&sender_pk.b);
    pv.extend_from_slice(&recipient_pk.a);
    pv.extend_from_slice(&recipient_pk.b);
    for ct in cts {
        pv.extend_from_slice(&ct.c1);
        pv.extend_from_slice(&ct.c2);
    }
    pv
}

/// The public amount as four 16-bit limbs (little-endian).
///
/// SECURITY: limbs must be injective as field elements; 16-bit limbs are < q (a u32 limb could
/// alias `limb` and `limb − q` after the implicit mod-q reduction of `F::from_u32`). The
/// definitive amount binding is the m(z) recomputation in `verify_channel_update`; this
/// absorption is defense in depth.
fn amount_limbs(amount: u64) -> [F; AMOUNT_LIMB_PVS] {
    core::array::from_fn(|k| F::from_u32(((amount >> (16 * k)) & 0xffff) as u32))
}

/// E-2 extra public values: the four amount limbs plus the base `token_index` (TM-6).
///
/// SECURITY: `token_index` is a u32 absorbed via `F::from_u32`, which reduces mod q — two
/// indices differing by q would alias as field elements. Base token indices are L1 registry
/// indices (small integers, < q = 2_013_265_921 in practice); the definitive guard is that both
/// sides' transition verifiers resolve the SAME u32 against their H1-committed registries before
/// rebuilding this statement, so an aliased index could never pass registry resolution anyway.
fn e2_extra_pvs(amount: u64, token_index: u32) -> [F; E2_NUM_EXTRA_PVS] {
    let limbs = amount_limbs(amount);
    core::array::from_fn(|k| {
        if k < AMOUNT_LIMB_PVS {
            limbs[k]
        } else {
            F::from_u32(token_index)
        }
    })
}

// ---------------------------------------------------------------------------
// Witness validation (prove-side)
// ---------------------------------------------------------------------------

/// Full prove-side consistency check of one `(pk, ct, witness)` triple: shapes, smallness
/// ranges, message encoding, and BOTH ring identities over `Z_q[x]` at every coefficient
/// (degree < 2n, including the quotients `k1`, `k2`). A witness passing this check yields a
/// trace satisfying all AIR constraints, so `prove` never produces an unverifiable proof and
/// never panics inside trace generation.
fn check_amount_witness(
    pk: &UpstreamPublicKey,
    ct: &UpstreamCiphertext,
    aw: &AmountWitness,
    label: &str,
) -> Result<(), RegevError> {
    let n = REGEV_N;
    let w = &aw.witness;

    for (name, len) in [
        ("r", w.r.len()),
        ("e1u", w.e1u.len()),
        ("e1v", w.e1v.len()),
        ("e2u", w.e2u.len()),
        ("e2v", w.e2v.len()),
        ("m", w.m.len()),
        ("k1", w.k1.len()),
        ("k2", w.k2.len()),
    ] {
        if len != n {
            return Err(RegevError::InvalidWitness(format!(
                "{label}: witness vector `{name}` has length {len}, expected {n}"
            )));
        }
    }
    if w.r.iter().any(|&x| !(-1..=1).contains(&x)) {
        return Err(RegevError::InvalidWitness(format!(
            "{label}: r is not ternary"
        )));
    }
    if [&w.e1u, &w.e1v, &w.e2u, &w.e2v]
        .iter()
        .any(|h| h.iter().any(|&x| x > 2))
    {
        return Err(RegevError::InvalidWitness(format!(
            "{label}: CBD noise half out of range [0, 2]"
        )));
    }
    if w.m != encode_amount(aw.amount) {
        return Err(RegevError::InvalidWitness(format!(
            "{label}: message bits do not encode the claimed amount {}",
            aw.amount
        )));
    }

    let params = channel_regev_params();
    let delta = F::from_u32(params.delta());
    let r: Vec<F> = w.r.iter().map(|&x| centered_to_field(x as i64)).collect();
    let e1: Vec<F> = w
        .e1u
        .iter()
        .zip(&w.e1v)
        .map(|(&u, &v)| F::from_u8(u) - F::from_u8(v))
        .collect();
    let e2: Vec<F> = w
        .e2u
        .iter()
        .zip(&w.e2v)
        .map(|(&u, &v)| F::from_u8(u) - F::from_u8(v))
        .collect();
    let dm: Vec<F> = w.m.iter().map(|&b| delta * F::from_u8(b)).collect();

    // c1 + (x^n + 1)·k1 = a·r + e1  over Z_q[x] (full degree-<2n comparison).
    if !ring_identity_holds(&pk.a, &r, &e1, &ct.c1, &w.k1) {
        return Err(RegevError::InvalidWitness(format!(
            "{label}: c1 ring identity does not hold for the supplied witness"
        )));
    }
    // c2 + (x^n + 1)·k2 = b·r + e2 + Δ·m.
    let e2_dm: Vec<F> = e2.iter().zip(&dm).map(|(&x, &y)| x + y).collect();
    if !ring_identity_holds(&pk.b, &r, &e2_dm, &ct.c2, &w.k2) {
        return Err(RegevError::InvalidWitness(format!(
            "{label}: c2 ring identity does not hold for the supplied witness"
        )));
    }
    Ok(())
}

/// Checks `key·r + addend == ct + (x^n + 1)·k` coefficient-wise over `Z_q[x]`, degree < 2n.
/// Schoolbook O(n²), currently n = 2048; this native precheck is a material prover cost.
fn ring_identity_holds(key: &[F], r: &[F], addend: &[F], ct: &[F], k: &[F]) -> bool {
    let n = key.len();
    let mut lhs = F::zero_vec(2 * n);
    for i in 0..n {
        for j in 0..n {
            lhs[i + j] += key[i] * r[j];
        }
    }
    for i in 0..n {
        lhs[i] += addend[i];
    }
    let mut rhs = F::zero_vec(2 * n);
    for i in 0..n {
        rhs[i] = ct[i] + k[i];
        rhs[n + i] += k[i];
    }
    lhs == rhs
}

// ---------------------------------------------------------------------------
// Generic single-instance prove/verify plumbing
// ---------------------------------------------------------------------------

/// Upper bound on the serialized size of any proof this module verifies.
///
/// SECURITY (Immunefi #105020): the forged proofs of that report were 220–670 MB — their bulk
/// was "random codeword" openings of arbitrary length — and the verifiers decoded whatever they
/// were handed. Every length inside a proof is now pinned by the verifying key, and this bound
/// stops an oversized input before it is decoded at all. Honest Production proofs are a few
/// hundred KiB (hash signature ≈ 0.2 MiB, the widest Regev statement well below 1 MiB).
pub const MAX_REGEV_PROOF_BYTES: usize = 4 * 1024 * 1024;

/// Decodes a proof, accepting exactly ONE byte string per proof object.
///
/// SECURITY (Immunefi #105020, sibling shape freedom): `postcard::from_bytes` ignores trailing
/// bytes and the element decoders may accept more than one spelling of a value, so the same
/// proof had many accepted encodings. A proof travels inside signed / hashed payloads
/// (`sender_hash_sig`, `channel_update_zkp`), where a second spelling of the same proof is a
/// malleability handle. The decoded proof must re-encode to the bytes that were supplied.
fn decode_proof(proof_bytes: &[u8]) -> Result<BatchProof<RegevZkStarkConfig>, RegevError> {
    if proof_bytes.len() > MAX_REGEV_PROOF_BYTES {
        return Err(RegevError::ProofCodec(format!(
            "proof of {} bytes exceeds the {MAX_REGEV_PROOF_BYTES}-byte limit",
            proof_bytes.len()
        )));
    }
    let proof: BatchProof<RegevZkStarkConfig> =
        postcard::from_bytes(proof_bytes).map_err(|e| RegevError::ProofCodec(e.to_string()))?;
    let canonical =
        postcard::to_allocvec(&proof).map_err(|e| RegevError::ProofCodec(e.to_string()))?;
    if canonical != proof_bytes {
        return Err(RegevError::ProofCodec(
            "non-canonical proof encoding (trailing bytes or an alternative spelling)".to_string(),
        ));
    }
    Ok(proof)
}

fn prove_one<A>(
    config: &RegevZkStarkConfig,
    air: &A,
    trace: &RowMajorMatrix<F>,
    public_values: Vec<F>,
) -> Result<Vec<u8>, RegevError>
where
    A: Clone
        + LookupAir<F>
        + Air<SymbolicAirBuilder<F, Challenge>>
        + for<'a> Air<ProverConstraintFolderWithLookups<'a, RegevZkStarkConfig>>
        + for<'a> Air<DebugConstraintBuilder<'a, F, Challenge>>,
{
    regev_plonky3::init_thread_pool();
    // SECURITY (Immunefi #104925 / #104944): never prove a trace the config cannot hide. The
    // heights used by this module are checked at compile time; this is the run-time backstop
    // for any other caller, reported as an error instead of the PCS's panic.
    let min_height = config.pcs().min_blinding_rows(CHALLENGE_DIMENSION);
    if trace.height() < min_height {
        return Err(RegevError::InvalidWitness(format!(
            "trace height {} is below the zero-knowledge minimum {min_height} of this config",
            trace.height()
        )));
    }
    let lookups = air.clone().get_lookups();
    let instances = vec![StarkInstance {
        air,
        trace,
        public_values,
        lookups,
    }];
    let prover_data = ProverData::from_instances(config, &instances);
    let proof = stark::prove_batch(config, &instances, &prover_data);
    postcard::to_allocvec(&proof).map_err(|e| RegevError::ProofCodec(e.to_string()))
}

/// Deserializes and verifies one dual-key instance; on success returns the shared evaluation
/// challenge `z` and the proof (for the published-evaluation comparison).
///
/// Shape checks (`degree_bits`, published-evaluation count) run BEFORE `verify_batch` so an
/// adversarial proof cannot reach huge-domain construction or out-of-bounds indexing.
fn verify_one<A>(
    config: &RegevZkStarkConfig,
    mut air: A,
    proof_bytes: &[u8],
    public_values: Vec<F>,
    num_published: usize,
) -> Result<(Challenge, BatchProof<RegevZkStarkConfig>), RegevError>
where
    A: Clone
        + LookupAir<F>
        + Air<SymbolicAirBuilder<F, Challenge>>
        + for<'a> Air<VerifierConstraintFolderWithLookups<'a, RegevZkStarkConfig>>,
{
    regev_plonky3::init_thread_pool();
    let proof = decode_proof(proof_bytes)?;

    // SECURITY: the Horner argument identifies "the polynomial" with "the trace column", so the
    // trace height must equal the ring dimension; reject before building any FRI domain.
    let params = channel_regev_params();
    let expected_db = params.log_n() + config.is_zk();
    if proof.degree_bits.len() != 1 || proof.degree_bits[0] != expected_db {
        return Err(RegevError::ProofVerification(
            "proof shape: expected one instance with trace height == ring dimension".to_string(),
        ));
    }
    if proof.global_lookup_data.len() != 1 || proof.global_lookup_data[0].len() != num_published {
        return Err(RegevError::ProofVerification(format!(
            "proof shape: expected {num_published} published evaluations"
        )));
    }

    let lookups = air.get_lookups();
    let airs = vec![air];
    let common = CommonData::new(None, vec![lookups]);
    let pvs = vec![public_values];

    let challenges = stark::verify_batch(config, &airs, &proof, &pvs, &common)
        .map_err(|e| RegevError::ProofVerification(format!("{e:?}")))?;
    let z = challenges[0][0];
    Ok((z, proof))
}

// ---------------------------------------------------------------------------
// STEP 0 PoC: bare Poseidon2-BabyBear permutation through the batch-stark backend
// ---------------------------------------------------------------------------

/// Prove a bare Poseidon2-BabyBear permutation trace (no public values) through the regev
/// `test_config()` batch-stark backend. Used by the P3 de-risk PoC only.
pub fn prove_poseidon2_poc(trace: &RowMajorMatrix<F>) -> Result<Vec<u8>, RegevError> {
    let air = super::hash_sig::NoLookupPoseidon2Air::new();
    prove_one(&zk_test_config(), &air, trace, Vec::new())
}

/// Verify a PoC Poseidon2 permutation proof. The shape check inside `verify_one` is specific to
/// the dual-key AIRs, so this PoC path calls `verify_batch` directly via a minimal helper.
pub fn verify_poseidon2_poc(proof_bytes: &[u8]) -> Result<(), RegevError> {
    regev_plonky3::init_thread_pool();
    let mut air = super::hash_sig::NoLookupPoseidon2Air::new();
    let proof = decode_proof(proof_bytes)?;
    let lookups = air.get_lookups();
    let airs = vec![air];
    let common = CommonData::new(None, vec![lookups]);
    let pvs: Vec<Vec<F>> = vec![Vec::new()];
    stark::verify_batch(&zk_test_config(), &airs, &proof, &pvs, &common)
        .map_err(|e| RegevError::ProofVerification(format!("{e:?}")))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// P3-3: Poseidon2 hash-signature prove / verify (standalone binding AIR)
// ---------------------------------------------------------------------------

/// Prove the Poseidon2-BabyBear hash signature for `(sk, m)`: knowledge of `sk_b` such that
/// `pk_b = Poseidon2([DOMAIN_PK_B] ‖ sk_b)` and `sig_b = Poseidon2_sponge([DOMAIN_SIG_B] ‖ sk_b ‖
/// m)`, with public values `[pk_b ‖ m]` ([`Poseidon2HashSigAir`]). Returns the postcard-serialized
/// proof and its public values (the caller binds the PVs to the channel-tx digest off-chain, P3-5).
pub fn prove_hash_sig(
    level: RegevSecurityLevel,
    sk: &super::hash_sig::BabyBearSecretKey,
    m_limbs: &[F; super::hash_sig::MSG_LIMBS],
) -> Result<(Vec<u8>, Vec<F>), RegevError> {
    let (trace, pvs, _sig_b) = super::hash_sig::generate_hash_sig_trace(sk, m_limbs);
    let air = super::hash_sig::Poseidon2HashSigAir::new();
    let proof = prove_one(&level.config(), &air, &trace, pvs.clone())?;
    Ok((proof, pvs))
}

/// Test-only: prove the hash-sig AIR from an arbitrary (possibly adversarially crafted) trace,
/// at the `Test` security level. Used by the padding-forgery negative test to splice a foreign
/// permutation into a padding row and confirm the binding still holds.
#[doc(hidden)]
pub fn prove_one_test_hash_sig(
    trace: &RowMajorMatrix<F>,
    public_values: Vec<F>,
) -> Result<Vec<u8>, RegevError> {
    let air = super::hash_sig::Poseidon2HashSigAir::new();
    prove_one(&zk_test_config(), &air, trace, public_values)
}

/// Verify a Poseidon2 hash-signature proof against the supplied public values `[pk_b ‖ m]`.
///
/// SECURITY: the public values are caller-supplied (the off-chain verifier recomputes `pk_b` from
/// the registered `MemberLeaf` and `m` from the channel-tx digest, P3-5). They are absorbed into
/// the Fiat-Shamir transcript by `verify_batch`, so a proof for a different `(pk_b, m)` is
/// rejected.
pub fn verify_hash_sig(
    level: RegevSecurityLevel,
    proof_bytes: &[u8],
    public_values: &[F],
) -> Result<(), RegevError> {
    regev_plonky3::init_thread_pool();
    if public_values.len() != super::hash_sig::HASH_SIG_NUM_PV {
        return Err(RegevError::ProofVerification(format!(
            "hash-sig: expected {} public values, got {}",
            super::hash_sig::HASH_SIG_NUM_PV,
            public_values.len()
        )));
    }
    let config = level.config();
    let mut air = super::hash_sig::Poseidon2HashSigAir::new();
    let proof = decode_proof(proof_bytes)?;
    // SECURITY (shape check, mirrors `verify_one`): pin the instance count and trace height BEFORE
    // `verify_batch`, so a malformed-height proof is rejected early rather than reaching FRI-domain
    // construction. The hash-sig trace is exactly `HASH_SIG_HEIGHT` rows (one instance).
    let expected_db = super::hash_sig::HASH_SIG_HEIGHT.trailing_zeros() as usize + config.is_zk();
    if proof.degree_bits.len() != 1 || proof.degree_bits[0] != expected_db {
        return Err(RegevError::ProofVerification(
            "hash-sig: proof shape: expected one instance with trace height == HASH_SIG_HEIGHT"
                .to_string(),
        ));
    }
    let lookups = air.get_lookups();
    let airs = vec![air];
    let common = CommonData::new(None, vec![lookups]);
    let pvs: Vec<Vec<F>> = vec![public_values.to_vec()];
    stark::verify_batch(&config, &airs, &proof, &pvs, &common)
        .map_err(|e| RegevError::ProofVerification(format!("{e:?}")))?;
    Ok(())
}

/// Horner evaluation of a base-field coefficient vector at the extension-field point `z`.
fn eval_at(coeffs: impl DoubleEndedIterator<Item = F>, z: Challenge) -> Challenge {
    coeffs
        .rev()
        .fold(Challenge::ZERO, |acc, c| acc * z + Challenge::from(c))
}

/// The expected published evaluations in lookup order: `a_s, b_s, a_r, b_r`, then per
/// ciphertext `c1, c2` and — where `shape.expose_m[j]` — the message polynomial, which for the
/// exposed E-2 deltas is `encode_amount(amount)`.
#[cfg(test)]
fn expected_published_evals(
    shape: &AirShape,
    sender_pk: &UpstreamPublicKey,
    recipient_pk: &UpstreamPublicKey,
    cts: &[&UpstreamCiphertext],
    exposed_m: Option<&[F]>,
    z: Challenge,
) -> Vec<Challenge> {
    let ev = |coeffs: &[F]| eval_at(coeffs.iter().copied(), z);
    let mut expected = vec![
        ev(&sender_pk.a),
        ev(&sender_pk.b),
        ev(&recipient_pk.a),
        ev(&recipient_pk.b),
    ];
    for (j, ct) in cts.iter().enumerate() {
        expected.push(ev(&ct.c1));
        expected.push(ev(&ct.c2));
        if shape.expose_m[j] {
            expected.push(ev(
                exposed_m.expect("shape exposes m but no public message supplied")
            ));
        }
    }
    expected
}

/// Outer binding: compare the proof's published evaluations against the statement, positionally
/// (the j-th published value is pinned in-circuit to the j-th global lookup's running
/// evaluation, so positional matching is sound — same argument as upstream `verify_transfers`).
fn check_published_evals(
    proof: &BatchProof<RegevZkStarkConfig>,
    expected: &[Challenge],
) -> Result<(), RegevError> {
    let data = &proof.global_lookup_data[0];
    debug_assert_eq!(data.len(), expected.len(), "checked in verify_one");
    for (j, want) in expected.iter().enumerate() {
        if data[j].expected_cumulated != *want {
            return Err(RegevError::ProofVerification(format!(
                "published evaluation {j} does not match the claimed statement"
            )));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// E-1 prove / verify
// ---------------------------------------------------------------------------

/// Prove E-1 channelTxZKP (detail2 §E-1): `before`/`after` well-formed under `sender_pk`,
/// `enc_amount` well-formed under `recipient_pk`, and `before = after + amount` over the
/// integers. Refuses (no panic) if any witness is inconsistent with its ciphertext or the
/// conservation law is violated (including `before < amount`).
#[cfg(test)]
pub fn prove_channel_tx(
    level: RegevSecurityLevel,
    sender_pk: &RegevPk,
    recipient_pk: &RegevPk,
    before: (&RegevCiphertext, &AmountWitness),
    enc_amount: (&RegevCiphertext, &AmountWitness),
    after: (&RegevCiphertext, &AmountWitness),
) -> Result<Vec<u8>, RegevError> {
    prove_dual_key_transfer(
        level,
        CHANNEL_TX_ZKP_DOMAIN,
        sender_pk,
        recipient_pk,
        before,
        enc_amount,
        after,
    )
}

/// Domain-parameterized E-1 prover. Private: only `prove_channel_tx` (and the purpose-binding
/// adversarial test) call this.
#[cfg(test)]
fn prove_dual_key_transfer(
    level: RegevSecurityLevel,
    domain: u32,
    sender_pk: &RegevPk,
    recipient_pk: &RegevPk,
    before: (&RegevCiphertext, &AmountWitness),
    enc_amount: (&RegevCiphertext, &AmountWitness),
    after: (&RegevCiphertext, &AmountWitness),
) -> Result<Vec<u8>, RegevError> {
    let spk = to_upstream_pk(sender_pk)?;
    let rpk = to_upstream_pk(recipient_pk)?;
    let cts = [
        to_upstream_ct(before.0)?,
        to_upstream_ct(enc_amount.0)?,
        to_upstream_ct(after.0)?,
    ];

    check_amount_witness(&spk, &cts[0], before.1, "before")?;
    check_amount_witness(&rpk, &cts[1], enc_amount.1, "enc_amount")?;
    check_amount_witness(&spk, &cts[2], after.1, "after")?;

    // Conservation over u64 — equivalent to the in-circuit 128-bit ripple carry because each
    // message vector equals encode_amount(u64) (checked above; bits 64..128 are zero).
    match after.1.amount.checked_add(enc_amount.1.amount) {
        Some(sum) if sum == before.1.amount => {}
        _ => {
            return Err(RegevError::InvalidWitness(format!(
                "conservation violated: before ({}) != after ({}) + amount ({})",
                before.1.amount, after.1.amount, enc_amount.1.amount
            )));
        }
    }

    let params = channel_regev_params();
    let air = DualKeyTransferAir::new(REGEV_N, F::from_u32(params.delta()));
    let ct_refs = [&cts[0], &cts[1], &cts[2]];
    let trace = generate_dual_key_trace(
        &E1_SHAPE,
        &spk,
        &rpk,
        &ct_refs,
        &[&before.1.witness, &enc_amount.1.witness, &after.1.witness],
    );
    let pvs = dual_key_public_values(domain, &[], &spk, &rpk, &ct_refs);
    prove_one(&level.config(), &air, &trace, pvs)
}

/// Verify E-1 channelTxZKP against the claimed statement. Validates all keys and ciphertexts
/// canonically BEFORE touching the proof bytes.
#[cfg(test)]
pub fn verify_channel_tx(
    level: RegevSecurityLevel,
    sender_pk: &RegevPk,
    recipient_pk: &RegevPk,
    before: &RegevCiphertext,
    enc_amount: &RegevCiphertext,
    after: &RegevCiphertext,
    proof: &[u8],
) -> Result<(), RegevError> {
    // Canonicality first: a non-canonical statement is rejected before any proof work.
    let spk = to_upstream_pk(sender_pk)?;
    let rpk = to_upstream_pk(recipient_pk)?;
    let cts = [
        to_upstream_ct(before)?,
        to_upstream_ct(enc_amount)?,
        to_upstream_ct(after)?,
    ];
    let ct_refs = [&cts[0], &cts[1], &cts[2]];

    let config = level.config();
    let params = channel_regev_params();
    let air = DualKeyTransferAir::new(REGEV_N, F::from_u32(params.delta()));
    // SECURITY: the verifier rebuilds the public values itself, with ITS purpose domain word —
    // a proof generated for any other purpose diverges the transcript and fails (F2-B).
    let pvs = dual_key_public_values(CHANNEL_TX_ZKP_DOMAIN, &[], &spk, &rpk, &ct_refs);
    let (z, proof) = verify_one(&config, air, proof, pvs, E1_SHAPE.num_published_evals())?;

    let expected = expected_published_evals(&E1_SHAPE, &spk, &rpk, &ct_refs, None, z);
    check_published_evals(&proof, &expected)
}

// ---------------------------------------------------------------------------
// E-2 prove / verify
// ---------------------------------------------------------------------------

/// Prove E-2 channelUpdateZKP (detail2 §E-2 + §N-4): `before`/`after`/`sender_delta` well-formed
/// under `sender_pk`, `receiver_delta` well-formed under `recipient_pk`, `before = after +
/// amount`, and both deltas encrypt exactly the public `amount`. `token_index` is the BASE-layer
/// token this update moves (TM-6): it is absorbed as its own public value under the "IMU2"
/// domain, so a proof for token A can never verify against a statement claiming token B.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub fn prove_channel_update(
    level: RegevSecurityLevel,
    sender_pk: &RegevPk,
    recipient_pk: &RegevPk,
    before: (&RegevCiphertext, &AmountWitness),
    after: (&RegevCiphertext, &AmountWitness),
    sender_delta: (&RegevCiphertext, &AmountWitness),
    receiver_delta: (&RegevCiphertext, &AmountWitness),
    amount: u64,
    token_index: u32,
) -> Result<Vec<u8>, RegevError> {
    let spk = to_upstream_pk(sender_pk)?;
    let rpk = to_upstream_pk(recipient_pk)?;
    let cts = [
        to_upstream_ct(before.0)?,
        to_upstream_ct(after.0)?,
        to_upstream_ct(sender_delta.0)?,
        to_upstream_ct(receiver_delta.0)?,
    ];

    check_amount_witness(&spk, &cts[0], before.1, "before")?;
    check_amount_witness(&spk, &cts[1], after.1, "after")?;
    check_amount_witness(&spk, &cts[2], sender_delta.1, "sender_delta")?;
    check_amount_witness(&rpk, &cts[3], receiver_delta.1, "receiver_delta")?;

    // Both deltas must encrypt exactly the public amount.
    if sender_delta.1.amount != amount || receiver_delta.1.amount != amount {
        return Err(RegevError::InvalidWitness(format!(
            "delta plaintexts (sender {}, receiver {}) do not match the public amount {amount}",
            sender_delta.1.amount, receiver_delta.1.amount
        )));
    }
    match after.1.amount.checked_add(amount) {
        Some(sum) if sum == before.1.amount => {}
        _ => {
            return Err(RegevError::InvalidWitness(format!(
                "conservation violated: before ({}) != after ({}) + amount ({amount})",
                before.1.amount, after.1.amount
            )));
        }
    }

    let params = channel_regev_params();
    let air = ChannelUpdateAir::new(REGEV_N, F::from_u32(params.delta()));
    let ct_refs = [&cts[0], &cts[1], &cts[2], &cts[3]];
    let trace = generate_dual_key_trace(
        &E2_SHAPE,
        &spk,
        &rpk,
        &ct_refs,
        &[
            &before.1.witness,
            &after.1.witness,
            &sender_delta.1.witness,
            &receiver_delta.1.witness,
        ],
    );
    let pvs = dual_key_public_values(
        CHANNEL_UPDATE_ZKP_DOMAIN,
        &e2_extra_pvs(amount, token_index),
        &spk,
        &rpk,
        &ct_refs,
    );
    prove_one(&level.config(), &air, &trace, pvs)
}

/// Verify E-2 channelUpdateZKP against the claimed statement (including the public `amount` and
/// the base `token_index`, both rebuilt by the VERIFIER — TM-6). Validates all keys and
/// ciphertexts canonically BEFORE touching the proof bytes.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub fn verify_channel_update(
    level: RegevSecurityLevel,
    sender_pk: &RegevPk,
    recipient_pk: &RegevPk,
    before: &RegevCiphertext,
    after: &RegevCiphertext,
    sender_delta: &RegevCiphertext,
    receiver_delta: &RegevCiphertext,
    amount: u64,
    token_index: u32,
    proof: &[u8],
) -> Result<(), RegevError> {
    let spk = to_upstream_pk(sender_pk)?;
    let rpk = to_upstream_pk(recipient_pk)?;
    let cts = [
        to_upstream_ct(before)?,
        to_upstream_ct(after)?,
        to_upstream_ct(sender_delta)?,
        to_upstream_ct(receiver_delta)?,
    ];
    let ct_refs = [&cts[0], &cts[1], &cts[2], &cts[3]];

    let config = level.config();
    let params = channel_regev_params();
    let air = ChannelUpdateAir::new(REGEV_N, F::from_u32(params.delta()));
    let pvs = dual_key_public_values(
        CHANNEL_UPDATE_ZKP_DOMAIN,
        &e2_extra_pvs(amount, token_index),
        &spk,
        &rpk,
        &ct_refs,
    );
    let (z, proof) = verify_one(&config, air, proof, pvs, E2_SHAPE.num_published_evals())?;

    // SECURITY (F2-C): pin both deltas' committed message polynomials to the public amount by
    // recomputing eval(encode_amount(amount), z) — see module docs for the soundness argument.
    let m_pub: Vec<F> = encode_amount(amount)
        .iter()
        .map(|&b| F::from_u8(b))
        .collect();
    let expected = expected_published_evals(&E2_SHAPE, &spk, &rpk, &ct_refs, Some(&m_pub), z);
    check_published_evals(&proof, &expected)
}

// ---------------------------------------------------------------------------
// Decryption core (shared by E-3 DecryptionAir and the BalanceRefresh RefreshAir)
// ---------------------------------------------------------------------------
//
// The core proves, for a public key `(a, b)` and a ciphertext `(c1, c2)` (all four public
// polynomials, evaluations published and recomputed by the verifier):
//
//   (1) Key binding at z:    b(z) = a(z)·s(z) + e_pk(z) − (z^n+1)·k_pk(z)
//                            with s ternary and e_pk = e_pk_u − e_pk_v, halves CBD(2)-ranged
//                            (exactly upstream keygen's `b = a·s + e` with `e = u − v`,
//                            `u, v ∈ {0,1,2}`).
//   (2) Decryption at z:     v(z) = c2(z) − c1(z)·s(z) + (z^n+1)·k_v(z)
//                            where `v` is a committed witness column (the canonical
//                            representative of `c2 − c1·s mod (x^n+1)`) and `k_v` the quotient
//                            of `c1·s`. Both identities are between polynomials of degree < 2n,
//                            so agreement at the post-commitment challenge `z` pins them with
//                            Schwartz-Zippel error < 2n/|EF| (same argument as the E-1/E-2 ring
//                            identities).
//   (3) Digit extraction:    per row, over the base field (i.e. mod q):
//                                v_i + Δ/2 = Δ·d_i + ns_i
//                            with d_i ∈ [0, 256) (8 boolean bit columns) and
//                            ns_i ∈ [0, Δ) the SHIFTED centered noise (ns = noise + Δ/2,
//                            noise ∈ [−Δ/2, Δ/2)).
//   (4) Normalization adder: per row, d_i + c_i = bit_i + 2·c_{i+1}, c_0 = 0, final carry 0 —
//                            binds Σ d_i·2^i == Σ bit_i·2^i over the integers, where `bit` is a
//                            boolean column holding the value's binary encoding (public and
//                            pinned to `encode_amount(amount)` for E-3; private and reused as
//                            the fresh-encryption message for the refresh).
//
// # Rounding convention and uniqueness/no-wrap analysis (constraint 3)
//
// Δ = floor(q/256) = 7_864_320 = 15·2^19, and q = 256·Δ + 1 (BabyBear). The decomposition is a
// FIELD equation mod q, which is exactly what makes negative noise on digit 0 work: the
// canonical `v` then sits near q and the equation wraps. Soundness rests on uniqueness mod q:
// if (d, ns) and (d', ns') both satisfy (3) for the same v, then
// Δ·(d−d') + (ns−ns') ≡ 0 (mod q) with |Δ·(d−d') + (ns−ns')| ≤ 255·Δ + (Δ−1) = 256·Δ − 1
// = q − 2 < q, so the difference is exactly 0 and Δ·(d−d') = ns'−ns with |ns'−ns| < Δ forces
// d = d', ns = ns'. The range ns ∈ [0, Δ) is therefore load-bearing: a plain 23-bit
// decomposition (range [0, 2^23) ⊋ [0, Δ)) would allow 255·Δ + 2^23 > q and an adversary could
// alias digit 0 as digit 255. We get the exact range from Δ = 15·2^19:
// ns = lo + (u + v)·2^19 with lo a 19-bit value and u, v two 3-bit values, so
// ns ≤ (2^19 − 1) + 14·2^19 = 15·2^19 − 1 = Δ − 1, and every ns ∈ [0, Δ) is reachable.
//
// Upstream `decrypt` rounds `digit = round(v·t/q) mod t`, whose digit boundaries sit at
// Δ·d − Δ/2 + d/256 — offset by < 1 from this core's boundaries at Δ·d − Δ/2. The two
// conventions agree everywhere except when the accumulated noise lands EXACTLY on a boundary
// (|noise| = Δ/2 ≈ 2^21.9), which is unreachable within the enforced noise budget
// (worst case after MAX_HOMO_ADDS_BEFORE_REFRESH = 64 additions: 64·514 ≈ 2^15, see
// `params.rs`); the prover still re-derives the value from the circuit's own decomposition and
// refuses if it disagrees with the claimed amount.
//
// # Carry-bound analysis (constraint 4)
//
// c_{i+1} = (d_i + c_i − bit_i)/2 with c_0 = 0, d_i ≤ 255, bit_i ∈ {0,1}. By induction
// c_i ≤ 254 ⇒ c_{i+1} ≤ floor((255 + 254)/2) = 254, so 254 is the exact fixed bound, and
// carries CAN exceed 127 for digits near 255 (c_2 can reach 191), so 8 boolean carry columns
// are required and sufficient. (Protocol digits stay ≤ 64, but the circuit must be sound for
// ANY d < 256 an adversarial prover commits.)

/// Message scaling factor `Δ = floor(q / 2^REGEV_PLAIN_BITS)` and its half, as plain u32
/// (compile-time checked against the upstream parameter set).
const DELTA_U32: u32 = REGEV_Q >> REGEV_PLAIN_BITS;
const HALF_DELTA_U32: u32 = DELTA_U32 / 2;

/// Bits of the per-row digit (`d ∈ [0, 2^REGEV_PLAIN_BITS)`).
const DIGIT_BITS: usize = REGEV_PLAIN_BITS;
/// Bits of the low limb of the shifted-noise decomposition.
const NOISE_LO_BITS: usize = 19;
/// Bits of each of the two high-limb halves (`u, v ∈ [0, 7]`, `u + v ∈ [0, 14]`).
const NOISE_HI_HALF_BITS: usize = 3;
/// Bits of the normalization carry (tight bound 254, see the carry-bound analysis above).
const CARRY_BITS: usize = 8;

// SECURITY: the whole digit-extraction soundness argument is arithmetic on these exact values;
// pin them at compile time so a parameter change cannot silently invalidate it.
const _: () = {
    assert!(DELTA_U32 == 7_864_320);
    assert!(DELTA_U32 % 2 == 0);
    // q = 256·Δ + 1 — the no-wrap bound 255·Δ + (Δ − 1) = q − 2 < q.
    assert!(256 * (DELTA_U32 as u64) + 1 == REGEV_Q as u64);
    // Δ = 15·2^19 — the shifted-noise decomposition covers exactly [0, Δ).
    assert!(DELTA_U32 as u64 == 15 << NOISE_LO_BITS);
    assert!((1 << NOISE_LO_BITS) - 1 + 14 * (1 << NOISE_LO_BITS) == DELTA_U32 as u64 - 1);
};

// Decryption-core main columns (shared layout; `RefreshAir` appends encryption columns).
const DEC_A: usize = 0;
const DEC_B: usize = 1;
const DEC_C1: usize = 2;
const DEC_C2: usize = 3;
const DEC_S: usize = 4;
const DEC_EPK_U: usize = 5;
const DEC_EPK_V: usize = 6;
const DEC_K_PK: usize = 7;
const DEC_V: usize = 8;
const DEC_K_V: usize = 9;
const DEC_D_BITS: usize = 10;
const DEC_NOISE_LO: usize = DEC_D_BITS + DIGIT_BITS;
const DEC_NOISE_U: usize = DEC_NOISE_LO + NOISE_LO_BITS;
const DEC_NOISE_V: usize = DEC_NOISE_U + NOISE_HI_HALF_BITS;
const DEC_BIT: usize = DEC_NOISE_V + NOISE_HI_HALF_BITS;
const DEC_CARRY: usize = DEC_BIT + 1;
const DEC_CORE_COLS: usize = DEC_CARRY + CARRY_BITS;

// RefreshAir extra main columns: the fresh ciphertext and its encryption witness (message
// column intentionally ABSENT — the core's `DEC_BIT` column is the message).
const RF_C1_NEW: usize = DEC_CORE_COLS;
const RF_C2_NEW: usize = RF_C1_NEW + 1;
const RF_R: usize = RF_C2_NEW + 1;
const RF_E1U: usize = RF_R + 1;
const RF_E1V: usize = RF_E1U + 1;
const RF_E2U: usize = RF_E1V + 1;
const RF_E2V: usize = RF_E2U + 1;
const RF_K1: usize = RF_E2V + 1;
const RF_K2: usize = RF_K1 + 1;
// The two columns of the u64 range check on the hidden bit column (row counter, selector): the
// same construction as `DecShape::range_cnt_col` / `DecShape::range_sel_col`.
const RF_RANGE_CNT: usize = RF_K2 + 1;
const RF_RANGE_SEL: usize = RF_RANGE_CNT + 1;
const RF_COLS: usize = RF_RANGE_SEL + 1;

// Decrypted dual-key AIRs (`DecryptedDualKeyAir`): the decryption core opens `before` under the
// SENDER key `(a, b)`; then come the recipient key pair, `num_cts` E-1-style fresh ciphertext
// blocks (`OFF_*` offsets, `CT_COLS` wide, each WITH its own message column), the
// conservation carry, and the two columns of the u64 range check (row counter, selector).
// The core's `DEC_BIT` column is `m_before`.
const DD_A_R: usize = DEC_CORE_COLS;
const DD_B_R: usize = DD_A_R + 1;
const DD_CT_BASE: usize = DD_B_R + 1;

/// Rows that carry an amount bit (one bit of a u64 per coefficient, D1); every hidden plaintext
/// of a decrypted dual-key statement is zero on all rows from this one up.
const AMOUNT_BITS: usize = u64::BITS as usize;

/// Static shape of a decrypted dual-key statement (mirrors [`AirShape`] for the E-1/E-2
/// family): how many fresh ciphertext blocks follow the decryption core, which of them bind to
/// the recipient key, which message evaluations are published, and which two blocks the
/// conservation chain `m_before = m_after + m_delta` runs over (`m_before` is always the core's
/// normalized bit column).
#[derive(Clone, Copy, Debug)]
struct DecShape {
    num_cts: usize,
    recipient_ct: &'static [bool],
    expose_m: &'static [bool],
    carry_after: usize,
    carry_delta: usize,
}

impl DecShape {
    const fn ct_col(&self, j: usize) -> usize {
        DD_CT_BASE + j * CT_COLS
    }

    const fn carry_col(&self) -> usize {
        self.ct_col(self.num_cts)
    }

    /// Row counter of the u64 range check: `i` on row `i`.
    const fn range_cnt_col(&self) -> usize {
        self.carry_col() + 1
    }

    /// Selector of the u64 range check: 0 on the `AMOUNT_BITS` amount rows, 1 on every row
    /// above them.
    const fn range_sel_col(&self) -> usize {
        self.carry_col() + 2
    }

    const fn num_cols(&self) -> usize {
        self.range_sel_col() + 1
    }

    const fn ct_aux(&self, j: usize) -> usize {
        DDAUX_CT_BASE + j * CT_AUX
    }

    /// `[domain] ++ extra ++ a_s ++ b_s ++ c1_before ++ c2_before ++ a_r ++ b_r
    ///  ++ (c1, c2)×num_cts`.
    const fn num_public_values(&self, n: usize, num_extra: usize) -> usize {
        1 + num_extra + (6 + 2 * self.num_cts) * n
    }

    /// Published (`Kind::Global`) evaluations, in lookup order: the core's `a, b, c1, c2`, then
    /// `a_r, b_r`, then per block `c1, c2` (+ `m` where exposed).
    fn num_published_evals(&self) -> usize {
        6 + 2 * self.num_cts + self.expose_m.iter().filter(|&&e| e).count()
    }
}

/// Decrypted send (the E-1 statement shape): blocks `after` (sender) and `enc_amount`
/// (recipient); no message evaluation is published — balance and amount are secret.
const DS_SHAPE: DecShape = DecShape {
    num_cts: 2,
    recipient_ct: &[false, true],
    expose_m: &[false, false],
    carry_after: 0,
    carry_delta: 1,
};

/// Decrypted update (the E-2 statement shape): blocks `after` (sender), `sender_delta`
/// (sender, `m` published), `receiver_delta` (recipient, `m` published); conservation
/// `before = after + sender_delta`, and both deltas are pinned to the PUBLIC amount by the
/// verifier exactly as in E-2 (F2-C).
const DU_SHAPE: DecShape = DecShape {
    num_cts: 3,
    recipient_ct: &[false, false, true],
    expose_m: &[false, true, true],
    carry_after: 0,
    carry_delta: 1,
};

// Aux (permutation) columns, in lookup order (= position in the spec lists below).
const DAUX_A: usize = 0;
const DAUX_B: usize = 1;
const DAUX_C1: usize = 2;
const DAUX_C2: usize = 3;
const DAUX_S: usize = 4;
const DAUX_EPK: usize = 5;
const DAUX_K_PK: usize = 6;
const DAUX_V: usize = 7;
const DAUX_K_V: usize = 8;
const DAUX_BIT: usize = 9;
const DEC_CORE_AUX: usize = 10;
const RFAUX_C1_NEW: usize = DEC_CORE_AUX;
const RFAUX_C2_NEW: usize = RFAUX_C1_NEW + 1;
const RFAUX_R: usize = RFAUX_C2_NEW + 1;
const RFAUX_E1: usize = RFAUX_R + 1;
const RFAUX_E2: usize = RFAUX_E1 + 1;
const RFAUX_K1: usize = RFAUX_E2 + 1;
const RFAUX_K2: usize = RFAUX_K1 + 1;
// Decrypted dual-key aux columns (lookup order): decryption core, `a_r`, `b_r`, then one
// E-1-style block (`AOFF_*` offsets, `CT_AUX` wide) per fresh ciphertext.
const DDAUX_A_R: usize = DEC_CORE_AUX;
const DDAUX_B_R: usize = DDAUX_A_R + 1;
const DDAUX_CT_BASE: usize = DDAUX_B_R + 1;

/// Published (`Kind::Global`) evaluations of E-3, in lookup order:
/// `a, b, c1, c2, amount-bits`.
const DEC_NUM_PUBLISHED: usize = 5;
/// Published evaluations of the refresh, in lookup order:
/// `a, b, c1_old, c2_old, c1_new, c2_new` — the bit column stays `Kind::Local` (see the privacy
/// note in the module docs).
const RF_NUM_PUBLISHED: usize = 6;

fn main_col_expr<Fld: Field>(c: usize) -> Vec<Vec<SymbolicExpression<Fld>>> {
    vec![vec![
        SymbolicVariable::<Fld>::new(BaseEntry::Main { offset: 0 }, c).into(),
    ]]
}

fn main_diff_expr<Fld: Field>(u: usize, v: usize) -> Vec<Vec<SymbolicExpression<Fld>>> {
    let var = |c: usize| SymbolicVariable::<Fld>::new(BaseEntry::Main { offset: 0 }, c);
    vec![vec![var(u) - var(v)]]
}

fn specs_to_lookups<Fld: Field>(
    specs: Vec<(Kind, Vec<Vec<SymbolicExpression<Fld>>>)>,
) -> Vec<Lookup<Fld>> {
    specs
        .into_iter()
        .enumerate()
        .map(|(aux, (kind, element_exprs))| Lookup {
            kind,
            element_exprs,
            multiplicities_exprs: vec![],
            columns: vec![aux],
        })
        .collect()
}

/// The decryption core's evaluation arguments. `expose_bit` selects whether the normalized bit
/// column's evaluation is published (E-3: yes, pinned to the public amount by the verifier) or
/// kept hidden (refresh: the bit column is the SECRET balance — publishing its evaluation would
/// be a plaintext-confirmation oracle, see the module docs).
fn decryption_core_lookup_specs<Fld: Field>(
    expose_bit: bool,
) -> Vec<(Kind, Vec<Vec<SymbolicExpression<Fld>>>)> {
    let bit_kind = if expose_bit {
        Kind::Global("eval:amount_bits".to_string())
    } else {
        Kind::Local
    };
    vec![
        (Kind::Global("eval:a".to_string()), main_col_expr(DEC_A)),
        (Kind::Global("eval:b".to_string()), main_col_expr(DEC_B)),
        (Kind::Global("eval:c1".to_string()), main_col_expr(DEC_C1)),
        (Kind::Global("eval:c2".to_string()), main_col_expr(DEC_C2)),
        (Kind::Local, main_col_expr(DEC_S)),
        (Kind::Local, main_diff_expr(DEC_EPK_U, DEC_EPK_V)),
        (Kind::Local, main_col_expr(DEC_K_PK)),
        (Kind::Local, main_col_expr(DEC_V)),
        (Kind::Local, main_col_expr(DEC_K_V)),
        (bit_kind, main_col_expr(DEC_BIT)),
    ]
}

fn refresh_lookup_specs<Fld: Field>() -> Vec<(Kind, Vec<Vec<SymbolicExpression<Fld>>>)> {
    let mut specs = decryption_core_lookup_specs(false);
    specs.extend([
        (
            Kind::Global("eval:c1_new".to_string()),
            main_col_expr(RF_C1_NEW),
        ),
        (
            Kind::Global("eval:c2_new".to_string()),
            main_col_expr(RF_C2_NEW),
        ),
        (Kind::Local, main_col_expr(RF_R)),
        (Kind::Local, main_diff_expr(RF_E1U, RF_E1V)),
        (Kind::Local, main_diff_expr(RF_E2U, RF_E2V)),
        (Kind::Local, main_col_expr(RF_K1)),
        (Kind::Local, main_col_expr(RF_K2)),
    ]);
    specs
}

fn decrypted_dual_key_lookup_specs<Fld: Field>(
    shape: &DecShape,
) -> Vec<(Kind, Vec<Vec<SymbolicExpression<Fld>>>)> {
    // SECURITY: `expose_bit = false` — the core's bit column is the secret balance.
    let mut specs = decryption_core_lookup_specs(false);
    specs.extend([
        (Kind::Global("eval:a_r".to_string()), main_col_expr(DD_A_R)),
        (Kind::Global("eval:b_r".to_string()), main_col_expr(DD_B_R)),
    ]);
    for j in 0..shape.num_cts {
        let base = shape.ct_col(j);
        let m_kind = if shape.expose_m[j] {
            // SECURITY: publishing m(z) is only sound privacy-wise when the plaintext is public
            // by design (the decrypted update's deltas, whose plaintext is the public amount).
            Kind::Global(format!("eval:m:ct{j}"))
        } else {
            Kind::Local
        };
        specs.extend([
            (
                Kind::Global(format!("eval:c1:ct{j}")),
                main_col_expr(base + OFF_C1),
            ),
            (
                Kind::Global(format!("eval:c2:ct{j}")),
                main_col_expr(base + OFF_C2),
            ),
            (Kind::Local, main_col_expr(base + OFF_R)),
            (Kind::Local, main_diff_expr(base + OFF_E1U, base + OFF_E1V)),
            (Kind::Local, main_diff_expr(base + OFF_E2U, base + OFF_E2V)),
            (m_kind, main_col_expr(base + OFF_M)),
            (Kind::Local, main_col_expr(base + OFF_K1)),
            (Kind::Local, main_col_expr(base + OFF_K2)),
        ]);
    }
    specs
}

/// `(z^n + 1)` from the shared evaluation challenge (n a power of two).
fn zn_plus_one<AB: PermutationAirBuilder>(builder: &mut AB, n: usize) -> AB::ExprEF {
    let z: AB::ExprEF = builder.permutation_randomness()[0].into();
    let mut zn = z;
    for _ in 0..n.trailing_zeros() {
        zn = zn.clone() * zn;
    }
    zn + AB::ExprEF::ONE
}

/// Constraint body of the decryption core (constraints (1)–(4) of the section header).
fn eval_decryption_core<AB>(builder: &mut AB, n: usize, delta: AB::F, half_delta: AB::F)
where
    AB: PermutationAirBuilder,
{
    let main = builder.main();
    let local: &[AB::Var] = main.current_slice();
    let next: &[AB::Var] = main.next_slice();

    // --- Smallness: s ternary, e_pk halves CBD(2) (upstream keygen encoding) ----------------
    let s_expr: AB::Expr = local[DEC_S].into();
    builder
        .assert_zero(s_expr.clone() * (s_expr.clone() - AB::Expr::ONE) * (s_expr + AB::Expr::ONE));
    for off in [DEC_EPK_U, DEC_EPK_V] {
        let x: AB::Expr = local[off].into();
        builder.assert_zero(x.clone() * (x.clone() - AB::Expr::ONE) * (x - AB::Expr::TWO));
    }

    // --- Booleanity of every bit column ------------------------------------------------------
    for c in (DEC_D_BITS..DEC_D_BITS + DIGIT_BITS)
        .chain(DEC_NOISE_LO..DEC_NOISE_LO + NOISE_LO_BITS)
        .chain(DEC_NOISE_U..DEC_NOISE_U + NOISE_HI_HALF_BITS)
        .chain(DEC_NOISE_V..DEC_NOISE_V + NOISE_HI_HALF_BITS)
        .chain([DEC_BIT])
        .chain(DEC_CARRY..DEC_CARRY + CARRY_BITS)
    {
        let x: AB::Expr = local[c].into();
        builder.assert_bool(x);
    }

    let pow2 = |j: usize| AB::Expr::from(AB::F::from_u32(1u32 << j));
    let wsum = |vars: &[AB::Var], base: usize, count: usize| -> AB::Expr {
        (0..count).fold(AB::Expr::ZERO, |acc, j| {
            acc + Into::<AB::Expr>::into(vars[base + j]) * pow2(j)
        })
    };

    let d_val = wsum(local, DEC_D_BITS, DIGIT_BITS);
    let noise_lo = wsum(local, DEC_NOISE_LO, NOISE_LO_BITS);
    let noise_u = wsum(local, DEC_NOISE_U, NOISE_HI_HALF_BITS);
    let noise_v = wsum(local, DEC_NOISE_V, NOISE_HI_HALF_BITS);
    // ns ∈ [0, Δ) exactly: lo + (u + v)·2^19 with u, v ∈ [0, 7], Δ = 15·2^19.
    let noise_shifted = noise_lo + (noise_u + noise_v) * pow2(NOISE_LO_BITS);
    let carry_val = wsum(local, DEC_CARRY, CARRY_BITS);
    let carry_next = wsum(next, DEC_CARRY, CARRY_BITS);
    let bit: AB::Expr = local[DEC_BIT].into();
    let v: AB::Expr = local[DEC_V].into();

    // --- (3) Digit extraction: v + Δ/2 = Δ·d + ns (mod q; uniqueness per the no-wrap analysis)
    builder.assert_zero(
        v + AB::Expr::from(half_delta) - d_val.clone() * AB::Expr::from(delta) - noise_shifted,
    );

    // --- (4) Digit→bit normalization adder: Σ d_i·2^i == Σ bit_i·2^i over the integers -------
    // SECURITY: the field equation implies the integer one because every term is range-checked
    // (d ≤ 255, c ≤ 255, bit ≤ 1 ⇒ |d + c − bit − 2c'| ≤ 511 < q), c_0 = 0 and the last-row
    // form forces the final carry to zero.
    builder.when_first_row().assert_zero(carry_val.clone());
    let lhs = d_val + carry_val - bit;
    builder
        .when_transition()
        .assert_zero(lhs.clone() - carry_next * AB::Expr::TWO);
    builder.when_last_row().assert_zero(lhs);

    // --- (1) + (2) Ring identities at the shared challenge z --------------------------------
    let zn1 = zn_plus_one::<AB>(builder, n);
    let perm = builder.permutation();
    let s = |aux: usize| -> AB::ExprEF {
        perm.current(aux)
            .expect("permutation trace too narrow")
            .into()
    };

    // Key binding: a(z)·s(z) + e_pk(z) = b(z) + (z^n + 1)·k_pk(z).
    let eq_key = s(DAUX_A) * s(DAUX_S) + s(DAUX_EPK) - s(DAUX_B) - zn1.clone() * s(DAUX_K_PK);
    builder.when_first_row().assert_zero_ext(eq_key);

    // Decryption: v(z) = c2(z) − c1(z)·s(z) + (z^n + 1)·k_v(z).
    let eq_dec = s(DAUX_C2) - s(DAUX_C1) * s(DAUX_S) + zn1 * s(DAUX_K_V) - s(DAUX_V);
    builder.when_first_row().assert_zero_ext(eq_dec);
}

/// Refresh-only constraints: `new_ct` is a fresh well-formed encryption of the core's
/// normalized bit column under the SAME key `(a, b)` — this in-circuit reuse of the bit column
/// IS the plaintext-equality link — and that bit column is below 2^64.
fn eval_refresh_encryption<AB>(builder: &mut AB, n: usize, delta: AB::F)
where
    AB: PermutationAirBuilder,
{
    let main = builder.main();
    let local: &[AB::Var] = main.current_slice();
    let next: &[AB::Var] = main.next_slice();

    // --- u64 range of the hidden plaintext ---------------------------------------------------
    // SECURITY: the bit column is hidden, and it is both the value `old_ct` decrypts to and the
    // message of `new_ct`. The normalization adder runs over all n rows, so without a range
    // bound a refresh could install a fresh ciphertext whose plaintext has up to n bits, which
    // no u64 reader (`decrypt_amount`, the withdraw claim, a decrypted send, the credit bounds
    // of the co-signers) can open. Same selector as `eval_decrypted_dual_key` (Immunefi
    // #107738): `cnt` is the row index, `sel` is 0 on the first row, 1 on the last and may
    // change only on the transition out of row `AMOUNT_BITS - 1`, so `sel * bit = 0` zeroes
    // the bit column on every row from `AMOUNT_BITS` up.
    let cnt: AB::Expr = local[RF_RANGE_CNT].into();
    let cnt_next: AB::Expr = next[RF_RANGE_CNT].into();
    let sel: AB::Expr = local[RF_RANGE_SEL].into();
    let sel_next: AB::Expr = next[RF_RANGE_SEL].into();
    builder.when_first_row().assert_zero(cnt.clone());
    builder
        .when_transition()
        .assert_zero(cnt_next - cnt.clone() - AB::Expr::ONE);
    builder.when_first_row().assert_zero(sel.clone());
    builder.when_transition().assert_zero(
        (sel_next - sel.clone()) * (cnt - AB::Expr::from(AB::F::from_usize(AMOUNT_BITS - 1))),
    );
    builder
        .when_last_row()
        .assert_zero(sel.clone() - AB::Expr::ONE);
    builder.assert_zero(sel * Into::<AB::Expr>::into(local[DEC_BIT]));

    let r: AB::Expr = local[RF_R].into();
    builder.assert_zero(r.clone() * (r.clone() - AB::Expr::ONE) * (r + AB::Expr::ONE));
    for off in [RF_E1U, RF_E1V, RF_E2U, RF_E2V] {
        let x: AB::Expr = local[off].into();
        builder.assert_zero(x.clone() * (x.clone() - AB::Expr::ONE) * (x - AB::Expr::TWO));
    }

    let zn1 = zn_plus_one::<AB>(builder, n);
    let perm = builder.permutation();
    let s = |aux: usize| -> AB::ExprEF {
        perm.current(aux)
            .expect("permutation trace too narrow")
            .into()
    };

    // c1_new(z) = a(z)·r(z) + e1(z) − (z^n + 1)·k1(z).
    let eq1 = s(DAUX_A) * s(RFAUX_R) + s(RFAUX_E1) - s(RFAUX_C1_NEW) - zn1.clone() * s(RFAUX_K1);
    builder.when_first_row().assert_zero_ext(eq1);

    // c2_new(z) = b(z)·r(z) + e2(z) + Δ·m(z) − (z^n + 1)·k2(z), with m = the core's bit column.
    let eq2 = s(DAUX_B) * s(RFAUX_R) + s(RFAUX_E2) + s(DAUX_BIT) * AB::Expr::from(delta)
        - s(RFAUX_C2_NEW)
        - zn1 * s(RFAUX_K2);
    builder.when_first_row().assert_zero_ext(eq2);
}

// ---------------------------------------------------------------------------
// E-3: DecryptionAir (withdrawClaimZKP)
// ---------------------------------------------------------------------------

/// AIR for one E-3 withdraw claim: the public ciphertext decrypts, under the secret key bound to
/// the public `(a, b)`, to digits whose binary normalization equals the PUBLIC amount.
#[derive(Clone, Debug)]
pub struct DecryptionAir<Fld> {
    pub n: usize,
    delta: Fld,
    half_delta: Fld,
}

impl<Fld: Field> DecryptionAir<Fld> {
    pub fn new(n: usize) -> Self {
        assert!(n.is_power_of_two());
        Self {
            n,
            delta: Fld::from_u32(DELTA_U32),
            half_delta: Fld::from_u32(HALF_DELTA_U32),
        }
    }
}

impl<Fld: Field> BaseAir<Fld> for DecryptionAir<Fld> {
    fn width(&self) -> usize {
        DEC_CORE_COLS
    }

    fn num_public_values(&self) -> usize {
        // [domain] ++ amount limbs ++ a ++ b ++ c1 ++ c2.
        1 + AMOUNT_LIMB_PVS + 4 * self.n
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        (DEC_CARRY..DEC_CARRY + CARRY_BITS).collect()
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

impl<Fld: Field> LookupAir<Fld> for DecryptionAir<Fld> {
    fn get_lookups(&mut self) -> Vec<Lookup<Fld>> {
        specs_to_lookups(decryption_core_lookup_specs(true))
    }
}

impl<AB> Air<AB> for DecryptionAir<AB::F>
where
    AB: PermutationAirBuilder,
{
    fn eval(&self, builder: &mut AB) {
        eval_decryption_core(builder, self.n, self.delta, self.half_delta);
    }
}

// ---------------------------------------------------------------------------
// BalanceRefresh: RefreshAir (decryption core + fresh re-encryption, one trace)
// ---------------------------------------------------------------------------

/// AIR for one balance refresh: `old_ct` decrypts (under the key bound to the public `(a, b)`)
/// to digits normalized into a HIDDEN bit column, and `new_ct` is a fresh well-formed encryption
/// of exactly that bit column under the same key.
#[derive(Clone, Debug)]
pub struct RefreshAir<Fld> {
    pub n: usize,
    delta: Fld,
    half_delta: Fld,
}

impl<Fld: Field> RefreshAir<Fld> {
    pub fn new(n: usize) -> Self {
        assert!(n.is_power_of_two());
        // The range selector needs at least one row above the amount bits.
        assert!(n > AMOUNT_BITS);
        Self {
            n,
            delta: Fld::from_u32(DELTA_U32),
            half_delta: Fld::from_u32(HALF_DELTA_U32),
        }
    }
}

impl<Fld: Field> BaseAir<Fld> for RefreshAir<Fld> {
    fn width(&self) -> usize {
        RF_COLS
    }

    fn num_public_values(&self) -> usize {
        // [domain] ++ a ++ b ++ c1_old ++ c2_old ++ c1_new ++ c2_new.
        1 + 6 * self.n
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        (DEC_CARRY..DEC_CARRY + CARRY_BITS)
            .chain([RF_RANGE_CNT, RF_RANGE_SEL])
            .collect()
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

impl<Fld: Field> LookupAir<Fld> for RefreshAir<Fld> {
    fn get_lookups(&mut self) -> Vec<Lookup<Fld>> {
        specs_to_lookups(refresh_lookup_specs())
    }
}

impl<AB> Air<AB> for RefreshAir<AB::F>
where
    AB: PermutationAirBuilder,
{
    fn eval(&self, builder: &mut AB) {
        eval_decryption_core(builder, self.n, self.delta, self.half_delta);
        eval_refresh_encryption(builder, self.n, self.delta);
    }
}

/// Constraints of a decrypted dual-key statement beyond the decryption core: every fresh block
/// is a well-formed encryption under its key (`after`/sender-side blocks under the core's
/// `(a, b)`, recipient blocks under `(a_r, b_r)`), every plaintext (including `m_before`) is
/// below 2^64, and the plaintexts satisfy `m_before = m_after + m_delta` over the integers,
/// where `m_before` is the core's normalized bit column.
fn eval_decrypted_dual_key<AB>(builder: &mut AB, n: usize, delta: AB::F, shape: &DecShape)
where
    AB: PermutationAirBuilder,
{
    let main = builder.main();
    let local: &[AB::Var] = main.current_slice();
    let next: &[AB::Var] = main.next_slice();

    // --- u64 range selector -------------------------------------------------------------------
    // SECURITY (Immunefi #107738): the conservation chain below runs over all n rows, so
    // without a range bound a proof could carry hidden plaintexts of up to n bits, which no
    // u64 reader (`decrypt_amount`, the withdraw claim, the credit bounds of the co-signers)
    // can open. `cnt` is the row index (0 on the first row, +1 per transition; n < p, so it
    // equals `AMOUNT_BITS - 1` on exactly one row). `sel` is 0 on the first row, 1 on the last,
    // and may change only on the transition out of row `AMOUNT_BITS - 1`; it is therefore 0 on
    // rows `< AMOUNT_BITS` and 1 on every row above, and `sel * m = 0` zeroes each message
    // column there.
    let cnt: AB::Expr = local[shape.range_cnt_col()].into();
    let cnt_next: AB::Expr = next[shape.range_cnt_col()].into();
    let sel: AB::Expr = local[shape.range_sel_col()].into();
    let sel_next: AB::Expr = next[shape.range_sel_col()].into();
    builder.when_first_row().assert_zero(cnt.clone());
    builder
        .when_transition()
        .assert_zero(cnt_next - cnt.clone() - AB::Expr::ONE);
    builder.when_first_row().assert_zero(sel.clone());
    builder.when_transition().assert_zero(
        (sel_next - sel.clone()) * (cnt - AB::Expr::from(AB::F::from_usize(AMOUNT_BITS - 1))),
    );
    builder
        .when_last_row()
        .assert_zero(sel.clone() - AB::Expr::ONE);
    builder.assert_zero(sel.clone() * Into::<AB::Expr>::into(local[DEC_BIT]));

    // --- Per-ciphertext smallness (E-1's constraints) for every fresh block -----------------
    for j in 0..shape.num_cts {
        let base = shape.ct_col(j);
        let r: AB::Expr = local[base + OFF_R].into();
        builder.assert_zero(r.clone() * (r.clone() - AB::Expr::ONE) * (r + AB::Expr::ONE));
        for off in [OFF_E1U, OFF_E1V, OFF_E2U, OFF_E2V] {
            let x: AB::Expr = local[base + off].into();
            builder.assert_zero(x.clone() * (x.clone() - AB::Expr::ONE) * (x - AB::Expr::TWO));
        }
        let m: AB::Expr = local[base + OFF_M].into();
        builder.assert_bool(m.clone());
        builder.assert_zero(sel.clone() * m);
    }

    // --- Ripple-carry conservation: before = after + delta ----------------------------------
    // SECURITY: identical to E-1/E-2's chain, with `m_before` taken from the decryption core.
    // All three operands are boolean columns, so the field equation is the integer one,
    // `c_0 = 0`, and the last-row form forces the final carry to zero — the delta can never
    // exceed the DECRYPTED balance (underflow impossible).
    let m_before: AB::Expr = local[DEC_BIT].into();
    let m_after: AB::Expr = local[shape.ct_col(shape.carry_after) + OFF_M].into();
    let m_delta: AB::Expr = local[shape.ct_col(shape.carry_delta) + OFF_M].into();
    let carry: AB::Expr = local[shape.carry_col()].into();
    let carry_next: AB::Expr = next[shape.carry_col()].into();

    builder.assert_bool(carry.clone());
    builder.when_first_row().assert_zero(carry.clone());
    let lhs = m_after + m_delta + carry - m_before;
    builder
        .when_transition()
        .assert_zero(lhs.clone() - carry_next * AB::Expr::TWO);
    builder.when_last_row().assert_zero(lhs);

    // --- Ring identities at the shared challenge z --------------------------------------------
    let zn1 = zn_plus_one::<AB>(builder, n);
    let perm = builder.permutation();
    let s = |aux: usize| -> AB::ExprEF {
        perm.current(aux)
            .expect("permutation trace too narrow")
            .into()
    };

    for j in 0..shape.num_cts {
        // SECURITY: sender-side blocks bind to the core's key `(a, b)` — the very key whose
        // secret `s` decrypted `before` — and recipient blocks bind to `(a_r, b_r)`; this is what
        // makes the statement dual-key (same roles as E-1/E-2).
        let (key_a, key_b) = if shape.recipient_ct[j] {
            (DDAUX_A_R, DDAUX_B_R)
        } else {
            (DAUX_A, DAUX_B)
        };
        let ab = shape.ct_aux(j);

        // c1(z) = a(z)·r(z) + e1(z) − (z^n + 1)·k1(z)
        let eq1 = s(key_a) * s(ab + AOFF_R) + s(ab + AOFF_E1)
            - s(ab + AOFF_C1)
            - zn1.clone() * s(ab + AOFF_K1);
        builder.when_first_row().assert_zero_ext(eq1);

        // c2(z) = b(z)·r(z) + e2(z) + Δ·m(z) − (z^n + 1)·k2(z)
        let eq2 =
            s(key_b) * s(ab + AOFF_R) + s(ab + AOFF_E2) + s(ab + AOFF_M) * AB::Expr::from(delta)
                - s(ab + AOFF_C2)
                - zn1.clone() * s(ab + AOFF_K2);
        builder.when_first_row().assert_zero_ext(eq2);
    }
}

// ---------------------------------------------------------------------------
// Decrypted dual-key AIR (decryption core on `before` + fresh encryptions), two shapes
// ---------------------------------------------------------------------------

/// AIR for one refresh-free transfer statement: `before` decrypts (under the secret key bound
/// to the public sender key) to a HIDDEN bit column `m_before`; the fresh ciphertexts are
/// well-formed encryptions under their keys; and `m_before = m_after + m_delta` over the
/// integers. [`DecryptedDualKeyAir::send`] is the E-1 shape (`after`, `enc_amount`),
/// [`DecryptedDualKeyAir::update`] the E-2 shape (`after`, `sender_delta`, `receiver_delta`,
/// with both deltas' message evaluations published for the public-amount binding).
#[derive(Clone, Debug)]
pub struct DecryptedDualKeyAir<Fld> {
    pub n: usize,
    delta: Fld,
    half_delta: Fld,
    shape: DecShape,
}

impl<Fld: Field> DecryptedDualKeyAir<Fld> {
    fn new(n: usize, shape: DecShape) -> Self {
        assert!(n.is_power_of_two());
        // The range selector needs at least one row above the amount bits.
        assert!(n > AMOUNT_BITS);
        Self {
            n,
            delta: Fld::from_u32(DELTA_U32),
            half_delta: Fld::from_u32(HALF_DELTA_U32),
            shape,
        }
    }

    /// The decrypted-send (E-1-shaped) instance.
    pub fn send(n: usize) -> Self {
        Self::new(n, DS_SHAPE)
    }

    /// The decrypted-update (E-2-shaped) instance.
    pub fn update(n: usize) -> Self {
        Self::new(n, DU_SHAPE)
    }
}

impl<Fld: Field> BaseAir<Fld> for DecryptedDualKeyAir<Fld> {
    fn width(&self) -> usize {
        self.shape.num_cols()
    }

    fn num_public_values(&self) -> usize {
        let extra = if self.shape.num_cts == DU_SHAPE.num_cts {
            E2_NUM_EXTRA_PVS
        } else {
            0
        };
        self.shape.num_public_values(self.n, extra)
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        (DEC_CARRY..DEC_CARRY + CARRY_BITS)
            .chain([
                self.shape.carry_col(),
                self.shape.range_cnt_col(),
                self.shape.range_sel_col(),
            ])
            .collect()
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

impl<Fld: Field> LookupAir<Fld> for DecryptedDualKeyAir<Fld> {
    fn get_lookups(&mut self) -> Vec<Lookup<Fld>> {
        specs_to_lookups(decrypted_dual_key_lookup_specs(&self.shape))
    }
}

impl<AB> Air<AB> for DecryptedDualKeyAir<AB::F>
where
    AB: PermutationAirBuilder,
{
    fn eval(&self, builder: &mut AB) {
        eval_decryption_core(builder, self.n, self.delta, self.half_delta);
        eval_decrypted_dual_key(builder, self.n, self.delta, &self.shape);
    }
}

// ---------------------------------------------------------------------------
// Decryption-core witness construction (prove-side)
// ---------------------------------------------------------------------------

/// Schoolbook negacyclic product with quotient: `x·y = lo + (x^n + 1)·hi` over `Z_q[x]`,
/// `deg(lo) < n` (same split as upstream `split_negacyclic`). O(n²), currently n = 2048.
fn negacyclic_mul_with_quotient(x: &[F], y: &[F]) -> (Vec<F>, Vec<F>) {
    let n = x.len();
    debug_assert_eq!(y.len(), n);
    let mut prod = F::zero_vec(2 * n);
    for i in 0..n {
        for j in 0..n {
            prod[i + j] += x[i] * y[j];
        }
    }
    let lo: Vec<F> = (0..n).map(|i| prod[i] - prod[n + i]).collect();
    let hi: Vec<F> = (0..n).map(|i| prod[n + i]).collect();
    (lo, hi)
}

/// Full prove-side witness of the decryption core.
struct DecCoreWitness {
    s_field: Vec<F>,
    epk_u: Vec<u8>,
    epk_v: Vec<u8>,
    k_pk: Vec<F>,
    v: Vec<F>,
    k_v: Vec<F>,
    digits: Vec<u8>,
    noise_shifted: Vec<u32>,
    bits: Vec<u8>,
    carries: Vec<u16>,
    /// The value the circuit's own digit decomposition normalizes to.
    value: u64,
}

/// Build (and fully validate) the decryption-core witness for `(pk, sk, ct)`. Refuses cleanly —
/// never panics — when `sk` is malformed, `(pk, sk)` are inconsistent (derived pk noise outside
/// the CBD(2) range), the rounding noise exceeds the Δ/2 budget, or the decoded value does not
/// fit in u64.
fn build_decryption_witness(
    pk: &UpstreamPublicKey,
    sk: &RegevSk,
    ct: &UpstreamCiphertext,
) -> Result<DecCoreWitness, RegevError> {
    let n = REGEV_N;
    if sk.s.len() != n {
        return Err(RegevError::InvalidSk(format!(
            "expected {} coefficients, got {}",
            n,
            sk.s.len()
        )));
    }
    if sk.s.iter().any(|&x| !(-1..=1).contains(&x)) {
        return Err(RegevError::InvalidSk(
            "secret key is not ternary".to_string(),
        ));
    }
    let s_field: Vec<F> = sk.s.iter().map(|&x| centered_to_field(x as i64)).collect();

    // Key binding: recover e_pk = b − (a·s mod (x^n+1)) and decompose it into CBD(2) halves.
    // Upstream keygen does not retain the halves, but any |e| ≤ 2 splits as
    // (max(e,0), max(−e,0)) with both halves in [0, 2] — exactly the AIR's range constraint.
    let (as_lo, k_pk) = negacyclic_mul_with_quotient(&pk.a, &s_field);
    let mut epk_u = Vec::with_capacity(n);
    let mut epk_v = Vec::with_capacity(n);
    for (&b_i, &as_i) in pk.b.iter().zip(&as_lo) {
        let e = field_to_centered(b_i - as_i);
        if !(-2..=2).contains(&e) {
            return Err(RegevError::InvalidSk(
                "secret key is inconsistent with the public key (derived pk noise outside the CBD(2) range)".to_string(),
            ));
        }
        epk_u.push(e.max(0) as u8);
        epk_v.push((-e).max(0) as u8);
    }

    // Decryption value and quotient: v = c2 − (c1·s mod (x^n+1)).
    let (c1s_lo, k_v) = negacyclic_mul_with_quotient(&ct.c1, &s_field);
    let v: Vec<F> = ct.c2.iter().zip(&c1s_lo).map(|(&c2, &x)| c2 - x).collect();

    // Digit/noise decomposition: v + Δ/2 = Δ·d + ns (mod q), d ∈ [0, 256), ns ∈ [0, Δ).
    let q = REGEV_Q as u64;
    let mut digits = Vec::with_capacity(n);
    let mut noise_shifted = Vec::with_capacity(n);
    for &vi in &v {
        let w = (vi.as_canonical_u32() as u64 + HALF_DELTA_U32 as u64) % q;
        let d = w / DELTA_U32 as u64;
        if d >= 1 << DIGIT_BITS {
            // Only w = 256·Δ (= q − 1) lands here: rounding noise exactly at the digit-255
            // boundary, unreachable within the enforced noise budget.
            return Err(RegevError::InvalidWitness(
                "decryption rounding noise exceeds the Δ/2 budget".to_string(),
            ));
        }
        digits.push(d as u8);
        noise_shifted.push((w % DELTA_U32 as u64) as u32);
    }

    // Decode the circuit's value from the decomposition digits.
    let mut value: u128 = 0;
    for (i, &d) in digits.iter().enumerate() {
        if d != 0 {
            if i >= 64 {
                return Err(RegevError::DecryptOverflow);
            }
            value += (d as u128) << i;
        }
    }
    let value = u64::try_from(value).map_err(|_| RegevError::DecryptOverflow)?;
    let bits = encode_amount(value);

    // Normalization carries: d_i + c_i = bit_i + 2·c_{i+1}, c_0 = 0, final carry 0. Always
    // closes when `bits` is the binary encoding of Σ d_i·2^i (which it is, by construction);
    // the checks below are unreachable defense.
    let mut carries = vec![0u16; n];
    let mut carry: u16 = 0;
    for i in 0..n {
        carries[i] = carry;
        let t = digits[i] as i32 + carry as i32 - bits[i] as i32;
        if t < 0 || t % 2 != 0 {
            return Err(RegevError::InvalidWitness(
                "digit normalization adder cannot close".to_string(),
            ));
        }
        carry = (t / 2) as u16;
        debug_assert!(
            carry <= 254,
            "carry bound violated (see carry-bound analysis)"
        );
    }
    if carry != 0 {
        return Err(RegevError::InvalidWitness(
            "digit normalization has a nonzero final carry".to_string(),
        ));
    }

    Ok(DecCoreWitness {
        s_field,
        epk_u,
        epk_v,
        k_pk,
        v,
        k_v,
        digits,
        noise_shifted,
        bits,
        carries,
        value,
    })
}

/// Fill one row of the decryption-core columns.
fn fill_decryption_core_row(
    row: &mut [F],
    i: usize,
    pk: &UpstreamPublicKey,
    ct: &UpstreamCiphertext,
    w: &DecCoreWitness,
) {
    row[DEC_A] = pk.a[i];
    row[DEC_B] = pk.b[i];
    row[DEC_C1] = ct.c1[i];
    row[DEC_C2] = ct.c2[i];
    row[DEC_S] = w.s_field[i];
    row[DEC_EPK_U] = F::from_u8(w.epk_u[i]);
    row[DEC_EPK_V] = F::from_u8(w.epk_v[i]);
    row[DEC_K_PK] = w.k_pk[i];
    row[DEC_V] = w.v[i];
    row[DEC_K_V] = w.k_v[i];
    for j in 0..DIGIT_BITS {
        row[DEC_D_BITS + j] = F::from_u8((w.digits[i] >> j) & 1);
    }
    for j in 0..NOISE_LO_BITS {
        row[DEC_NOISE_LO + j] = F::from_u32((w.noise_shifted[i] >> j) & 1);
    }
    let hi = w.noise_shifted[i] >> NOISE_LO_BITS;
    debug_assert!(hi <= 14, "noise high limb out of range");
    let nu = hi.min(7);
    let nv = hi - nu;
    for j in 0..NOISE_HI_HALF_BITS {
        row[DEC_NOISE_U + j] = F::from_u32((nu >> j) & 1);
        row[DEC_NOISE_V + j] = F::from_u32((nv >> j) & 1);
    }
    row[DEC_BIT] = F::from_u8(w.bits[i]);
    for j in 0..CARRY_BITS {
        row[DEC_CARRY + j] = F::from_u32((w.carries[i] as u32 >> j) & 1);
    }
}

fn generate_decryption_trace(
    pk: &UpstreamPublicKey,
    ct: &UpstreamCiphertext,
    w: &DecCoreWitness,
) -> RowMajorMatrix<F> {
    let n = REGEV_N;
    let mut values = F::zero_vec(n * DEC_CORE_COLS);
    for i in 0..n {
        fill_decryption_core_row(
            &mut values[i * DEC_CORE_COLS..(i + 1) * DEC_CORE_COLS],
            i,
            pk,
            ct,
            w,
        );
    }
    RowMajorMatrix::new(values, DEC_CORE_COLS)
}

fn generate_refresh_trace(
    pk: &UpstreamPublicKey,
    old_ct: &UpstreamCiphertext,
    new_ct: &UpstreamCiphertext,
    core: &DecCoreWitness,
    enc: &EncryptionWitness,
) -> RowMajorMatrix<F> {
    let n = REGEV_N;
    // The core's normalized bits ARE the encryption message — both equal
    // encode_amount(core.value) by construction; unreachable defense.
    assert_eq!(
        core.bits, enc.m,
        "refresh witness inconsistent: normalized bits != fresh encryption message"
    );
    let mut values = F::zero_vec(n * RF_COLS);
    for i in 0..n {
        let row = &mut values[i * RF_COLS..(i + 1) * RF_COLS];
        fill_decryption_core_row(row, i, pk, old_ct, core);
        row[RF_C1_NEW] = new_ct.c1[i];
        row[RF_C2_NEW] = new_ct.c2[i];
        row[RF_R] = centered_to_field(enc.r[i] as i64);
        row[RF_E1U] = F::from_u8(enc.e1u[i]);
        row[RF_E1V] = F::from_u8(enc.e1v[i]);
        row[RF_E2U] = F::from_u8(enc.e2u[i]);
        row[RF_E2V] = F::from_u8(enc.e2v[i]);
        row[RF_K1] = enc.k1[i];
        row[RF_K2] = enc.k2[i];
        row[RF_RANGE_CNT] = F::from_usize(i);
        row[RF_RANGE_SEL] = F::from_bool(i >= AMOUNT_BITS);
    }
    RowMajorMatrix::new(values, RF_COLS)
}

/// Fill one E-1-style ciphertext block (`OFF_*` layout) at `base` of `row`.
fn fill_ct_block(
    row: &mut [F],
    base: usize,
    i: usize,
    ct: &UpstreamCiphertext,
    w: &EncryptionWitness,
) {
    row[base + OFF_C1] = ct.c1[i];
    row[base + OFF_C2] = ct.c2[i];
    row[base + OFF_R] = centered_to_field(w.r[i] as i64);
    row[base + OFF_E1U] = F::from_u8(w.e1u[i]);
    row[base + OFF_E1V] = F::from_u8(w.e1v[i]);
    row[base + OFF_E2U] = F::from_u8(w.e2u[i]);
    row[base + OFF_E2V] = F::from_u8(w.e2v[i]);
    row[base + OFF_M] = F::from_u8(w.m[i]);
    row[base + OFF_K1] = w.k1[i];
    row[base + OFF_K2] = w.k2[i];
}

/// Build the trace of one decrypted dual-key instance. The caller has already validated the
/// core witness, every encryption witness and conservation, so the asserts here are
/// unreachable defense.
fn generate_decrypted_dual_key_trace(
    shape: &DecShape,
    sender_pk: &UpstreamPublicKey,
    recipient_pk: &UpstreamPublicKey,
    before_ct: &UpstreamCiphertext,
    core: &DecCoreWitness,
    cts: &[&UpstreamCiphertext],
    wits: &[&EncryptionWitness],
) -> RowMajorMatrix<F> {
    let n = REGEV_N;
    let width = shape.num_cols();
    debug_assert_eq!(cts.len(), shape.num_cts);
    debug_assert_eq!(wits.len(), shape.num_cts);
    let mut values = F::zero_vec(n * width);
    let (wa, wd) = (wits[shape.carry_after], wits[shape.carry_delta]);
    let carry_col = shape.carry_col();
    let mut carry = 0u8;
    for i in 0..n {
        let row = &mut values[i * width..(i + 1) * width];
        fill_decryption_core_row(row, i, sender_pk, before_ct, core);
        row[DD_A_R] = recipient_pk.a[i];
        row[DD_B_R] = recipient_pk.b[i];
        row[shape.range_cnt_col()] = F::from_usize(i);
        row[shape.range_sel_col()] = F::from_bool(i >= AMOUNT_BITS);
        for (j, (ct, w)) in cts.iter().zip(wits).enumerate() {
            fill_ct_block(row, shape.ct_col(j), i, ct, w);
        }

        // Ripple carry: after[i] + delta[i] + c[i] − before[i] = 2·c[i+1].
        row[carry_col] = F::from_u8(carry);
        let sum = wa.m[i] + wd.m[i] + carry;
        let out = sum as i16 - core.bits[i] as i16;
        assert!(
            out == 0 || out == 2,
            "decrypted dual-key witness inconsistent at bit {i}: before != after + delta"
        );
        carry = (out / 2) as u8;
    }
    assert_eq!(
        carry, 0,
        "decrypted dual-key witness inconsistent: after + delta overflows n bits"
    );
    RowMajorMatrix::new(values, width)
}

// ---------------------------------------------------------------------------
// E-3 prove / verify
// ---------------------------------------------------------------------------

/// E-3 public values: `[domain] ++ amount limbs ++ a ++ b ++ c1 ++ c2` (purpose word and full
/// public statement absorbed before any challenge, F2-A/F2-B — see module docs).
fn decryption_public_values(
    domain: u32,
    amount: u64,
    pk: &UpstreamPublicKey,
    ct: &UpstreamCiphertext,
) -> Vec<F> {
    let mut pv = Vec::with_capacity(1 + AMOUNT_LIMB_PVS + 4 * REGEV_N);
    pv.push(F::from_u32(domain));
    pv.extend_from_slice(&amount_limbs(amount));
    pv.extend_from_slice(&pk.a);
    pv.extend_from_slice(&pk.b);
    pv.extend_from_slice(&ct.c1);
    pv.extend_from_slice(&ct.c2);
    pv
}

/// Prove E-3 withdrawClaimZKP (detail2 §E-3): "`ct` decrypts to the public `amount` under the
/// secret key behind `pk`". Refuses cleanly (no panic) when `sk` does not match `pk`, when `ct`
/// does not decrypt to `amount`, or when the rounding noise is outside the provable budget.
pub fn prove_withdraw_claim(
    level: RegevSecurityLevel,
    pk: &RegevPk,
    sk: &RegevSk,
    ct: &RegevCiphertext,
    amount: u64,
) -> Result<Vec<u8>, RegevError> {
    prove_withdraw_claim_with_domain(level, WITHDRAW_CLAIM_ZKP_DOMAIN, pk, sk, ct, amount)
}

/// Domain-parameterized E-3 prover. Private: only `prove_withdraw_claim` (and the
/// purpose-binding adversarial test) call this.
fn prove_withdraw_claim_with_domain(
    level: RegevSecurityLevel,
    domain: u32,
    pk: &RegevPk,
    sk: &RegevSk,
    ct: &RegevCiphertext,
    amount: u64,
) -> Result<Vec<u8>, RegevError> {
    let upk = to_upstream_pk(pk)?;
    let uct = to_upstream_ct(ct)?;

    // Precondition: the ciphertext must actually decrypt to the claimed amount under sk
    // (upstream rounding semantics; clean DecryptOverflow on digit/width overflow).
    let value = decrypt_amount(sk, ct)?;
    if value != amount {
        return Err(RegevError::InvalidWitness(format!(
            "ciphertext decrypts to {value}, not the claimed amount {amount}"
        )));
    }

    let w = build_decryption_witness(&upk, sk, &uct)?;
    // The circuit's own digit decomposition must reproduce the claim too (they can differ from
    // upstream rounding only when the noise sits exactly on a digit boundary — see the rounding
    // analysis in the decryption-core docs).
    if w.value != amount {
        return Err(RegevError::InvalidWitness(format!(
            "digit decomposition decodes to {}, not the claimed amount {amount} (rounding-boundary noise)",
            w.value
        )));
    }

    let air = DecryptionAir::<F>::new(REGEV_N);
    let trace = generate_decryption_trace(&upk, &uct, &w);
    let pvs = decryption_public_values(domain, amount, &upk, &uct);
    prove_one(&level.config(), &air, &trace, pvs)
}

/// Verify E-3 withdrawClaimZKP against the claimed statement (pk, ct and PUBLIC amount).
/// Validates the key and ciphertext canonically BEFORE touching the proof bytes.
pub fn verify_withdraw_claim(
    level: RegevSecurityLevel,
    pk: &RegevPk,
    ct: &RegevCiphertext,
    amount: u64,
    proof: &[u8],
) -> Result<(), RegevError> {
    verify_withdraw_claim_with_domain(level, WITHDRAW_CLAIM_ZKP_DOMAIN, pk, ct, amount, proof)
}

/// Domain-parameterized E-3 verifier (private; the purpose-binding test uses it to show the
/// same proof bytes verify under the domain they were created for and no other).
fn verify_withdraw_claim_with_domain(
    level: RegevSecurityLevel,
    domain: u32,
    pk: &RegevPk,
    ct: &RegevCiphertext,
    amount: u64,
    proof: &[u8],
) -> Result<(), RegevError> {
    let upk = to_upstream_pk(pk)?;
    let uct = to_upstream_ct(ct)?;

    let air = DecryptionAir::<F>::new(REGEV_N);
    // SECURITY: the verifier rebuilds the public values itself, with ITS purpose domain word and
    // ITS amount — a proof for any other purpose or amount diverges the transcript (F2-B).
    let pvs = decryption_public_values(domain, amount, &upk, &uct);
    let (z, proof) = verify_one(&level.config(), air, proof, pvs, DEC_NUM_PUBLISHED)?;

    // Outer binding: recompute the public polynomials' evaluations at z, including the public
    // amount's bit polynomial — this pins the in-circuit bit column (and through the
    // normalization adder, the digit decomposition of v) to the claimed amount.
    let ev = |coeffs: &[F]| eval_at(coeffs.iter().copied(), z);
    let m_pub: Vec<F> = encode_amount(amount)
        .iter()
        .map(|&b| F::from_u8(b))
        .collect();
    let expected = vec![ev(&upk.a), ev(&upk.b), ev(&uct.c1), ev(&uct.c2), ev(&m_pub)];
    check_published_evals(&proof, &expected)
}

// ---------------------------------------------------------------------------
// BalanceRefresh prove / verify
// ---------------------------------------------------------------------------

/// Refresh public values: `[domain] ++ a ++ b ++ c1_old ++ c2_old ++ c1_new ++ c2_new`.
fn refresh_public_values(
    domain: u32,
    pk: &UpstreamPublicKey,
    old_ct: &UpstreamCiphertext,
    new_ct: &UpstreamCiphertext,
) -> Vec<F> {
    let mut pv = Vec::with_capacity(1 + 6 * REGEV_N);
    pv.push(F::from_u32(domain));
    pv.extend_from_slice(&pk.a);
    pv.extend_from_slice(&pk.b);
    pv.extend_from_slice(&old_ct.c1);
    pv.extend_from_slice(&old_ct.c2);
    pv.extend_from_slice(&new_ct.c1);
    pv.extend_from_slice(&new_ct.c2);
    pv
}

/// Prove a balance refresh (detail2 §B-3): decrypt `old_ct`, re-encrypt the same value freshly
/// under the same key, and prove plaintext equality + well-formedness of the new ciphertext
/// WITHOUT revealing the value. Returns the fresh ciphertext together with the proof.
///
/// SECURITY: the caller must supply a cryptographically secure RNG for the fresh encryption
/// randomness (same contract as `encrypt_amount`).
pub fn prove_balance_refresh(
    rng: &mut impl rand010::Rng,
    level: RegevSecurityLevel,
    pk: &RegevPk,
    sk: &RegevSk,
    old_ct: &RegevCiphertext,
) -> Result<(RegevCiphertext, Vec<u8>), RegevError> {
    let (new_ct, _aw, proof) = prove_balance_refresh_witnessed(rng, level, pk, sk, old_ct)?;
    Ok((new_ct, proof))
}

/// Like [`prove_balance_refresh`] but ALSO returns the fresh `new_ct`'s [`AmountWitness`], so a
/// wallet can keep spending from the refreshed slot without re-importing a fresh encryption. The
/// witness is the one the proof was built against, so it matches `new_ct` exactly.
pub fn prove_balance_refresh_witnessed(
    rng: &mut impl rand010::Rng,
    level: RegevSecurityLevel,
    pk: &RegevPk,
    sk: &RegevSk,
    old_ct: &RegevCiphertext,
) -> Result<(RegevCiphertext, AmountWitness, Vec<u8>), RegevError> {
    let upk = to_upstream_pk(pk)?;
    let uold = to_upstream_ct(old_ct)?;

    // Precondition: old_ct must decrypt to a u64 value under sk (clean error otherwise).
    let value = decrypt_amount(sk, old_ct)?;
    let core = build_decryption_witness(&upk, sk, &uold)?;
    if core.value != value {
        return Err(RegevError::InvalidWitness(format!(
            "digit decomposition decodes to {}, not the decrypted value {value} (rounding-boundary noise)",
            core.value
        )));
    }

    let (new_ct, aw) = encrypt_amount(rng, pk, value)?;
    let unew = to_upstream_ct(&new_ct)?;
    // Full encryption-witness validation (ranges, encoding, both ring identities) so prove
    // never builds an unsatisfiable trace.
    check_amount_witness(&upk, &unew, &aw, "new_ct")?;

    let air = RefreshAir::<F>::new(REGEV_N);
    let trace = generate_refresh_trace(&upk, &uold, &unew, &core, &aw.witness);
    let pvs = refresh_public_values(BALANCE_REFRESH_ZKP_DOMAIN, &upk, &uold, &unew);
    let proof = prove_one(&level.config(), &air, &trace, pvs)?;
    Ok((new_ct, aw, proof))
}

/// Verify a balance-refresh proof against the claimed statement (pk, old_ct, new_ct).
/// Validates the key and both ciphertexts canonically BEFORE touching the proof bytes.
pub fn verify_balance_refresh(
    level: RegevSecurityLevel,
    pk: &RegevPk,
    old_ct: &RegevCiphertext,
    new_ct: &RegevCiphertext,
    proof: &[u8],
) -> Result<(), RegevError> {
    let upk = to_upstream_pk(pk)?;
    let uold = to_upstream_ct(old_ct)?;
    let unew = to_upstream_ct(new_ct)?;

    let air = RefreshAir::<F>::new(REGEV_N);
    let pvs = refresh_public_values(BALANCE_REFRESH_ZKP_DOMAIN, &upk, &uold, &unew);
    let (z, proof) = verify_one(&level.config(), air, proof, pvs, RF_NUM_PUBLISHED)?;

    let ev = |coeffs: &[F]| eval_at(coeffs.iter().copied(), z);
    let expected = vec![
        ev(&upk.a),
        ev(&upk.b),
        ev(&uold.c1),
        ev(&uold.c2),
        ev(&unew.c1),
        ev(&unew.c2),
    ];
    check_published_evals(&proof, &expected)
}

// ---------------------------------------------------------------------------
// Decrypted send / decrypted update prove / verify
// ---------------------------------------------------------------------------

/// Decrypted dual-key public values:
/// `[domain] ++ extra ++ a_s ++ b_s ++ c1_before ++ c2_before ++ a_r ++ b_r ++ (c1, c2)×cts`
/// (purpose word first, then the extra PVs — the decrypted update's amount limbs + token index
/// — then the full statement, all absorbed before any challenge: F2-A/F2-B, see module docs).
fn decrypted_dual_key_public_values(
    domain: u32,
    extra: &[F],
    sender_pk: &UpstreamPublicKey,
    recipient_pk: &UpstreamPublicKey,
    before: &UpstreamCiphertext,
    cts: &[&UpstreamCiphertext],
) -> Vec<F> {
    let mut pv = Vec::with_capacity(1 + extra.len() + (6 + 2 * cts.len()) * REGEV_N);
    pv.push(F::from_u32(domain));
    pv.extend_from_slice(extra);
    pv.extend_from_slice(&sender_pk.a);
    pv.extend_from_slice(&sender_pk.b);
    pv.extend_from_slice(&before.c1);
    pv.extend_from_slice(&before.c2);
    pv.extend_from_slice(&recipient_pk.a);
    pv.extend_from_slice(&recipient_pk.b);
    for ct in cts {
        pv.extend_from_slice(&ct.c1);
        pv.extend_from_slice(&ct.c2);
    }
    pv
}

/// The expected published evaluations of a decrypted dual-key instance, in lookup order: the
/// core's `a_s, b_s, c1_before, c2_before`, then `a_r, b_r`, then per block `c1, c2` and —
/// where `shape.expose_m[j]` — the public message polynomial (`encode_amount(amount)`).
fn expected_decrypted_published_evals(
    shape: &DecShape,
    sender_pk: &UpstreamPublicKey,
    recipient_pk: &UpstreamPublicKey,
    before: &UpstreamCiphertext,
    cts: &[&UpstreamCiphertext],
    exposed_m: Option<&[F]>,
    z: Challenge,
) -> Vec<Challenge> {
    let ev = |coeffs: &[F]| eval_at(coeffs.iter().copied(), z);
    let mut expected = vec![
        ev(&sender_pk.a),
        ev(&sender_pk.b),
        ev(&before.c1),
        ev(&before.c2),
        ev(&recipient_pk.a),
        ev(&recipient_pk.b),
    ];
    for (j, ct) in cts.iter().enumerate() {
        expected.push(ev(&ct.c1));
        expected.push(ev(&ct.c2));
        if shape.expose_m[j] {
            expected.push(ev(
                exposed_m.expect("shape exposes m but no public message supplied")
            ));
        }
    }
    expected
}

/// Open `before` by decryption: the decrypted balance (upstream rounding semantics) plus the
/// decryption-core witness, which must decode to the same value (they can differ only on
/// rounding-boundary noise, unreachable within the enforced budget). Refuses cleanly when `sk`
/// does not match `pk` or `before` is outside the noise/width budget.
fn open_before_by_decryption(
    sender_pk: &UpstreamPublicKey,
    sender_sk: &RegevSk,
    before: &RegevCiphertext,
    ubefore: &UpstreamCiphertext,
) -> Result<(u64, DecCoreWitness), RegevError> {
    let balance = decrypt_amount(sender_sk, before)?;
    let core = build_decryption_witness(sender_pk, sender_sk, ubefore)?;
    if core.value != balance {
        return Err(RegevError::InvalidWitness(format!(
            "digit decomposition decodes to {}, not the decrypted balance {balance} (rounding-boundary noise)",
            core.value
        )));
    }
    Ok((balance, core))
}

/// Everything a refresh-free send produces: the two fresh ciphertexts (with the witnesses the
/// proof was built against, so a wallet that still tracks witnesses can keep them) and the
/// proof.
#[derive(Clone, Debug)]
pub struct DecryptedSend {
    pub enc_amount: (RegevCiphertext, AmountWitness),
    pub after: (RegevCiphertext, AmountWitness),
    pub proof: Vec<u8>,
}

/// Spend `amount` out of `before` WITHOUT a balance refresh: decrypt `before` under
/// `sender_sk`, freshly encrypt `amount` under `recipient_pk` and the remainder under
/// `sender_pk`, and prove the E-1-shaped statement with [`DecryptedDualKeyAir::send`]. Refuses
/// cleanly (no panic) when `sender_sk` does not match `sender_pk`, when `before` does not
/// decrypt within the noise/width budget, or when `amount` exceeds the decrypted balance.
///
/// SECURITY: the caller must supply a cryptographically secure RNG for the fresh encryption
/// randomness (same contract as `encrypt_amount`).
pub fn prove_decrypted_send(
    rng: &mut impl rand010::Rng,
    level: RegevSecurityLevel,
    sender_pk: &RegevPk,
    sender_sk: &RegevSk,
    recipient_pk: &RegevPk,
    before: &RegevCiphertext,
    amount: u64,
) -> Result<DecryptedSend, RegevError> {
    let balance = decrypt_amount(sender_sk, before)?;
    let remaining = balance.checked_sub(amount).ok_or_else(|| {
        RegevError::InvalidWitness(format!(
            "insufficient balance: before decrypts to {balance}, cannot send {amount}"
        ))
    })?;
    let enc_amount = encrypt_amount(rng, recipient_pk, amount)?;
    let after = encrypt_amount(rng, sender_pk, remaining)?;
    let proof = prove_channel_tx_decrypted(
        level,
        sender_pk,
        sender_sk,
        recipient_pk,
        before,
        (&enc_amount.0, &enc_amount.1),
        (&after.0, &after.1),
    )?;
    Ok(DecryptedSend {
        enc_amount,
        after,
        proof,
    })
}

/// Prove the decrypted-send statement for caller-supplied `enc_amount`/`after` encryptions
/// (their witnesses are fully validated against their ciphertexts and keys). `before` needs
/// no witness: it is opened by decryption under `sender_sk`. Refuses (no panic) if
/// `after + amount != decrypt(before)`.
pub fn prove_channel_tx_decrypted(
    level: RegevSecurityLevel,
    sender_pk: &RegevPk,
    sender_sk: &RegevSk,
    recipient_pk: &RegevPk,
    before: &RegevCiphertext,
    enc_amount: (&RegevCiphertext, &AmountWitness),
    after: (&RegevCiphertext, &AmountWitness),
) -> Result<Vec<u8>, RegevError> {
    prove_channel_tx_decrypted_with_domain(
        level,
        CHANNEL_TX_DECRYPTED_ZKP_DOMAIN,
        sender_pk,
        sender_sk,
        recipient_pk,
        before,
        enc_amount,
        after,
    )
}

/// Domain-parameterized decrypted-send prover. Private: only `prove_channel_tx_decrypted` (and
/// the purpose-binding adversarial test) call this.
#[allow(clippy::too_many_arguments)]
fn prove_channel_tx_decrypted_with_domain(
    level: RegevSecurityLevel,
    domain: u32,
    sender_pk: &RegevPk,
    sender_sk: &RegevSk,
    recipient_pk: &RegevPk,
    before: &RegevCiphertext,
    enc_amount: (&RegevCiphertext, &AmountWitness),
    after: (&RegevCiphertext, &AmountWitness),
) -> Result<Vec<u8>, RegevError> {
    let spk = to_upstream_pk(sender_pk)?;
    let rpk = to_upstream_pk(recipient_pk)?;
    let ubefore = to_upstream_ct(before)?;
    let cts = [to_upstream_ct(after.0)?, to_upstream_ct(enc_amount.0)?];

    let (balance, core) = open_before_by_decryption(&spk, sender_sk, before, &ubefore)?;
    check_amount_witness(&spk, &cts[0], after.1, "after")?;
    check_amount_witness(&rpk, &cts[1], enc_amount.1, "enc_amount")?;

    // Conservation over u64 — equivalent to the in-circuit ripple carry because every message
    // vector equals encode_amount(u64) (bits 64..128 are zero).
    match after.1.amount.checked_add(enc_amount.1.amount) {
        Some(sum) if sum == balance => {}
        _ => {
            return Err(RegevError::InvalidWitness(format!(
                "conservation violated: before decrypts to {balance} != after ({}) + amount ({})",
                after.1.amount, enc_amount.1.amount
            )));
        }
    }

    let air = DecryptedDualKeyAir::<F>::send(REGEV_N);
    let ct_refs = [&cts[0], &cts[1]];
    let trace = generate_decrypted_dual_key_trace(
        &DS_SHAPE,
        &spk,
        &rpk,
        &ubefore,
        &core,
        &ct_refs,
        &[&after.1.witness, &enc_amount.1.witness],
    );
    let pvs = decrypted_dual_key_public_values(domain, &[], &spk, &rpk, &ubefore, &ct_refs);
    prove_one(&level.config(), &air, &trace, pvs)
}

/// Verify a decrypted-send proof against the claimed E-1-shaped statement. Validates all keys
/// and ciphertexts canonically BEFORE touching the proof bytes.
pub fn verify_channel_tx_decrypted(
    level: RegevSecurityLevel,
    sender_pk: &RegevPk,
    recipient_pk: &RegevPk,
    before: &RegevCiphertext,
    enc_amount: &RegevCiphertext,
    after: &RegevCiphertext,
    proof: &[u8],
) -> Result<(), RegevError> {
    let spk = to_upstream_pk(sender_pk)?;
    let rpk = to_upstream_pk(recipient_pk)?;
    let ubefore = to_upstream_ct(before)?;
    let cts = [to_upstream_ct(after)?, to_upstream_ct(enc_amount)?];
    let ct_refs = [&cts[0], &cts[1]];

    let air = DecryptedDualKeyAir::<F>::send(REGEV_N);
    // SECURITY: the verifier rebuilds the public values itself, with ITS purpose domain word —
    // an E-1 proof (or any other purpose) over the same statement diverges the transcript and
    // fails (F2-B); the AIRs also differ structurally (width, PV count).
    let pvs = decrypted_dual_key_public_values(
        CHANNEL_TX_DECRYPTED_ZKP_DOMAIN,
        &[],
        &spk,
        &rpk,
        &ubefore,
        &ct_refs,
    );
    let (z, proof) = verify_one(
        &level.config(),
        air,
        proof,
        pvs,
        DS_SHAPE.num_published_evals(),
    )?;
    let expected =
        expected_decrypted_published_evals(&DS_SHAPE, &spk, &rpk, &ubefore, &ct_refs, None, z);
    check_published_evals(&proof, &expected)
}

/// Prove the decrypted update (the E-2 statement, detail2 §E-2 + §N-4, with `before` opened by
/// decryption): `after`/`sender_delta` well-formed under `sender_pk`, `receiver_delta`
/// well-formed under `recipient_pk`, `decrypt(before) = after + amount`, and both deltas
/// encrypt exactly the public `amount`; `token_index` is absorbed as its own PV under the
/// "IMDU" domain (TM-6). `before` needs no witness. Refuses cleanly on any inconsistency.
#[allow(clippy::too_many_arguments)]
pub fn prove_channel_update_decrypted(
    level: RegevSecurityLevel,
    sender_pk: &RegevPk,
    sender_sk: &RegevSk,
    recipient_pk: &RegevPk,
    before: &RegevCiphertext,
    after: (&RegevCiphertext, &AmountWitness),
    sender_delta: (&RegevCiphertext, &AmountWitness),
    receiver_delta: (&RegevCiphertext, &AmountWitness),
    amount: u64,
    token_index: u32,
) -> Result<Vec<u8>, RegevError> {
    prove_channel_update_decrypted_with_domain(
        level,
        CHANNEL_UPDATE_DECRYPTED_ZKP_DOMAIN,
        sender_pk,
        sender_sk,
        recipient_pk,
        before,
        after,
        sender_delta,
        receiver_delta,
        amount,
        token_index,
    )
}

/// Domain-parameterized decrypted-update prover. Private: only `prove_channel_update_decrypted`
/// (and the purpose-binding adversarial test) call this.
#[allow(clippy::too_many_arguments)]
fn prove_channel_update_decrypted_with_domain(
    level: RegevSecurityLevel,
    domain: u32,
    sender_pk: &RegevPk,
    sender_sk: &RegevSk,
    recipient_pk: &RegevPk,
    before: &RegevCiphertext,
    after: (&RegevCiphertext, &AmountWitness),
    sender_delta: (&RegevCiphertext, &AmountWitness),
    receiver_delta: (&RegevCiphertext, &AmountWitness),
    amount: u64,
    token_index: u32,
) -> Result<Vec<u8>, RegevError> {
    let spk = to_upstream_pk(sender_pk)?;
    let rpk = to_upstream_pk(recipient_pk)?;
    let ubefore = to_upstream_ct(before)?;
    let cts = [
        to_upstream_ct(after.0)?,
        to_upstream_ct(sender_delta.0)?,
        to_upstream_ct(receiver_delta.0)?,
    ];

    let (balance, core) = open_before_by_decryption(&spk, sender_sk, before, &ubefore)?;
    check_amount_witness(&spk, &cts[0], after.1, "after")?;
    check_amount_witness(&spk, &cts[1], sender_delta.1, "sender_delta")?;
    check_amount_witness(&rpk, &cts[2], receiver_delta.1, "receiver_delta")?;

    // Both deltas must encrypt exactly the public amount.
    if sender_delta.1.amount != amount || receiver_delta.1.amount != amount {
        return Err(RegevError::InvalidWitness(format!(
            "delta plaintexts (sender {}, receiver {}) do not match the public amount {amount}",
            sender_delta.1.amount, receiver_delta.1.amount
        )));
    }
    match after.1.amount.checked_add(amount) {
        Some(sum) if sum == balance => {}
        _ => {
            return Err(RegevError::InvalidWitness(format!(
                "conservation violated: before decrypts to {balance} != after ({}) + amount ({amount})",
                after.1.amount
            )));
        }
    }

    let air = DecryptedDualKeyAir::<F>::update(REGEV_N);
    let ct_refs = [&cts[0], &cts[1], &cts[2]];
    let trace = generate_decrypted_dual_key_trace(
        &DU_SHAPE,
        &spk,
        &rpk,
        &ubefore,
        &core,
        &ct_refs,
        &[
            &after.1.witness,
            &sender_delta.1.witness,
            &receiver_delta.1.witness,
        ],
    );
    let pvs = decrypted_dual_key_public_values(
        domain,
        &e2_extra_pvs(amount, token_index),
        &spk,
        &rpk,
        &ubefore,
        &ct_refs,
    );
    prove_one(&level.config(), &air, &trace, pvs)
}

/// Verify a decrypted-update proof against the claimed E-2-shaped statement (including the
/// public `amount` and the base `token_index`, both rebuilt by the VERIFIER — TM-6). Validates
/// all keys and ciphertexts canonically BEFORE touching the proof bytes.
#[allow(clippy::too_many_arguments)]
pub fn verify_channel_update_decrypted(
    level: RegevSecurityLevel,
    sender_pk: &RegevPk,
    recipient_pk: &RegevPk,
    before: &RegevCiphertext,
    after: &RegevCiphertext,
    sender_delta: &RegevCiphertext,
    receiver_delta: &RegevCiphertext,
    amount: u64,
    token_index: u32,
    proof: &[u8],
) -> Result<(), RegevError> {
    let spk = to_upstream_pk(sender_pk)?;
    let rpk = to_upstream_pk(recipient_pk)?;
    let ubefore = to_upstream_ct(before)?;
    let cts = [
        to_upstream_ct(after)?,
        to_upstream_ct(sender_delta)?,
        to_upstream_ct(receiver_delta)?,
    ];
    let ct_refs = [&cts[0], &cts[1], &cts[2]];

    let air = DecryptedDualKeyAir::<F>::update(REGEV_N);
    let pvs = decrypted_dual_key_public_values(
        CHANNEL_UPDATE_DECRYPTED_ZKP_DOMAIN,
        &e2_extra_pvs(amount, token_index),
        &spk,
        &rpk,
        &ubefore,
        &ct_refs,
    );
    let (z, proof) = verify_one(
        &level.config(),
        air,
        proof,
        pvs,
        DU_SHAPE.num_published_evals(),
    )?;

    // SECURITY (F2-C): pin both deltas' committed message polynomials to the public amount by
    // recomputing eval(encode_amount(amount), z) — see module docs for the soundness argument.
    let m_pub: Vec<F> = encode_amount(amount)
        .iter()
        .map(|&b| F::from_u8(b))
        .collect();
    let expected = expected_decrypted_published_evals(
        &DU_SHAPE,
        &spk,
        &rpk,
        &ubefore,
        &ct_refs,
        Some(&m_pub),
        z,
    );
    check_published_evals(&proof, &expected)
}

// ---------------------------------------------------------------------------
// Statement-level verifier (detail2 §E-4)
// ---------------------------------------------------------------------------

/// A public statement for one Regev proof purpose.
#[derive(Clone, Debug)]
pub enum RegevStatement {
    /// E-1 shape, proved under `ChannelTxDecrypted` (`before` opened by decryption). The
    /// retired witnessed `ChannelTx` purpose shared this shape (test-only now).
    ChannelTx {
        sender_pk: RegevPk,
        recipient_pk: RegevPk,
        before: RegevCiphertext,
        enc_amount: RegevCiphertext,
        after: RegevCiphertext,
    },
    /// E-2 shape, proved under `ChannelUpdateDecrypted` (`before` opened by decryption). The
    /// retired witnessed `ChannelUpdate` purpose shared this shape (test-only now).
    ChannelUpdate {
        sender_pk: RegevPk,
        recipient_pk: RegevPk,
        before: RegevCiphertext,
        after: RegevCiphertext,
        sender_delta: RegevCiphertext,
        receiver_delta: RegevCiphertext,
        amount: u64,
        /// BASE-layer token index this update moves (detail2 §N-4, TM-6). The relying party
        /// rebuilds it from the SIGNED `InterChannelTx.token_index` (never from the proof
        /// carrier) after resolving it against its own H1-committed registry.
        token_index: u32,
    },
    /// E-3: "`user_amount_ct` decrypts to the public `amount` under the key behind `user_pk`".
    WithdrawClaim {
        user_pk: RegevPk,
        user_amount_ct: RegevCiphertext,
        amount: u64,
    },
    /// Refresh: "`old_ct` and `new_ct` encrypt the same (hidden) plaintext under `pk`, and
    /// `new_ct` is a fresh well-formed encryption".
    BalanceRefresh {
        pk: RegevPk,
        old_ct: RegevCiphertext,
        new_ct: RegevCiphertext,
    },
}

/// In-process Plonky3 verifier for the channel-layer Regev proofs.
#[derive(Clone, Copy, Debug)]
pub struct RealRegevProofVerifier {
    pub level: RegevSecurityLevel,
}

impl RealRegevProofVerifier {
    /// Verify `proof` (postcard-serialized [`BatchProof`]) for `purpose` against `statement`.
    ///
    /// SECURITY: a purpose/statement-variant mismatch is rejected here, before any proof work —
    /// this is the structural half of the F2-B defense; the transcript domain word (checked
    /// inside each `verify_*` function) is the cryptographic half. The E-1 / E-2 statement
    /// shapes dispatch ONLY to their decrypted verifiers: the retired witnessed AIRs are not
    /// reachable through this verifier (see [`RegevProofPurpose`]).
    pub fn verify(
        &self,
        purpose: RegevProofPurpose,
        proof: &[u8],
        statement: &RegevStatement,
    ) -> Result<(), RegevError> {
        match (purpose, statement) {
            (
                RegevProofPurpose::ChannelTxDecrypted,
                RegevStatement::ChannelTx {
                    sender_pk,
                    recipient_pk,
                    before,
                    enc_amount,
                    after,
                },
            ) => verify_channel_tx_decrypted(
                self.level,
                sender_pk,
                recipient_pk,
                before,
                enc_amount,
                after,
                proof,
            ),
            (
                RegevProofPurpose::ChannelUpdateDecrypted,
                RegevStatement::ChannelUpdate {
                    sender_pk,
                    recipient_pk,
                    before,
                    after,
                    sender_delta,
                    receiver_delta,
                    amount,
                    token_index,
                },
            ) => verify_channel_update_decrypted(
                self.level,
                sender_pk,
                recipient_pk,
                before,
                after,
                sender_delta,
                receiver_delta,
                *amount,
                *token_index,
                proof,
            ),
            (
                RegevProofPurpose::WithdrawClaim,
                RegevStatement::WithdrawClaim {
                    user_pk,
                    user_amount_ct,
                    amount,
                },
            ) => verify_withdraw_claim(self.level, user_pk, user_amount_ct, *amount, proof),
            (
                RegevProofPurpose::BalanceRefresh,
                RegevStatement::BalanceRefresh { pk, old_ct, new_ct },
            ) => verify_balance_refresh(self.level, pk, old_ct, new_ct, proof),
            (purpose, statement) => Err(RegevError::PurposeMismatch(format!(
                "purpose {purpose:?} does not match statement variant {}",
                match statement {
                    RegevStatement::ChannelTx { .. } => "ChannelTx",
                    RegevStatement::ChannelUpdate { .. } => "ChannelUpdate",
                    RegevStatement::WithdrawClaim { .. } => "WithdrawClaim",
                    RegevStatement::BalanceRefresh { .. } => "BalanceRefresh",
                }
            ))),
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// Adversarial key material shared by the degenerate-key tests of this crate (the AIR-level
/// pin below, the transition-gate tests in `state_update_verifier` / `e2e_flow`, and the wallet
/// gate test in `wallet_core`).
///
/// The witnessed E-1/E-2 AIRs open a ciphertext by an ENCRYPTION witness `(r, e1, e2, m)` under
/// the public `(a, b)` and never bind `b = a·s + e_pk`. For a key its holder chose freely the
/// ring identities therefore say nothing about a plaintext: with `(a, b) = (a0·1, Δ·1)` the
/// canonical ZERO ciphertext "opens" to EVERY binary message `m` through `r = -m, e1 = a0·m,
/// e2 = 0`. The decrypted purposes bind the key in-proof and are immune (no ternary `s` makes
/// `b - a·s` small for such a key), which is why relying parties accept only those
/// (`state_update_verifier::verify_decrypted_transfer_proof`).
#[cfg(test)]
pub(crate) mod adversarial;

#[cfg(test)]
mod tests;

/// Immunefi #104925 / #104944 regression: the zero-knowledge margin of every STARK of this
/// module. The hiding PCS blinds a height-`h` trace with `h` random rows; these tests fail if a
/// trace height, the query count or the random-codeword count ever moves to a point where a
/// proof publishes as many evaluations of a witness column as that column has blinding.
#[cfg(test)]
mod zk_margin;
