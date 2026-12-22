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
pub(crate) mod adversarial {
    use super::*;

    /// `(a, b) = (a0·1, Δ·1)`: constant polynomials, canonical coefficients. `a0 = 0` is the
    /// fully degenerate key of the review; `a0 ∈ {1, 2}` keeps `a` nonzero — the registration
    /// screen that predates `RegevPk::reject_degenerate` refused only an all-zero `a`, which this
    /// family side-steps.
    pub(crate) fn degenerate_pk(a0: u32) -> RegevPk {
        assert!(
            a0 <= 2,
            "e1 = a0·m must stay inside the CBD(2) range [0, 2]"
        );
        let mut a = vec![0u32; REGEV_N];
        a[0] = a0;
        let mut b = vec![0u32; REGEV_N];
        b[0] = channel_regev_params().delta();
        let pk = RegevPk { a, b };
        pk.validate().expect("the degenerate key is canonical");
        pk
    }

    /// The encryption-witness opening of the CANONICAL ZERO ciphertext
    /// (`RegevCiphertext::padding()`) to `amount` under [`degenerate_pk`]`(a0)`:
    /// `r = -m`, `e1 = a0·m`, `e2 = 0`, `k1 = k2 = 0`. Both ring identities hold exactly over
    /// `Z_q[x]` with no `x^n + 1` wrap (constant key polynomials): `a·r + e1 = a0·(-m) + a0·m =
    /// 0 = c1` and `b·r + e2 + Δ·m = Δ·(-m) + Δ·m = 0 = c2`.
    pub(crate) fn forged_zero_opening(a0: u32, amount: u64) -> AmountWitness {
        assert!(a0 <= 2);
        let m = encode_amount(amount);
        let n = m.len();
        AmountWitness {
            amount,
            witness: EncryptionWitness {
                r: m.iter().map(|&bit| -(bit as i8)).collect(),
                e1u: m.iter().map(|&bit| a0 as u8 * bit).collect(),
                e1v: vec![0u8; n],
                e2u: vec![0u8; n],
                e2v: vec![0u8; n],
                m,
                k1: vec![F::ZERO; n],
                k2: vec![F::ZERO; n],
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use rand010::{SeedableRng, rngs::SmallRng};

    use super::*;
    use crate::regev::{
        channel_keygen,
        encrypt::encrypt_amount,
        params::{REGEV_N, REGEV_Q},
    };

    const LEVEL: RegevSecurityLevel = RegevSecurityLevel::Test;

    struct TxFixture {
        sender_pk: RegevPk,
        recipient_pk: RegevPk,
        before: (RegevCiphertext, AmountWitness),
        enc_amount: (RegevCiphertext, AmountWitness),
        after: (RegevCiphertext, AmountWitness),
    }

    /// Encrypts a consistent E-1 statement: `before_amt` and `amt` under the right keys, with
    /// `after = before − amount`.
    fn tx_fixture(seed: u64, before_amt: u64, amt: u64) -> TxFixture {
        let mut rng = SmallRng::seed_from_u64(seed);
        let (sender_pk, _) = channel_keygen(&mut rng);
        let (recipient_pk, _) = channel_keygen(&mut rng);
        let before = encrypt_amount(&mut rng, &sender_pk, before_amt).unwrap();
        let enc_amount = encrypt_amount(&mut rng, &recipient_pk, amt).unwrap();
        let after = encrypt_amount(&mut rng, &sender_pk, before_amt - amt).unwrap();
        TxFixture {
            sender_pk,
            recipient_pk,
            before,
            enc_amount,
            after,
        }
    }

    fn prove_fixture(f: &TxFixture) -> Result<Vec<u8>, RegevError> {
        prove_channel_tx(
            LEVEL,
            &f.sender_pk,
            &f.recipient_pk,
            (&f.before.0, &f.before.1),
            (&f.enc_amount.0, &f.enc_amount.1),
            (&f.after.0, &f.after.1),
        )
    }

    fn verify_fixture(f: &TxFixture, proof: &[u8]) -> Result<(), RegevError> {
        verify_channel_tx(
            LEVEL,
            &f.sender_pk,
            &f.recipient_pk,
            &f.before.0,
            &f.enc_amount.0,
            &f.after.0,
            proof,
        )
    }

    struct UpdateFixture {
        sender_pk: RegevPk,
        recipient_pk: RegevPk,
        before: (RegevCiphertext, AmountWitness),
        after: (RegevCiphertext, AmountWitness),
        sender_delta: (RegevCiphertext, AmountWitness),
        receiver_delta: (RegevCiphertext, AmountWitness),
        amount: u64,
    }

    /// Base token index the E-2 test fixtures prove under (nonzero on purpose — the genesis
    /// token would mask a missing binding).
    const TEST_TOKEN_INDEX: u32 = 3;

    fn update_fixture(seed: u64, before_amt: u64, amount: u64) -> UpdateFixture {
        let mut rng = SmallRng::seed_from_u64(seed);
        let (sender_pk, _) = channel_keygen(&mut rng);
        let (recipient_pk, _) = channel_keygen(&mut rng);
        let before = encrypt_amount(&mut rng, &sender_pk, before_amt).unwrap();
        let after = encrypt_amount(&mut rng, &sender_pk, before_amt - amount).unwrap();
        let sender_delta = encrypt_amount(&mut rng, &sender_pk, amount).unwrap();
        let receiver_delta = encrypt_amount(&mut rng, &recipient_pk, amount).unwrap();
        UpdateFixture {
            sender_pk,
            recipient_pk,
            before,
            after,
            sender_delta,
            receiver_delta,
            amount,
        }
    }

    fn prove_update(f: &UpdateFixture) -> Result<Vec<u8>, RegevError> {
        prove_channel_update(
            LEVEL,
            &f.sender_pk,
            &f.recipient_pk,
            (&f.before.0, &f.before.1),
            (&f.after.0, &f.after.1),
            (&f.sender_delta.0, &f.sender_delta.1),
            (&f.receiver_delta.0, &f.receiver_delta.1),
            f.amount,
            TEST_TOKEN_INDEX,
        )
    }

    fn verify_update(f: &UpdateFixture, amount: u64, proof: &[u8]) -> Result<(), RegevError> {
        verify_update_token(f, amount, TEST_TOKEN_INDEX, proof)
    }

    fn verify_update_token(
        f: &UpdateFixture,
        amount: u64,
        token_index: u32,
        proof: &[u8],
    ) -> Result<(), RegevError> {
        verify_channel_update(
            LEVEL,
            &f.sender_pk,
            &f.recipient_pk,
            &f.before.0,
            &f.after.0,
            &f.sender_delta.0,
            &f.receiver_delta.0,
            amount,
            token_index,
            proof,
        )
    }

    /// Happy path + boundary amounts for E-1: a regular spend, amount = 0 (after == before
    /// plaintext) and amount = before (after encrypts 0).
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn channel_tx_roundtrip_including_edge_amounts() {
        for (seed, before_amt, amt) in [(100u64, 1_000u64, 250u64), (101, 5, 0), (102, 7, 7)] {
            let f = tx_fixture(seed, before_amt, amt);
            let proof = prove_fixture(&f).unwrap();
            verify_fixture(&f, &proof).unwrap();
        }
    }

    /// A-1 (canonical-zero slot opening): the CANONICAL ZERO ciphertext
    /// (`RegevCiphertext::padding()`) — the value every joining delegate's and every fresh
    /// delegate genesis slot now opens at — must be a fully usable E-1 `before` leg under the
    /// public all-zero witness `zero_amount_witness()`, under an ARBITRARY key.
    ///
    /// What this proves about security: a slot opened at the canonical zero is not "stuck". It is
    /// spendable at exactly one value, 0, and the sender needs no secret randomness to prove that
    /// — so the A-1 conservation control (open every joiner/delegate genesis slot at the canonical
    /// zero instead of at a self-declared ciphertext) costs the participant no capability it could
    /// legitimately have had. The two negative directions below are the soundness half: the same
    /// zero witness must NOT open any other amount, and must NOT open any other ciphertext.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn canonical_zero_ciphertext_opens_under_zero_witness() {
        use crate::regev::encrypt::zero_amount_witness;

        let mut rng = SmallRng::seed_from_u64(0xA1_0000);
        let (sender_pk, _) = channel_keygen(&mut rng);
        let (recipient_pk, _) = channel_keygen(&mut rng);
        let zero_ct = RegevCiphertext::padding();

        // (positive) the all-zero witness opens the all-zero ciphertext under BOTH independent
        // keys — the "decrypts to 0 under any key" property, at the witness level.
        let spk = to_upstream_pk(&sender_pk).unwrap();
        let rpk = to_upstream_pk(&recipient_pk).unwrap();
        let uct = to_upstream_ct(&zero_ct).unwrap();
        check_amount_witness(&spk, &uct, &zero_amount_witness(), "zero/sender").unwrap();
        check_amount_witness(&rpk, &uct, &zero_amount_witness(), "zero/recipient").unwrap();

        // (negative 1) the SAME witness bytes must not open a nonzero claimed amount: `m` no
        // longer encodes the claim, so the check must refuse.
        let mut lying = zero_amount_witness();
        lying.amount = 1;
        assert!(
            check_amount_witness(&spk, &uct, &lying, "zero/lying").is_err(),
            "the all-zero witness must not open the zero ciphertext to a NONZERO amount"
        );

        // (negative 2) the zero witness must not open a REAL (nonzero) ciphertext.
        let (real_ct, _) = encrypt_amount(&mut rng, &sender_pk, 7).unwrap();
        assert!(
            check_amount_witness(
                &spk,
                &to_upstream_ct(&real_ct).unwrap(),
                &zero_amount_witness(),
                "zero/real"
            )
            .is_err(),
            "the all-zero witness must not open a real encryption"
        );

        // (end to end) a full E-1 spend of 0 out of a canonically-zero balance proves and
        // verifies — this is the shape `gen-send` builds for a freshly joined delegate.
        let (enc_amount, enc_amount_w) = encrypt_amount(&mut rng, &recipient_pk, 0).unwrap();
        let (after_ct, after_w) = encrypt_amount(&mut rng, &sender_pk, 0).unwrap();
        let proof = prove_channel_tx(
            LEVEL,
            &sender_pk,
            &recipient_pk,
            (&zero_ct, &zero_amount_witness()),
            (&enc_amount, &enc_amount_w),
            (&after_ct, &after_w),
        )
        .expect("E-1 must accept a canonical-zero `before` leg");
        verify_channel_tx(
            LEVEL,
            &sender_pk,
            &recipient_pk,
            &zero_ct,
            &enc_amount,
            &after_ct,
            &proof,
        )
        .expect("the resulting proof must verify");
    }

    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn channel_update_roundtrip() {
        let f = update_fixture(200, 1_000, 250);
        let proof = prove_update(&f).unwrap();
        verify_update(&f, f.amount, &proof).unwrap();
    }

    /// TM-6 (E-2 token binding under "IMU2"): an E-2 proof generated for base token X must NOT
    /// verify against a statement claiming any other token index — the token_index PV is
    /// absorbed into the Fiat-Shamir transcript, so a mismatch diverges every challenge.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn channel_update_rejects_wrong_token_index() {
        let f = update_fixture(210, 1_000, 250);
        let proof = prove_update(&f).unwrap();
        verify_update_token(&f, f.amount, TEST_TOKEN_INDEX, &proof).unwrap();
        assert!(
            verify_update_token(&f, f.amount, TEST_TOKEN_INDEX + 1, &proof).is_err(),
            "an E-2 proof for token {TEST_TOKEN_INDEX} must not verify for a different token"
        );
        assert!(
            verify_update_token(&f, f.amount, 0, &proof).is_err(),
            "an E-2 proof for token {TEST_TOKEN_INDEX} must not verify for the genesis token"
        );
    }

    /// Adversarial: a proof must not verify against a statement whose ciphertexts were tampered
    /// with — flipping a single coefficient of any of the three E-1 ciphertexts (c1 and c2)
    /// must break the published-evaluation binding.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn channel_tx_rejects_tampered_ciphertexts() {
        let f = tx_fixture(300, 1_000, 250);
        let proof = prove_fixture(&f).unwrap();
        verify_fixture(&f, &proof).unwrap();

        for ct_idx in 0..3 {
            for c2 in [false, true] {
                let mut tampered = tx_fixture(300, 1_000, 250);
                // Rebuild the same fixture (same seed) and flip one coefficient, canonically.
                let ct = match ct_idx {
                    0 => &mut tampered.before.0,
                    1 => &mut tampered.enc_amount.0,
                    _ => &mut tampered.after.0,
                };
                let poly = if c2 { &mut ct.c2 } else { &mut ct.c1 };
                poly[0] = (poly[0] + 1) % REGEV_Q;
                assert!(
                    verify_fixture(&tampered, &proof).is_err(),
                    "tampered ct {ct_idx} ({}): verification must fail",
                    if c2 { "c2" } else { "c1" }
                );
            }
        }
    }

    /// Adversarial: an E-2 proof for amount A must not verify with public amount A±1, and a
    /// tampered delta ciphertext must be rejected.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn channel_update_rejects_wrong_public_amount_and_tampering() {
        let f = update_fixture(400, 1_000, 250);
        let proof = prove_update(&f).unwrap();
        verify_update(&f, 250, &proof).unwrap();

        // Wrong public amount: the m(z) recomputation must mismatch.
        assert!(verify_update(&f, 249, &proof).is_err());
        assert!(verify_update(&f, 251, &proof).is_err());

        // Tampered delta ciphertexts.
        for c2 in [false, true] {
            let mut tampered = update_fixture(400, 1_000, 250);
            let poly = if c2 {
                &mut tampered.receiver_delta.0.c2
            } else {
                &mut tampered.sender_delta.0.c1
            };
            poly[REGEV_N - 1] = (poly[REGEV_N - 1] + 1) % REGEV_Q;
            assert!(verify_update(&tampered, 250, &proof).is_err());
        }
    }

    /// Adversarial: the prover must refuse deltas that encrypt a different value than the
    /// claimed public amount (this is the prove-side half of F2-C; the verify-side half is the
    /// m(z) recomputation, exercised above via the wrong-amount checks).
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn channel_update_prove_refuses_deltas_encrypting_wrong_amount() {
        // Deltas encrypt 251 while the statement claims 250 (conservation built for 251 so the
        // ONLY inconsistency is the public amount).
        let mut f = update_fixture(500, 1_000, 251);
        f.amount = 250;
        assert!(matches!(
            prove_update(&f),
            Err(RegevError::InvalidWitness(_))
        ));

        // Conservation mismatch: before != after + amount.
        let mut rng = SmallRng::seed_from_u64(501);
        let mut f = update_fixture(500, 1_000, 250);
        f.after = encrypt_amount(&mut rng, &f.sender_pk, 1_000 - 249).unwrap();
        assert!(matches!(
            prove_update(&f),
            Err(RegevError::InvalidWitness(_))
        ));
    }

    /// Adversarial F2-B: a proof generated for one purpose must not verify as another.
    /// (a) Same AIR, different domain word only — isolates the transcript binding.
    /// (b) E-1 proof presented to the E-2 verifier on a crafted statement.
    /// (c) Purpose/statement-variant mismatch in the statement-level verifier.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn purpose_binding_rejects_cross_purpose_proofs() {
        let f = tx_fixture(600, 1_000, 250);

        // (a) Identical statement and AIR, but proved under the (P2b) withdraw-claim domain.
        let foreign = prove_dual_key_transfer(
            LEVEL,
            WITHDRAW_CLAIM_ZKP_DOMAIN,
            &f.sender_pk,
            &f.recipient_pk,
            (&f.before.0, &f.before.1),
            (&f.enc_amount.0, &f.enc_amount.1),
            (&f.after.0, &f.after.1),
        )
        .unwrap();
        assert!(
            verify_fixture(&f, &foreign).is_err(),
            "a proof bound to a different purpose domain must not verify as ChannelTx"
        );
        // Sanity: the same bytes DO verify under the domain they were created for.
        // (Direct internal check that the only difference above is the domain word.)
        {
            let spk = to_upstream_pk(&f.sender_pk).unwrap();
            let rpk = to_upstream_pk(&f.recipient_pk).unwrap();
            let cts = [
                to_upstream_ct(&f.before.0).unwrap(),
                to_upstream_ct(&f.enc_amount.0).unwrap(),
                to_upstream_ct(&f.after.0).unwrap(),
            ];
            let ct_refs = [&cts[0], &cts[1], &cts[2]];
            let params = channel_regev_params();
            let air = DualKeyTransferAir::new(REGEV_N, F::from_u32(params.delta()));
            let pvs = dual_key_public_values(WITHDRAW_CLAIM_ZKP_DOMAIN, &[], &spk, &rpk, &ct_refs);
            let (z, proof) = verify_one(
                &LEVEL.config(),
                air,
                &foreign,
                pvs,
                E1_SHAPE.num_published_evals(),
            )
            .unwrap();
            let expected = expected_published_evals(&E1_SHAPE, &spk, &rpk, &ct_refs, None, z);
            check_published_evals(&proof, &expected).unwrap();
        }

        // (b) E-1 proof against the E-2 verifier on a crafted "matching" statement.
        let e1_proof = prove_fixture(&f).unwrap();
        assert!(
            verify_channel_update(
                LEVEL,
                &f.sender_pk,
                &f.recipient_pk,
                &f.before.0,
                &f.after.0,
                &f.enc_amount.0, // crafted: reuse enc_amount as sender_delta
                &f.enc_amount.0, // and as receiver_delta
                250,
                TEST_TOKEN_INDEX,
                &e1_proof,
            )
            .is_err(),
            "an E-1 proof must not verify as an E-2 statement"
        );

        // (c) Statement-level purpose mismatch is rejected structurally.
        let verifier = RealRegevProofVerifier { level: LEVEL };
        let tx_statement = RegevStatement::ChannelTx {
            sender_pk: f.sender_pk.clone(),
            recipient_pk: f.recipient_pk.clone(),
            before: f.before.0.clone(),
            enc_amount: f.enc_amount.0.clone(),
            after: f.after.0.clone(),
        };
        assert!(matches!(
            verifier.verify(
                RegevProofPurpose::ChannelUpdateDecrypted,
                &e1_proof,
                &tx_statement
            ),
            Err(RegevError::PurposeMismatch(_))
        ));
        // The witnessed E-1 is RETIRED as a live purpose: the only dispatch for its statement
        // shape is the decrypted verifier, which refuses the witnessed proof (2026-10-15).
        assert!(matches!(
            verifier.verify(
                RegevProofPurpose::ChannelTxDecrypted,
                &e1_proof,
                &tx_statement
            ),
            Err(RegevError::ProofVerification(_))
        ));
        // An E-1 proof dispatched as a (matching-variant) WithdrawClaim statement reaches the
        // E-3 verifier and is rejected there (shape + transcript mismatch), never panics.
        let wc_statement = RegevStatement::WithdrawClaim {
            user_pk: f.sender_pk.clone(),
            user_amount_ct: f.before.0.clone(),
            amount: 1,
        };
        assert!(matches!(
            verifier.verify(RegevProofPurpose::WithdrawClaim, &e1_proof, &wc_statement),
            Err(RegevError::ProofVerification(_))
        ));
    }

    /// Adversarial: swapping the sender and recipient keys in the claimed statement must break
    /// the key-evaluation binding.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn channel_tx_rejects_swapped_public_keys() {
        let f = tx_fixture(700, 1_000, 250);
        let proof = prove_fixture(&f).unwrap();
        assert!(
            verify_channel_tx(
                LEVEL,
                &f.recipient_pk, // swapped
                &f.sender_pk,    // swapped
                &f.before.0,
                &f.enc_amount.0,
                &f.after.0,
                &proof,
            )
            .is_err()
        );
    }

    /// Boundary: a non-canonical statement (coefficient >= q, wrong length, bad key) is
    /// rejected with a canonicality error BEFORE any proof bytes are parsed.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn non_canonical_statement_rejected_before_proof_work() {
        let f = tx_fixture(800, 100, 1);
        let garbage = b"not a proof at all";

        let mut bad_ct = f.before.0.clone();
        bad_ct.c1[0] = REGEV_Q;
        assert!(matches!(
            verify_channel_tx(
                LEVEL,
                &f.sender_pk,
                &f.recipient_pk,
                &bad_ct,
                &f.enc_amount.0,
                &f.after.0,
                garbage
            ),
            Err(RegevError::InvalidCiphertext(_))
        ));

        let mut bad_pk = f.sender_pk.clone();
        bad_pk.a.pop();
        assert!(matches!(
            verify_channel_tx(
                LEVEL,
                &bad_pk,
                &f.recipient_pk,
                &f.before.0,
                &f.enc_amount.0,
                &f.after.0,
                garbage
            ),
            Err(RegevError::InvalidPk(_))
        ));

        let mut bad_delta = f.enc_amount.0.clone();
        bad_delta.c2[3] = REGEV_Q + 17;
        assert!(matches!(
            verify_channel_update(
                LEVEL,
                &f.sender_pk,
                &f.recipient_pk,
                &f.before.0,
                &f.after.0,
                &bad_delta,
                &f.enc_amount.0,
                1,
                TEST_TOKEN_INDEX,
                garbage
            ),
            Err(RegevError::InvalidCiphertext(_))
        ));
    }

    /// Adversarial: `before < amount` has no consistent witness (the carry chain cannot close);
    /// the prover must refuse cleanly instead of producing anything.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn channel_tx_prove_refuses_underflow() {
        let mut rng = SmallRng::seed_from_u64(900);
        let (sender_pk, _) = channel_keygen(&mut rng);
        let (recipient_pk, _) = channel_keygen(&mut rng);
        let before = encrypt_amount(&mut rng, &sender_pk, 5).unwrap();
        let enc_amount = encrypt_amount(&mut rng, &recipient_pk, 9).unwrap();
        // No non-negative `after` satisfies 5 = after + 9; the closest forgery encrypts 0.
        let after = encrypt_amount(&mut rng, &sender_pk, 0).unwrap();
        assert!(matches!(
            prove_channel_tx(
                LEVEL,
                &sender_pk,
                &recipient_pk,
                (&before.0, &before.1),
                (&enc_amount.0, &enc_amount.1),
                (&after.0, &after.1),
            ),
            Err(RegevError::InvalidWitness(_))
        ));
    }

    /// Adversarial: truncated and garbage proof bytes must produce clean errors, never panics.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn garbage_and_truncated_proof_bytes_rejected() {
        let f = tx_fixture(1_000, 100, 30);
        let proof = prove_fixture(&f).unwrap();

        for bad in [
            &proof[..proof.len() / 2], // truncated
            &proof[..0],               // empty
            &[0xffu8; 64][..],         // garbage
            &[0x01u8, 0x02, 0x03][..], // tiny garbage
        ] {
            assert!(
                verify_fixture(&f, bad).is_err(),
                "malformed proof bytes must be rejected"
            );
        }

        // A single flipped byte in a valid proof must also fail (commitment/transcript check).
        let mut flipped = proof.clone();
        let mid = flipped.len() / 2;
        flipped[mid] ^= 0x01;
        assert!(verify_fixture(&f, &flipped).is_err());
    }

    // -----------------------------------------------------------------------
    // E-3 (WithdrawClaim) and BalanceRefresh tests
    // -----------------------------------------------------------------------

    use crate::regev::{MAX_HOMO_ADDS_BEFORE_REFRESH, decrypt_amount, encrypt::add_ciphertexts};

    /// A fresh keypair plus a fresh encryption of `amount` under it.
    fn claim_fixture(seed: u64, amount: u64) -> (RegevPk, crate::regev::RegevSk, RegevCiphertext) {
        let mut rng = SmallRng::seed_from_u64(seed);
        let (pk, sk) = channel_keygen(&mut rng);
        let (ct, _) = encrypt_amount(&mut rng, &pk, amount).unwrap();
        (pk, sk, ct)
    }

    /// `count` stacked homomorphic additions of `amount_each` (digits reach `count` on every
    /// set bit position).
    fn accumulated_ct(
        rng: &mut SmallRng,
        pk: &RegevPk,
        amount_each: u64,
        count: u32,
    ) -> RegevCiphertext {
        let (mut acc, _) = encrypt_amount(rng, pk, amount_each).unwrap();
        for _ in 1..count {
            let (ct, _) = encrypt_amount(rng, pk, amount_each).unwrap();
            acc = add_ciphertexts(&acc, &ct).unwrap();
        }
        acc
    }

    /// Happy path + boundary amounts for E-3 on FRESH ciphertexts: 0, 1, a mid value, and
    /// u64::MAX (all 64 message bits set).
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn withdraw_claim_roundtrip_fresh_amounts() {
        for (seed, amount) in [
            (2_000u64, 0u64),
            (2_001, 1),
            (2_002, 12_345),
            (2_003, u64::MAX),
        ] {
            let (pk, sk, ct) = claim_fixture(seed, amount);
            let proof = prove_withdraw_claim(LEVEL, &pk, &sk, &ct, amount).unwrap();
            verify_withdraw_claim(LEVEL, &pk, &ct, amount, &proof).unwrap();
        }
    }

    /// Load-bearing test for the withdraw-claim design (D1 + D3): E-3 must work on a ciphertext
    /// accumulated through MAX_HOMO_ADDS_BEFORE_REFRESH = 64 homomorphic additions, where the
    /// per-coefficient digits reach 64 (every low bit of `amount_each` set) and the rounding
    /// noise is the worst the protocol allows.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn withdraw_claim_roundtrip_after_64_homomorphic_adds() {
        let mut rng = SmallRng::seed_from_u64(2_100);
        let (pk, sk) = channel_keygen(&mut rng);
        let amount_each = u32::MAX as u64; // 32 set bits -> digits reach exactly 64.
        let acc = accumulated_ct(&mut rng, &pk, amount_each, MAX_HOMO_ADDS_BEFORE_REFRESH);
        let total = amount_each * MAX_HOMO_ADDS_BEFORE_REFRESH as u64;
        assert_eq!(decrypt_amount(&sk, &acc).unwrap(), total);

        let proof = prove_withdraw_claim(LEVEL, &pk, &sk, &acc, total).unwrap();
        verify_withdraw_claim(LEVEL, &pk, &acc, total, &proof).unwrap();
    }

    /// BalanceRefresh roundtrip on a 64-add accumulated ciphertext: the proof verifies, the
    /// fresh ciphertext decrypts to the same value, and a subsequent E-3 claim works on it.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn balance_refresh_roundtrip_after_64_adds_then_claim() {
        let mut rng = SmallRng::seed_from_u64(2_200);
        let (pk, sk) = channel_keygen(&mut rng);
        let amount_each = u32::MAX as u64;
        let acc = accumulated_ct(&mut rng, &pk, amount_each, MAX_HOMO_ADDS_BEFORE_REFRESH);
        let total = amount_each * MAX_HOMO_ADDS_BEFORE_REFRESH as u64;

        let (new_ct, proof) = prove_balance_refresh(&mut rng, LEVEL, &pk, &sk, &acc).unwrap();
        verify_balance_refresh(LEVEL, &pk, &acc, &new_ct, &proof).unwrap();

        // The fresh ciphertext carries the same value with reset digits/noise...
        assert_eq!(decrypt_amount(&sk, &new_ct).unwrap(), total);
        // ...and supports a subsequent withdraw claim.
        let claim = prove_withdraw_claim(LEVEL, &pk, &sk, &new_ct, total).unwrap();
        verify_withdraw_claim(LEVEL, &pk, &new_ct, total, &claim).unwrap();
    }

    /// A refresh whose hidden plaintext is 2^64: `old_ct` is the homomorphic sum of two honest
    /// encryptions of 2^63 (digit 2 at row 63, which normalizes to the single bit 64) and
    /// `new_ct` encrypts the bit-64 message. `decrypt_amount` and the honest prover refuse
    /// `old_ct`, so the core witness is rebuilt by hand with the normalization run over all n
    /// rows. Returns the trace and everything needed to verify a proof of it.
    fn above_u64_refresh() -> (
        RowMajorMatrix<F>,
        Vec<F>,
        RegevPk,
        RegevCiphertext,
        RegevCiphertext,
    ) {
        let mut rng = SmallRng::seed_from_u64(2_250);
        let (pk, sk) = channel_keygen(&mut rng);
        let half = 1u64 << 63;
        let (narrow, _) = encrypt_amount(&mut rng, &pk, half).unwrap();
        let (other, _) = encrypt_amount(&mut rng, &pk, half).unwrap();
        let old_ct = add_ciphertexts(&narrow, &other).unwrap();
        assert!(matches!(
            decrypt_amount(&sk, &old_ct),
            Err(RegevError::DecryptOverflow)
        ));
        let upk = to_upstream_pk(&pk).unwrap();
        let uold = to_upstream_ct(&old_ct).unwrap();
        let mut core =
            build_decryption_witness(&upk, &sk, &to_upstream_ct(&narrow).unwrap()).unwrap();
        let (c1s_lo, k_v) = negacyclic_mul_with_quotient(&uold.c1, &core.s_field);
        core.v = uold
            .c2
            .iter()
            .zip(&c1s_lo)
            .map(|(&c2, &x)| c2 - x)
            .collect();
        core.k_v = k_v;
        let mut carry = 0u16;
        for i in 0..REGEV_N {
            let w = (core.v[i].as_canonical_u32() as u64 + HALF_DELTA_U32 as u64) % REGEV_Q as u64;
            core.digits[i] = (w / DELTA_U32 as u64) as u8;
            core.noise_shifted[i] = (w % DELTA_U32 as u64) as u32;
            core.carries[i] = carry;
            let t = core.digits[i] as u16 + carry;
            core.bits[i] = (t & 1) as u8;
            carry = t >> 1;
        }
        assert_eq!(carry, 0);
        let set: Vec<usize> = (0..REGEV_N).filter(|&i| core.bits[i] == 1).collect();
        assert_eq!(set, vec![64], "old_ct must normalize to exactly 2^64");

        let mut m = vec![0u8; REGEV_N];
        m[64] = 1;
        let (unew, new_w) = regev_plonky3::encrypt(&mut rng, &channel_regev_params(), &upk, &m);
        let new_ct = RegevCiphertext {
            c1: unew.c1.iter().map(|x| x.as_canonical_u32()).collect(),
            c2: unew.c2.iter().map(|x| x.as_canonical_u32()).collect(),
        };
        let trace = generate_refresh_trace(&upk, &uold, &unew, &core, &new_w);
        let pvs = refresh_public_values(BALANCE_REFRESH_ZKP_DOMAIN, &upk, &uold, &unew);
        (trace, pvs, pk, old_ct, new_ct)
    }

    /// A refresh proof whose hidden plaintext carries bit 64 must not verify: the refreshed
    /// cell would hold a balance no u64 reader (the withdraw claim, a decrypted send, the
    /// co-signers' credit bounds) can open. Every other constraint of the statement holds for
    /// this trace, so only the u64 range constraint refuses it.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn balance_refresh_rejects_a_plaintext_above_u64() {
        let (trace, pvs, pk, old_ct, new_ct) = above_u64_refresh();
        let air = RefreshAir::<F>::new(REGEV_N);
        type Forge = Box<dyn Fn(&mut RowMajorMatrix<F>)>;
        let cases: Vec<(&str, Forge)> = vec![
            // Honest range columns: `sel * bit` fails on row 64.
            ("honest range columns", Box::new(|_| {})),
            // The selector never rises: its last-row value is not 1.
            (
                "selector held at zero",
                Box::new(|t| {
                    for row in 0..REGEV_N {
                        t.values[row * RF_COLS + RF_RANGE_SEL] = F::ZERO;
                    }
                }),
            ),
            // The selector rises one row late: it changes on a transition other than 63 -> 64.
            (
                "selector rises at row 65",
                Box::new(|t| t.values[64 * RF_COLS + RF_RANGE_SEL] = F::ZERO),
            ),
            // The counter stalls for one row so that it reads 63 on row 64, and the selector
            // rises there: the counter increment fails.
            (
                "counter delayed by one row",
                Box::new(|t| {
                    for row in 63..REGEV_N {
                        t.values[row * RF_COLS + RF_RANGE_CNT] = F::from_usize(row - 1);
                    }
                    t.values[64 * RF_COLS + RF_RANGE_SEL] = F::ZERO;
                }),
            ),
        ];
        for (label, forge) in cases {
            let mut forged = trace.clone();
            forge(&mut forged);
            if let Ok(proof) = prove_one(&LEVEL.config(), &air, &forged, pvs.clone()) {
                assert!(
                    verify_balance_refresh(LEVEL, &pk, &old_ct, &new_ct, &proof).is_err(),
                    "a refresh with plaintext bit 64 set must not verify ({label})"
                );
            }
        }
    }

    /// The range columns are pinned for an honest refresh too: a refresh of `u64::MAX` (all 64
    /// amount bits set) verifies, and the same trace with a selector or counter cell off the
    /// fixed pattern does not.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn balance_refresh_rejects_forged_range_columns() {
        let mut rng = SmallRng::seed_from_u64(2_260);
        let (pk, sk) = channel_keygen(&mut rng);
        let (old_ct, _) = encrypt_amount(&mut rng, &pk, u64::MAX).unwrap();
        let (new_ct, new_w) = encrypt_amount(&mut rng, &pk, u64::MAX).unwrap();
        let upk = to_upstream_pk(&pk).unwrap();
        let uold = to_upstream_ct(&old_ct).unwrap();
        let unew = to_upstream_ct(&new_ct).unwrap();
        let core = build_decryption_witness(&upk, &sk, &uold).unwrap();
        let honest = generate_refresh_trace(&upk, &uold, &unew, &core, &new_w.witness);
        let pvs = refresh_public_values(BALANCE_REFRESH_ZKP_DOMAIN, &upk, &uold, &unew);
        let air = RefreshAir::<F>::new(REGEV_N);
        let ok = prove_one(&LEVEL.config(), &air, &honest, pvs.clone()).unwrap();
        verify_balance_refresh(LEVEL, &pk, &old_ct, &new_ct, &ok).unwrap();
        for (label, row, col, value) in [
            ("selector set on row 63", 63, RF_RANGE_SEL, F::ONE),
            ("selector cleared on row 64", 64, RF_RANGE_SEL, F::ZERO),
            (
                "selector cleared on the last row",
                REGEV_N - 1,
                RF_RANGE_SEL,
                F::ZERO,
            ),
            ("counter nonzero on row 0", 0, RF_RANGE_CNT, F::ONE),
            (
                "counter skips on row 100",
                100,
                RF_RANGE_CNT,
                F::from_usize(63),
            ),
        ] {
            let mut forged = honest.clone();
            forged.values[row * RF_COLS + col] = value;
            if let Ok(proof) = prove_one(&LEVEL.config(), &air, &forged, pvs.clone()) {
                assert!(
                    verify_balance_refresh(LEVEL, &pk, &old_ct, &new_ct, &proof).is_err(),
                    "forged range column ({label}) must not verify"
                );
            }
        }
    }

    /// Adversarial E-3: a proof for amount A must not verify against A±1 or any other amount,
    /// against a different pk, or against a tampered ciphertext.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn withdraw_claim_rejects_wrong_statement() {
        let amount = 987_654_321u64;
        let (pk, sk, ct) = claim_fixture(2_300, amount);
        let proof = prove_withdraw_claim(LEVEL, &pk, &sk, &ct, amount).unwrap();
        verify_withdraw_claim(LEVEL, &pk, &ct, amount, &proof).unwrap();

        // Wrong public amount (±1 and a distant value B).
        assert!(verify_withdraw_claim(LEVEL, &pk, &ct, amount - 1, &proof).is_err());
        assert!(verify_withdraw_claim(LEVEL, &pk, &ct, amount + 1, &proof).is_err());
        assert!(verify_withdraw_claim(LEVEL, &pk, &ct, 42, &proof).is_err());

        // Wrong public key.
        let mut rng = SmallRng::seed_from_u64(2_301);
        let (other_pk, _) = channel_keygen(&mut rng);
        assert!(verify_withdraw_claim(LEVEL, &other_pk, &ct, amount, &proof).is_err());

        // Tampered ciphertext (c1 and c2, canonically).
        for c2 in [false, true] {
            let mut tampered = ct.clone();
            let poly = if c2 {
                &mut tampered.c2
            } else {
                &mut tampered.c1
            };
            poly[0] = (poly[0] + 1) % REGEV_Q;
            assert!(verify_withdraw_claim(LEVEL, &pk, &tampered, amount, &proof).is_err());
        }
    }

    /// Adversarial E-3 prove-side: the prover must refuse a wrong claimed amount and a secret
    /// key from a different keypair, with clean errors (never a panic or a bogus proof).
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn withdraw_claim_prove_refuses_inconsistent_witness() {
        let amount = 1_000u64;
        let (pk, sk, ct) = claim_fixture(2_400, amount);

        // Claimed amount differs from the plaintext.
        assert!(matches!(
            prove_withdraw_claim(LEVEL, &pk, &sk, &ct, amount + 1),
            Err(RegevError::InvalidWitness(_))
        ));

        // Secret key of a different keypair: rejected either at decryption (garbage digits) or
        // at the pk/sk consistency check.
        let mut rng = SmallRng::seed_from_u64(2_401);
        let (_, wrong_sk) = channel_keygen(&mut rng);
        assert!(prove_withdraw_claim(LEVEL, &pk, &wrong_sk, &ct, amount).is_err());

        // Malformed (non-ternary) secret key: the decrypt precondition usually fails first with
        // garbage digits (DecryptOverflow); if decryption happens to decode, the witness
        // builder's ternary check (InvalidSk) refuses. Either way prove must error cleanly.
        let mut bad_sk = sk.clone();
        bad_sk.s[0] = 2;
        assert!(matches!(
            prove_withdraw_claim(LEVEL, &pk, &bad_sk, &ct, amount),
            Err(RegevError::InvalidSk(_))
                | Err(RegevError::InvalidWitness(_))
                | Err(RegevError::DecryptOverflow)
        ));
    }

    /// Adversarial F2-B for the P2b statements: purpose replay in every direction.
    /// (a) Same E-3 AIR, different domain word only — isolates the transcript binding.
    /// (b) E-3 proof presented to the refresh verifier and vice versa.
    /// (c) E-1/E-2 proofs presented to the E-3 verifier.
    /// (d) Statement-level dispatch sanity for both new purposes.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn withdraw_claim_and_refresh_purpose_binding() {
        let amount = 555u64;
        let (pk, sk, ct) = claim_fixture(2_500, amount);

        // (a) Identical statement and AIR, proved under the refresh domain word.
        let foreign = prove_withdraw_claim_with_domain(
            LEVEL,
            BALANCE_REFRESH_ZKP_DOMAIN,
            &pk,
            &sk,
            &ct,
            amount,
        )
        .unwrap();
        assert!(
            verify_withdraw_claim(LEVEL, &pk, &ct, amount, &foreign).is_err(),
            "a proof bound to a different purpose domain must not verify as WithdrawClaim"
        );
        // Sanity: the same bytes DO verify under the domain they were created for (the only
        // difference above is the domain word).
        verify_withdraw_claim_with_domain(
            LEVEL,
            BALANCE_REFRESH_ZKP_DOMAIN,
            &pk,
            &ct,
            amount,
            &foreign,
        )
        .unwrap();

        // (b) Cross-purpose replay between the two P2b statements (different AIR shapes AND
        // different transcripts).
        let e3_proof = prove_withdraw_claim(LEVEL, &pk, &sk, &ct, amount).unwrap();
        let mut rng = SmallRng::seed_from_u64(2_501);
        let (other_ct, _) = encrypt_amount(&mut rng, &pk, amount).unwrap();
        assert!(
            verify_balance_refresh(LEVEL, &pk, &ct, &other_ct, &e3_proof).is_err(),
            "an E-3 proof must not verify as a BalanceRefresh statement"
        );
        let (new_ct, refresh_proof) =
            prove_balance_refresh(&mut rng, LEVEL, &pk, &sk, &ct).unwrap();
        assert!(
            verify_withdraw_claim(LEVEL, &pk, &ct, amount, &refresh_proof).is_err(),
            "a refresh proof must not verify as a WithdrawClaim statement"
        );

        // (c) E-1 and E-2 proofs presented to the E-3 verifier.
        let txf = tx_fixture(2_502, 1_000, 250);
        let e1_proof = prove_fixture(&txf).unwrap();
        assert!(verify_withdraw_claim(LEVEL, &pk, &ct, amount, &e1_proof).is_err());
        let upf = update_fixture(2_503, 1_000, 250);
        let e2_proof = prove_update(&upf).unwrap();
        assert!(verify_withdraw_claim(LEVEL, &pk, &ct, amount, &e2_proof).is_err());

        // (d) Statement-level dispatch: matching purpose/statement verifies; mismatches are
        // rejected structurally before any proof work.
        let verifier = RealRegevProofVerifier { level: LEVEL };
        let wc_statement = RegevStatement::WithdrawClaim {
            user_pk: pk.clone(),
            user_amount_ct: ct.clone(),
            amount,
        };
        verifier
            .verify(RegevProofPurpose::WithdrawClaim, &e3_proof, &wc_statement)
            .unwrap();
        let rf_statement = RegevStatement::BalanceRefresh {
            pk: pk.clone(),
            old_ct: ct.clone(),
            new_ct: new_ct.clone(),
        };
        verifier
            .verify(
                RegevProofPurpose::BalanceRefresh,
                &refresh_proof,
                &rf_statement,
            )
            .unwrap();
        assert!(matches!(
            verifier.verify(RegevProofPurpose::BalanceRefresh, &e3_proof, &wc_statement),
            Err(RegevError::PurposeMismatch(_))
        ));
        assert!(matches!(
            verifier.verify(
                RegevProofPurpose::WithdrawClaim,
                &refresh_proof,
                &rf_statement
            ),
            Err(RegevError::PurposeMismatch(_))
        ));
    }

    /// Adversarial refresh: a valid refresh proof must not verify against a substituted
    /// `new_ct` (whether it encrypts the same value or a different one) or a tampered `old_ct`.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn balance_refresh_rejects_substituted_statement() {
        let mut rng = SmallRng::seed_from_u64(2_600);
        let (pk, sk) = channel_keygen(&mut rng);
        let value = 777_777u64;
        let (old_ct, _) = encrypt_amount(&mut rng, &pk, value).unwrap();

        let (new_ct, proof) = prove_balance_refresh(&mut rng, LEVEL, &pk, &sk, &old_ct).unwrap();
        verify_balance_refresh(LEVEL, &pk, &old_ct, &new_ct, &proof).unwrap();

        // Substituted new_ct encrypting value + 1 (prove-side cannot be coerced into this, so
        // the attack surface is the verify-side statement).
        let (forged_plus_one, _) = encrypt_amount(&mut rng, &pk, value + 1).unwrap();
        assert!(verify_balance_refresh(LEVEL, &pk, &old_ct, &forged_plus_one, &proof).is_err());

        // Even a different fresh encryption of the SAME value must fail: the proof binds the
        // exact ciphertext, not just the plaintext.
        let (same_value_other_ct, _) = encrypt_amount(&mut rng, &pk, value).unwrap();
        assert!(verify_balance_refresh(LEVEL, &pk, &old_ct, &same_value_other_ct, &proof).is_err());

        // Tampered old_ct.
        let mut tampered_old = old_ct.clone();
        tampered_old.c2[7] = (tampered_old.c2[7] + 1) % REGEV_Q;
        assert!(verify_balance_refresh(LEVEL, &pk, &tampered_old, &new_ct, &proof).is_err());

        // Wrong pk.
        let (other_pk, _) = channel_keygen(&mut rng);
        assert!(verify_balance_refresh(LEVEL, &other_pk, &old_ct, &new_ct, &proof).is_err());
    }

    /// Adversarial: truncated and garbage proof bytes must produce clean errors for both P2b
    /// verifiers, never panics.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn withdraw_claim_and_refresh_reject_garbage_proofs() {
        let amount = 9u64;
        let (pk, sk, ct) = claim_fixture(2_700, amount);
        let proof = prove_withdraw_claim(LEVEL, &pk, &sk, &ct, amount).unwrap();

        for bad in [
            &proof[..proof.len() / 2],
            &proof[..0],
            &[0xffu8; 64][..],
            &[0x01u8, 0x02, 0x03][..],
        ] {
            assert!(verify_withdraw_claim(LEVEL, &pk, &ct, amount, bad).is_err());
            assert!(verify_balance_refresh(LEVEL, &pk, &ct, &ct, bad).is_err());
        }

        let mut flipped = proof.clone();
        let mid = flipped.len() / 2;
        flipped[mid] ^= 0x01;
        assert!(verify_withdraw_claim(LEVEL, &pk, &ct, amount, &flipped).is_err());
    }
    // -----------------------------------------------------------------------
    // Decrypted send (refresh-free spend) tests
    // -----------------------------------------------------------------------

    struct DsFixture {
        sender_pk: RegevPk,
        sender_sk: crate::regev::RegevSk,
        recipient_pk: RegevPk,
        recipient_sk: crate::regev::RegevSk,
        before: RegevCiphertext,
        balance: u64,
        amount: u64,
        send: DecryptedSend,
    }

    /// A decrypted send of `amount` out of `before`, where `before` is built by `mk_before`
    /// from the sender key (fresh encryption, homomorphic accumulation, canonical zero, ...).
    fn ds_fixture(
        seed: u64,
        amount: u64,
        mk_before: impl FnOnce(&mut SmallRng, &RegevPk) -> RegevCiphertext,
    ) -> DsFixture {
        let mut rng = SmallRng::seed_from_u64(seed);
        let (sender_pk, sender_sk) = channel_keygen(&mut rng);
        let (recipient_pk, recipient_sk) = channel_keygen(&mut rng);
        let before = mk_before(&mut rng, &sender_pk);
        let balance = decrypt_amount(&sender_sk, &before).unwrap();
        let send = prove_decrypted_send(
            &mut rng,
            LEVEL,
            &sender_pk,
            &sender_sk,
            &recipient_pk,
            &before,
            amount,
        )
        .unwrap();
        DsFixture {
            sender_pk,
            sender_sk,
            recipient_pk,
            recipient_sk,
            before,
            balance,
            amount,
            send,
        }
    }

    fn fresh_before(balance: u64) -> impl FnOnce(&mut SmallRng, &RegevPk) -> RegevCiphertext {
        move |rng, pk| encrypt_amount(rng, pk, balance).unwrap().0
    }

    fn ds_verify(f: &DsFixture) -> Result<(), RegevError> {
        ds_verify_against(f, &f.before, &f.send.enc_amount.0, &f.send.after.0)
    }

    fn ds_verify_against(
        f: &DsFixture,
        before: &RegevCiphertext,
        enc_amount: &RegevCiphertext,
        after: &RegevCiphertext,
    ) -> Result<(), RegevError> {
        verify_channel_tx_decrypted(
            LEVEL,
            &f.sender_pk,
            &f.recipient_pk,
            before,
            enc_amount,
            after,
            &f.send.proof,
        )
    }

    /// Happy path + boundary amounts on FRESH `before` ciphertexts: a regular spend, amount = 0,
    /// amount = balance (after encrypts 0), and a 64-bit balance. The fresh outputs must decrypt
    /// to the expected values under the respective secret keys.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn decrypted_send_roundtrip_fresh_and_edge_amounts() {
        for (seed, balance, amount) in [
            (3_000u64, 1_000u64, 250u64),
            (3_001, 5, 0),
            (3_002, 7, 7),
            (3_003, u64::MAX, 1),
        ] {
            let f = ds_fixture(seed, amount, fresh_before(balance));
            assert_eq!(f.balance, balance);
            ds_verify(&f).unwrap();
            assert_eq!(
                decrypt_amount(&f.sender_sk, &f.send.after.0).unwrap(),
                balance - amount
            );
            assert_eq!(
                decrypt_amount(&f.recipient_sk, &f.send.enc_amount.0).unwrap(),
                amount
            );
            assert_eq!(f.send.after.1.amount, balance - amount);
            assert_eq!(f.send.enc_amount.1.amount, amount);
        }
    }

    /// Load-bearing test for the refresh-free design: `before` is a ciphertext accumulated
    /// through MAX_HOMO_ADDS_BEFORE_REFRESH = 64 homomorphic additions (digits reach 64, worst
    /// allowed rounding noise) — the exact shape E-1 could NOT spend without a refresh. The
    /// decrypted send spends it directly; the fresh `after` then supports a second decrypted
    /// send and an E-3 claim, with no refresh anywhere in the chain.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn decrypted_send_roundtrip_after_64_homomorphic_adds_then_chain() {
        let amount_each = u32::MAX as u64;
        let total = amount_each * MAX_HOMO_ADDS_BEFORE_REFRESH as u64;
        let amount = 123_456_789u64;
        let f = ds_fixture(3_100, amount, move |rng, pk| {
            accumulated_ct(rng, pk, amount_each, MAX_HOMO_ADDS_BEFORE_REFRESH)
        });
        assert_eq!(f.balance, total);
        ds_verify(&f).unwrap();

        let remaining = total - amount;
        assert_eq!(
            decrypt_amount(&f.sender_sk, &f.send.after.0).unwrap(),
            remaining
        );
        assert_eq!(
            decrypt_amount(&f.recipient_sk, &f.send.enc_amount.0).unwrap(),
            amount
        );

        // Chain: spend again straight out of the fresh `after` (no refresh), then claim.
        let mut rng = SmallRng::seed_from_u64(3_101);
        let second = prove_decrypted_send(
            &mut rng,
            LEVEL,
            &f.sender_pk,
            &f.sender_sk,
            &f.recipient_pk,
            &f.send.after.0,
            remaining,
        )
        .unwrap();
        verify_channel_tx_decrypted(
            LEVEL,
            &f.sender_pk,
            &f.recipient_pk,
            &f.send.after.0,
            &second.enc_amount.0,
            &second.after.0,
            &second.proof,
        )
        .unwrap();
        assert_eq!(decrypt_amount(&f.sender_sk, &second.after.0).unwrap(), 0);

        let claim = prove_withdraw_claim(
            LEVEL,
            &f.sender_pk,
            &f.sender_sk,
            &f.send.after.0,
            remaining,
        )
        .unwrap();
        verify_withdraw_claim(LEVEL, &f.sender_pk, &f.send.after.0, remaining, &claim).unwrap();
    }

    /// A received transfer landing on a fresh slot (fresh encryption + one homomorphic add of
    /// an `enc_amount` produced by ANOTHER decrypted send) is spendable in the same way — the
    /// end-to-end "deposit, receive, spend" flow without any refresh.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn decrypted_send_spends_a_received_transfer_without_refresh() {
        let mut rng = SmallRng::seed_from_u64(3_200);
        let (alice_pk, alice_sk) = channel_keygen(&mut rng);
        let (bob_pk, bob_sk) = channel_keygen(&mut rng);
        let (carol_pk, carol_sk) = channel_keygen(&mut rng);

        // Bob's slot: a deposit of 40, then Alice sends him 60 (decrypted send from her 100).
        let (bob_slot, _) = encrypt_amount(&mut rng, &bob_pk, 40).unwrap();
        let (alice_before, _) = encrypt_amount(&mut rng, &alice_pk, 100).unwrap();
        let a2b = prove_decrypted_send(
            &mut rng,
            LEVEL,
            &alice_pk,
            &alice_sk,
            &bob_pk,
            &alice_before,
            60,
        )
        .unwrap();
        verify_channel_tx_decrypted(
            LEVEL,
            &alice_pk,
            &bob_pk,
            &alice_before,
            &a2b.enc_amount.0,
            &a2b.after.0,
            &a2b.proof,
        )
        .unwrap();
        let bob_slot = add_ciphertexts(&bob_slot, &a2b.enc_amount.0).unwrap();
        assert_eq!(decrypt_amount(&bob_sk, &bob_slot).unwrap(), 100);

        // Bob spends 99 of the accumulated 100 to Carol with no refresh and no witness for
        // the summed ciphertext.
        let b2c = prove_decrypted_send(&mut rng, LEVEL, &bob_pk, &bob_sk, &carol_pk, &bob_slot, 99)
            .unwrap();
        verify_channel_tx_decrypted(
            LEVEL,
            &bob_pk,
            &carol_pk,
            &bob_slot,
            &b2c.enc_amount.0,
            &b2c.after.0,
            &b2c.proof,
        )
        .unwrap();
        assert_eq!(decrypt_amount(&bob_sk, &b2c.after.0).unwrap(), 1);
        assert_eq!(decrypt_amount(&carol_sk, &b2c.enc_amount.0).unwrap(), 99);
    }

    /// A-1 parity: the CANONICAL ZERO ciphertext (every joiner's / delegate genesis slot) is a
    /// usable decrypted-send `before` leg — it decrypts to 0 under ANY key, so a spend of 0 out
    /// of it proves and verifies, and a spend of 1 is refused.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn decrypted_send_from_canonical_zero_slot() {
        let f = ds_fixture(3_300, 0, |_, _| RegevCiphertext::padding());
        assert_eq!(f.balance, 0);
        ds_verify(&f).unwrap();
        assert_eq!(decrypt_amount(&f.sender_sk, &f.send.after.0).unwrap(), 0);

        let mut rng = SmallRng::seed_from_u64(3_301);
        assert!(matches!(
            prove_decrypted_send(
                &mut rng,
                LEVEL,
                &f.sender_pk,
                &f.sender_sk,
                &f.recipient_pk,
                &RegevCiphertext::padding(),
                1,
            ),
            Err(RegevError::InvalidWitness(_))
        ));
    }

    /// Prove-side refusals (clean errors, never panics): overspend, an `after` that does not
    /// close the conservation law, `enc_amount` under the wrong key, a secret key that does not
    /// match the sender public key, and a `before` that is not the sender's.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn decrypted_send_prove_refuses_inconsistent_witnesses() {
        let mut rng = SmallRng::seed_from_u64(3_400);
        let (sender_pk, sender_sk) = channel_keygen(&mut rng);
        let (recipient_pk, _) = channel_keygen(&mut rng);
        let (other_pk, other_sk) = channel_keygen(&mut rng);
        let (before, _) = encrypt_amount(&mut rng, &sender_pk, 100).unwrap();

        // Overspend.
        assert!(matches!(
            prove_decrypted_send(
                &mut rng,
                LEVEL,
                &sender_pk,
                &sender_sk,
                &recipient_pk,
                &before,
                101
            ),
            Err(RegevError::InvalidWitness(_))
        ));

        let enc_amount = encrypt_amount(&mut rng, &recipient_pk, 30).unwrap();
        let good_after = encrypt_amount(&mut rng, &sender_pk, 70).unwrap();
        let prove = |sk: &crate::regev::RegevSk,
                     spk: &RegevPk,
                     before: &RegevCiphertext,
                     amt: &(RegevCiphertext, AmountWitness),
                     after: &(RegevCiphertext, AmountWitness)| {
            prove_channel_tx_decrypted(
                LEVEL,
                spk,
                sk,
                &recipient_pk,
                before,
                (&amt.0, &amt.1),
                (&after.0, &after.1),
            )
        };
        // Sanity: the consistent triple proves.
        prove(&sender_sk, &sender_pk, &before, &enc_amount, &good_after).unwrap();

        // `after` encrypts the wrong remainder (69 / 71): conservation refused.
        for wrong in [69u64, 71] {
            let bad_after = encrypt_amount(&mut rng, &sender_pk, wrong).unwrap();
            assert!(matches!(
                prove(&sender_sk, &sender_pk, &before, &enc_amount, &bad_after),
                Err(RegevError::InvalidWitness(_))
            ));
        }
        // `after` under a foreign key: witness check refused.
        let foreign_after = encrypt_amount(&mut rng, &other_pk, 70).unwrap();
        assert!(matches!(
            prove(&sender_sk, &sender_pk, &before, &enc_amount, &foreign_after),
            Err(RegevError::InvalidWitness(_))
        ));
        // `enc_amount` under the SENDER key instead of the recipient's.
        let wrong_key_amount = encrypt_amount(&mut rng, &sender_pk, 30).unwrap();
        assert!(matches!(
            prove(
                &sender_sk,
                &sender_pk,
                &before,
                &wrong_key_amount,
                &good_after
            ),
            Err(RegevError::InvalidWitness(_))
        ));
        // Lying amount witness (claims 31 but m encodes 30) — with a matching `after` of 69 so
        // only the witness check can catch it.
        let mut lying = enc_amount.clone();
        lying.1.amount = 31;
        let after_69 = encrypt_amount(&mut rng, &sender_pk, 69).unwrap();
        assert!(matches!(
            prove(&sender_sk, &sender_pk, &before, &lying, &after_69),
            Err(RegevError::InvalidWitness(_))
        ));
        // Secret key that does not match the sender public key.
        assert!(prove(&other_sk, &sender_pk, &before, &enc_amount, &good_after).is_err());
        // `before` encrypted under someone else's key (decrypts to garbage / refused).
        let (foreign_before, _) = encrypt_amount(&mut rng, &other_pk, 100).unwrap();
        assert!(
            prove(
                &sender_sk,
                &sender_pk,
                &foreign_before,
                &enc_amount,
                &good_after
            )
            .is_err()
        );
    }

    /// Adversarial (verify side): the proof must bind every part of the statement — a single
    /// tampered coefficient in any of the three ciphertexts, swapped/foreign keys, a substituted
    /// `after` (same value, different randomness), or a substituted `enc_amount` (value ± 1).
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn decrypted_send_rejects_substituted_statement() {
        let f = ds_fixture(3_500, 250, fresh_before(1_000));
        ds_verify(&f).unwrap();

        // Tampered ciphertext coefficients.
        for ct_idx in 0..3 {
            for c2 in [false, true] {
                let mut before = f.before.clone();
                let mut enc_amount = f.send.enc_amount.0.clone();
                let mut after = f.send.after.0.clone();
                let ct = match ct_idx {
                    0 => &mut before,
                    1 => &mut enc_amount,
                    _ => &mut after,
                };
                let poly = if c2 { &mut ct.c2 } else { &mut ct.c1 };
                poly[5] = (poly[5] + 1) % REGEV_Q;
                assert!(
                    ds_verify_against(&f, &before, &enc_amount, &after).is_err(),
                    "tampered ct {ct_idx} ({}): verification must fail",
                    if c2 { "c2" } else { "c1" }
                );
            }
        }

        // Swapped keys / foreign recipient / foreign sender.
        let mut rng = SmallRng::seed_from_u64(3_501);
        let (other_pk, _) = channel_keygen(&mut rng);
        for (spk, rpk) in [
            (&f.recipient_pk, &f.sender_pk),
            (&f.sender_pk, &other_pk),
            (&other_pk, &f.recipient_pk),
        ] {
            assert!(
                verify_channel_tx_decrypted(
                    LEVEL,
                    spk,
                    rpk,
                    &f.before,
                    &f.send.enc_amount.0,
                    &f.send.after.0,
                    &f.send.proof,
                )
                .is_err()
            );
        }

        // Substituted `after`: a different fresh encryption of the SAME remainder.
        let (same_after, _) = encrypt_amount(&mut rng, &f.sender_pk, 750).unwrap();
        assert!(ds_verify_against(&f, &f.before, &f.send.enc_amount.0, &same_after).is_err());
        // Substituted `enc_amount`: value ± 1 and the same value re-encrypted.
        for amt in [249u64, 250, 251] {
            let (sub, _) = encrypt_amount(&mut rng, &f.recipient_pk, amt).unwrap();
            assert!(ds_verify_against(&f, &f.before, &sub, &f.send.after.0).is_err());
        }
        // Substituted `before`: a different encryption of the same balance.
        let (same_before, _) = encrypt_amount(&mut rng, &f.sender_pk, 1_000).unwrap();
        assert!(
            ds_verify_against(&f, &same_before, &f.send.enc_amount.0, &f.send.after.0).is_err()
        );
    }

    /// Purpose binding: an E-1 proof over the identical statement must not verify as a
    /// decrypted send and vice versa; a decrypted-send proof under a foreign domain word must
    /// not verify; and the statement-level dispatcher routes `ChannelTxDecrypted` correctly.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn decrypted_send_purpose_binding() {
        let f = ds_fixture(3_600, 250, fresh_before(1_000));
        ds_verify(&f).unwrap();

        // (a) The decrypted-send proof must not verify as E-1 over the same statement.
        assert!(
            verify_channel_tx(
                LEVEL,
                &f.sender_pk,
                &f.recipient_pk,
                &f.before,
                &f.send.enc_amount.0,
                &f.send.after.0,
                &f.send.proof,
            )
            .is_err(),
            "a decrypted-send proof must not verify as ChannelTx"
        );

        // (b) An E-1 proof over the same statement (the sender here DOES hold the `before`
        // witness) must not verify as a decrypted send.
        let mut rng = SmallRng::seed_from_u64(3_601);
        let (spk, ssk) = channel_keygen(&mut rng);
        let (rpk, _) = channel_keygen(&mut rng);
        let before = encrypt_amount(&mut rng, &spk, 1_000).unwrap();
        let enc_amount = encrypt_amount(&mut rng, &rpk, 250).unwrap();
        let after = encrypt_amount(&mut rng, &spk, 750).unwrap();
        let e1 = prove_channel_tx(
            LEVEL,
            &spk,
            &rpk,
            (&before.0, &before.1),
            (&enc_amount.0, &enc_amount.1),
            (&after.0, &after.1),
        )
        .unwrap();
        verify_channel_tx(LEVEL, &spk, &rpk, &before.0, &enc_amount.0, &after.0, &e1).unwrap();
        assert!(
            verify_channel_tx_decrypted(LEVEL, &spk, &rpk, &before.0, &enc_amount.0, &after.0, &e1)
                .is_err(),
            "an E-1 proof must not verify as a decrypted send"
        );
        // ...while the SAME witnesses prove the decrypted statement (E-1 ⊂ decrypted send in
        // terms of what the sender needs to know).
        let ds = prove_channel_tx_decrypted(
            LEVEL,
            &spk,
            &ssk,
            &rpk,
            &before.0,
            (&enc_amount.0, &enc_amount.1),
            (&after.0, &after.1),
        )
        .unwrap();
        verify_channel_tx_decrypted(LEVEL, &spk, &rpk, &before.0, &enc_amount.0, &after.0, &ds)
            .unwrap();

        // (c) Identical statement and AIR, but proved under a foreign purpose domain.
        let foreign = prove_channel_tx_decrypted_with_domain(
            LEVEL,
            CHANNEL_TX_ZKP_DOMAIN,
            &spk,
            &ssk,
            &rpk,
            &before.0,
            (&enc_amount.0, &enc_amount.1),
            (&after.0, &after.1),
        )
        .unwrap();
        assert!(
            verify_channel_tx_decrypted(
                LEVEL,
                &spk,
                &rpk,
                &before.0,
                &enc_amount.0,
                &after.0,
                &foreign
            )
            .is_err(),
            "a proof bound to a different purpose domain must not verify as ChannelTxDecrypted"
        );
        assert!(
            verify_channel_tx(
                LEVEL,
                &spk,
                &rpk,
                &before.0,
                &enc_amount.0,
                &after.0,
                &foreign
            )
            .is_err(),
            "...nor as ChannelTx (structurally different AIR)"
        );

        // (d) Statement-level dispatch.
        let verifier = RealRegevProofVerifier { level: LEVEL };
        let statement = RegevStatement::ChannelTx {
            sender_pk: f.sender_pk.clone(),
            recipient_pk: f.recipient_pk.clone(),
            before: f.before.clone(),
            enc_amount: f.send.enc_amount.0.clone(),
            after: f.send.after.0.clone(),
        };
        verifier
            .verify(
                RegevProofPurpose::ChannelTxDecrypted,
                &f.send.proof,
                &statement,
            )
            .unwrap();
        // Same statement shape, the RETIRED witnessed verifier (test-only tooling): rejected
        // there too — the two AIRs are structurally different.
        assert!(
            verify_channel_tx(
                LEVEL,
                &f.sender_pk,
                &f.recipient_pk,
                &f.before,
                &f.send.enc_amount.0,
                &f.send.after.0,
                &f.send.proof,
            )
            .is_err()
        );
        // Wrong statement variant: rejected structurally.
        let wc = RegevStatement::WithdrawClaim {
            user_pk: f.sender_pk.clone(),
            user_amount_ct: f.before.clone(),
            amount: 1,
        };
        assert!(matches!(
            verifier.verify(RegevProofPurpose::ChannelTxDecrypted, &f.send.proof, &wc),
            Err(RegevError::PurposeMismatch(_))
        ));
        assert_eq!(
            RegevProofPurpose::ChannelTxDecrypted.domain(),
            CHANNEL_TX_DECRYPTED_ZKP_DOMAIN
        );
    }

    /// Forged traces (the guardrail for the in-circuit conservation and the decryption link):
    /// a prover that bypasses the honest witness builder and commits a trace violating ONE
    /// constraint must not obtain a verifying proof. Cases: (a) `m_amount` bumped at bit 0
    /// (claims to send more than conservation allows), (b) `m_before` AND `m_after` flipped at
    /// bit 0 (conservation still closes, but the bit column no longer normalizes the decrypted
    /// digits — "spend a balance you do not have"), (c) a different ternary secret key in the
    /// core (the key binding to `(a_s, b_s)` fails), (d) the conservation carry forced to 1 at
    /// row 0.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn decrypted_send_forged_traces_rejected() {
        let mut rng = SmallRng::seed_from_u64(3_700);
        let (sender_pk, sender_sk) = channel_keygen(&mut rng);
        let (recipient_pk, _) = channel_keygen(&mut rng);
        let (before, _) = encrypt_amount(&mut rng, &sender_pk, 1_000).unwrap();
        let (enc_amount, enc_amount_w) = encrypt_amount(&mut rng, &recipient_pk, 250).unwrap();
        let (after, after_w) = encrypt_amount(&mut rng, &sender_pk, 750).unwrap();

        let spk = to_upstream_pk(&sender_pk).unwrap();
        let rpk = to_upstream_pk(&recipient_pk).unwrap();
        let ubefore = to_upstream_ct(&before).unwrap();
        let uamount = to_upstream_ct(&enc_amount).unwrap();
        let uafter = to_upstream_ct(&after).unwrap();
        let core = build_decryption_witness(&spk, &sender_sk, &ubefore).unwrap();
        let ct_refs = [&uafter, &uamount];
        let honest = generate_decrypted_dual_key_trace(
            &DS_SHAPE,
            &spk,
            &rpk,
            &ubefore,
            &core,
            &ct_refs,
            &[&after_w.witness, &enc_amount_w.witness],
        );
        let pvs = decrypted_dual_key_public_values(
            CHANNEL_TX_DECRYPTED_ZKP_DOMAIN,
            &[],
            &spk,
            &rpk,
            &ubefore,
            &ct_refs,
        );
        let air = DecryptedDualKeyAir::<F>::send(REGEV_N);
        let (ds_after, ds_amt, ds_carry) =
            (DS_SHAPE.ct_col(0), DS_SHAPE.ct_col(1), DS_SHAPE.carry_col());
        let verify = |proof: &[u8]| {
            verify_channel_tx_decrypted(
                LEVEL,
                &sender_pk,
                &recipient_pk,
                &before,
                &enc_amount,
                &after,
                proof,
            )
        };

        // Sanity: the honest trace proves and verifies through the raw plumbing.
        let ok = prove_one(&LEVEL.config(), &air, &honest, pvs.clone()).unwrap();
        verify(&ok).unwrap();

        fn flip(t: &mut RowMajorMatrix<F>, row: usize, col: usize) {
            let idx = row * DS_SHAPE.num_cols() + col;
            t.values[idx] = F::ONE - t.values[idx];
        }
        type Forge = Box<dyn Fn(&mut RowMajorMatrix<F>)>;
        let cases: Vec<(&str, Forge)> = vec![
            (
                "m_amount bumped at bit 0",
                Box::new(move |t| flip(t, 0, ds_amt + OFF_M)),
            ),
            (
                "m_before and m_after flipped at bit 0",
                Box::new(move |t| {
                    flip(t, 0, DEC_BIT);
                    flip(t, 0, ds_after + OFF_M);
                }),
            ),
            (
                "foreign ternary secret key in the core",
                Box::new(|t| {
                    for row in 0..REGEV_N {
                        let idx = row * DS_SHAPE.num_cols() + DEC_S;
                        // Rotate {-1, 0, 1} → {0, 1, -1}: still ternary, but not the key.
                        let cur = field_to_centered(t.values[idx]);
                        let next = if cur == 1 { -1 } else { cur + 1 };
                        t.values[idx] = centered_to_field(next);
                    }
                }),
            ),
            (
                "conservation carry forced at row 0",
                Box::new(move |t| flip(t, 0, ds_carry)),
            ),
        ];
        for (label, forge) in cases {
            let mut forged = honest.clone();
            forge(&mut forged);
            match prove_one(&LEVEL.config(), &air, &forged, pvs.clone()) {
                Ok(p) => assert!(
                    verify(&p).is_err(),
                    "forged trace ({label}) must not verify"
                ),
                Err(_) => { /* prover refused — also acceptable */ }
            }
        }
    }

    /// A decrypted send whose hidden plaintexts are at or above 2^64 (Immunefi #107738).
    ///
    /// `before` is the homomorphic sum of two honest encryptions of 2^63: digit 2 at row 63,
    /// which normalizes to the single bit 64. `decrypt_amount` and the honest prover refuse it,
    /// so the core witness is rebuilt by hand; `after` encrypts the bit-64 message, the amount
    /// is 0. Returns the trace (with honest range columns) and everything needed to verify it.
    #[allow(clippy::type_complexity)]
    fn above_u64_send() -> (
        RowMajorMatrix<F>,
        Vec<F>,
        RegevPk,
        RegevPk,
        RegevCiphertext,
        RegevCiphertext,
        RegevCiphertext,
    ) {
        let mut rng = SmallRng::seed_from_u64(3_750);
        let (sender_pk, sender_sk) = channel_keygen(&mut rng);
        let (recipient_pk, _) = channel_keygen(&mut rng);
        let half = 1u64 << 63;
        let (narrow, _) = encrypt_amount(&mut rng, &sender_pk, half).unwrap();
        let (other, _) = encrypt_amount(&mut rng, &sender_pk, half).unwrap();
        let before = add_ciphertexts(&narrow, &other).unwrap();
        assert!(matches!(
            decrypt_amount(&sender_sk, &before),
            Err(RegevError::DecryptOverflow)
        ));

        let spk = to_upstream_pk(&sender_pk).unwrap();
        let rpk = to_upstream_pk(&recipient_pk).unwrap();
        let ubefore = to_upstream_ct(&before).unwrap();
        assert!(matches!(
            build_decryption_witness(&spk, &sender_sk, &ubefore),
            Err(RegevError::DecryptOverflow)
        ));

        // The key half of the core witness does not depend on the ciphertext; the decryption
        // half is recomputed for `before` with the normalization run over all n rows.
        let mut core =
            build_decryption_witness(&spk, &sender_sk, &to_upstream_ct(&narrow).unwrap()).unwrap();
        let (c1s_lo, k_v) = negacyclic_mul_with_quotient(&ubefore.c1, &core.s_field);
        core.v = ubefore
            .c2
            .iter()
            .zip(&c1s_lo)
            .map(|(&c2, &x)| c2 - x)
            .collect();
        core.k_v = k_v;
        let mut carry = 0u16;
        for i in 0..REGEV_N {
            let w = (core.v[i].as_canonical_u32() as u64 + HALF_DELTA_U32 as u64) % REGEV_Q as u64;
            core.digits[i] = (w / DELTA_U32 as u64) as u8;
            core.noise_shifted[i] = (w % DELTA_U32 as u64) as u32;
            core.carries[i] = carry;
            let t = core.digits[i] as u16 + carry;
            core.bits[i] = (t & 1) as u8;
            carry = t >> 1;
        }
        assert_eq!(carry, 0);
        let set: Vec<usize> = (0..REGEV_N).filter(|&i| core.bits[i] == 1).collect();
        assert_eq!(set, vec![64], "before must normalize to exactly 2^64");

        let mut m = vec![0u8; REGEV_N];
        m[64] = 1;
        let (uafter, after_w) = regev_plonky3::encrypt(&mut rng, &channel_regev_params(), &spk, &m);
        let after = RegevCiphertext {
            c1: uafter.c1.iter().map(|x| x.as_canonical_u32()).collect(),
            c2: uafter.c2.iter().map(|x| x.as_canonical_u32()).collect(),
        };
        let (enc_amount, enc_amount_w) = encrypt_amount(&mut rng, &recipient_pk, 0).unwrap();
        let uamount = to_upstream_ct(&enc_amount).unwrap();
        let ct_refs = [&uafter, &uamount];
        let trace = generate_decrypted_dual_key_trace(
            &DS_SHAPE,
            &spk,
            &rpk,
            &ubefore,
            &core,
            &ct_refs,
            &[&after_w, &enc_amount_w.witness],
        );
        let pvs = decrypted_dual_key_public_values(
            CHANNEL_TX_DECRYPTED_ZKP_DOMAIN,
            &[],
            &spk,
            &rpk,
            &ubefore,
            &ct_refs,
        );
        (
            trace,
            pvs,
            sender_pk,
            recipient_pk,
            before,
            enc_amount,
            after,
        )
    }

    /// Immunefi #107738: a proof whose hidden `before`/`after` plaintexts carry bit 64 must not
    /// verify. Every other constraint of the statement holds for this trace (the conservation
    /// chain runs over all n rows), so only the u64 range constraint refuses it.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn decrypted_send_rejects_plaintexts_above_u64() {
        let (trace, pvs, sender_pk, recipient_pk, before, enc_amount, after) = above_u64_send();
        let air = DecryptedDualKeyAir::<F>::send(REGEV_N);
        let verify = |proof: &[u8]| {
            verify_channel_tx_decrypted(
                LEVEL,
                &sender_pk,
                &recipient_pk,
                &before,
                &enc_amount,
                &after,
                proof,
            )
        };
        let (cnt_col, sel_col) = (DS_SHAPE.range_cnt_col(), DS_SHAPE.range_sel_col());
        let width = DS_SHAPE.num_cols();
        type Forge = Box<dyn Fn(&mut RowMajorMatrix<F>)>;
        let cases: Vec<(&str, Forge)> = vec![
            // Honest range columns: `sel * m` fails on row 64.
            ("honest range columns", Box::new(|_| {})),
            // The selector never rises: its last-row value is not 1.
            (
                "selector held at zero",
                Box::new(move |t| {
                    for row in 0..REGEV_N {
                        t.values[row * width + sel_col] = F::ZERO;
                    }
                }),
            ),
            // The selector rises one row late: it changes on a transition other than 63 -> 64.
            (
                "selector rises at row 65",
                Box::new(move |t| t.values[64 * width + sel_col] = F::ZERO),
            ),
            // The counter stalls for one row so that it reads 63 on row 64, and the selector
            // rises there: the counter increment fails.
            (
                "counter delayed by one row",
                Box::new(move |t| {
                    for row in 63..REGEV_N {
                        t.values[row * width + cnt_col] = F::from_usize(row - 1);
                    }
                    t.values[64 * width + sel_col] = F::ZERO;
                }),
            ),
        ];
        for (label, forge) in cases {
            let mut forged = trace.clone();
            forge(&mut forged);
            if let Ok(proof) = prove_one(&LEVEL.config(), &air, &forged, pvs.clone()) {
                assert!(
                    verify(&proof).is_err(),
                    "a send with plaintext bit 64 set must not verify ({label})"
                );
            }
        }
    }

    /// The u64 range columns are pinned for honest plaintexts too: a valid send whose selector
    /// or counter column deviates from the fixed pattern does not verify.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn decrypted_send_rejects_forged_range_columns() {
        let mut rng = SmallRng::seed_from_u64(3_770);
        let (sender_pk, sender_sk) = channel_keygen(&mut rng);
        let (recipient_pk, _) = channel_keygen(&mut rng);
        let (before, _) = encrypt_amount(&mut rng, &sender_pk, u64::MAX).unwrap();
        let (enc_amount, enc_amount_w) = encrypt_amount(&mut rng, &recipient_pk, 1).unwrap();
        let (after, after_w) = encrypt_amount(&mut rng, &sender_pk, u64::MAX - 1).unwrap();
        let spk = to_upstream_pk(&sender_pk).unwrap();
        let rpk = to_upstream_pk(&recipient_pk).unwrap();
        let ubefore = to_upstream_ct(&before).unwrap();
        let uamount = to_upstream_ct(&enc_amount).unwrap();
        let uafter = to_upstream_ct(&after).unwrap();
        let core = build_decryption_witness(&spk, &sender_sk, &ubefore).unwrap();
        let ct_refs = [&uafter, &uamount];
        let honest = generate_decrypted_dual_key_trace(
            &DS_SHAPE,
            &spk,
            &rpk,
            &ubefore,
            &core,
            &ct_refs,
            &[&after_w.witness, &enc_amount_w.witness],
        );
        let pvs = decrypted_dual_key_public_values(
            CHANNEL_TX_DECRYPTED_ZKP_DOMAIN,
            &[],
            &spk,
            &rpk,
            &ubefore,
            &ct_refs,
        );
        let air = DecryptedDualKeyAir::<F>::send(REGEV_N);
        let verify = |proof: &[u8]| {
            verify_channel_tx_decrypted(
                LEVEL,
                &sender_pk,
                &recipient_pk,
                &before,
                &enc_amount,
                &after,
                proof,
            )
        };
        // All 64 amount bits set (`before = u64::MAX`) is inside the range.
        let ok = prove_one(&LEVEL.config(), &air, &honest, pvs.clone()).unwrap();
        verify(&ok).unwrap();

        let (cnt_col, sel_col) = (DS_SHAPE.range_cnt_col(), DS_SHAPE.range_sel_col());
        let width = DS_SHAPE.num_cols();
        for (label, row, col, value) in [
            ("selector set on row 63", 63, sel_col, F::ONE),
            ("selector cleared on row 64", 64, sel_col, F::ZERO),
            (
                "selector cleared on the last row",
                REGEV_N - 1,
                sel_col,
                F::ZERO,
            ),
            ("counter nonzero on row 0", 0, cnt_col, F::ONE),
            ("counter skips on row 100", 100, cnt_col, F::from_usize(63)),
        ] {
            let mut forged = honest.clone();
            forged.values[row * width + col] = value;
            if let Ok(proof) = prove_one(&LEVEL.config(), &air, &forged, pvs.clone()) {
                assert!(
                    verify(&proof).is_err(),
                    "forged range column ({label}) must not verify"
                );
            }
        }
    }

    /// Adversarial: truncated, empty, garbage and bit-flipped proof bytes produce clean errors.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn decrypted_send_rejects_garbage_proofs() {
        let f = ds_fixture(3_800, 1, fresh_before(9));
        let proof = &f.send.proof;
        let mut flipped = proof.clone();
        let mid = flipped.len() / 2;
        flipped[mid] ^= 0x01;
        for bad in [
            &proof[..proof.len() / 2],
            &proof[..0],
            &[0xffu8; 64][..],
            &[0x01u8, 0x02, 0x03][..],
            &flipped[..],
        ] {
            let mut g = DsFixture {
                sender_pk: f.sender_pk.clone(),
                sender_sk: f.sender_sk.clone(),
                recipient_pk: f.recipient_pk.clone(),
                recipient_sk: f.recipient_sk.clone(),
                before: f.before.clone(),
                balance: f.balance,
                amount: f.amount,
                send: f.send.clone(),
            };
            g.send.proof = bad.to_vec();
            assert!(ds_verify(&g).is_err());
        }
    }
    // -----------------------------------------------------------------------
    // Decrypted update (refresh-free inter-channel debit) tests
    // -----------------------------------------------------------------------

    struct DuFixture {
        sender_pk: RegevPk,
        sender_sk: crate::regev::RegevSk,
        recipient_pk: RegevPk,
        before: RegevCiphertext,
        balance: u64,
        after: (RegevCiphertext, AmountWitness),
        sender_delta: (RegevCiphertext, AmountWitness),
        receiver_delta: (RegevCiphertext, AmountWitness),
        amount: u64,
        proof: Vec<u8>,
    }

    /// A decrypted update of `amount` out of `before` (built by `mk_before`), proved under
    /// `TEST_TOKEN_INDEX`.
    fn du_fixture(
        seed: u64,
        amount: u64,
        mk_before: impl FnOnce(&mut SmallRng, &RegevPk) -> RegevCiphertext,
    ) -> DuFixture {
        let mut rng = SmallRng::seed_from_u64(seed);
        let (sender_pk, sender_sk) = channel_keygen(&mut rng);
        let (recipient_pk, _) = channel_keygen(&mut rng);
        let before = mk_before(&mut rng, &sender_pk);
        let balance = decrypt_amount(&sender_sk, &before).unwrap();
        let after = encrypt_amount(&mut rng, &sender_pk, balance - amount).unwrap();
        let sender_delta = encrypt_amount(&mut rng, &sender_pk, amount).unwrap();
        let receiver_delta = encrypt_amount(&mut rng, &recipient_pk, amount).unwrap();
        let proof = prove_channel_update_decrypted(
            LEVEL,
            &sender_pk,
            &sender_sk,
            &recipient_pk,
            &before,
            (&after.0, &after.1),
            (&sender_delta.0, &sender_delta.1),
            (&receiver_delta.0, &receiver_delta.1),
            amount,
            TEST_TOKEN_INDEX,
        )
        .unwrap();
        DuFixture {
            sender_pk,
            sender_sk,
            recipient_pk,
            before,
            balance,
            after,
            sender_delta,
            receiver_delta,
            amount,
            proof,
        }
    }

    fn du_verify(f: &DuFixture, amount: u64, token_index: u32) -> Result<(), RegevError> {
        du_verify_cts(
            f,
            &f.before,
            &f.after.0,
            &f.sender_delta.0,
            &f.receiver_delta.0,
            amount,
            token_index,
            &f.proof,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn du_verify_cts(
        f: &DuFixture,
        before: &RegevCiphertext,
        after: &RegevCiphertext,
        sender_delta: &RegevCiphertext,
        receiver_delta: &RegevCiphertext,
        amount: u64,
        token_index: u32,
        proof: &[u8],
    ) -> Result<(), RegevError> {
        verify_channel_update_decrypted(
            LEVEL,
            &f.sender_pk,
            &f.recipient_pk,
            before,
            after,
            sender_delta,
            receiver_delta,
            amount,
            token_index,
            proof,
        )
    }

    /// Happy path + boundary amounts on fresh `before` ciphertexts, then the load-bearing
    /// 64-homomorphic-adds `before` (the shape E-2 could NOT debit without a refresh).
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn decrypted_update_roundtrip_fresh_and_after_64_adds() {
        for (seed, balance, amount) in [(4_000u64, 1_000u64, 250u64), (4_001, 5, 0), (4_002, 7, 7)]
        {
            let f = du_fixture(seed, amount, fresh_before(balance));
            assert_eq!(f.balance, balance);
            du_verify(&f, amount, TEST_TOKEN_INDEX).unwrap();
        }
        let amount_each = u32::MAX as u64;
        let total = amount_each * MAX_HOMO_ADDS_BEFORE_REFRESH as u64;
        let f = du_fixture(4_100, 12_345, move |rng, pk| {
            accumulated_ct(rng, pk, amount_each, MAX_HOMO_ADDS_BEFORE_REFRESH)
        });
        assert_eq!(f.balance, total);
        du_verify(&f, 12_345, TEST_TOKEN_INDEX).unwrap();
        assert_eq!(
            decrypt_amount(&f.sender_sk, &f.after.0).unwrap(),
            total - 12_345
        );
    }

    /// Adversarial (verify side): wrong public amount (±1), wrong token index, a tampered
    /// coefficient in any of the four ciphertexts, a substituted delta of the same amount, and
    /// swapped/foreign keys must all be rejected.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn decrypted_update_rejects_wrong_public_amount_token_and_tampering() {
        let f = du_fixture(4_200, 250, fresh_before(1_000));
        du_verify(&f, 250, TEST_TOKEN_INDEX).unwrap();

        assert!(du_verify(&f, 249, TEST_TOKEN_INDEX).is_err());
        assert!(du_verify(&f, 251, TEST_TOKEN_INDEX).is_err());
        assert!(du_verify(&f, 250, TEST_TOKEN_INDEX + 1).is_err());
        assert!(du_verify(&f, 250, 0).is_err());

        for ct_idx in 0..4 {
            for c2 in [false, true] {
                let mut cts = [
                    f.before.clone(),
                    f.after.0.clone(),
                    f.sender_delta.0.clone(),
                    f.receiver_delta.0.clone(),
                ];
                let poly = if c2 {
                    &mut cts[ct_idx].c2
                } else {
                    &mut cts[ct_idx].c1
                };
                poly[3] = (poly[3] + 1) % REGEV_Q;
                assert!(
                    du_verify_cts(
                        &f,
                        &cts[0],
                        &cts[1],
                        &cts[2],
                        &cts[3],
                        250,
                        TEST_TOKEN_INDEX,
                        &f.proof
                    )
                    .is_err(),
                    "tampered ct {ct_idx} ({}): verification must fail",
                    if c2 { "c2" } else { "c1" }
                );
            }
        }

        let mut rng = SmallRng::seed_from_u64(4_201);
        let (sub_rd, _) = encrypt_amount(&mut rng, &f.recipient_pk, 250).unwrap();
        assert!(
            du_verify_cts(
                &f,
                &f.before,
                &f.after.0,
                &f.sender_delta.0,
                &sub_rd,
                250,
                TEST_TOKEN_INDEX,
                &f.proof
            )
            .is_err()
        );
        let (other_pk, _) = channel_keygen(&mut rng);
        for (spk, rpk) in [
            (&f.recipient_pk, &f.sender_pk),
            (&f.sender_pk, &other_pk),
            (&other_pk, &f.recipient_pk),
        ] {
            assert!(
                verify_channel_update_decrypted(
                    LEVEL,
                    spk,
                    rpk,
                    &f.before,
                    &f.after.0,
                    &f.sender_delta.0,
                    &f.receiver_delta.0,
                    250,
                    TEST_TOKEN_INDEX,
                    &f.proof,
                )
                .is_err()
            );
        }
    }

    /// Prove-side refusals: a delta encrypting a different amount than the public one, an
    /// `after` that does not close conservation against the DECRYPTED balance, an overspend, and
    /// a secret key that does not match the sender public key.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn decrypted_update_prove_refuses_inconsistent_witnesses() {
        let mut rng = SmallRng::seed_from_u64(4_300);
        let (spk, ssk) = channel_keygen(&mut rng);
        let (rpk, _) = channel_keygen(&mut rng);
        let (_other_pk, other_sk) = channel_keygen(&mut rng);
        let (before, _) = encrypt_amount(&mut rng, &spk, 100).unwrap();
        let after = encrypt_amount(&mut rng, &spk, 70).unwrap();
        let sd = encrypt_amount(&mut rng, &spk, 30).unwrap();
        let rd = encrypt_amount(&mut rng, &rpk, 30).unwrap();
        let prove = |sk: &crate::regev::RegevSk,
                     after: &(RegevCiphertext, AmountWitness),
                     sd: &(RegevCiphertext, AmountWitness),
                     rd: &(RegevCiphertext, AmountWitness),
                     amount: u64| {
            prove_channel_update_decrypted(
                LEVEL,
                &spk,
                sk,
                &rpk,
                &before,
                (&after.0, &after.1),
                (&sd.0, &sd.1),
                (&rd.0, &rd.1),
                amount,
                TEST_TOKEN_INDEX,
            )
        };
        prove(&ssk, &after, &sd, &rd, 30).unwrap();

        // Public amount disagrees with the deltas.
        assert!(matches!(
            prove(&ssk, &after, &sd, &rd, 31),
            Err(RegevError::InvalidWitness(_))
        ));
        // One delta encrypts a different amount.
        let sd_29 = encrypt_amount(&mut rng, &spk, 29).unwrap();
        assert!(matches!(
            prove(&ssk, &after, &sd_29, &rd, 30),
            Err(RegevError::InvalidWitness(_))
        ));
        let rd_31 = encrypt_amount(&mut rng, &rpk, 31).unwrap();
        assert!(matches!(
            prove(&ssk, &after, &sd, &rd_31, 30),
            Err(RegevError::InvalidWitness(_))
        ));
        // `after` does not close conservation (69 / 71).
        for wrong in [69u64, 71] {
            let bad_after = encrypt_amount(&mut rng, &spk, wrong).unwrap();
            assert!(matches!(
                prove(&ssk, &bad_after, &sd, &rd, 30),
                Err(RegevError::InvalidWitness(_))
            ));
        }
        // Overspend: deltas of 101 with an `after` of 0 cannot close against balance 100.
        let after_0 = encrypt_amount(&mut rng, &spk, 0).unwrap();
        let sd_101 = encrypt_amount(&mut rng, &spk, 101).unwrap();
        let rd_101 = encrypt_amount(&mut rng, &rpk, 101).unwrap();
        assert!(matches!(
            prove(&ssk, &after_0, &sd_101, &rd_101, 101),
            Err(RegevError::InvalidWitness(_))
        ));
        // Secret key that does not match the sender public key.
        assert!(prove(&other_sk, &after, &sd, &rd, 30).is_err());
    }

    /// Purpose binding: an E-2 proof over the identical statement must not verify as a
    /// decrypted update and vice versa; a foreign domain word must not verify; the E-1-shaped
    /// decrypted send must not verify as an update; and the dispatcher routes
    /// `ChannelUpdateDecrypted` correctly.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn decrypted_update_purpose_binding() {
        let mut rng = SmallRng::seed_from_u64(4_400);
        let (spk, ssk) = channel_keygen(&mut rng);
        let (rpk, _) = channel_keygen(&mut rng);
        let before = encrypt_amount(&mut rng, &spk, 1_000).unwrap();
        let after = encrypt_amount(&mut rng, &spk, 750).unwrap();
        let sd = encrypt_amount(&mut rng, &spk, 250).unwrap();
        let rd = encrypt_amount(&mut rng, &rpk, 250).unwrap();

        let e2 = prove_channel_update(
            LEVEL,
            &spk,
            &rpk,
            (&before.0, &before.1),
            (&after.0, &after.1),
            (&sd.0, &sd.1),
            (&rd.0, &rd.1),
            250,
            TEST_TOKEN_INDEX,
        )
        .unwrap();
        let du = prove_channel_update_decrypted(
            LEVEL,
            &spk,
            &ssk,
            &rpk,
            &before.0,
            (&after.0, &after.1),
            (&sd.0, &sd.1),
            (&rd.0, &rd.1),
            250,
            TEST_TOKEN_INDEX,
        )
        .unwrap();
        let foreign = prove_channel_update_decrypted_with_domain(
            LEVEL,
            CHANNEL_UPDATE_ZKP_DOMAIN,
            &spk,
            &ssk,
            &rpk,
            &before.0,
            (&after.0, &after.1),
            (&sd.0, &sd.1),
            (&rd.0, &rd.1),
            250,
            TEST_TOKEN_INDEX,
        )
        .unwrap();
        let ver_e2 = |proof: &[u8]| {
            verify_channel_update(
                LEVEL,
                &spk,
                &rpk,
                &before.0,
                &after.0,
                &sd.0,
                &rd.0,
                250,
                TEST_TOKEN_INDEX,
                proof,
            )
        };
        let ver_du = |proof: &[u8]| {
            verify_channel_update_decrypted(
                LEVEL,
                &spk,
                &rpk,
                &before.0,
                &after.0,
                &sd.0,
                &rd.0,
                250,
                TEST_TOKEN_INDEX,
                proof,
            )
        };
        ver_e2(&e2).unwrap();
        ver_du(&du).unwrap();
        assert!(
            ver_du(&e2).is_err(),
            "an E-2 proof must not verify as a decrypted update"
        );
        assert!(
            ver_e2(&du).is_err(),
            "a decrypted-update proof must not verify as E-2"
        );
        assert!(
            ver_du(&foreign).is_err(),
            "a foreign-domain proof must not verify"
        );
        assert!(ver_e2(&foreign).is_err());

        // An E-1-shaped decrypted send over crafted "matching" ciphertexts is not an update.
        let ds = prove_channel_tx_decrypted(
            LEVEL,
            &spk,
            &ssk,
            &rpk,
            &before.0,
            (&rd.0, &rd.1),
            (&after.0, &after.1),
        )
        .unwrap();
        assert!(ver_du(&ds).is_err());

        let verifier = RealRegevProofVerifier { level: LEVEL };
        let statement = RegevStatement::ChannelUpdate {
            sender_pk: spk.clone(),
            recipient_pk: rpk.clone(),
            before: before.0.clone(),
            after: after.0.clone(),
            sender_delta: sd.0.clone(),
            receiver_delta: rd.0.clone(),
            amount: 250,
            token_index: TEST_TOKEN_INDEX,
        };
        verifier
            .verify(RegevProofPurpose::ChannelUpdateDecrypted, &du, &statement)
            .unwrap();
        // The RETIRED witnessed verifier (test-only tooling) accepts its own proof and refuses
        // the decrypted one; the live dispatch refuses the witnessed proof outright (2026-10-15).
        ver_e2(&e2).unwrap();
        assert!(ver_e2(&du).is_err());
        assert!(matches!(
            verifier.verify(RegevProofPurpose::ChannelUpdateDecrypted, &e2, &statement),
            Err(RegevError::ProofVerification(_))
        ));
        assert!(matches!(
            verifier.verify(RegevProofPurpose::ChannelTxDecrypted, &du, &statement),
            Err(RegevError::PurposeMismatch(_))
        ));
        assert_eq!(
            RegevProofPurpose::ChannelUpdateDecrypted.domain(),
            CHANNEL_UPDATE_DECRYPTED_ZKP_DOMAIN
        );
    }

    /// PIN (2026-10-15 adversarial review): the witnessed E-1/E-2 AIRs carry NO key binding, so
    /// a freely chosen `(a, b)` opens the canonical zero ciphertext to any amount — the native
    /// prove-side witness check and both witnessed verifiers accept the forged opening. The
    /// decrypted twins refuse the same bytes, and no secret key can drive the decrypted prover
    /// for such a key. This is why the witnessed purposes are test-only and every relying party
    /// accepts the decrypted purposes alone.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn degenerate_key_opens_the_zero_ciphertext_under_the_witnessed_airs_only() {
        use super::adversarial::{degenerate_pk, forged_zero_opening};
        let mut rng = SmallRng::seed_from_u64(0xde6e);
        let (recipient_pk, recipient_sk) = channel_keygen(&mut rng);
        let zero = RegevCiphertext::padding();
        const AMOUNT: u64 = 1_000_000;

        for a0 in [0u32, 1, 2] {
            let pk = degenerate_pk(a0);
            let before = forged_zero_opening(a0, u64::MAX);
            // The prove-side witness check accepts the forged opening of the zero ciphertext...
            check_amount_witness(
                &to_upstream_pk(&pk).unwrap(),
                &to_upstream_ct(&zero).unwrap(),
                &before,
                "before",
            )
            .expect("the forged opening satisfies both ring identities");
            // ...so the witnessed E-1 proves `zero = after + AMOUNT` with `zero` read as u64::MAX.
            let enc_amount = encrypt_amount(&mut rng, &recipient_pk, AMOUNT).unwrap();
            let after = encrypt_amount(&mut rng, &pk, u64::MAX - AMOUNT).unwrap();
            let e1 = prove_channel_tx(
                LEVEL,
                &pk,
                &recipient_pk,
                (&zero, &before),
                (&enc_amount.0, &enc_amount.1),
                (&after.0, &after.1),
            )
            .expect("the witnessed E-1 AIR has no key binding");
            verify_channel_tx(
                LEVEL,
                &pk,
                &recipient_pk,
                &zero,
                &enc_amount.0,
                &after.0,
                &e1,
            )
            .expect("the witnessed E-1 verifier accepts the forged proof");
            assert_eq!(
                decrypt_amount(&recipient_sk, &enc_amount.0).unwrap(),
                AMOUNT,
                "the recipient really is credited the amount"
            );
            // The decrypted verifier refuses the same bytes over the same statement.
            assert!(
                verify_channel_tx_decrypted(
                    LEVEL,
                    &pk,
                    &recipient_pk,
                    &zero,
                    &enc_amount.0,
                    &after.0,
                    &e1,
                )
                .is_err(),
                "a0 = {a0}: the decrypted E-1 verifier must refuse a witnessed proof"
            );

            // The E-2 shape: the same forged `before`, the deltas pinned to the public amount.
            let sender_delta = encrypt_amount(&mut rng, &pk, AMOUNT).unwrap();
            let receiver_delta = encrypt_amount(&mut rng, &recipient_pk, AMOUNT).unwrap();
            let e2 = prove_channel_update(
                LEVEL,
                &pk,
                &recipient_pk,
                (&zero, &before),
                (&after.0, &after.1),
                (&sender_delta.0, &sender_delta.1),
                (&receiver_delta.0, &receiver_delta.1),
                AMOUNT,
                TEST_TOKEN_INDEX,
            )
            .expect("the witnessed E-2 AIR has no key binding");
            verify_channel_update(
                LEVEL,
                &pk,
                &recipient_pk,
                &zero,
                &after.0,
                &sender_delta.0,
                &receiver_delta.0,
                AMOUNT,
                TEST_TOKEN_INDEX,
                &e2,
            )
            .expect("the witnessed E-2 verifier accepts the forged proof");
            assert!(
                verify_channel_update_decrypted(
                    LEVEL,
                    &pk,
                    &recipient_pk,
                    &zero,
                    &after.0,
                    &sender_delta.0,
                    &receiver_delta.0,
                    AMOUNT,
                    TEST_TOKEN_INDEX,
                    &e2,
                )
                .is_err(),
                "a0 = {a0}: the decrypted E-2 verifier must refuse a witnessed proof"
            );

            // No secret key drives the decrypted prover for this key: `b - a·s = Δ·1 - a0·s`
            // is never CBD(2)-small for a ternary `s`, so the key-binding leg refuses every
            // candidate (the natural ones are tried here).
            for s0 in [0i8, 1, -1] {
                let mut s = vec![0i8; REGEV_N];
                s[0] = s0;
                let sk = RegevSk { s };
                let err = prove_channel_tx_decrypted(
                    LEVEL,
                    &pk,
                    &sk,
                    &recipient_pk,
                    &zero,
                    (&enc_amount.0, &enc_amount.1),
                    (&after.0, &after.1),
                )
                .expect_err("the decrypted E-1 prover binds b = a·s + e_pk");
                assert!(
                    matches!(err, RegevError::InvalidSk(_)),
                    "a0 = {a0}, s0 = {s0}: expected the key-binding refusal, got {err}"
                );
            }
        }
    }
}

/// Immunefi #104925 / #104944 regression: the zero-knowledge margin of every STARK of this
/// module. The hiding PCS blinds a height-`h` trace with `h` random rows; these tests fail if a
/// trace height, the query count or the random-codeword count ever moves to a point where a
/// proof publishes as many evaluations of a witness column as that column has blinding.
#[cfg(test)]
mod zk_margin {
    use regev_plonky3::config::ZK_NUM_RANDOM_CODEWORDS;

    use super::*;
    use crate::regev::hash_sig::{
        BabyBearSecretKey, HASH_SIG_COLS, HASH_SIG_HEIGHT, MSG_LIMBS, Poseidon2HashSigAir,
        generate_hash_sig_trace,
    };

    const LEVELS: [RegevSecurityLevel; 2] =
        [RegevSecurityLevel::Test, RegevSecurityLevel::Production];

    /// The two trace heights this module proves: every Regev purpose is one instance of height
    /// `REGEV_N` (`verify_one` pins it), the hash signature one instance of `HASH_SIG_HEIGHT`.
    const TRACE_HEIGHTS: [(&str, usize); 2] = [("regev", REGEV_N), ("hash-sig", HASH_SIG_HEIGHT)];

    /// Base-field evaluations of ONE witness column that a proof with `num_queries` queries
    /// publishes: per query the opened LDE row and (through the quotient chunks) its next-row
    /// image; plus the out-of-domain openings at `zeta` and `g * zeta`, one extension element
    /// (`CHALLENGE_DIMENSION` base-field relations) each. Written out here independently of
    /// `zk_revealed_evaluations` of the vendored `p3-fri` 0.5.3 so that the two cannot drift
    /// apart silently.
    fn published_evaluations(num_queries: usize) -> usize {
        let per_query = 2;
        let out_of_domain_points = 2;
        num_queries * per_query + out_of_domain_points * CHALLENGE_DIMENSION
    }

    fn sample_key_and_message() -> (BabyBearSecretKey, [F; MSG_LIMBS]) {
        let sk = BabyBearSecretKey::from_canonical_limbs(core::array::from_fn(|i| {
            0x1234_5678 ^ (i as u32 * 0x0101_0101)
        }))
        .unwrap();
        let msg = core::array::from_fn(|i| F::from_u32(0xBEEF ^ i as u32));
        (sk, msg)
    }

    /// `RegevSecurityLevel::fri_spec` (used by the compile-time height assertions) describes
    /// the configuration `RegevSecurityLevel::config` actually builds.
    #[test]
    fn level_spec_matches_the_config() {
        for level in LEVELS {
            let spec = level.fri_spec();
            let config = level.config();
            let pcs = config.pcs();
            assert_eq!(pcs.num_queries(), spec.num_queries, "{level:?}");
            assert_eq!(
                pcs.num_random_codewords(),
                ZK_NUM_RANDOM_CODEWORDS,
                "{level:?}"
            );
            assert_eq!(
                pcs.min_blinding_rows(CHALLENGE_DIMENSION),
                level.min_zk_trace_height(),
                "{level:?}"
            );
        }
    }

    /// The counting argument with the real parameters: at both levels and for both trace
    /// heights the published evaluations stay below HALF the blinding rows, and the FRI batch
    /// mask spans the challenge field.
    #[test]
    fn published_evaluations_stay_below_the_blinding_rows() {
        assert_eq!(published_evaluations(ZkFriSpec::PRODUCTION.num_queries), 92);
        assert_eq!(published_evaluations(ZkFriSpec::TEST.num_queries), 24);
        assert_eq!(CHALLENGE_DIMENSION, 4);
        assert!(ZK_NUM_RANDOM_CODEWORDS >= CHALLENGE_DIMENSION);
        for level in LEVELS {
            let published = published_evaluations(level.fri_spec().num_queries);
            assert_eq!(level.min_zk_trace_height(), 2 * published, "{level:?}");
            for (name, height) in TRACE_HEIGHTS {
                assert!(
                    2 * published <= height,
                    "{level:?} {name}: {published} published evaluations per column need more \
                     than {height} blinding rows"
                );
            }
        }
        // The shape Immunefi #104925 / #104944 broke: 8 blinding rows against 92 evaluations.
        assert!(8 < published_evaluations(ZkFriSpec::PRODUCTION.num_queries));
    }

    /// The same count read off a REAL Production hash-signature proof: number of query
    /// openings, rows opened per query, out-of-domain points, random codewords per matrix. If
    /// the proof system ever opens more than the model above assumes, this fails.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn production_hash_sig_proof_publishes_fewer_evaluations_than_blinding_rows() {
        let level = RegevSecurityLevel::Production;
        let (sk, msg) = sample_key_and_message();
        let started = std::time::Instant::now();
        let (bytes, pvs) = prove_hash_sig(level, &sk, &msg).unwrap();
        let prove_time = started.elapsed();
        let started = std::time::Instant::now();
        verify_hash_sig(level, &bytes, &pvs).unwrap();
        let verify_time = started.elapsed();
        let proof: BatchProof<RegevZkStarkConfig> = postcard::from_bytes(&bytes).unwrap();

        let trace_height = 1usize << (proof.degree_bits[0] - 1);
        assert_eq!(trace_height, HASH_SIG_HEIGHT);

        let (rand_openings, fri_proof) = &proof.opening_proof;
        let queries = fri_proof.query_proofs.len();
        assert_eq!(queries, ZkFriSpec::PRODUCTION.num_queries);
        // Rounds, in commitment order: random, main, quotient chunks. Per query ONE row of
        // every matrix is opened: the trace row carries the columns and the random codewords.
        for query in &fri_proof.query_proofs {
            assert_eq!(query.input_proof.len(), 3);
            let main = &query.input_proof[1].opened_values;
            assert_eq!(main.len(), 1, "one matrix, one row per query");
            assert_eq!(main[0].len(), HASH_SIG_COLS + ZK_NUM_RANDOM_CODEWORDS);
        }
        // Out-of-domain points of the trace matrix: `zeta` and `g * zeta`.
        let inst = &proof.opened_values.instances[0].base_opened_values;
        assert_eq!(inst.trace_local.len(), HASH_SIG_COLS);
        assert_eq!(inst.trace_next.as_ref().map(Vec::len), Some(HASH_SIG_COLS));
        let ood_points = rand_openings[1][0].len();
        assert_eq!(ood_points, 2);
        // Every matrix of every round carries the full set of random codewords.
        for round in rand_openings {
            for matrix in round {
                for point in matrix {
                    assert_eq!(point.len(), ZK_NUM_RANDOM_CODEWORDS);
                }
            }
        }

        let published = queries * 2 + ood_points * CHALLENGE_DIMENSION;
        assert_eq!(published, published_evaluations(queries));
        assert!(
            2 * published <= trace_height,
            "{published} published evaluations per column against {trace_height} blinding rows"
        );
        println!(
            "hash-sig Production proof: trace height {trace_height}, {} bytes, prove \
             {prove_time:?}, verify {verify_time:?}, {published} published evaluations per \
             column against {trace_height} blinding rows",
            bytes.len()
        );
    }

    /// The pre-fix shape (the 5 real rows padded to 8) is refused by `prove_one`...
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn prove_one_refuses_a_trace_below_the_zk_minimum() {
        let (sk, msg) = sample_key_and_message();
        let (trace, pvs, _) = generate_hash_sig_trace(&sk, &msg);
        let short = RowMajorMatrix::new(trace.values[..8 * HASH_SIG_COLS].to_vec(), HASH_SIG_COLS);
        for level in LEVELS {
            let err = prove_one(
                &level.config(),
                &Poseidon2HashSigAir::new(),
                &short,
                pvs.clone(),
            )
            .expect_err("an 8-row trace must not be proved under a hiding config");
            assert!(
                matches!(&err, RegevError::InvalidWitness(m) if m.contains("zero-knowledge")),
                "{level:?}: {err}"
            );
        }
    }

    /// ...and, independently of `prove_one`, by the hiding PCS itself.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[should_panic(expected = "HidingFriPcs: refusing to commit a trace with 8 blinding rows")]
    fn hiding_pcs_refuses_a_trace_below_the_zk_minimum() {
        let (sk, msg) = sample_key_and_message();
        let (trace, pvs, _) = generate_hash_sig_trace(&sk, &msg);
        let short = RowMajorMatrix::new(trace.values[..8 * HASH_SIG_COLS].to_vec(), HASH_SIG_COLS);
        let config = RegevSecurityLevel::Production.config();
        let air = Poseidon2HashSigAir::new();
        let instances = vec![StarkInstance {
            air: &air,
            trace: &short,
            public_values: pvs,
            lookups: Vec::new(),
        }];
        let prover_data = ProverData::from_instances(&config, &instances);
        let _ = stark::prove_batch(&config, &instances, &prover_data);
    }

    /// A verifier does not accept the pre-fix proof shape either: `verify_hash_sig` pins the
    /// instance height, so a proof that declares the old 8-row trace is refused before any
    /// cryptographic work.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn verifier_refuses_the_pre_fix_trace_height() {
        let level = RegevSecurityLevel::Test;
        let (sk, msg) = sample_key_and_message();
        let (bytes, pvs) = prove_hash_sig(level, &sk, &msg).unwrap();
        let mut proof: BatchProof<RegevZkStarkConfig> = postcard::from_bytes(&bytes).unwrap();
        proof.degree_bits[0] = 4; // 8 rows + the ZK doubling
        let err = verify_hash_sig(level, &postcard::to_allocvec(&proof).unwrap(), &pvs)
            .expect_err("an 8-row hash-signature proof must be refused");
        assert!(
            matches!(&err, RegevError::ProofVerification(m) if m.contains("HASH_SIG_HEIGHT")),
            "{err}"
        );
    }
}
