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

mod balance_refresh;
mod decrypted_transfer;
mod decryption_air;
mod decryption_trace;
/// Domain word for E-1 channelTxZKP ("IMCZ").
/// RETIRED (2026-10-15): the witnessed E-1 purpose is no longer a live purpose; the word stays
/// reserved so it can never be reused, and the test-only E-1 tooling still absorbs it.
mod domains;
mod dual_key_air;
mod hash_sig_proofs;
mod plumbing;
mod statement;
mod withdraw_claim;
mod witness_checks;
mod witnessed_transfer;

pub use balance_refresh::*;
pub use decrypted_transfer::*;
pub use decryption_air::*;
use decryption_trace::*;
pub use domains::*;
#[cfg(not(test))]
use dual_key_air::*;
#[cfg(test)]
pub use dual_key_air::*;
pub use hash_sig_proofs::*;
pub use plumbing::*;
pub use statement::*;
pub use withdraw_claim::*;
use witness_checks::*;
#[cfg(not(test))]
use witnessed_transfer::*;
#[cfg(test)]
pub use witnessed_transfer::*;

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
