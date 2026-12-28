//! The statement-level verifier: one entry point that checks any Regev proof against its statement.

use super::*;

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
