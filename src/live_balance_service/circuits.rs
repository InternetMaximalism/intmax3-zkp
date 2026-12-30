//! The balance circuits the service proves with, built once and shared.

use super::*;

/// The spend, Balance and CloseAssetBacking circuits. None of them depends on a channel: the
/// channel id, salts, balances and signed heads are witness or public-input data, and the
/// CloseAssetBacking circuit is built from the Balance verifier data alone. Proving and verifying
/// take `&self`, so every live balance in a process shares one set. Building it is the expensive
/// part of opening a live balance (~190 s on the 4-core testnet host), which the block producer
/// daemon used to pay again for every channel it holds.
pub(super) struct LiveCircuits {
    pub(super) spend: SpendCircuit<F, C, D>,
    pub(super) balance: BalanceProcessor<F, C, D>,
    /// Built on first use: only a head with a signer-independent exit kit needs it.
    pub(super) close_asset_backing: OnceLock<CloseAssetBackingCircuit<F, C, D>>,
    /// Built on first use: only a post-close late-deposit refund needs it.
    late_deposit:
        OnceLock<crate::circuits::channel::late_deposit_circuit::LateDepositCircuit<F, C, D>>,
    /// Built on first use: only a post-close late-incoming claim needs it.
    pub(super) late_incoming: OnceLock<LateIncomingCircuits>,
}

/// The late-incoming circuit with the verifier data of the two proofs a wallet hands it (the
/// recipient binding and, for a payee without a slot in the closed head, the signed head).
pub(super) struct LateIncomingCircuits {
    pub(super) circuit:
        crate::circuits::channel::late_incoming_circuit::LateIncomingCircuit<F, C, D>,
    pub(super) binding_vd: plonky2::plonk::circuit_data::VerifierCircuitData<F, C, D>,
}

impl LiveCircuits {
    pub(super) fn build() -> Self {
        let (spend, balance) = build_circuits();
        Self {
            spend,
            balance,
            close_asset_backing: OnceLock::new(),
            late_deposit: OnceLock::new(),
            late_incoming: OnceLock::new(),
        }
    }

    pub(super) fn close_asset_backing(&self) -> &CloseAssetBackingCircuit<F, C, D> {
        self.close_asset_backing
            .get_or_init(|| CloseAssetBackingCircuit::new(&self.balance.balance_vd()))
    }

    pub(super) fn late_deposit(
        &self,
    ) -> &crate::circuits::channel::late_deposit_circuit::LateDepositCircuit<F, C, D> {
        self.late_deposit.get_or_init(|| {
            crate::circuits::channel::late_deposit_circuit::LateDepositCircuit::new(
                &self.balance.balance_vd(),
            )
        })
    }

    /// The ONE late-incoming circuit of this build: over this build's Balance and spend keys,
    /// the late recipient-binding key and the production `SignedHeadCircuit` key (Immunefi
    /// #105082), i.e. the circuit `export_late_incoming_config` exports and L1 pins. The two
    /// inner circuits are built only for their verifier data.
    pub(super) fn late_incoming(&self) -> anyhow::Result<&LateIncomingCircuits> {
        // The constructor asserts this; a build without the feature must refuse, not panic.
        anyhow::ensure!(
            cfg!(feature = "authenticated-tail-receive"),
            "late-incoming claims need a build with authenticated-tail-receive (all deployed \
             Balance / backing / late verifier keys come from that build)"
        );
        Ok(self.late_incoming.get_or_init(|| {
            let binding_vd = crate::wallet_core::PostCloseClaimProver::new_late_binding().vd();
            let signed_head_vd = crate::wallet_core::SignedHeadProver::new().vd();
            LateIncomingCircuits {
                circuit:
                    crate::circuits::channel::late_incoming_circuit::LateIncomingCircuit::new_with_signed_head(
                        &self.balance.balance_vd(),
                        &self.spend.data.verifier_data(),
                        &binding_vd,
                        &signed_head_vd,
                    ),
                binding_vd,
            }
        }))
    }
}

/// The process-wide circuit set, built by the first live balance that needs it. Concurrent first
/// callers block on the one build instead of each building their own.
pub(super) fn live_circuits() -> Arc<LiveCircuits> {
    static CIRCUITS: OnceLock<Arc<LiveCircuits>> = OnceLock::new();
    CIRCUITS
        .get_or_init(|| Arc::new(LiveCircuits::build()))
        .clone()
}

pub(super) fn build_circuits() -> (SpendCircuit<F, C, D>, BalanceProcessor<F, C, D>) {
    let spend = SpendCircuit::<F, C, D>::new();
    let balance = BalanceProcessor::<F, C, D>::new(&spend.data.verifier_data());
    (spend, balance)
}
