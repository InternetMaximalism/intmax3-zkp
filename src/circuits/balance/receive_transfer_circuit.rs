use plonky2::{
    field::extension::Extendable,
    hash::hash_types::RichField,
    iop::witness::{PartialWitness, WitnessWrite},
    plonk::{
        circuit_builder::CircuitBuilder,
        circuit_data::{CircuitConfig, CircuitData, CommonCircuitData, VerifierCircuitData},
        config::{AlgebraicHasher, GenericConfig},
        proof::{ProofWithPublicInputs, ProofWithPublicInputsTarget},
    },
};
use serde::{Deserialize, Serialize};

use crate::{
    circuits::balance::{
        balance_pis::{
            BalanceFullPublicInputs, BalanceFullPublicInputsTarget, BalancePublicInputs,
            BalancePublicInputsError, BalancePublicInputsTarget,
        },
        common::{
            account_state::{AccountState, AccountStateTarget},
            recipient::{
                calculate_recipient_from_user_id, calculate_recipient_from_user_id_circuit,
            },
            transfer_witness::{TransferWitness, TransferWitnessTarget},
            tx_settlement::{TxSettlement, TxSettlementTarget},
            update_private_state::{UpdatePrivateState, UpdatePrivateStateTarget},
            update_public_state::{UpdatePublicState, UpdatePublicStateTarget},
        },
    },
    common::{
        balance_state::{
            SettledEntryKind, settled_receive_entry, settled_tx_chain_entry_circuit,
            settled_tx_chain_push, settled_tx_chain_push_circuit,
        },
        salt::{Salt, SaltTarget},
        transfer::{SettledTransfer, SettledTransferTarget},
        u63::{BlockNumber, BlockNumberTarget},
    },
    ethereum_types::u32limb_trait::U32LimbTargetTrait,
    utils::{
        conversion::ToU64,
        cyclic::add_const_gate,
        serialize::{AllGateSerializer, AllGeneratorSerializer, CircuitSerializationError},
    },
};

#[derive(Debug, thiserror::Error)]
pub enum ReceiveTransferError {
    #[error("Connection error: {0}")]
    ConnectionError(String),

    #[error("Balance public inputs error: {0}")]
    BalancePublicInputsError(#[from] BalancePublicInputsError),

    #[error("Invalid balance proof: {0}")]
    InvalidBalanceProof(String),

    #[error("Invalid balance verifier data: {0}")]
    InvalidBalanceVd(String),

    #[error("Invalid recipient: {0}")]
    InvalidRecipient(String),

    #[error("Block number error: {0}")]
    BlockNumberError(String),

    #[error("Spend public inputs error: {0}")]
    SpendPisError(String),

    #[error("Failed to prove: {0}")]
    FailedToProve(String),
}

#[derive(Clone, Debug)]
pub struct ReceiveTransferWitness<
    F: RichField + Extendable<D>,
    C: GenericConfig<D, F = F>,
    const D: usize,
> where
    <C as GenericConfig<D>>::Hasher: AlgebraicHasher<F>,
{
    // Previous receiver balance proof
    pub prev_balance_proof: ProofWithPublicInputs<F, C, D>,

    // Previous sender balance proof right before this transfer
    pub sender_balance_proof: ProofWithPublicInputs<F, C, D>,

    /* sender_update_public_state.old ==
     * sender_balance_proof.public_state */
    pub sender_update_public_state: UpdatePublicState,

    /* receiver_update_public_state.old ==
     * prev_balance_proof.public_state */
    pub receiver_update_public_state: UpdatePublicState,

    // receiver's new block_r
    pub new_block_r: BlockNumber,

    // account state that proves no outgoing tx (prev_balance_proof.block_r, new_block_r]
    pub account_state: AccountState,

    // tx settlement that includes the transfer
    pub tx_settlement: TxSettlement<F, C, D>,

    // transfer witness that proves the transfer is included in tx_settlement.tx
    pub transfer_witness: TransferWitness,

    // salt for the transfer.recipient
    pub transfer_salt: Salt,

    // private state update
    pub update_private_state: UpdatePrivateState,
}

impl<F: RichField + Extendable<D>, C: GenericConfig<D, F = F>, const D: usize>
    ReceiveTransferWitness<F, C, D>
where
    <C as GenericConfig<D>>::Hasher: AlgebraicHasher<F>,
{
    pub fn to_public_inputs(
        &self,
        balance_cd: &CommonCircuitData<F, D>,
    ) -> Result<BalanceFullPublicInputs<F, C, D>, ReceiveTransferError> {
        // obtain public inputs
        let prev_full_pis = BalanceFullPublicInputs::<F, C, D>::from_u64_slice(
            &self.prev_balance_proof.public_inputs.to_u64_vec(),
            &balance_cd.config,
        )?;
        let sender_full_pis = BalanceFullPublicInputs::<F, C, D>::from_u64_slice(
            &self.sender_balance_proof.public_inputs.to_u64_vec(),
            &balance_cd.config,
        )?;
        // balance vd check
        if prev_full_pis.vd != sender_full_pis.vd {
            return Err(ReceiveTransferError::InvalidBalanceVd(format!(
                "prev_full_pis.vd {:?} != sender_full_pis.vd {:?}",
                prev_full_pis.vd, sender_full_pis.vd
            )));
        }
        let balance_vd = &prev_full_pis.vd;

        let prev_balance_pis = &prev_full_pis.pis;
        let sender_balance_pis = &sender_full_pis.pis;

        let sender_user_id = sender_balance_pis.channel_id;
        let receiver_user_id = prev_balance_pis.channel_id;

        // check update_public_state connections
        if self.receiver_update_public_state.old != prev_balance_pis.public_state {
            return Err(ReceiveTransferError::ConnectionError(format!(
                "receiver_update_public_state.old {:?} != prev_balance_pis.public_state {:?}",
                self.receiver_update_public_state.old, prev_balance_pis.public_state,
            )));
        }
        if self.sender_update_public_state.old != sender_balance_pis.public_state {
            return Err(ReceiveTransferError::ConnectionError(format!(
                "sender_update_public_state.old {:?} != sender_balance_pis.public_state {:?}",
                self.sender_update_public_state.old, sender_balance_pis.public_state,
            )));
        }
        if self.receiver_update_public_state.new != self.sender_update_public_state.new {
            return Err(ReceiveTransferError::ConnectionError(format!(
                "receiver_update_public_state.new {:?} != sender_update_public_state.new {:?}",
                self.receiver_update_public_state.new, self.sender_update_public_state.new,
            )));
        }
        let public_state = self.receiver_update_public_state.new.clone();

        // check account_state connections
        if self.account_state.channel_id != receiver_user_id {
            return Err(ReceiveTransferError::ConnectionError(format!(
                "account_state.channel_id {:?} != receiver_user_id {:?}",
                self.account_state.channel_id, receiver_user_id,
            )));
        }
        if self.account_state.account_tree_root != public_state.account_tree_root {
            return Err(ReceiveTransferError::ConnectionError(format!(
                "account_state.account_tree_root {:?} != public_state.account_tree_root {:?}",
                self.account_state.account_tree_root, public_state.account_tree_root,
            )));
        }

        // check tx settlement connections
        if self.tx_settlement.channel_id != sender_user_id {
            return Err(ReceiveTransferError::ConnectionError(format!(
                "tx_settlement.channel_id {:?} != sender_user_id {:?}",
                self.tx_settlement.channel_id, sender_user_id,
            )));
        }
        if self.tx_settlement.public_state != public_state {
            return Err(ReceiveTransferError::ConnectionError(format!(
                "tx_settlement.public_state {:?} != public_state {:?}",
                self.tx_settlement.public_state, public_state,
            )));
        }
        let tx = &self.tx_settlement.tx;

        // check transfer_witness connections
        if self.transfer_witness.transfer_tree_root != tx.transfer_tree_root {
            return Err(ReceiveTransferError::ConnectionError(format!(
                "transfer_witness.transfer_tree_root {:?} != tx.transfer_tree_root {:?}",
                self.transfer_witness.transfer_tree_root, tx.transfer_tree_root,
            )));
        }

        // recipient check (salt check)
        let expected_recipient =
            calculate_recipient_from_user_id(receiver_user_id, self.transfer_salt);
        if self.transfer_witness.transfer.recipient != expected_recipient {
            return Err(ReceiveTransferError::InvalidRecipient(format!(
                "transfer.recipient {:?} != expected_recipient {:?}",
                self.transfer_witness.transfer.recipient, expected_recipient,
            )));
        }

        // block number checks
        let prev_block_r = prev_balance_pis.block_r;

        // check prev_block_r <= new_block_r <= public_state.block_number
        if self.new_block_r < prev_block_r || self.new_block_r > public_state.block_number {
            return Err(ReceiveTransferError::BlockNumberError(format!(
                "Not prev_block_r <= new_block_r <= public_state.block_number: {:?} <= {:?} <= {:?}",
                prev_block_r, self.new_block_r, public_state.block_number,
            )));
        }

        // Require an authenticated send interval unless this protocol version permits
        // the authenticated tail after the last already-processed outgoing block.
        if crate::circuits::balance::common::receive_window::requires_send_interval(
            self.account_state.channel_leaf.prev,
            prev_block_r,
        ) {
            // user_witness.send_leaf.prev <= receiver_balance_proof.block_r
            if self.account_state.send_leaf.prev > prev_block_r {
                return Err(ReceiveTransferError::BlockNumberError(format!(
                    "Not account_state.send_leaf.prev <= prev_balance_pis.block_r: {:?} <= {:?}",
                    self.account_state.send_leaf.prev, prev_block_r,
                )));
            }

            // new_block_r < user_witness.send_leaf.cur
            if self.new_block_r >= self.account_state.send_leaf.cur {
                return Err(ReceiveTransferError::BlockNumberError(format!(
                    "Not new_block_r < account_state.send_leaf.cur: {:?} < {:?}",
                    self.new_block_r, self.account_state.send_leaf.cur,
                )));
            }
        }

        // Check receiving eligibilities:

        // tx_settlement_witness.tx_block_number() <= new_block_r
        if self.tx_settlement.tx_block_number() > self.new_block_r {
            return Err(ReceiveTransferError::BlockNumberError(format!(
                "Not tx_settlement.tx_block_number() <= new_block_r: {:?} <= {:?}",
                self.tx_settlement.tx_block_number(),
                self.new_block_r,
            )));
        }

        // SECURITY (code review 2026-10-15, finding C1b): the sender's Balance proof must be the
        // state right BEFORE this send — it has processed every earlier send
        // (`send_leaf.prev <= sender.block_r`) and not this one (`sender.block_r <
        // tx_block_number`), the same ordering `SendTxCircuit` enforces on the sender's own
        // chain. Without it a stale sender state, whose spend is still valid for the same
        // nonce, could back receipts of many conflicting transfers settled in later blocks.
        let sender_block_r = sender_balance_pis.block_r;
        if sender_block_r < self.tx_settlement.send_block_number_before_tx() {
            return Err(ReceiveTransferError::BlockNumberError(format!(
                "Not send_block_number_before_tx <= sender_balance_pis.block_r: {:?} <= {:?}",
                self.tx_settlement.send_block_number_before_tx(),
                sender_block_r,
            )));
        }
        if self.tx_settlement.tx_block_number() <= sender_block_r {
            return Err(ReceiveTransferError::BlockNumberError(format!(
                "Not sender_balance_pis.block_r < tx_settlement.tx_block_number(): {:?} < {:?}",
                sender_block_r,
                self.tx_settlement.tx_block_number(),
            )));
        }

        let spend_pis = self.tx_settlement.spend_pis().map_err(|e| {
            ReceiveTransferError::SpendPisError(format!("failed to get spend_pis: {e}"))
        })?;
        // sender_balance_pis.private_commitment ==
        // tx_settlement_witness.spent_proof.prev_private_commitment
        if sender_balance_pis.private_commitment != spend_pis.prev_private_commitment {
            return Err(ReceiveTransferError::ConnectionError(format!(
                "sender_balance_pis.private_commitment {:?} != spend_pis.prev_private_commitment {:?}",
                sender_balance_pis.private_commitment, spend_pis.prev_private_commitment,
            )));
        }
        // tx_settlement_witness.spent_proof.is_valid == true
        if !spend_pis.is_valid {
            return Err(ReceiveTransferError::ConnectionError(
                "spend_pis.is_valid is false".to_string(),
            ));
        }

        // private state update
        // SECURITY (F-WD-2): nullifier binds the sender `nonce` (settlement-
        // independent), not tx_block_number. `tx_settlement.tx.nonce` is bound
        // to the deduction: tx_settlement checks `spend_pis.tx == tx` and
        // `spend_pis.is_valid`, so the tx (incl. nonce) equals the deduction's
        // spend proof tx.
        let transfer = &self.transfer_witness.transfer;
        let settled_transfer = SettledTransfer::new(
            transfer.clone(),
            sender_user_id,
            self.transfer_witness.transfer_index,
            self.tx_settlement.tx.nonce,
        );
        let nullifier = settled_transfer.nullifier();
        if self.update_private_state.token_index != transfer.token_index {
            return Err(ReceiveTransferError::ConnectionError(format!(
                "update_private_state.token_index {:?} != transfer.token_index {:?}",
                self.update_private_state.token_index, transfer.token_index,
            )));
        }
        if self.update_private_state.amount != transfer.amount {
            return Err(ReceiveTransferError::ConnectionError(format!(
                "update_private_state.amount {:?} != transfer.amount {:?}",
                self.update_private_state.amount, transfer.amount,
            )));
        }
        if self.update_private_state.nullifier != nullifier {
            return Err(ReceiveTransferError::ConnectionError(format!(
                "update_private_state.nullifier {:?} != settled_transfer.nullifier {:?}",
                self.update_private_state.nullifier, nullifier,
            )));
        }
        if self.update_private_state.prev_private_state.commitment()
            != prev_balance_pis.private_commitment
        {
            return Err(ReceiveTransferError::ConnectionError(format!(
                "update_private_state.prev_private_state.commitment() {:?} != prev_balance_pis.private_commitment {:?}",
                self.update_private_state.prev_private_state.commitment(),
                prev_balance_pis.private_commitment,
            )));
        }
        let new_private_commitment = self.update_private_state.new_private_state.commitment();

        // detail2 §C-6/§F-1 (Immunefi #105989/#106725/#106841): every consumed transfer pushes
        // one `IMTR` entry over its nullifier, token and amount — unconditionally. See the
        // in-circuit twin.
        let new_settled_tx_chain = settled_tx_chain_push(
            prev_balance_pis.settled_tx_chain,
            settled_receive_entry(&settled_transfer),
        );

        let new_full_pis = BalanceFullPublicInputs {
            pis: BalancePublicInputs {
                channel_id: receiver_user_id,
                public_state,
                block_r: self.new_block_r,
                private_commitment: new_private_commitment,
                settled_tx_chain: new_settled_tx_chain,
            },
            vd: balance_vd.clone(),
        };
        Ok(new_full_pis)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReceiveTransferTarget<const D: usize> {
    pub prev_balance_proof: ProofWithPublicInputsTarget<D>,
    pub sender_balance_proof: ProofWithPublicInputsTarget<D>,
    pub sender_update_public_state: UpdatePublicStateTarget,
    pub receiver_update_public_state: UpdatePublicStateTarget,
    pub new_block_r: BlockNumberTarget,
    pub account_state: AccountStateTarget,
    pub tx_settlement: TxSettlementTarget<D>,
    pub transfer_witness: TransferWitnessTarget,
    pub transfer_salt: SaltTarget,
    pub update_private_state: UpdatePrivateStateTarget,
    pub new_full_pis: BalanceFullPublicInputsTarget,
}

impl<const D: usize> ReceiveTransferTarget<D> {
    pub fn new<F, C>(
        builder: &mut CircuitBuilder<F, D>,
        balance_cd: &CommonCircuitData<F, D>,
        spend_vd: &VerifierCircuitData<F, C, D>,
    ) -> Self
    where
        F: RichField + Extendable<D>,
        C: GenericConfig<D, F = F> + 'static,
        <C as GenericConfig<D>>::Hasher: AlgebraicHasher<F>,
    {
        let prev_balance_proof = builder.add_virtual_proof_with_pis(balance_cd);
        let prev_balance_full_pis = BalanceFullPublicInputsTarget::from_pis(
            &prev_balance_proof.public_inputs,
            &balance_cd.config,
        );
        let sender_balance_proof = builder.add_virtual_proof_with_pis(balance_cd);
        let sender_balance_full_pis = BalanceFullPublicInputsTarget::from_pis(
            &sender_balance_proof.public_inputs,
            &balance_cd.config,
        );

        // Force a single verifier key shared between receiver and sender states.
        builder.connect_verifier_data(&prev_balance_full_pis.vd, &sender_balance_full_pis.vd);
        let vd = &prev_balance_full_pis.vd;

        // verify balance proofs
        builder.verify_proof::<C>(&prev_balance_proof, &vd, balance_cd);
        builder.verify_proof::<C>(&sender_balance_proof, &vd, balance_cd);

        let receiver_prev_pis = prev_balance_full_pis.pis.clone();
        let sender_prev_pis = sender_balance_full_pis.pis.clone();

        let sender_user_id = &sender_prev_pis.channel_id;
        let receiver_user_id = &receiver_prev_pis.channel_id;

        let sender_update_public_state = UpdatePublicStateTarget::new::<F, C, D>(builder);
        let receiver_update_public_state = UpdatePublicStateTarget::new::<F, C, D>(builder);
        let new_block_r = BlockNumberTarget::new(builder, true);
        let account_state = AccountStateTarget::new::<F, C, D>(builder, true);
        let tx_settlement = TxSettlementTarget::new(builder, spend_vd, true);
        let transfer_witness = TransferWitnessTarget::new::<F, C, D>(builder, true);
        let transfer_salt = SaltTarget::new(builder);
        let update_private_state = UpdatePrivateStateTarget::new::<F, C, D>(builder, true);

        // Receiver previous state matches proof; both sides agree on the updated public state.
        receiver_update_public_state
            .old
            .connect(builder, &receiver_prev_pis.public_state);
        sender_update_public_state
            .old
            .connect(builder, &sender_prev_pis.public_state);
        receiver_update_public_state
            .new
            .connect(builder, &sender_update_public_state.new);
        let public_state = &receiver_update_public_state.new;

        // check account_state connections
        account_state.channel_id.connect(builder, receiver_user_id);
        account_state
            .account_tree_root
            .connect(builder, public_state.account_tree_root);

        // check tx settlement connections
        tx_settlement.channel_id.connect(builder, &sender_user_id);
        tx_settlement.public_state.connect(builder, public_state);
        let tx = &tx_settlement.tx;

        // Transfer witness must come from the settled transaction.
        transfer_witness
            .transfer_tree_root
            .connect(builder, tx.transfer_tree_root);

        // recipient check (salt check)
        let expected_recipient = calculate_recipient_from_user_id_circuit(
            builder,
            &receiver_prev_pis.channel_id,
            &transfer_salt,
        );
        transfer_witness
            .transfer
            .recipient
            .connect(builder, expected_recipient);

        // block number checks
        let prev_block_r = receiver_prev_pis.block_r;

        // new_block_r >= prev_block_r
        new_block_r.enforce_ge(builder, &prev_block_r);

        // public_state.block_number >= new_block_r
        public_state.block_number.enforce_ge(builder, &new_block_r);

        let has_outgoing_tx =
            crate::circuits::balance::common::receive_window::requires_send_interval_target(
                builder,
                &account_state.channel_leaf.prev,
                &prev_block_r,
            );

        // user_witness.send_leaf.prev <= prev_block_r if has_outgoing_tx==true
        prev_block_r.conditional_ge(builder, &account_state.send_leaf.prev, has_outgoing_tx);

        // new_block_r < user_witness.send_leaf.cur if has_outgoing_tx==true
        account_state
            .send_leaf
            .cur
            .conditional_gt(builder, &new_block_r, has_outgoing_tx);

        // tx_block_number <= new_block_r so that the transfer can be received.
        let tx_block_number = tx_settlement.tx_block_number();
        new_block_r.enforce_ge(builder, &tx_block_number);

        // SECURITY (code review 2026-10-15, finding C1b): the sender proof is the state right
        // before this send: `send_leaf.prev <= sender.block_r < tx_block_number` (mirrors
        // `SendTxCircuit`; see the native check in `to_public_inputs`). Pinned by
        // `a_sender_proof_that_predates_the_previous_send_is_refused` and
        // `a_sender_proof_that_already_covers_the_settling_block_is_refused`.
        sender_prev_pis
            .block_r
            .enforce_ge(builder, &tx_settlement.send_block_number_before_tx());
        tx_block_number.enforce_gt(builder, &sender_prev_pis.block_r);

        // Sender commitment matches spend proof and the proof is marked valid.
        let spend_pis = tx_settlement.spend_pis();
        spend_pis
            .prev_private_commitment
            .connect(builder, sender_prev_pis.private_commitment.clone());
        builder.assert_one(spend_pis.is_valid.target);

        // SECURITY (F-WD-2): nullifier binds the sender `nonce` (settlement-
        // independent), not tx_block_number. `tx.nonce` (tx = &tx_settlement.tx)
        // is bound to the deduction: tx_settlement connects `tx` to the spend
        // proof's tx (tx.connect(&spend_public_inputs.tx)) and asserts
        // spend_pis.is_valid, so the nonce equals the deduction's spend tx nonce.
        let settled_transfer = SettledTransferTarget {
            inner: transfer_witness.transfer.clone(),
            from: tx_settlement.channel_id.clone(),
            transfer_index: transfer_witness.transfer_index,
            nonce: tx.nonce,
        };
        let settled_nullifier = settled_transfer.nullifier(builder);

        builder.connect(
            transfer_witness.transfer.token_index,
            update_private_state.token_index,
        );
        transfer_witness
            .transfer
            .amount
            .connect(builder, update_private_state.amount.clone());
        update_private_state
            .nullifier
            .connect(builder, settled_nullifier);

        let prev_private_commitment = update_private_state.prev_private_state.commitment(builder);
        prev_private_commitment.connect(builder, receiver_prev_pis.private_commitment);
        let new_private_commitment = update_private_state.new_private_state.commitment(builder);

        // detail2 §C-6/§F-1 chain fold of the consumed transfer.
        //
        // SECURITY (Immunefi #105989, #106725, #106841): the entry is
        // `keccak([IMTR, settled_nullifier, token_index, amount])`, pushed UNCONDITIONALLY.
        // It used to be the bare, sender-chosen `aux_data`, skipped when zero. That let
        // * a zero-amount transfer whose `aux_data` was a deposit nullifier or a send's tx leaf
        //   stand in for that deposit or send (#105989, #106841),
        // * a transfer of another amount or token that reused a tx leaf stand in for the signed
        //   receipt (#106725, #106841), and
        // * an `aux_data == 0` transfer credit the asset tree with no entry at all (#105989).
        // `settled_nullifier` is the value inserted into this account's nullifier tree just
        // above and the receive nullifier the L1 late-incoming lane spends; it commits the
        // transfer leaf (recipient, token, amount, aux_data), the sending channel, the transfer
        // index and the sender's nonce, so one entry names exactly one settled transfer.
        // `token_index` / `amount` are the wires that drive the asset-tree update above.
        // The *semantic* correctness of `aux_data == tx_leaf_hash(...)` for inter-channel
        // transfers is still enforced off-circuit at co-sign time (threat model F3-A).
        let receive_entry = settled_tx_chain_entry_circuit::<F, C, D>(
            builder,
            SettledEntryKind::ReceivedTransfer,
            settled_nullifier,
            transfer_witness.transfer.token_index,
            &transfer_witness.transfer.amount,
        );
        let new_settled_tx_chain = settled_tx_chain_push_circuit::<F, C, D>(
            builder,
            receiver_prev_pis.settled_tx_chain,
            receive_entry,
        );

        let new_pis = BalancePublicInputsTarget {
            channel_id: receiver_prev_pis.channel_id.clone(),
            public_state: receiver_update_public_state.new.clone(),
            block_r: new_block_r.clone(),
            private_commitment: new_private_commitment.clone(),
            settled_tx_chain: new_settled_tx_chain,
        };
        let new_full_pis = BalanceFullPublicInputsTarget {
            pis: new_pis,
            vd: prev_balance_full_pis.vd.clone(),
        };

        Self {
            prev_balance_proof,
            sender_balance_proof,
            sender_update_public_state,
            receiver_update_public_state,
            new_block_r,
            account_state,
            tx_settlement,
            transfer_witness,
            transfer_salt,
            update_private_state,
            new_full_pis,
        }
    }

    pub fn set_witness<F, C, W>(
        &self,
        witness: &mut W,
        value: &ReceiveTransferWitness<F, C, D>,
        new_full_pis: &BalanceFullPublicInputs<F, C, D>,
    ) where
        F: RichField + Extendable<D>,
        C: GenericConfig<D, F = F>,
        <C as GenericConfig<D>>::Hasher: AlgebraicHasher<F>,
        W: WitnessWrite<F>,
    {
        witness.set_proof_with_pis_target(&self.prev_balance_proof, &value.prev_balance_proof);
        witness.set_proof_with_pis_target(&self.sender_balance_proof, &value.sender_balance_proof);
        self.sender_update_public_state
            .set_witness(witness, &value.sender_update_public_state);
        self.receiver_update_public_state
            .set_witness(witness, &value.receiver_update_public_state);
        self.new_block_r.set_witness(witness, value.new_block_r);
        self.account_state
            .set_witness(witness, &value.account_state);
        self.tx_settlement
            .set_witness::<F, C, _>(witness, &value.tx_settlement);
        self.transfer_witness
            .set_witness(witness, &value.transfer_witness);
        self.transfer_salt.set_witness(witness, value.transfer_salt);
        self.update_private_state
            .set_witness(witness, &value.update_private_state);
        self.new_full_pis.set_witness(witness, new_full_pis);
    }
}

#[derive(Debug)]
pub struct ReceiveTransferCircuit<F, C, const D: usize>
where
    F: RichField + Extendable<D>,
    C: GenericConfig<D, F = F>,
    <C as GenericConfig<D>>::Hasher: AlgebraicHasher<F>,
{
    pub data: CircuitData<F, C, D>,
    pub balance_cd: CommonCircuitData<F, D>,
    pub target: ReceiveTransferTarget<D>,
    pub public_inputs: BalanceFullPublicInputsTarget,
}

impl<F, C, const D: usize> ReceiveTransferCircuit<F, C, D>
where
    F: RichField + Extendable<D>,
    C: GenericConfig<D, F = F> + 'static + Default,
    <C as GenericConfig<D>>::Hasher: AlgebraicHasher<F>,
{
    pub fn new(
        balance_cd: &CommonCircuitData<F, D>,
        spend_vd: &VerifierCircuitData<F, C, D>,
    ) -> Self {
        let mut builder = CircuitBuilder::<F, D>::new(CircuitConfig::standard_recursion_config());
        let target = ReceiveTransferTarget::new(&mut builder, &balance_cd, spend_vd);
        let public_inputs = target.new_full_pis.clone();
        builder.register_public_inputs(&public_inputs.to_vec(&balance_cd.config));

        // add some constantss gate to enable `conditionally_verify_proof`
        add_const_gate(&mut builder);
        let data = builder.build();

        Self {
            data,
            balance_cd: balance_cd.clone(),
            target,
            public_inputs,
        }
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, CircuitSerializationError> {
        let gate_serializer = AllGateSerializer;
        let generator_serializer = AllGeneratorSerializer::<C, D>::default();
        let data_bytes = self
            .data
            .to_bytes(&gate_serializer, &generator_serializer)
            .map_err(|e| CircuitSerializationError::serialization("circuit data", e))?;
        let balance_cd_bytes = self
            .balance_cd
            .to_bytes(&gate_serializer)
            .map_err(|e| CircuitSerializationError::serialization("common circuit data", e))?;
        let target_bytes = bincode::serde::encode_to_vec(&self.target, bincode::config::standard())
            .map_err(|e| CircuitSerializationError::serialization("receive transfer target", e))?;
        let public_inputs_bytes =
            bincode::serde::encode_to_vec(&self.public_inputs, bincode::config::standard())
                .map_err(|e| {
                    CircuitSerializationError::serialization("balance public inputs target", e)
                })?;
        let circuit_bytes = ReceiveTransferCircuitBytes {
            data: data_bytes,
            balance_cd: balance_cd_bytes,
            target: target_bytes,
            public_inputs: public_inputs_bytes,
        };
        let bytes = bincode::serde::encode_to_vec(&circuit_bytes, bincode::config::standard())
            .map_err(|e| CircuitSerializationError::serialization("receive transfer circuit", e))?;
        Ok(bytes)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CircuitSerializationError> {
        let (circuit_bytes, _) =
            bincode::serde::decode_from_slice::<ReceiveTransferCircuitBytes, _>(
                bytes,
                bincode::config::standard(),
            )
            .map_err(|e| {
                CircuitSerializationError::deserialization("receive transfer circuit", e)
            })?;
        let gate_serializer = AllGateSerializer;
        let generator_serializer = AllGeneratorSerializer::<C, D>::default();
        let data = CircuitData::<F, C, D>::from_bytes(
            &circuit_bytes.data,
            &gate_serializer,
            &generator_serializer,
        )
        .map_err(|e| CircuitSerializationError::deserialization("circuit data", e))?;
        let balance_cd =
            CommonCircuitData::<F, D>::from_bytes(circuit_bytes.balance_cd, &gate_serializer)
                .map_err(|e| {
                    CircuitSerializationError::deserialization("common circuit data", e)
                })?;
        let target = bincode::serde::decode_from_slice::<ReceiveTransferTarget<D>, _>(
            &circuit_bytes.target,
            bincode::config::standard(),
        )
        .map_err(|e| CircuitSerializationError::deserialization("receive transfer target", e))?
        .0;
        let public_inputs = bincode::serde::decode_from_slice::<BalanceFullPublicInputsTarget, _>(
            &circuit_bytes.public_inputs,
            bincode::config::standard(),
        )
        .map_err(|e| CircuitSerializationError::deserialization("balance public inputs target", e))?
        .0;
        Ok(Self {
            data,
            balance_cd,
            target,
            public_inputs,
        })
    }

    pub fn prove(
        &self,
        witness: &ReceiveTransferWitness<F, C, D>,
    ) -> Result<ProofWithPublicInputs<F, C, D>, ReceiveTransferError> {
        let new_full_pis = witness.to_public_inputs(&self.balance_cd)?;
        let mut pw = PartialWitness::<F>::new();
        self.target
            .set_witness::<F, C, _>(&mut pw, witness, &new_full_pis);
        self.public_inputs.set_witness(&mut pw, &new_full_pis);
        self.data
            .prove(pw)
            .map_err(|e| ReceiveTransferError::FailedToProve(e.to_string()))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiveTransferCircuitBytes {
    pub data: Vec<u8>,
    pub balance_cd: Vec<u8>,
    pub target: Vec<u8>,
    pub public_inputs: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        circuits::balance::{
            balance_pis::{
                BALANCE_PUBLIC_INPUTS_LEN, BalanceFullPublicInputs, BalancePublicInputs,
            },
            common::{
                account_state::AccountState, recipient::calculate_recipient_from_user_id,
                transfer_witness::TransferWitness, update_private_state::UpdatePrivateState,
                update_public_state::UpdatePublicState,
            },
            spend_circuit::{SpendCircuit, SpendWitness},
        },
        common::{
            channel_id::ChannelId,
            private_state::FullPrivateState,
            public_state::PublicState,
            salt::Salt,
            transfer::Transfer,
            trees::{
                asset_tree::AssetTree,
                channel_tree::{ChannelLeaf, ChannelTree, SendLeaf, SendTree},
                nullifier_tree::NullifierTree,
                transfer_tree::TransferTree,
                tx_tree::TxTree,
            },
            tx::Tx,
            u63::BlockNumber,
        },
        constants::{
            ASSET_TREE_HEIGHT, CHANNEL_TREE_HEIGHT, MAX_NUM_TRANSFERS_PER_TX, SEND_TREE_HEIGHT,
            TRANSFER_TREE_HEIGHT,
        },
        ethereum_types::{bytes32::Bytes32, u32limb_trait::U32LimbTrait as _, u256::U256},
        utils::{
            conversion::ToField as _, cyclic::TestCyclicCircuit,
            poseidon_hash_out::PoseidonHashOut, trees::get_root::get_merkle_root_from_leaves,
        },
    };
    use plonky2::{
        field::goldilocks_field::GoldilocksField,
        plonk::{circuit_data::CircuitConfig, config::PoseidonGoldilocksConfig},
    };

    const D: usize = 2;
    type F = GoldilocksField;
    type C = PoseidonGoldilocksConfig;

    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn test_receive_transfer_circuit() {
        receive_transfer_case(false, false);
    }

    /// SECURITY regression (code review 2026-10-15, finding C1b): the sender's Balance proof must
    /// be the state right before THIS send. Its receive cursor has processed every earlier send
    /// (`block_r >= send_leaf.prev`) — otherwise a stale sender state, whose spend is still valid
    /// for the same nonce, could back receipts of many conflicting transfers settled in later
    /// blocks. The fixture's sender send leaf is `(prev = 2, cur = 5)`; a sender proof at block 1
    /// predates the previous send and must be refused natively and in-circuit.
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn a_sender_proof_that_predates_the_previous_send_is_refused() {
        receive_transfer_case_with(false, false, 1, true);
    }

    /// The mirror bound (`SendTxCircuit` enforces `tx_block_number > prev.block_r` on the sender's
    /// own chain): a sender proof whose cursor already covers the settling block cannot be the
    /// pre-send state of this transfer.
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn a_sender_proof_that_already_covers_the_settling_block_is_refused() {
        receive_transfer_case_with(false, false, 5, true);
    }

    #[cfg(feature = "authenticated-tail-receive")]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn test_receive_transfer_after_last_send() {
        receive_transfer_case(true, false);
    }

    #[cfg(feature = "authenticated-tail-receive")]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn late_incoming_composes_real_receive_and_recipient_binding() {
        receive_transfer_case(true, true);
    }

    fn receive_transfer_case(tail: bool, late: bool) {
        // The honest sender proof is the state right before the send at block 5, after the
        // previous send at block 2: `2 <= block_r < 5`.
        receive_transfer_case_with(tail, late, 3, false);
    }

    /// `sender_block_r` is the sender Balance proof's receive cursor. With `expect_rejected` the
    /// witness must fail the native mirror AND the circuit (an unsatisfiable plonky2 witness
    /// surfaces as an `Err` or a panic inside proving; both count, "it produced a proof" does not).
    fn receive_transfer_case_with(
        tail: bool,
        late: bool,
        sender_block_r: u64,
        expect_rejected: bool,
    ) {
        receive_transfer_case_shaped(tail, late, sender_block_r, expect_rejected, None);
    }

    /// What the received transfer at index 0 carries in an Immunefi #105989 / #106841 forgery,
    /// and the chain entries the forger needs this `ReceiveTransfer` step to produce.
    struct ForgedReceive {
        amount: U256,
        aux_data: Bytes32,
        /// `(what the entry stands for, entry)`: every one must differ from the step's own entry
        /// and must be refused as the step's chain public input.
        wanted_entries: Vec<(&'static str, Bytes32)>,
    }

    /// SECURITY regression (Immunefi #105989): the reported forgery receives a ZERO-amount
    /// transfer whose sender-chosen `aux_data` is the nullifier of a deposit the forger wants to
    /// keep claimable. At 8a126b95 that step folded the bare `aux_data`, i.e. exactly the word a
    /// genuine `ReceiveDeposit` of that deposit folds, without inserting the deposit nullifier.
    /// The step must now produce its own `IMTR` entry and refuse the deposit's entry.
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn immunefi_105989_zero_amount_transfer_cannot_stand_in_for_a_deposit() {
        use crate::common::{balance_state::settled_deposit_entry, deposit::Deposit, u63::U63};
        let deposit = Deposit {
            deposit_index: U63::new(1).unwrap(),
            block_number: BlockNumber::new(1).unwrap(),
            depositor: crate::ethereum_types::address::Address::from_u32_slice(&[
                0x2222_2222,
                4,
                5,
                6,
                0xbbbb_0002,
            ])
            .unwrap(),
            recipient: Bytes32::from_u32_slice(&[7; 8]).unwrap(),
            token_index: 0,
            amount: U256::from(100u32),
            aux_data: Bytes32::default(),
        };
        let nullifier = deposit.nullifier();
        receive_transfer_case_shaped(
            false,
            false,
            3,
            false,
            Some(ForgedReceive {
                amount: U256::default(),
                aux_data: nullifier,
                wanted_entries: vec![
                    ("the deposit's IMTD entry", settled_deposit_entry(&deposit)),
                    ("the bare deposit nullifier (pre-fix fold)", nullifier),
                ],
            }),
        );
    }

    /// SECURITY regression (Immunefi #106841): a received transfer that reuses the tx leaf of
    /// one of the channel's OWN sends as its `aux_data` reproduced that send's chain step, so a
    /// head whose send block never reached L1 could be backed. The step must refuse the send's
    /// `IMTS` entry (and the bare leaf).
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn immunefi_106841_receipt_cannot_stand_in_for_a_send() {
        use crate::common::balance_state::{settled_send_entry, tx_leaf_hash};
        let word = |seed: u32| Bytes32::from_u32_slice(&[seed; 8]).unwrap();
        let send_tx_leaf = tx_leaf_hash(word(1), word(2), word(3), word(4), word(5));
        // The victim channel's signed (never posted) send: one transfer carrying that leaf.
        let sent = Transfer {
            recipient: word(6),
            token_index: 0,
            amount: U256::from(37u32),
            aux_data: send_tx_leaf,
        };
        let mut sent_tree = TransferTree::new(TRANSFER_TREE_HEIGHT);
        sent_tree.push(sent.clone());
        let sent_tx = Tx {
            transfer_tree_root: sent_tree.get_root(),
            nonce: 0,
        };
        receive_transfer_case_shaped(
            false,
            false,
            3,
            false,
            Some(ForgedReceive {
                amount: U256::default(),
                aux_data: send_tx_leaf,
                wanted_entries: vec![
                    ("the send's IMTS entry", settled_send_entry(&sent_tx, &sent)),
                    ("the bare tx leaf (pre-fix fold)", send_tx_leaf),
                ],
            }),
        );
    }

    fn receive_transfer_case_shaped(
        tail: bool,
        late: bool,
        sender_block_r: u64,
        expect_rejected: bool,
        forged: Option<ForgedReceive>,
    ) {
        let mut rng = rand::thread_rng();

        let binding_witness =
            crate::circuits::channel::post_close_claim_circuit::test_fixture::build_full_witness();
        let receiver_user_id = if late {
            binding_witness.public_inputs.receiver_channel_id
        } else {
            ChannelId::new(2).unwrap()
        };
        let transfer_salt = Salt::rand(&mut rng);
        let recipient = calculate_recipient_from_user_id(receiver_user_id, transfer_salt);

        let mut sender_full_state = FullPrivateState::new(Salt::rand(&mut rng));
        let mut asset_tree_initial = AssetTree::new(ASSET_TREE_HEIGHT);
        let mut transfers = Vec::with_capacity(MAX_NUM_TRANSFERS_PER_TX);
        let mut before_balances = Vec::with_capacity(MAX_NUM_TRANSFERS_PER_TX);
        let mut asset_merkle_proofs = Vec::with_capacity(MAX_NUM_TRANSFERS_PER_TX);

        // Inter-channel transfers carry a nonzero aux_data (= tx leaf hash, detail2 §C-6); the
        // received transfer at index 0 uses one so the chain fold is exercised.
        let inter_channel_aux = if late {
            let receiver_key_digest = Bytes32::from(
                crate::regev::RegevPk {
                    a: binding_witness.regev_a.clone(),
                    b: binding_witness.regev_b.clone(),
                }
                .poseidon_digest(),
            );
            crate::common::balance_state::tx_leaf_hash(
                binding_witness.source_pk_g,
                binding_witness.sender_delta_digest,
                binding_witness.public_inputs.receiver_pk_g,
                receiver_key_digest,
                binding_witness.receiver_delta_digest,
            )
        } else if let Some(forged) = &forged {
            forged.aux_data
        } else {
            Bytes32::from_u32_slice(&[11, 22, 33, 44, 55, 66, 77, 88]).unwrap()
        };
        for i in 0..MAX_NUM_TRANSFERS_PER_TX {
            let amount = if late && i == 0 {
                U256::from(binding_witness.public_inputs.amount)
            } else if let (Some(forged), 0) = (&forged, i) {
                forged.amount
            } else {
                U256::from((i as u32) + 1)
            };
            let base_balance = amount + U256::from(10u32);
            let transfer = Transfer {
                recipient: if i == 0 {
                    recipient
                } else {
                    Bytes32::default()
                },
                token_index: if late {
                    if i == 0 {
                        binding_witness.public_inputs.token_index
                    } else {
                        1000 + i as u32
                    }
                } else {
                    i as u32
                },
                amount,
                aux_data: if i == 0 {
                    inter_channel_aux
                } else {
                    Bytes32::default()
                },
            };
            asset_tree_initial.update(transfer.token_index as u64, base_balance);
            transfers.push(transfer);
        }

        let mut asset_tree_current = asset_tree_initial.clone();
        for transfer in &transfers {
            let index = transfer.token_index as u64;
            let balance = asset_tree_current.get_leaf(index);
            let proof = asset_tree_current.prove(index);
            before_balances.push(balance);
            asset_merkle_proofs.push(proof);
            let new_balance = balance - transfer.amount;
            asset_tree_current.update(index, new_balance);
        }
        let tx = Tx {
            transfer_tree_root: get_merkle_root_from_leaves(TRANSFER_TREE_HEIGHT, &transfers)
                .unwrap(),
            nonce: sender_full_state.nonce,
        };
        let sent_tx_merkle_proof = sender_full_state.sent_tx_tree.prove(tx.nonce as u64);

        sender_full_state.asset_tree = asset_tree_initial.clone();
        let prev_private_state_sender = sender_full_state.to_private_state();
        let spend_witness = SpendWitness {
            tx_nonce: prev_private_state_sender.nonce,
            prev_private_state: prev_private_state_sender.clone(),
            transfers: transfers.clone(),
            before_balances: before_balances.clone(),
            asset_merkle_proofs: asset_merkle_proofs.clone(),
            sent_tx_merkle_proof,
        };

        let spend_circuit = SpendCircuit::<F, C, D>::new();
        let spend_vd = spend_circuit.data.verifier_data();
        let spend_proof = spend_circuit
            .prove(&spend_witness)
            .expect("spend proof should succeed");
        let spend_pis = spend_witness
            .to_public_inputs()
            .expect("public inputs from spend witness");
        let tx = spend_pis.tx.clone();

        let mut tx_tree = TxTree::init();
        let key_id = 1u32;
        tx_tree.update(key_id as u64, tx.clone());
        let tx_merkle_proof = tx_tree.prove(key_id as u64);
        let tx_tree_root: PoseidonHashOut = tx_tree.get_root();

        let send_leaf_sender = SendLeaf {
            prev: BlockNumber::new(2).unwrap(),
            cur: BlockNumber::new(5).unwrap(),
            tx_tree_root: tx_tree_root.into(),
        };
        let mut send_tree_sender = SendTree::new(SEND_TREE_HEIGHT);
        send_tree_sender.push(send_leaf_sender.clone());
        let send_leaf_index_sender = 0u32;
        let send_merkle_proof_sender = send_tree_sender.prove(send_leaf_index_sender as u64);

        let send_leaf_receiver = SendLeaf {
            prev: BlockNumber::new(0).unwrap(),
            cur: BlockNumber::new(if tail { 4 } else { 7 }).unwrap(),
            tx_tree_root: tx_tree_root.into(),
        };
        let mut send_tree_receiver = SendTree::new(SEND_TREE_HEIGHT);
        send_tree_receiver.push(send_leaf_receiver.clone());
        let send_leaf_index_receiver = 0u32;
        let send_merkle_proof_receiver = send_tree_receiver.prove(send_leaf_index_receiver as u64);

        let sender_user_id = ChannelId::new(key_id as u64).unwrap();

        let user_leaf_sender = ChannelLeaf {
            index: send_tree_sender.len() as u32,
            prev: send_leaf_sender.cur,
            send_tree_root: send_tree_sender.get_root(),
            member_pubkeys_root: ChannelLeaf::default().member_pubkeys_root,
        };
        let user_leaf_receiver = ChannelLeaf {
            index: send_tree_receiver.len() as u32,
            prev: if tail {
                send_leaf_receiver.cur
            } else {
                send_leaf_receiver.prev
            },
            send_tree_root: send_tree_receiver.get_root(),
            member_pubkeys_root: ChannelLeaf::default().member_pubkeys_root,
        };

        let mut channel_tree = ChannelTree::new(CHANNEL_TREE_HEIGHT);
        channel_tree.update(sender_user_id.as_u64(), user_leaf_sender.clone());
        channel_tree.update(receiver_user_id.as_u64(), user_leaf_receiver.clone());
        let sender_user_merkle_proof = channel_tree.prove(sender_user_id.as_u64());
        let receiver_user_merkle_proof = channel_tree.prove(receiver_user_id.as_u64());
        let account_tree_root = channel_tree.get_root();

        let account_state_sender = AccountState::new(
            sender_user_id,
            account_tree_root,
            send_leaf_sender.clone(),
            send_leaf_index_sender,
            send_merkle_proof_sender.clone(),
            user_leaf_sender.clone(),
            sender_user_merkle_proof.clone(),
        )
        .expect("sender account state should be valid");
        let account_state_receiver = AccountState::new(
            receiver_user_id,
            account_tree_root,
            send_leaf_receiver.clone(),
            send_leaf_index_receiver,
            send_merkle_proof_receiver.clone(),
            user_leaf_receiver.clone(),
            receiver_user_merkle_proof.clone(),
        )
        .expect("receiver account state should be valid");

        let public_state = PublicState {
            block_number: BlockNumber::new(6).unwrap(),
            timestamp: 0,
            account_tree_root,
            deposit_tree_root: PoseidonHashOut::default(),
            prev_public_state_root: PoseidonHashOut::default(),
        };

        let sender_update_public_state =
            UpdatePublicState::new(public_state.clone(), public_state.clone(), None)
                .expect("sender update public state");
        let receiver_update_public_state =
            UpdatePublicState::new(public_state.clone(), public_state.clone(), None)
                .expect("receiver update public state");

        let tx_settlement = TxSettlement::new(
            &spend_vd,
            sender_user_id,
            tx.clone(),
            public_state.clone(),
            account_state_sender.clone(),
            tx_merkle_proof.clone(),
            spend_proof.clone(),
        )
        .expect("tx settlement");

        let mut transfer_tree = TransferTree::new(TRANSFER_TREE_HEIGHT);
        for transfer in &transfers {
            transfer_tree.push(transfer.clone());
        }
        let transfer_index = 0u32;
        let transfer_merkle_proof = transfer_tree.prove(transfer_index as u64);
        let transfer_tree_root = transfer_tree.get_root();
        assert_eq!(transfer_tree_root, tx.transfer_tree_root);

        let transfer_witness = TransferWitness::new(
            transfer_tree_root,
            transfers[transfer_index as usize].clone(),
            transfer_index,
            transfer_merkle_proof,
        )
        .expect("transfer witness");

        let mut receiver_full_state = FullPrivateState::new(Salt::rand(&mut rng));
        receiver_full_state.asset_tree = AssetTree::new(ASSET_TREE_HEIGHT);
        receiver_full_state.asset_tree.update(
            transfer_witness.transfer.token_index as u64,
            U256::from(11u32),
        );
        receiver_full_state.nullifier_tree = NullifierTree::init();
        let prev_private_state_receiver = receiver_full_state.to_private_state();

        let receiver_asset_tree = receiver_full_state.asset_tree.clone();
        let prev_balance_receiver =
            receiver_asset_tree.get_leaf(transfer_witness.transfer.token_index as u64);
        let asset_merkle_proof_receiver =
            receiver_asset_tree.prove(transfer_witness.transfer.token_index as u64);

        let mut receiver_nullifier_tree = receiver_full_state.nullifier_tree.clone();
        // SECURITY (F-WD-2): settlement-independent nonce, matching the circuit.
        let settled_transfer = SettledTransfer::new(
            transfer_witness.transfer.clone(),
            sender_user_id,
            transfer_witness.transfer_index,
            tx_settlement.tx.nonce,
        );
        let nullifier = settled_transfer.nullifier();
        let nullifier_proof = receiver_nullifier_tree
            .prove_and_insert(nullifier)
            .expect("nullifier proof");

        let update_private_state = UpdatePrivateState::new(
            transfer_witness.transfer.token_index,
            transfer_witness.transfer.amount,
            nullifier,
            &prev_private_state_receiver,
            &nullifier_proof,
            prev_balance_receiver,
            &asset_merkle_proof_receiver,
        )
        .expect("update private state");

        // Nonzero previous chain so the test exercises real folding, not just genesis push.
        let receiver_prev_chain = Bytes32::from_u32_slice(&[9, 9, 9, 9, 9, 9, 9, 9]).unwrap();
        let receiver_prev_balance_pis = BalancePublicInputs {
            channel_id: receiver_user_id,
            public_state: public_state.clone(),
            block_r: BlockNumber::new(4).unwrap(),
            private_commitment: prev_private_state_receiver.commitment(),
            settled_tx_chain: receiver_prev_chain,
        };
        let sender_prev_balance_pis = BalancePublicInputs {
            channel_id: sender_user_id,
            public_state: public_state.clone(),
            block_r: BlockNumber::new(sender_block_r).unwrap(),
            private_commitment: spend_pis.prev_private_commitment,
            settled_tx_chain: Bytes32::default(),
        };

        let pis_len = BALANCE_PUBLIC_INPUTS_LEN;
        let balance_common_data = TestCyclicCircuit::<F, C, D>::generate_cd(pis_len);
        let balance_config = CircuitConfig::standard_recursion_config();
        let balance_circuit =
            TestCyclicCircuit::<F, C, D>::new(balance_config, pis_len, &balance_common_data);
        let balance_vd = balance_circuit.data.verifier_data();
        let balance_cd = balance_vd.common.clone();

        let receiver_prev_full_pis = BalanceFullPublicInputs {
            pis: receiver_prev_balance_pis.clone(),
            vd: balance_vd.verifier_only.clone(),
        };
        let sender_prev_full_pis = BalanceFullPublicInputs {
            pis: sender_prev_balance_pis.clone(),
            vd: balance_vd.verifier_only.clone(),
        };

        let receiver_fields = receiver_prev_full_pis
            .to_u64_vec(&balance_vd.common.config)
            .to_field_vec::<F>();
        let receiver_prev_balance_proof = balance_circuit
            .prove(Some(receiver_fields.as_slice()), None)
            .expect("receiver balance proof");

        let sender_fields = sender_prev_full_pis
            .to_u64_vec(&balance_vd.common.config)
            .to_field_vec::<F>();
        let sender_balance_proof = balance_circuit
            .prove(Some(sender_fields.as_slice()), None)
            .expect("sender balance proof");

        let witness = ReceiveTransferWitness {
            prev_balance_proof: receiver_prev_balance_proof.clone(),
            sender_balance_proof: sender_balance_proof.clone(),
            sender_update_public_state,
            receiver_update_public_state,
            new_block_r: BlockNumber::new(6).unwrap(),
            account_state: account_state_receiver,
            tx_settlement,
            transfer_witness,
            transfer_salt,
            update_private_state: update_private_state.clone(),
        };

        if late {
            use crate::{
                circuits::{
                    channel::{
                        late_incoming_circuit::{LateIncomingCircuit, LateIncomingPublicInputs},
                        post_close_claim_circuit::PostCloseClaimCircuit,
                    },
                    validity::block_hash_chain::ext_public_state::ExtendedPublicState,
                },
                utils::conversion::ToU64,
            };
            let binding = PostCloseClaimCircuit::<F, C, D>::new_late_binding();
            let binding_proof = binding.prove(&binding_witness).unwrap();
            let late_circuit =
                LateIncomingCircuit::new(&balance_vd, &spend_vd, &binding.data.verifier_data());
            let ext = ExtendedPublicState {
                inner: witness.receiver_update_public_state.new.clone(),
                ..Default::default()
            };
            let proof = late_circuit.prove(&witness, &binding_proof, &ext).unwrap();
            let statement =
                LateIncomingPublicInputs::from_u64_slice(&proof.public_inputs.to_u64_vec())
                    .unwrap();
            assert_eq!(statement.amount, binding_witness.public_inputs.amount);
            assert_eq!(
                statement.token_index,
                binding_witness.public_inputs.token_index
            );
            assert_eq!(statement.recipient, binding_witness.public_inputs.recipient);
            assert_eq!(
                statement.final_balance_state_h1,
                binding_witness.public_inputs.final_balance_state_h1
            );
            assert_eq!(
                statement.previous_balance_commitment,
                late_circuit
                    .balance_commitment(&witness.prev_balance_proof)
                    .unwrap()
            );
            assert_eq!(
                statement.receive_nullifier,
                witness.update_private_state.nullifier
            );
            let next = witness.to_public_inputs(&balance_cd).unwrap();
            assert_eq!(
                statement.next_balance_commitment,
                Bytes32::from(next.commitment(&balance_cd.config))
            );
            assert_ne!(
                statement.previous_balance_commitment,
                statement.next_balance_commitment
            );
            late_circuit.data.verify(proof.clone()).unwrap();
            // Every economic/state field is authenticated by the outer proof, not just amount.
            for offset in [0, 1, 9, 17, 25, 33, 41, 42, 50, 55, 56, 57, 58] {
                let mut forged = proof.clone();
                forged.public_inputs[offset] += <F as plonky2::field::types::Field>::ONE;
                assert!(
                    late_circuit.data.verify(forged).is_err(),
                    "modified public input {offset}"
                );
            }
            let mut wrong_ext = ext.clone();
            wrong_ext.inner.timestamp += 1;
            assert!(
                late_circuit
                    .prove(&witness, &binding_proof, &wrong_ext)
                    .is_err()
            );
            for sender in [false, true] {
                let mut invalid_parent = witness.clone();
                let parent = if sender {
                    &mut invalid_parent.sender_balance_proof
                } else {
                    &mut invalid_parent.prev_balance_proof
                };
                parent.public_inputs[0] += <F as plonky2::field::types::Field>::ONE;
                assert!(
                    late_circuit
                        .prove(&invalid_parent, &binding_proof, &ext)
                        .is_err()
                );
            }
            let cursor = late_circuit
                .balance_commitment(&witness.prev_balance_proof)
                .unwrap();
            let checkpoint = crate::late_incoming::LateIncomingCheckpoint::new(
                &late_circuit,
                &witness.prev_balance_proof,
                receiver_full_state.clone(),
                statement.close_intent_digest,
                statement.final_balance_state_h1,
                cursor,
            )
            .unwrap();
            assert_eq!(checkpoint.commitment(), cursor);
            assert!(
                crate::late_incoming::LateIncomingCheckpoint::new(
                    &late_circuit,
                    &witness.prev_balance_proof,
                    receiver_full_state.clone(),
                    statement.close_intent_digest,
                    statement.final_balance_state_h1,
                    statement.next_balance_commitment
                )
                .is_err()
            );
            let mut unrelated_private_state = receiver_full_state.clone();
            unrelated_private_state.nonce += 1;
            assert!(
                crate::late_incoming::LateIncomingCheckpoint::new(
                    &late_circuit,
                    &witness.prev_balance_proof,
                    unrelated_private_state,
                    statement.close_intent_digest,
                    statement.final_balance_state_h1,
                    cursor
                )
                .is_err()
            );
            assert!(
                receiver_nullifier_tree
                    .prove_and_insert(statement.receive_nullifier)
                    .is_err(),
                "already consumed receive nullifier cannot be inserted again"
            );

            // A second independently VALID binding proof belongs to a different transfer leaf.
            // Signature/proof verification alone is insufficient: composition must reject it.
            let mut unrelated = binding_witness.clone();
            unrelated.source_pk_g = Bytes32::from_u32_slice(&[99; 8]).unwrap();
            let unrelated_key_digest = Bytes32::from(
                crate::regev::RegevPk {
                    a: unrelated.regev_a.clone(),
                    b: unrelated.regev_b.clone(),
                }
                .poseidon_digest(),
            );
            let leaf = crate::common::balance_state::tx_leaf_hash(
                unrelated.source_pk_g,
                unrelated.sender_delta_digest,
                unrelated.public_inputs.receiver_pk_g,
                unrelated_key_digest,
                unrelated.receiver_delta_digest,
            );
            unrelated.public_inputs.incoming_tx_hash =
                crate::common::channel::inter_channel_tx_hash(
                    ChannelId::new(unrelated.source_channel_id as u64).unwrap(),
                    unrelated.public_inputs.receiver_channel_id,
                    unrelated.public_inputs.token_index,
                    unrelated.tx_tree_root,
                    leaf,
                );
            unrelated.public_inputs.shared_native_nullifier =
                crate::common::channel::PostCloseIncomingClaim::derive_shared_native_nullifier(
                    unrelated.public_inputs.close_intent_digest,
                    unrelated.public_inputs.incoming_tx_hash,
                    unrelated.public_inputs.receiver_pk_g,
                );
            eprintln!("late composition: proving independently valid unrelated recipient binding");
            let unrelated_proof = binding.prove(&unrelated).unwrap();
            binding.data.verify(unrelated_proof.clone()).unwrap();
            let rejected = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                late_circuit.prove(&witness, &unrelated_proof, &ext)
            }));
            assert!(
                rejected.is_ok(),
                "a mismatched valid proof must return an error, not panic"
            );
            assert!(
                rejected.unwrap().is_err(),
                "valid proof for another transfer was accepted"
            );
            return;
        }

        let circuit = ReceiveTransferCircuit::<F, C, D>::new(&balance_cd, &spend_vd);
        if expect_rejected {
            assert!(
                witness.to_public_inputs(&balance_cd).is_err(),
                "the native mirror accepted a sender proof at block_r {sender_block_r} for a send \
                 with send leaf (prev 2, cur 5)"
            );
            let attempt =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| circuit.prove(&witness)));
            let rejected = match attempt {
                Err(_) => true,
                Ok(Err(_)) => true,
                Ok(Ok(proof)) => circuit.data.verify(proof).is_err(),
            };
            assert!(
                rejected,
                "the circuit accepted a sender proof at block_r {sender_block_r} for a send with \
                 send leaf (prev 2, cur 5)"
            );
            return;
        }
        let proof = circuit
            .prove(&witness)
            .expect("receive transfer proof should succeed");

        circuit
            .data
            .verify(proof.clone())
            .expect("receive transfer proof verification");

        let expected = witness
            .to_public_inputs(&balance_cd)
            .expect("expected public inputs");
        let expected_fields = expected
            .to_u64_vec(&balance_vd.common.config)
            .to_field_vec::<F>();

        assert_eq!(proof.public_inputs, expected_fields);
        assert_eq!(
            expected.pis.private_commitment,
            update_private_state.new_private_state.commitment(),
        );
        // detail2 §C-6/§F-1 (Immunefi #105989/#106725/#106841): the consumed transfer is folded
        // as its own `IMTR` entry over (nullifier, token, amount) — never as the bare `aux_data`.
        use crate::common::balance_state::{settled_receive_entry, settled_tx_chain_push};
        let own_entry = settled_receive_entry(&settled_transfer);
        assert_eq!(
            expected.pis.settled_tx_chain,
            settled_tx_chain_push(receiver_prev_chain, own_entry),
        );
        // The entry names exactly this transfer: the same leaf fields (same `aux_data`) at
        // another amount, in another token, at another sender nonce or from another channel are
        // different entries (#106725 token swap, #106841 reused tx leaf at another amount).
        let received = settled_transfer.inner.clone();
        let mut wanted_entries = vec![
            (
                "the same leaf fields at another amount",
                settled_receive_entry(&SettledTransfer::new(
                    Transfer {
                        amount: received.amount + U256::from(1u32),
                        ..received.clone()
                    },
                    sender_user_id,
                    0,
                    settled_transfer.nonce,
                )),
            ),
            (
                "the same leaf fields in another token",
                settled_receive_entry(&SettledTransfer::new(
                    Transfer {
                        token_index: received.token_index + 1,
                        ..received.clone()
                    },
                    sender_user_id,
                    0,
                    settled_transfer.nonce,
                )),
            ),
            (
                "the same transfer at another sender nonce",
                settled_receive_entry(&SettledTransfer::new(
                    received.clone(),
                    sender_user_id,
                    0,
                    settled_transfer.nonce + 1,
                )),
            ),
            (
                "the same transfer from another channel",
                settled_receive_entry(&SettledTransfer::new(
                    received.clone(),
                    receiver_user_id,
                    0,
                    settled_transfer.nonce,
                )),
            ),
            ("the bare aux_data (pre-fix fold)", inter_channel_aux),
        ];
        let shaped = forged.is_some();
        if let Some(forged) = forged {
            wanted_entries.extend(forged.wanted_entries);
        }
        for (what, entry) in &wanted_entries {
            assert_ne!(*entry, own_entry, "{what} equals the step's own entry");
        }
        if !shaped {
            return;
        }
        // The circuit refuses every one of them as this step's chain public input.
        for (what, entry) in wanted_entries {
            let mut forged_pis = expected.clone();
            forged_pis.pis.settled_tx_chain = settled_tx_chain_push(receiver_prev_chain, entry);
            let attempt = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let mut pw = PartialWitness::<F>::new();
                circuit
                    .target
                    .set_witness::<F, C, _>(&mut pw, &witness, &forged_pis);
                circuit.public_inputs.set_witness(&mut pw, &forged_pis);
                circuit.data.prove(pw)
            }));
            let rejected = match attempt {
                Err(_) | Ok(Err(_)) => true,
                Ok(Ok(proof)) => circuit.data.verify(proof).is_err(),
            };
            assert!(
                rejected,
                "ReceiveTransfer produced {what} as its chain entry"
            );
        }
        // A step with `aux_data == 0` no longer leaves the chain untouched either.
        assert_ne!(expected.pis.settled_tx_chain, receiver_prev_chain);
    }

    #[test]
    fn test_receive_transfer_circuit_serialization() {
        let pis_len = BALANCE_PUBLIC_INPUTS_LEN;
        let balance_common_data = TestCyclicCircuit::<F, C, D>::generate_cd(pis_len);
        let balance_config = CircuitConfig::standard_recursion_config();
        let balance_circuit =
            TestCyclicCircuit::<F, C, D>::new(balance_config, pis_len, &balance_common_data);
        let balance_vd = balance_circuit.data.verifier_data();
        let balance_cd = balance_vd.common.clone();

        let spend_circuit = SpendCircuit::<F, C, D>::new();
        let spend_vd = spend_circuit.data.verifier_data();
        let circuit = ReceiveTransferCircuit::<F, C, D>::new(&balance_cd, &spend_vd);

        let bytes = circuit.to_bytes().expect("circuit to bytes");
        let deserialized =
            ReceiveTransferCircuit::<F, C, D>::from_bytes(&bytes).expect("circuit from bytes");
        assert_eq!(circuit.data, deserialized.data);
    }
}
