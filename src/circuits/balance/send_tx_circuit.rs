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

use crate::{
    circuits::balance::{
        balance_pis::{
            BalanceFullPublicInputs, BalanceFullPublicInputsTarget, BalancePublicInputs,
            BalancePublicInputsError, BalancePublicInputsTarget,
        },
        common::{
            transfer_witness::{TransferWitness, TransferWitnessTarget},
            tx_settlement::{TxSettlement, TxSettlementTarget},
            update_public_state::{UpdatePublicState, UpdatePublicStateTarget},
        },
    },
    common::{
        balance_state::{
            SettledEntryKind, settled_send_entry, settled_tx_chain_entry_circuit,
            settled_tx_chain_push, settled_tx_chain_push_circuit,
        },
        u63::BlockNumberTarget,
    },
    ethereum_types::{bytes32::Bytes32Target, u32limb_trait::U32LimbTargetTrait as _},
    utils::{
        conversion::ToU64,
        cyclic::add_const_gate,
        leafable::LeafableTarget as _,
        poseidon_hash_out::PoseidonHashOutTarget,
        serialize::{AllGateSerializer, AllGeneratorSerializer, CircuitSerializationError},
    },
};
use serde::{Deserialize, Serialize};

#[derive(thiserror::Error, Debug)]
pub enum SendTxError {
    #[error("Connection error: {0}")]
    ConnectionError(String),

    #[error("Balance public inputs error: {0}")]
    BalancePublicInputsError(#[from] BalancePublicInputsError),

    #[error("Invalid balance proof: {0}")]
    InvalidBalanceProof(String),

    #[error("Invalid balance verifier data: {0}")]
    InvalidBalanceVd(String),

    #[error("Spend public inputs error: {0}")]
    SpendPisError(String),

    #[error("Block number error: {0}")]
    BlockNumberError(String),

    #[error("Failed to prove: {0}")]
    FailedToProve(String),
}

pub struct SendTxWitness<F: RichField + Extendable<D>, C: GenericConfig<D, F = F>, const D: usize>
where
    <C as GenericConfig<D>>::Hasher: AlgebraicHasher<F>,
{
    // Previous balance proof
    pub prev_balance_proof: ProofWithPublicInputs<F, C, D>,

    /* update_public_state.old ==
     * prev_balance_pis.public_state */
    pub update_public_state: UpdatePublicState,

    /* update_public_state.new ==
     * tx_settlement.public_state */
    pub tx_settlement: TxSettlement<F, C, D>,

    /* The outgoing transfer at index 0 of the transfer tree bound by
     * tx_settlement.tx.transfer_tree_root (detail2 §A-2: 1 block = 1 tx, the
     * inter-channel transfer is fixed at leaf 0). Its aux_data is folded into
     * the settled_tx_chain PI when the spend is valid and aux_data != 0. */
    pub transfer_witness: TransferWitness,
}

impl<F: RichField + Extendable<D>, C: GenericConfig<D, F = F>, const D: usize>
    SendTxWitness<F, C, D>
where
    <C as GenericConfig<D>>::Hasher: AlgebraicHasher<F>,
{
    pub fn to_public_inputs(
        &self,
        balance_cd: &CommonCircuitData<F, D>,
    ) -> Result<BalanceFullPublicInputs<F, C, D>, SendTxError> {
        let prev_balance_full_pis = BalanceFullPublicInputs::<F, C, D>::from_u64_slice(
            &self.prev_balance_proof.public_inputs.to_u64_vec(),
            &balance_cd.config,
        )?;
        let balance_vd = prev_balance_full_pis.vd.clone();
        let prev_balance_pis = prev_balance_full_pis.pis;

        if prev_balance_pis.public_state != self.update_public_state.old {
            return Err(SendTxError::ConnectionError(format!(
                "prev_balance_pis.public_state: {:?}, update_public_state.old: {:?}",
                prev_balance_pis.public_state, self.update_public_state.old
            )));
        }
        if self.update_public_state.new != self.tx_settlement.public_state {
            return Err(SendTxError::ConnectionError(format!(
                "update_public_state.new: {:?}, tx_settlement.public_state: {:?}",
                self.update_public_state.new, self.tx_settlement.public_state
            )));
        }
        if self.tx_settlement.channel_id != prev_balance_pis.channel_id {
            return Err(SendTxError::ConnectionError(format!(
                "tx_settlement.channel_id: {}, prev_balance_pis.channel_id: {}",
                self.tx_settlement.channel_id.as_u64(),
                prev_balance_pis.channel_id.as_u64()
            )));
        }
        let spend_pis = self
            .tx_settlement
            .spend_pis()
            .map_err(|e| SendTxError::SpendPisError(format!("failed to get spend pis: {}", e)))?;
        if spend_pis.prev_private_commitment != prev_balance_pis.private_commitment {
            return Err(SendTxError::ConnectionError(format!(
                "spend_pis.prev_private_commitment: {}, prev_balance_pis.private_commitment: {}",
                spend_pis.prev_private_commitment, prev_balance_pis.private_commitment
            )));
        }
        if prev_balance_pis.block_r < self.tx_settlement.send_block_number_before_tx() {
            return Err(SendTxError::BlockNumberError(format!(
                "prev_balance_pis.block_r: {} should be >= tx_settlement.send_block_number_before_tx(): {}",
                prev_balance_pis.block_r.as_u64(),
                self.tx_settlement.send_block_number_before_tx().as_u64()
            )));
        }
        if self.tx_settlement.tx_block_number() < prev_balance_pis.block_r {
            return Err(SendTxError::BlockNumberError(format!(
                "tx_settlement.tx_block_number(): {} should be >= prev_balance_pis.block_r: {}",
                self.tx_settlement.tx_block_number().as_u64(),
                prev_balance_pis.block_r.as_u64()
            )));
        }
        // The outgoing transfer witness must sit at index 0 of the settled tx's transfer tree.
        if self.transfer_witness.transfer_index != 0 {
            return Err(SendTxError::ConnectionError(format!(
                "transfer_witness.transfer_index must be 0, got {}",
                self.transfer_witness.transfer_index
            )));
        }
        if self.transfer_witness.transfer_tree_root != self.tx_settlement.tx.transfer_tree_root {
            return Err(SendTxError::ConnectionError(format!(
                "transfer_witness.transfer_tree_root {:?} != tx.transfer_tree_root {:?}",
                self.transfer_witness.transfer_tree_root, self.tx_settlement.tx.transfer_tree_root,
            )));
        }
        self.transfer_witness
            .verify()
            .map_err(|e| SendTxError::ConnectionError(format!("invalid transfer witness: {e}")))?;

        let (new_block_r, new_private_commitment) = if spend_pis.is_valid {
            (
                self.tx_settlement.tx_block_number(),
                spend_pis.new_private_commitment,
            )
        } else {
            (
                prev_balance_pis.block_r,
                prev_balance_pis.private_commitment,
            )
        };
        // detail2 §C-6/§F-1 (Immunefi #105989/#106841): every send that actually settled
        // (spend valid) pushes one `IMTS` entry — the settled `Tx` hash plus the token and
        // amount of transfer 0. See the in-circuit twin for why it is no longer gated on
        // `aux_data != 0`.
        let new_settled_tx_chain = if spend_pis.is_valid {
            settled_tx_chain_push(
                prev_balance_pis.settled_tx_chain,
                settled_send_entry(&self.tx_settlement.tx, &self.transfer_witness.transfer),
            )
        } else {
            prev_balance_pis.settled_tx_chain
        };
        let new_balance_pis = BalancePublicInputs {
            channel_id: prev_balance_pis.channel_id,
            public_state: self.update_public_state.new.clone(),
            block_r: new_block_r,
            private_commitment: new_private_commitment,
            settled_tx_chain: new_settled_tx_chain,
        };
        Ok(BalanceFullPublicInputs {
            pis: new_balance_pis,
            vd: balance_vd,
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SendTxTarget<const D: usize> {
    pub prev_balance_proof: ProofWithPublicInputsTarget<D>,
    pub update_public_state: UpdatePublicStateTarget,
    pub tx_settlement: TxSettlementTarget<D>,
    pub transfer_witness: TransferWitnessTarget,

    pub new_full_pis: BalanceFullPublicInputsTarget,
}

impl<const D: usize> SendTxTarget<D> {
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
        let balance_vd = prev_balance_full_pis.vd.clone();
        // Verify the previous balance proof
        builder.verify_proof::<C>(&prev_balance_proof, &balance_vd, &balance_cd);

        let prev = prev_balance_full_pis.pis;

        let update_public_state = UpdatePublicStateTarget::new::<F, C, D>(builder);
        let tx_settlement = TxSettlementTarget::new(builder, spend_vd, true);
        let transfer_witness = TransferWitnessTarget::new::<F, C, D>(builder, true);

        // The previous public state must match the updater's old state.
        prev.public_state.connect(builder, &update_public_state.old);

        // The new public state must match the tx settlement's public state.
        tx_settlement
            .public_state
            .connect(builder, &update_public_state.new);

        // Link user IDs across components.
        prev.channel_id.connect(builder, &tx_settlement.channel_id);

        // Previous private commitment must coincide with the spend proof.
        let spend_pis = tx_settlement.spend_pis();
        prev.private_commitment
            .connect(builder, spend_pis.prev_private_commitment.clone());

        // Ensure block_r >= send_block_number_before_tx.
        prev.block_r
            .enforce_ge(builder, &tx_settlement.send_block_number_before_tx());

        // Ensure tx_block_number > block_r.
        tx_settlement
            .tx_block_number()
            .enforce_gt(builder, &prev.block_r);

        // Select the next block reference depending on the spend validity.
        let tx_block_number = tx_settlement.tx_block_number();
        let new_block_r =
            BlockNumberTarget::select(builder, spend_pis.is_valid, &tx_block_number, &prev.block_r);

        // Select the next private commitment.
        let new_private_commitment = PoseidonHashOutTarget::select(
            builder,
            spend_pis.is_valid,
            spend_pis.new_private_commitment.clone(),
            prev.private_commitment.clone(),
        );

        // The outgoing inter-channel transfer is fixed at index 0 of the settled tx's transfer
        // tree (detail2 §A-2: 1 block = 1 tx). TransferWitnessTarget::new already verified the
        // merkle inclusion of (transfer, index) against transfer_tree_root; pin the root to the
        // settled tx and the index to 0.
        transfer_witness
            .transfer_tree_root
            .connect(builder, tx_settlement.tx.transfer_tree_root);
        builder.assert_zero(transfer_witness.transfer_index);

        // detail2 §C-6/§F-1 chain fold of the settled send, mirroring the block_r /
        // private_commitment spend-validity selection above.
        //
        // SECURITY (Immunefi #105989, #106841): the entry is
        // `keccak([IMTS, hash(tx), token_index_0, amount_0])`, pushed for EVERY valid spend.
        // * The `IMTS` kind word means a received transfer (`IMTR`) or a deposit (`IMTD`) can never
        //   stand in for a send: a head whose send block never reached L1 has no Balance history,
        //   because only this step — which needs the tx settled in this channel's own send tree —
        //   produces an `IMTS` entry.
        // * `hash(tx)` commits the transfer-tree root and the nonce, i.e. all
        //   `MAX_NUM_TRANSFERS_PER_TX` transfers the spend proof debited (a close-funding tx
        //   carries one transfer per token), not only the leaf at index 0. `aux_data` (tx leaf,
        //   IMD2 burn descriptor, close-funding tag) is still bound: it is part of that leaf.
        // * The former `aux_data != 0` gate is gone, so a valid spend can no longer change the
        //   asset tree without a chain entry.
        // `tx` is connected to the spend proof's tx by `TxSettlementTarget`, and the transfer
        // witness is pinned to index 0 of `tx.transfer_tree_root` above.
        let send_id_hash = tx_settlement.tx.hash::<F, C, D>(builder);
        let send_id = Bytes32Target::from_hash_out(builder, send_id_hash);
        let send_entry = settled_tx_chain_entry_circuit::<F, C, D>(
            builder,
            SettledEntryKind::OwnSend,
            send_id,
            transfer_witness.transfer.token_index,
            &transfer_witness.transfer.amount,
        );
        let pushed_chain =
            settled_tx_chain_push_circuit::<F, C, D>(builder, prev.settled_tx_chain, send_entry);
        let new_settled_tx_chain = Bytes32Target::select(
            builder,
            spend_pis.is_valid,
            pushed_chain,
            prev.settled_tx_chain,
        );

        let new_pis = BalancePublicInputsTarget {
            channel_id: prev.channel_id.clone(),
            public_state: update_public_state.new.clone(),
            block_r: new_block_r,
            private_commitment: new_private_commitment,
            settled_tx_chain: new_settled_tx_chain,
        };
        let new_full_pis = BalanceFullPublicInputsTarget {
            pis: new_pis.clone(),
            vd: balance_vd,
        };
        Self {
            prev_balance_proof,
            update_public_state,
            tx_settlement,
            transfer_witness,
            new_full_pis,
        }
    }

    pub fn set_witness<F, C, W>(
        &self,
        witness: &mut W,
        value: &SendTxWitness<F, C, D>,
        balance_full_pis: &BalanceFullPublicInputs<F, C, D>,
    ) where
        F: RichField + Extendable<D>,
        C: GenericConfig<D, F = F>,
        <C as GenericConfig<D>>::Hasher: AlgebraicHasher<F>,
        W: WitnessWrite<F>,
    {
        witness.set_proof_with_pis_target(&self.prev_balance_proof, &value.prev_balance_proof);
        self.update_public_state
            .set_witness(witness, &value.update_public_state);
        self.tx_settlement
            .set_witness::<F, C, _>(witness, &value.tx_settlement);
        self.transfer_witness
            .set_witness(witness, &value.transfer_witness);
        self.new_full_pis.set_witness(witness, balance_full_pis);
    }
}

#[derive(Debug)]
pub struct SendTxCircuit<F, C, const D: usize>
where
    F: RichField + Extendable<D>,
    C: GenericConfig<D, F = F>,
    <C as GenericConfig<D>>::Hasher: AlgebraicHasher<F>,
{
    pub data: CircuitData<F, C, D>,
    pub balance_cd: CommonCircuitData<F, D>,
    pub target: SendTxTarget<D>,
    pub public_inputs: BalanceFullPublicInputsTarget,
}

impl<F, C, const D: usize> SendTxCircuit<F, C, D>
where
    F: RichField + Extendable<D>,
    C: GenericConfig<D, F = F> + 'static,
    <C as GenericConfig<D>>::Hasher: AlgebraicHasher<F>,
{
    pub fn new(
        balance_cd: &CommonCircuitData<F, D>,
        spend_vd: &VerifierCircuitData<F, C, D>,
    ) -> Self {
        let mut builder = CircuitBuilder::<F, D>::new(CircuitConfig::standard_recursion_config());
        let target = SendTxTarget::new(&mut builder, &balance_cd, spend_vd);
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

    pub fn prove(
        &self,
        witness: &SendTxWitness<F, C, D>,
    ) -> Result<ProofWithPublicInputs<F, C, D>, SendTxError> {
        let balance_pis = witness.to_public_inputs(&self.balance_cd)?;
        let mut pw = PartialWitness::<F>::new();

        self.target
            .set_witness::<F, C, _>(&mut pw, witness, &balance_pis);
        self.public_inputs.set_witness(&mut pw, &balance_pis);

        self.data
            .prove(pw)
            .map_err(|e| SendTxError::FailedToProve(e.to_string()))
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, CircuitSerializationError> {
        let gate_serializer = AllGateSerializer;
        let generator_serializer = AllGeneratorSerializer::<C, D>::default();
        let data_bytes = self
            .data
            .to_bytes(&gate_serializer, &generator_serializer)
            .map_err(|e| CircuitSerializationError::serialization("send tx circuit data", e))?;
        let balance_cd_bytes = self.balance_cd.to_bytes(&gate_serializer).map_err(|e| {
            CircuitSerializationError::serialization("send tx common circuit data", e)
        })?;
        let payload: SendTxCircuitBytes<D> = SendTxCircuitBytes {
            data: data_bytes,
            balance_cd: balance_cd_bytes,
            target: self.target.clone(),
            public_inputs: self.public_inputs.clone(),
        };
        bincode::serde::encode_to_vec(&payload, bincode::config::standard())
            .map_err(|e| CircuitSerializationError::serialization("send tx circuit", e))
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CircuitSerializationError> {
        let (payload, _) = bincode::serde::decode_from_slice::<SendTxCircuitBytes<D>, _>(
            bytes,
            bincode::config::standard(),
        )
        .map_err(|e| CircuitSerializationError::deserialization("send tx circuit", e))?;
        let gate_serializer = AllGateSerializer;
        let generator_serializer = AllGeneratorSerializer::<C, D>::default();
        let data = CircuitData::<F, C, D>::from_bytes(
            &payload.data,
            &gate_serializer,
            &generator_serializer,
        )
        .map_err(|e| CircuitSerializationError::deserialization("send tx circuit data", e))?;
        let balance_cd =
            CommonCircuitData::<F, D>::from_bytes(payload.balance_cd, &gate_serializer).map_err(
                |e| CircuitSerializationError::deserialization("send tx common circuit data", e),
            )?;
        Ok(Self {
            data,
            balance_cd,
            target: payload.target,
            public_inputs: payload.public_inputs,
        })
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct SendTxCircuitBytes<const D: usize> {
    data: Vec<u8>,
    balance_cd: Vec<u8>,
    target: SendTxTarget<D>,
    public_inputs: BalanceFullPublicInputsTarget,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        circuits::balance::{
            balance_pis::BALANCE_PUBLIC_INPUTS_LEN,
            common::account_state::AccountState,
            spend_circuit::{SpendCircuit, SpendWitness},
        },
        common::{
            balance_state::settled_tx_chain_push,
            channel_id::ChannelId,
            private_state::FullPrivateState,
            public_state::PublicState,
            salt::Salt,
            transfer::Transfer,
            trees::{
                asset_tree::AssetTree,
                channel_tree::{ChannelLeaf, ChannelTree, SendLeaf, SendTree},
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
        field::goldilocks_field::GoldilocksField, plonk::config::PoseidonGoldilocksConfig,
    };

    const D: usize = 2;
    type F = GoldilocksField;
    type C = PoseidonGoldilocksConfig;

    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn test_send_tx_circuit() {
        // Build a spend witness to reuse its proof inside the send circuit.
        let mut rng = rand::thread_rng();
        let mut full_state = FullPrivateState::new(Salt::rand(&mut rng));

        let mut asset_tree_initial = AssetTree::new(ASSET_TREE_HEIGHT);
        let mut transfers = Vec::with_capacity(MAX_NUM_TRANSFERS_PER_TX);

        // The outgoing transfer at index 0 carries a nonzero aux_data (= tx leaf hash, detail2
        // §C-6) so the chain fold is exercised.
        let outgoing_aux = Bytes32::from_u32_slice(&[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
        for i in 0..MAX_NUM_TRANSFERS_PER_TX {
            let amount = U256::from((i + 1) as u32);
            let base_balance = amount + U256::from(10u32);
            let transfer = Transfer {
                recipient: Bytes32::default(),
                token_index: i as u32,
                amount,
                aux_data: if i == 0 {
                    outgoing_aux
                } else {
                    Bytes32::default()
                },
            };
            asset_tree_initial.update(i as u64, base_balance);
            transfers.push(transfer);
        }

        let mut asset_tree_current = asset_tree_initial.clone();
        let mut before_balances = Vec::with_capacity(MAX_NUM_TRANSFERS_PER_TX);
        let mut asset_merkle_proofs = Vec::with_capacity(MAX_NUM_TRANSFERS_PER_TX);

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
            nonce: full_state.nonce,
        };
        let sent_tx_merkle_proof = full_state.sent_tx_tree.prove(tx.nonce as u64);

        full_state.asset_tree = asset_tree_initial;
        let prev_private_state = full_state.to_private_state();

        let spend_witness = SpendWitness {
            tx_nonce: prev_private_state.nonce,
            prev_private_state: prev_private_state.clone(),
            transfers: transfers.clone(),
            before_balances,
            asset_merkle_proofs,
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

        let tx = spend_pis.tx;
        let mut tx_tree = TxTree::init();
        let key_id = 1u32;
        tx_tree.update(key_id as u64, tx.clone());
        let tx_merkle_proof = tx_tree.prove(key_id as u64);
        let tx_tree_root: PoseidonHashOut = tx_tree.get_root();

        let send_leaf = SendLeaf {
            prev: BlockNumber::new(2).unwrap(),
            cur: BlockNumber::new(3).unwrap(),
            tx_tree_root: tx_tree_root.into(),
        };
        let mut send_tree = SendTree::new(SEND_TREE_HEIGHT);
        send_tree.push(send_leaf.clone());
        let send_leaf_index = 0u32;
        let send_merkle_proof = send_tree.prove(send_leaf_index as u64);

        let mut channel_tree = ChannelTree::new(CHANNEL_TREE_HEIGHT);
        let channel_leaf = ChannelLeaf {
            index: send_tree.len() as u32,
            prev: send_leaf.cur,
            send_tree_root: send_tree.get_root(),
            member_pubkeys_root: ChannelLeaf::default().member_pubkeys_root,
        };
        let channel_id = ChannelId::new(key_id as u64).unwrap();
        channel_tree.update(channel_id.as_u64(), channel_leaf.clone());
        let user_merkle_proof = channel_tree.prove(channel_id.as_u64());
        let account_tree_root = channel_tree.get_root();

        let public_state = PublicState {
            block_number: BlockNumber::new(6).unwrap(),
            timestamp: 0,
            account_tree_root,
            deposit_tree_root: PoseidonHashOut::default(),
            prev_public_state_root: PoseidonHashOut::default(),
        };

        let account_state = AccountState::new(
            channel_id,
            public_state.account_tree_root,
            send_leaf,
            send_leaf_index,
            send_merkle_proof,
            channel_leaf,
            user_merkle_proof,
        )
        .expect("account state should be valid");

        let update_public_state =
            UpdatePublicState::new(public_state.clone(), public_state.clone(), None)
                .expect("update public state");

        let tx_settlement = TxSettlement::new(
            &spend_vd,
            channel_id,
            tx,
            public_state.clone(),
            account_state,
            tx_merkle_proof,
            spend_proof,
        )
        .expect("tx settlement");

        // Outgoing transfer witness at index 0 of the tx's transfer tree.
        let mut transfer_tree = TransferTree::new(TRANSFER_TREE_HEIGHT);
        for transfer in &transfers {
            transfer_tree.push(transfer.clone());
        }
        assert_eq!(transfer_tree.get_root(), tx.transfer_tree_root);
        let transfer_witness = TransferWitness::new(
            transfer_tree.get_root(),
            transfers[0].clone(),
            0,
            transfer_tree.prove(0),
        )
        .expect("transfer witness");

        // Nonzero previous chain so the test exercises real folding, not just genesis push.
        let prev_settled_tx_chain = Bytes32::from_u32_slice(&[5, 5, 5, 5, 5, 5, 5, 5]).unwrap();
        let prev_balance_pis = BalancePublicInputs {
            channel_id,
            public_state: public_state.clone(),
            block_r: BlockNumber::new(2).unwrap(),
            private_commitment: spend_pis.prev_private_commitment,
            settled_tx_chain: prev_settled_tx_chain,
        };

        let balance_common_data =
            TestCyclicCircuit::<F, C, D>::generate_cd(BALANCE_PUBLIC_INPUTS_LEN);
        let balance_circuit = TestCyclicCircuit::<F, C, D>::new(
            balance_common_data.config.clone(),
            BALANCE_PUBLIC_INPUTS_LEN,
            &balance_common_data,
        );
        let balance_vd = balance_circuit.data.verifier_data();
        let balance_cd = balance_circuit.data.common.clone();

        let initial_pis = prev_balance_pis.to_u64_vec().to_field_vec::<F>();
        let prev_balance_proof = balance_circuit
            .prove(Some(initial_pis.as_slice()), None)
            .expect("balance proof should succeed");

        let witness = SendTxWitness {
            prev_balance_proof,
            update_public_state,
            tx_settlement,
            transfer_witness,
        };

        let send_tx_circuit = SendTxCircuit::<F, C, D>::new(&balance_cd, &spend_vd);
        let proof = send_tx_circuit
            .prove(&witness)
            .expect("send tx proof should succeed");

        send_tx_circuit
            .data
            .verify(proof.clone())
            .expect("send tx verification should succeed");

        let expected_pis = witness
            .to_public_inputs(&balance_cd)
            .expect("expected balance public inputs");
        let expected_u64 = expected_pis.to_u64_vec(&balance_vd.common.config);
        let expected_fields = expected_u64.to_field_vec::<F>();

        assert_eq!(proof.public_inputs, expected_fields);
        assert_eq!(expected_pis.pis.channel_id.as_u64(), channel_id.as_u64());
        assert_eq!(expected_pis.pis.block_r, BlockNumber::new(3).unwrap());
        assert_eq!(
            expected_pis.pis.private_commitment,
            spend_pis.new_private_commitment,
        );
        // detail2 §C-6/§F-1 (Immunefi #105989/#106841): a valid spend folds one `IMTS` entry
        // over the settled tx hash and transfer 0's token and amount — not the bare `aux_data`.
        use crate::common::balance_state::{
            SettledEntryKind, settled_send_entry, settled_send_id, settled_tx_chain_entry,
        };
        let entry = settled_send_entry(&tx, &transfers[0]);
        assert_eq!(
            expected_pis.pis.settled_tx_chain,
            settled_tx_chain_push(prev_settled_tx_chain, entry),
        );
        assert_ne!(
            expected_pis.pis.settled_tx_chain,
            settled_tx_chain_push(prev_settled_tx_chain, outgoing_aux),
        );
        // A deposit or a received transfer cannot reproduce the send's entry even if its id
        // word, token and amount were all equal (#106841: a receipt standing in for a send).
        for kind in [
            SettledEntryKind::DepositImport,
            SettledEntryKind::ReceivedTransfer,
        ] {
            assert_ne!(
                entry,
                settled_tx_chain_entry(
                    kind,
                    settled_send_id(&tx),
                    transfers[0].token_index,
                    transfers[0].amount
                ),
            );
        }
        // The id commits the WHOLE transfer tree, not just the leaf at index 0: the same
        // transfer 0 with another debit further down the tree is another entry.
        let mut other_transfers = transfers.clone();
        other_transfers[MAX_NUM_TRANSFERS_PER_TX - 1].amount += U256::from(1u32);
        let other_tx = Tx {
            transfer_tree_root: get_merkle_root_from_leaves(TRANSFER_TREE_HEIGHT, &other_transfers)
                .unwrap(),
            nonce: tx.nonce,
        };
        assert_ne!(entry, settled_send_entry(&other_tx, &other_transfers[0]));
        // ... and the nonce.
        let replayed_tx = Tx {
            nonce: tx.nonce + 1,
            ..tx
        };
        assert_ne!(entry, settled_send_entry(&replayed_tx, &transfers[0]));

        // The former `aux_data != 0` gate is gone: a valid spend whose transfer 0 carries
        // `aux_data == 0` still pushes (it used to debit the asset tree with no chain entry).
        // The native mirror is the function `prove` checks the circuit public inputs against.
        let mut silent_transfers = transfers.clone();
        silent_transfers[0].aux_data = Bytes32::default();
        let silent_tx = Tx {
            transfer_tree_root: get_merkle_root_from_leaves(
                TRANSFER_TREE_HEIGHT,
                &silent_transfers,
            )
            .unwrap(),
            nonce: tx.nonce,
        };
        assert_ne!(
            settled_tx_chain_push(
                prev_settled_tx_chain,
                settled_send_entry(&silent_tx, &silent_transfers[0])
            ),
            prev_settled_tx_chain,
        );

        // The circuit refuses the pre-fix fold as this step's chain public input.
        let mut forged_pis = expected_pis.clone();
        forged_pis.pis.settled_tx_chain =
            settled_tx_chain_push(prev_settled_tx_chain, outgoing_aux);
        let attempt = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut pw = PartialWitness::<F>::new();
            send_tx_circuit
                .target
                .set_witness::<F, C, _>(&mut pw, &witness, &forged_pis);
            send_tx_circuit
                .public_inputs
                .set_witness(&mut pw, &forged_pis);
            send_tx_circuit.data.prove(pw)
        }));
        let rejected = match attempt {
            Err(_) | Ok(Err(_)) => true,
            Ok(Ok(proof)) => send_tx_circuit.data.verify(proof).is_err(),
        };
        assert!(
            rejected,
            "SendTx produced the bare aux_data as its chain entry"
        );
    }
}
