//! Fix agent D regression: Immunefi #105989 (and its variants #106725 / #106841), end to end on
//! the REAL circuits.
//!
//! This is the whitehat's PoC
//! (`poc_settled_tx_chain_forgery_enables_late_deposit_theft_end_to_end`) ported into the crate,
//! with the assertions inverted: the forged Balance history is still PROVABLE (every step is a true
//! statement), but its `settled_tx_chain` is no longer the signed head's, so it cannot back the
//! close.
//!
//! Scenario. Channel C holds two imported L1 deposits, D_A (Alice) and D_B (Bob), and signed a
//! send X_out (state S_3) whose block never reached L1. Bob builds a Balance history of C from
//! genesis that imports only D_A and receives two ZERO-amount transfers from a zero-balance
//! channel E he controls, whose sender-chosen `aux_data` are D_B's deposit nullifier and X_out's
//! chain word. At 8a126b95 every step folded a bare 32-byte word, so that history's chain was
//! exactly S_3's while D_B's nullifier stayed out of the nullifier tree: `CloseAssetBacking`
//! accepted it and `claimLateDeposit` refunded D_B a second time.
//!
//! No mocks: `SpendCircuit`, `BalanceProcessor` (ReceiveDeposit / ReceiveTransfer / switch board /
//! cyclic Balance circuit) and the `CloseAssetBackingWitness` production constructor.

use plonky2::{field::goldilocks_field::GoldilocksField, plonk::config::PoseidonGoldilocksConfig};

use crate::{
    circuits::{
        balance::{
            balance_pis::{BALANCE_PUBLIC_INPUTS_LEN, BalancePublicInputs},
            balance_processor::BalanceProcessor,
            common::{
                account_state::AccountState, deposit_witness::DepositWitness,
                recipient::calculate_recipient_from_user_id, transfer_witness::TransferWitness,
                tx_settlement::TxSettlement, update_private_state::UpdatePrivateState,
                update_public_state::UpdatePublicState,
            },
            receive_deposit_circuit::ReceiveDepositWitness,
            receive_transfer_circuit::ReceiveTransferWitness,
            spend_circuit::{SpendCircuit, SpendWitness},
        },
        channel::close_asset_backing_circuit::{
            CloseAssetBackingCircuitError, CloseAssetBackingWitness,
        },
        validity::block_hash_chain::ext_public_state::ExtendedPublicState,
    },
    common::{
        balance_state::{
            BalanceState, settled_deposit_entry, settled_receive_entry,
            settled_send_entry_for_transfers, settled_tx_chain_push,
        },
        channel::{ChannelFund, ChannelState},
        channel_id::ChannelId,
        deposit::Deposit,
        private_state::FullPrivateState,
        public_state::PublicState,
        salt::Salt,
        transfer::{SettledTransfer, Transfer},
        trees::{
            channel_tree::{ChannelLeaf, ChannelTree, SendLeaf, SendTree},
            deposit_tree::DepositTree,
            public_state_tree::PublicStateTree,
            transfer_tree::TransferTree,
            tx_tree::TxTree,
        },
        u63::{BlockNumber, U63},
    },
    constants::{
        CHANNEL_TREE_HEIGHT, MAX_CHANNEL_TOKENS, MAX_NUM_TRANSFERS_PER_TX,
        PUBLIC_STATE_TREE_HEIGHT, SEND_TREE_HEIGHT, TRANSFER_TREE_HEIGHT,
    },
    ethereum_types::{
        address::Address, bytes32::Bytes32, u32limb_trait::U32LimbTrait as _, u256::U256,
    },
    utils::conversion::ToU64 as _,
};

type F = GoldilocksField;
type C = PoseidonGoldilocksConfig;
const D: usize = 2;

fn chain_of(entries: &[Bytes32]) -> Bytes32 {
    entries.iter().fold(Bytes32::default(), |chain, entry| {
        settled_tx_chain_push(chain, *entry)
    })
}

/// The N-of-N-signed head S_3 of channel C, reduced to what `CloseAssetBacking` reads: channel
/// id, settled chain, registry and fund vector.
fn signed_head(
    channel_id: ChannelId,
    settled_tx_chain: Bytes32,
    fund: U256,
    intmax_state_root: Bytes32,
) -> ChannelState {
    let mut amounts = [U256::default(); MAX_CHANNEL_TOKENS];
    amounts[0] = fund;
    ChannelState {
        channel_id,
        epoch: 0,
        small_block_number: 3,
        close_freeze_nonce: 0,
        channel_fund: ChannelFund {
            channel_id,
            amounts,
            intmax_state_root,
        },
        balance_state: BalanceState {
            channel_id,
            member_count: 2,
            delegate_count: 0,
            enc_balances: Vec::new(),
            regev_pk_digests: Vec::new(),
            recipients: Vec::new(),
            settled_tx_chain,
            settled_tx_accumulator_root: Bytes32::default(),
            state_version: 3,
            pending_adds: Vec::new(),
            token_registry: [0u32; MAX_CHANNEL_TOKENS],
            token_count: 1,
        },
        h2_tag: Bytes32::from_u32_slice(&[9; 8]).unwrap(),
        shared_native_nullifier_root: Bytes32::default(),
        unallocated_confirmed_incoming: U256::default(),
        prev_digest: Bytes32::default(),
        deployment: crate::common::channel::devnet_deployment(),
        digest: Bytes32::default(),
        member_signatures: Vec::new(),
    }
}

#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn immunefi_105989_forged_balance_history_no_longer_backs_the_signed_head() {
    let mut rng = rand::thread_rng();

    let spend_circuit = SpendCircuit::<F, C, D>::new();
    let spend_vd = spend_circuit.data.verifier_data();
    let balance_processor = BalanceProcessor::<F, C, D>::new(&spend_vd);
    let balance_vd = balance_processor.balance_vd();

    let channel_c = ChannelId::new(7).unwrap();
    let channel_e = ChannelId::new(9).unwrap();
    let alice = Address::from_u32_slice(&[0x1111_1111, 1, 2, 3, 0xaaaa_0001]).unwrap();
    let bob = Address::from_u32_slice(&[0x2222_2222, 4, 5, 6, 0xbbbb_0002]).unwrap();

    // Genesis Balance proofs of the target channel C and the attacker's zero-balance channel E.
    let salt_c = Salt::rand(&mut rng);
    let salt_e = Salt::rand(&mut rng);
    let bp_c_0 = balance_processor.prove_initial(channel_c, salt_c).unwrap();
    let bp_e_0 = balance_processor.prove_initial(channel_e, salt_e).unwrap();
    let ps_0 = BalancePublicInputs::from_u64(
        &bp_c_0.public_inputs.to_u64_vec()[..BALANCE_PUBLIC_INPUTS_LEN],
    )
    .unwrap()
    .public_state;
    let mut ps_tree = PublicStateTree::new(PUBLIC_STATE_TREE_HEIGHT);
    ps_tree.push(ps_0.clone());
    let proof_ps0_in_b1 = ps_tree.prove(0);
    let prev_ps_root_b1 = ps_tree.get_root();

    // Two genuine L1 deposits of 100 into C.
    let dep_salt_a = Salt::rand(&mut rng);
    let dep_salt_b = Salt::rand(&mut rng);
    let deposit = |index: u64, depositor: Address, salt: Salt| Deposit {
        deposit_index: U63::new(index).unwrap(),
        block_number: BlockNumber::new(1).unwrap(),
        depositor,
        recipient: calculate_recipient_from_user_id(channel_c, salt),
        token_index: 0,
        amount: U256::from(100u32),
        aux_data: Bytes32::default(),
    };
    let deposit_a = deposit(0, alice, dep_salt_a);
    let deposit_b = deposit(1, bob, dep_salt_b);
    let mut deposit_tree = DepositTree::init();
    deposit_tree.push(deposit_a.clone());
    deposit_tree.push(deposit_b.clone());
    let deposit_tree_root = deposit_tree.get_root();
    let n_a = deposit_a.nullifier();
    let n_b = deposit_b.nullifier();

    // C's signed send X_out: 100 of token 0 to another channel, base nonce 0. The pre-fix chain
    // folded its `aux_data` word; the report uses an arbitrary word for it.
    let x_out_word = Bytes32::from_u32_slice(&[0x55, 0x66, 0x77, 0x88, 1, 2, 3, 4]).unwrap();
    let x_out = Transfer {
        recipient: calculate_recipient_from_user_id(ChannelId::new(11).unwrap(), Salt::default()),
        token_index: 0,
        amount: U256::from(100u32),
        aux_data: x_out_word,
    };

    // S_3's chain as the co-signers sign it: import D_A, import D_B, send X_out.
    let signed_entries = [
        settled_deposit_entry(&deposit_a),
        settled_deposit_entry(&deposit_b),
        settled_send_entry_for_transfers(std::slice::from_ref(&x_out), 0),
    ];
    let signed_chain = chain_of(&signed_entries);
    // ... and as it was folded at 8a126b95 (bare words).
    let legacy_signed_chain = chain_of(&[n_a, n_b, x_out_word]);

    // Phase 1 — E (zero balance) spends one valid tx of zero-amount transfers to C. Transfers 0
    // and 1 are the report's: `aux_data` = D_B's nullifier and X_out's chain word. Transfers 2
    // and 3 are the adaptive forger's: `aux_data` = the NEW signed entries themselves.
    let tx_salts: Vec<Salt> = (0..4).map(|_| Salt::rand(&mut rng)).collect();
    let spoofed_aux = [n_b, x_out_word, signed_entries[1], signed_entries[2]];
    let mut transfers = vec![Transfer::default(); MAX_NUM_TRANSFERS_PER_TX];
    for (index, aux_data) in spoofed_aux.into_iter().enumerate() {
        transfers[index] = Transfer {
            recipient: calculate_recipient_from_user_id(channel_c, tx_salts[index]),
            token_index: 0,
            amount: U256::default(),
            aux_data,
        };
    }
    let sender_full_state = FullPrivateState::new(salt_e);
    let prev_private_state_e = sender_full_state.to_private_state();
    let mut before_balances = Vec::with_capacity(MAX_NUM_TRANSFERS_PER_TX);
    let mut asset_merkle_proofs = Vec::with_capacity(MAX_NUM_TRANSFERS_PER_TX);
    for transfer in &transfers {
        let index = transfer.token_index as u64;
        before_balances.push(sender_full_state.asset_tree.get_leaf(index));
        asset_merkle_proofs.push(sender_full_state.asset_tree.prove(index));
    }
    let spend_witness = SpendWitness {
        tx_nonce: 0,
        prev_private_state: prev_private_state_e,
        transfers: transfers.clone(),
        before_balances,
        asset_merkle_proofs,
        sent_tx_merkle_proof: sender_full_state.sent_tx_tree.prove(0),
    };
    let spend_proof_e = spend_circuit.prove(&spend_witness).unwrap();
    let spend_pis_e = spend_witness.to_public_inputs().unwrap();
    assert!(
        spend_pis_e.is_valid,
        "a zero-balance sender can still emit zero-amount transfers with any aux_data"
    );
    let tx_e = spend_pis_e.tx;
    let mut transfer_tree = TransferTree::new(TRANSFER_TREE_HEIGHT);
    for transfer in &transfers {
        transfer_tree.push(transfer.clone());
    }
    assert_eq!(transfer_tree.get_root(), tx_e.transfer_tree_root);
    let mut tx_tree = TxTree::init();
    tx_tree.update(channel_e.as_u64(), tx_e);
    let tx_merkle_proof_e = tx_tree.prove(channel_e.as_u64());
    let tx_tree_root_e: Bytes32 = tx_tree.get_root().into();

    // Block 1: E settled its tx; C has no posted send (X_out never reached L1).
    let send_leaf_e = SendLeaf {
        prev: BlockNumber::new(0).unwrap(),
        cur: BlockNumber::new(1).unwrap(),
        tx_tree_root: tx_tree_root_e,
    };
    let mut send_tree_e = SendTree::new(SEND_TREE_HEIGHT);
    send_tree_e.push(send_leaf_e.clone());
    let channel_leaf_e = ChannelLeaf {
        index: 1,
        prev: BlockNumber::new(1).unwrap(),
        send_tree_root: send_tree_e.get_root(),
        member_pubkeys_root: ChannelLeaf::default().member_pubkeys_root,
    };
    let send_tree_c = SendTree::new(SEND_TREE_HEIGHT);
    let send_leaf_c = SendLeaf::default();
    let channel_leaf_c = ChannelLeaf {
        index: 0,
        prev: BlockNumber::new(0).unwrap(),
        send_tree_root: send_tree_c.get_root(),
        member_pubkeys_root: ChannelLeaf::default().member_pubkeys_root,
    };
    let mut channel_tree = ChannelTree::new(CHANNEL_TREE_HEIGHT);
    channel_tree.update(channel_e.as_u64(), channel_leaf_e.clone());
    channel_tree.update(channel_c.as_u64(), channel_leaf_c.clone());
    let account_tree_root = channel_tree.get_root();
    let account_state_e = AccountState::new(
        channel_e,
        account_tree_root,
        send_leaf_e,
        0,
        send_tree_e.prove(0),
        channel_leaf_e,
        channel_tree.prove(channel_e.as_u64()),
    )
    .unwrap();
    let account_state_c = AccountState::new(
        channel_c,
        account_tree_root,
        send_leaf_c,
        0,
        send_tree_c.prove(0),
        channel_leaf_c,
        channel_tree.prove(channel_c.as_u64()),
    )
    .unwrap();
    let ps_1 = PublicState {
        block_number: BlockNumber::new(1).unwrap(),
        timestamp: 100,
        account_tree_root,
        deposit_tree_root,
        prev_public_state_root: prev_ps_root_b1,
    };
    let ext_1 = ExtendedPublicState::new(
        ps_1.clone(),
        Bytes32::default(),
        Bytes32::default(),
        Default::default(),
        Bytes32::default(),
        Bytes32::default(),
    );
    let tx_settlement_e = TxSettlement::new(
        &spend_vd,
        channel_e,
        tx_e,
        ps_1.clone(),
        account_state_e,
        tx_merkle_proof_e,
        spend_proof_e,
    )
    .unwrap();

    // Phase 2 — the forged Balance history of C.
    // Step A: import Alice's real deposit D_A. Bob's D_B is skipped on purpose.
    let mut c_full_state = FullPrivateState::new(salt_c);
    let prev_private = c_full_state.to_private_state();
    let nullifier_proof = c_full_state.nullifier_tree.prove_and_insert(n_a).unwrap();
    let asset_proof = c_full_state.asset_tree.prove(0);
    let update_private_state = UpdatePrivateState::new(
        0,
        U256::from(100u32),
        n_a,
        &prev_private,
        &nullifier_proof,
        U256::default(),
        &asset_proof,
    )
    .unwrap();
    c_full_state.asset_tree.update(0, U256::from(100u32));
    c_full_state.prev_private_commitment = prev_private.commitment();
    assert_eq!(
        c_full_state.to_private_state(),
        update_private_state.new_private_state
    );
    let receive_deposit_a = ReceiveDepositWitness {
        prev_balance_proof: bp_c_0,
        update_public_state: UpdatePublicState::new(
            ps_1.clone(),
            ps_0.clone(),
            Some(proof_ps0_in_b1.clone()),
        )
        .unwrap(),
        new_block_r: BlockNumber::new(1).unwrap(),
        account_state: account_state_c.clone(),
        deposit_witness: DepositWitness::new(
            channel_c,
            deposit_tree_root,
            dep_salt_a,
            deposit_a.clone(),
            deposit_tree.prove(0),
        )
        .unwrap(),
        update_private_state,
    };
    let mut balance_proof = balance_processor
        .prove_receive_deposit(&receive_deposit_a)
        .unwrap();

    // Steps B, C: receive the report's two zero-amount spoof transfers (indices 0 and 1). The
    // deposit nullifier N_B is never inserted into C's nullifier tree.
    let mut forged_entries = vec![settled_deposit_entry(&deposit_a)];
    for index in 0..2u32 {
        let transfer = transfers[index as usize].clone();
        let settled = SettledTransfer::new(transfer.clone(), channel_e, index, tx_e.nonce);
        let nullifier = settled.nullifier();
        let prev_private = c_full_state.to_private_state();
        let nullifier_proof = c_full_state
            .nullifier_tree
            .prove_and_insert(nullifier)
            .unwrap();
        let asset_proof = c_full_state.asset_tree.prove(0);
        let update_private_state = UpdatePrivateState::new(
            0,
            U256::default(),
            nullifier,
            &prev_private,
            &nullifier_proof,
            U256::from(100u32),
            &asset_proof,
        )
        .unwrap();
        c_full_state.prev_private_commitment = prev_private.commitment();
        assert_eq!(
            c_full_state.to_private_state(),
            update_private_state.new_private_state
        );
        let receive = ReceiveTransferWitness {
            prev_balance_proof: balance_proof,
            sender_balance_proof: bp_e_0.clone(),
            sender_update_public_state: UpdatePublicState::new(
                ps_1.clone(),
                ps_0.clone(),
                Some(proof_ps0_in_b1.clone()),
            )
            .unwrap(),
            receiver_update_public_state: UpdatePublicState::new(ps_1.clone(), ps_1.clone(), None)
                .unwrap(),
            new_block_r: BlockNumber::new(1).unwrap(),
            account_state: account_state_c.clone(),
            tx_settlement: tx_settlement_e.clone(),
            transfer_witness: TransferWitness::new(
                transfer_tree.get_root(),
                transfer,
                index,
                transfer_tree.prove(index as u64),
            )
            .unwrap(),
            transfer_salt: tx_salts[index as usize],
            update_private_state,
        };
        balance_proof = balance_processor
            .prove_receive_transfer(&receive)
            .expect("the forged step is still a true ReceiveTransfer statement");
        forged_entries.push(settled_receive_entry(&settled));
    }
    assert!(
        c_full_state
            .nullifier_tree
            .clone()
            .prove_and_insert(n_b)
            .is_ok(),
        "the forged history never consumed D_B's nullifier"
    );

    // Phase 3 — the forged history has S_3's funds, but not S_3's chain.
    let forged_pis = BalancePublicInputs::from_u64(
        &balance_proof.public_inputs.to_u64_vec()[..BALANCE_PUBLIC_INPUTS_LEN],
    )
    .unwrap();
    assert_eq!(
        chain_of(&[n_a, transfers[0].aux_data, transfers[1].aux_data]),
        legacy_signed_chain,
        "control: with the pre-fix bare-word fold this history reproduced S_3's chain"
    );
    assert_eq!(
        forged_pis.settled_tx_chain,
        chain_of(&forged_entries),
        "the real circuits fold IMTD(D_A), IMTR(F_1), IMTR(F_2)"
    );
    assert_ne!(forged_pis.settled_tx_chain, signed_chain);
    assert_ne!(forged_pis.settled_tx_chain, legacy_signed_chain);
    // The adaptive forger (aux_data = the signed entries, transfers 2 and 3) does no better: a
    // receipt's entry is keyed by its own nullifier under the IMTR kind, whatever it carries.
    let adaptive = chain_of(&[
        settled_deposit_entry(&deposit_a),
        settled_receive_entry(&SettledTransfer::new(
            transfers[2].clone(),
            channel_e,
            2,
            tx_e.nonce,
        )),
        settled_receive_entry(&SettledTransfer::new(
            transfers[3].clone(),
            channel_e,
            3,
            tx_e.nonce,
        )),
    ]);
    assert_ne!(adaptive, signed_chain);

    // The production backing constructor refuses the forged proof for S_3 (and L1 compares the
    // same two words: `statement.settledTxChain != manager.finalizedSettledTxChain()`).
    assert_eq!(
        c_full_state.to_private_state().commitment(),
        forged_pis.private_commitment,
        "the tracked private state is the one the forged proof commits to"
    );
    let state_3 = signed_head(
        channel_c,
        signed_chain,
        U256::from(100u32),
        ext_1.commitment(),
    );
    let refused = CloseAssetBackingWitness::<F, C, D>::from_full_private_state_and_channel_state(
        &c_full_state,
        &state_3,
        balance_proof.clone(),
        ext_1.clone(),
        &balance_vd,
    );
    assert!(
        matches!(
            refused,
            Err(CloseAssetBackingCircuitError::BalanceSettledChainMismatch)
        ),
        "the forged Balance proof must not back S_3"
    );
    // Control: the SAME proof is a faithful backing of the head that really has this history
    // (same funds, the forged history's own chain) — the rejection above is the chain, nothing
    // else.
    let own_head = signed_head(
        channel_c,
        forged_pis.settled_tx_chain,
        U256::from(100u32),
        ext_1.commitment(),
    );
    CloseAssetBackingWitness::<F, C, D>::from_full_private_state_and_channel_state(
        &c_full_state,
        &own_head,
        balance_proof,
        ext_1,
        &balance_vd,
    )
    .expect("control: funds, anchor and private state all match");
}
