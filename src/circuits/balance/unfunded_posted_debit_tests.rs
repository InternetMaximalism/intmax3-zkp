//! Characterization of the invariant the signer-side funding rule rests on (hunt-2 T1-6; was the
//! PoC `hunt2_poc_t1_6`, family member L1: "posted own debit the Balance cannot process").
//!
//! No circuit is changed by the T1-6 fix, so everything asserted here still holds and MUST keep
//! holding: the validity side accepts a signed sub-block without looking at any balance, and the
//! Balance has no step for an own send whose funding is not in a block strictly below it. The
//! second half is the safe behaviour at the Balance level (no spend proof without funds, no
//! receive past an unprocessed own send; relaxing either forks the Balance). The consequence is
//! that the ONLY place an unfunded debit can be stopped is before it is signed. That is the
//! signer rule `wallet_core::verify_debit_exit_kit_funding` + `anchor_exit_kit_root`, tested in
//! `live_balance_service::exit_kit_anchor_tests` (cases F and G): an honest balance service
//! produces no kit for such a debit, and a signer signs no debit without an anchored kit whose
//! Balance processed the debit at its anchor block. If one of the "cannot be processed" assertions
//! below ever starts to pass, the funding rule has lost its premise and must be re-derived.
//!
//! Scenario: once a channel's own debit is posted in a block the Balance circuit cannot
//! process (here: the send spends a deposit that is folded in the same or a later block, so the
//! base pool is empty at the send's block), the channel's Balance `block_r` can never reach that
//! block, hence no `CloseAssetBacking` with `processedSend >= lastPostedBlock` exists.
//!
//! What this test drives (all real code, nothing mocked):
//!   1. `UpdateUserCircuit` (the validity sub-circuit that applies a signed sub-block to the
//!      channel tree): PROVES the block that carries X's debit. It never looks at a balance.
//!   2. `SpendCircuit`: no spend proof exists for the posted tx (borrow constraint), while the same
//!      witness shape proves when the pool is funded (control).
//!   3. `ReceiveDepositCircuit` (the processor's own instance): the funding deposit cannot be
//!      received in any `new_block_r`, natively and in-circuit; the same deposit IS received in a
//!      sibling history that differs only by the absence of the debit (control).
//!
//! Not executed here: the outer validity wrapper / FalconAgg signature proof (the debit is
//! assumed N-of-N signed, which is the claim's premise), and the L1 close gate (see the forge
//! test `contracts/test/Hunt2PoC_T1_6.t.sol`).

use plonky2::{
    field::goldilocks_field::GoldilocksField,
    iop::witness::PartialWitness,
    plonk::{config::PoseidonGoldilocksConfig, proof::ProofWithPublicInputs},
};

use super::BalanceProcessor;
use crate::{
    circuits::{
        balance::{
            balance_pis::{BalanceFullPublicInputs, BalancePublicInputs},
            common::{
                account_state::AccountState, deposit_witness::DepositWitness,
                recipient::calculate_recipient_from_user_id, tx_settlement::TxSettlement,
                update_private_state::UpdatePrivateState, update_public_state::UpdatePublicState,
            },
            receive_deposit_circuit::ReceiveDepositWitness,
            spend_circuit::{SpendCircuit, SpendWitness},
        },
        validity::block_hash_chain::{
            channel_state_message::ChannelStateMessageFields,
            update_channel_tree::{UpdateUserCircuit, UpdateUserTree},
        },
    },
    common::{
        balance_state::{settled_deposit_entry, settled_tx_chain_push},
        block::Block,
        channel_id::ChannelId,
        deposit::Deposit,
        private_state::FullPrivateState,
        public_state::PublicState,
        salt::Salt,
        transfer::Transfer,
        trees::{
            channel_tree::{ChannelLeaf, ChannelTree, SendLeaf, SendTree},
            deposit_tree::DepositTree,
            key_tree::{MemberLeaf, MemberTree},
            public_state_tree::PublicStateTree,
            transfer_tree::TransferTree,
            tx_tree::TxTree,
            tx_v2_tree::{ChannelActionTree, TxV2Tree},
        },
        tx::{ChannelAction, ChannelActionKind, TxClass, TxV2},
        u63::{BlockNumber, U63},
    },
    constants::{
        CHANNEL_TREE_HEIGHT, MAX_CHANNEL_TOKENS, MAX_NUM_TRANSFERS_PER_TX, MAX_SIG_CLUSTER,
        PUBLIC_STATE_TREE_HEIGHT, SEND_TREE_HEIGHT, TRANSFER_TREE_HEIGHT,
    },
    ethereum_types::{
        address::Address, bytes32::Bytes32, u32limb_trait::U32LimbTrait as _, u256::U256,
    },
    falcon_sig::FalconKeys,
    regev::{REGEV_N, REGEV_Q, RegevPk},
    utils::{conversion::ToU64 as _, poseidon_hash_out::PoseidonHashOut},
};

type F = GoldilocksField;
type C = PoseidonGoldilocksConfig;
const D: usize = 2;

fn regev_pk(seed: u32) -> RegevPk {
    RegevPk {
        a: (0..REGEV_N as u32)
            .map(|i| (seed.wrapping_mul(2_654_435_761).wrapping_add(i)) % REGEV_Q)
            .collect(),
        b: (0..REGEV_N as u32)
            .map(|i| (seed.wrapping_mul(40_503).wrapping_add(1000 + i)) % REGEV_Q)
            .collect(),
    }
}

/// Runs a prover call and reports whether it produced a proof. A panic inside witness generation
/// counts as "no proof" too; the string says which it was.
fn try_prove<T>(
    f: impl FnOnce() -> Result<ProofWithPublicInputs<F, C, D>, T>,
) -> Result<ProofWithPublicInputs<F, C, D>, String>
where
    T: std::fmt::Display,
{
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(Ok(proof)) => Ok(proof),
        Ok(Err(e)) => Err(format!("prover returned Err: {e}")),
        Err(_) => Err("prover panicked".to_string()),
    }
}

/// A ReceiveDeposit attempt of channel X, parameterised by everything the prover may choose.
struct Attempt<'a> {
    label: &'static str,
    public_state: &'a PublicState,
    old_proof_in_new: crate::common::trees::public_state_tree::PublicStateMerkleProof,
    account_state: &'a AccountState,
    deposit: &'a Deposit,
    deposit_tree: &'a DepositTree,
    new_block_r: u64,
}

#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn posted_debit_without_prior_funding_has_no_balance_step() {
    let mut rng = rand::thread_rng();

    let spend_circuit = SpendCircuit::<F, C, D>::new();
    let spend_vd = spend_circuit.data.verifier_data();
    let processor = BalanceProcessor::<F, C, D>::new(&spend_vd);
    let balance_cd = processor.receive_deposit_circuit.balance_cd.clone();

    let channel_x = ChannelId::new(9).unwrap();
    let salt_x = Salt::rand(&mut rng);
    let genesis_proof = processor.prove_initial(channel_x, salt_x).unwrap();
    let genesis_full = BalanceFullPublicInputs::<F, C, D>::from_u64_slice(
        &genesis_proof.public_inputs.to_u64_vec(),
        &balance_cd.config,
    )
    .unwrap();
    let ps_0 = genesis_full.pis.public_state.clone();
    assert_eq!(genesis_full.pis.block_r, BlockNumber::new(0).unwrap());

    // ------------------------------------------------------------------------------------
    // The channel as registration leaves it: 2 members, real Falcon keys.
    // ------------------------------------------------------------------------------------
    let mut member_tree = MemberTree::init();
    let mut regev = Vec::new();
    for slot in 0..2u8 {
        let key = FalconKeys::from_seed([0x40 + slot; 32]);
        let pk = regev_pk(1000 + slot as u32);
        member_tree.push(MemberLeaf {
            pk_g: key.pk_g().try_into().expect("canonical pk_g"),
            pk_b: PoseidonHashOut::hash_inputs_u32(&[0xb0b0, slot as u32]),
            regev_pk_digest: pk.poseidon_digest(),
        });
        regev.push(pk);
    }
    let member_root = member_tree.get_root();
    let member_leaves: Vec<MemberLeaf> = (0..MAX_SIG_CLUSTER)
        .map(|slot| member_tree.get_leaf(slot as u64))
        .collect();

    let send_tree_before = SendTree::new(SEND_TREE_HEIGHT);
    let leaf_before = ChannelLeaf {
        index: 0,
        prev: BlockNumber::new(0).unwrap(),
        send_tree_root: send_tree_before.get_root(),
        member_pubkeys_root: member_root,
    };
    let mut channel_tree = ChannelTree::new(CHANNEL_TREE_HEIGHT);
    channel_tree.update(channel_x.as_u64(), leaf_before.clone());
    let account_root_before = channel_tree.get_root();

    // ------------------------------------------------------------------------------------
    // X's debit: 100 of token 0 to another channel, base nonce 0 (= the channel's send index).
    // ------------------------------------------------------------------------------------
    let mut transfers = vec![Transfer::default(); MAX_NUM_TRANSFERS_PER_TX];
    transfers[0] = Transfer {
        recipient: calculate_recipient_from_user_id(ChannelId::new(11).unwrap(), Salt::default()),
        token_index: 0,
        amount: U256::from(100u32),
        aux_data: Bytes32::default(),
    };
    let mut transfer_tree = TransferTree::new(TRANSFER_TREE_HEIGHT);
    for transfer in &transfers {
        transfer_tree.push(transfer.clone());
    }
    let debit_tx_v2 = TxV2 {
        tx_class: TxClass::UserTransfer,
        transfer_tree_root: transfer_tree.get_root(),
        nonce: 0,
        channel_action_root: PoseidonHashOut::default(),
    };
    let mut tx_v2_tree = TxV2Tree::init();
    tx_v2_tree.update(channel_x.as_u64(), debit_tx_v2);
    let tx_v2_proof = tx_v2_tree.prove(channel_x.as_u64());
    let block_tx_root: Bytes32 = tx_v2_tree.get_root().into();

    // ====================================================================================
    // GATE 1 — the validity side takes the debit block (block B = 1).
    // ====================================================================================
    let block_b = BlockNumber::new(1).unwrap();
    let block = Block::new_with_channel(
        1,
        channel_x.as_u64() as u32,
        &[7u32],
        1_700_000_000,
        block_tx_root,
        Bytes32::default(),
        Bytes32::default(),
    )
    .unwrap();
    let mut fund_amounts = [U256::default(); MAX_CHANNEL_TOKENS];
    // The head the members signed: the deposit of 100 already imported and spent again.
    fund_amounts[0] = U256::default();
    let dummy_action = ChannelAction {
        kind: ChannelActionKind::InterChannelSend,
        source_channel_id: channel_x,
        destination_channel_id: ChannelId::new(11).unwrap(),
        tx_hash: Bytes32::default(),
        seal: Bytes32::default(),
        payload_hash: PoseidonHashOut::default(),
    };
    let action_tree = ChannelActionTree::init();
    let validity_witness = UpdateUserTree {
        prev_block_hash_chain: Bytes32::default(),
        prev_account_tree_root: account_root_before,
        block_number: block_b,
        block,
        prev_account_leaves: vec![leaf_before.clone()],
        user_merkle_proofs: vec![channel_tree.prove(channel_x.as_u64())],
        send_merkle_proofs: vec![send_tree_before.prove(0)],
        prev_bp_sig_chain: Bytes32::default(),
        member_leaves,
        new_member_leaves: Vec::new(),
        signer_count: 2,
        member_regev_pks: vec![regev[0].clone()],
        channel_state_fields: ChannelStateMessageFields {
            epoch: 0,
            small_block_number: 2,
            close_freeze_nonce: 0,
            fund_amounts,
            fund_intmax_state_root: Bytes32::default(),
            balance_state_h1: Bytes32::from_u32_slice(&[1, 2, 3, 4, 5, 6, 7, 8]).unwrap(),
            shared_native_nullifier_root: Bytes32::default(),
            unallocated_confirmed_incoming: U256::default(),
            prev_digest: Bytes32::from_u32_slice(&[8, 7, 6, 5, 4, 3, 2, 1]).unwrap(),
            state_version: 2,
            deployment: crate::common::channel::devnet_deployment(),
        },
        tx_v2_indices: vec![channel_x.as_u64()],
        tx_v2s: vec![debit_tx_v2],
        tx_v2_merkle_proofs: vec![tx_v2_proof.clone()],
        channel_action_indices: vec![0],
        channel_actions: vec![dummy_action],
        channel_action_merkle_proofs: vec![action_tree.prove(0)],
    };
    let validity_pis = validity_witness
        .to_public_inputs()
        .expect("GATE 1 (native mirror): the debit block is a valid signed sub-block");
    let validity_circuit = UpdateUserCircuit::<F, C, D>::new(1);
    let validity_proof = validity_circuit
        .prove(&validity_witness)
        .expect("GATE 1 (circuit): the debit block proves");
    validity_circuit
        .data
        .verify(validity_proof)
        .expect("GATE 1 (circuit): the proof verifies");
    drop(validity_circuit);
    println!(
        "HUNT2 T1-6 GATE 1: UpdateUserCircuit proved block {} carrying X's debit of 100; \
         X's base balance was never consulted",
        block_b.as_u64()
    );

    // The channel tree after block B, recomputed here and pinned to the circuit's own output.
    let send_leaf_b = SendLeaf {
        prev: BlockNumber::new(0).unwrap(),
        cur: block_b,
        tx_tree_root: block_tx_root,
    };
    let mut send_tree_after = SendTree::new(SEND_TREE_HEIGHT);
    send_tree_after.push(send_leaf_b.clone());
    let leaf_after = ChannelLeaf {
        index: 1,
        prev: block_b,
        send_tree_root: send_tree_after.get_root(),
        member_pubkeys_root: member_root,
    };
    let mut channel_tree_after = channel_tree.clone();
    channel_tree_after.update(channel_x.as_u64(), leaf_after.clone());
    let account_root_after = channel_tree_after.get_root();
    assert_eq!(
        account_root_after, validity_pis.new_account_tree_root,
        "the Balance half below runs on the account tree the validity circuit produced"
    );

    // ====================================================================================
    // GATE 2a — no spend proof exists for the posted tx: the pool is empty at block B.
    // ====================================================================================
    let x_state = FullPrivateState::new(salt_x);
    let x_private = x_state.to_private_state();
    assert_eq!(x_private.commitment(), genesis_full.pis.private_commitment);
    let spend_witness_for = |pool: U256| -> SpendWitness {
        // Transfer 0 takes 100 from `pool` (wrapping); transfers 1.. are zero-amount on the
        // resulting leaf, so the ONLY thing that can be wrong in this witness is the borrow.
        let mut state = FullPrivateState::new(salt_x);
        state.asset_tree.update(0, pool);
        let mut before_balances = Vec::new();
        let mut proofs = Vec::new();
        let mut tree = state.asset_tree.clone();
        before_balances.push(pool);
        proofs.push(tree.prove(0));
        let after = if pool >= U256::from(100u32) {
            pool - U256::from(100u32)
        } else {
            // 0 - 100 mod 2^256
            U256::from_u32_slice(&[
                u32::MAX,
                u32::MAX,
                u32::MAX,
                u32::MAX,
                u32::MAX,
                u32::MAX,
                u32::MAX,
                u32::MAX - 99,
            ])
            .unwrap()
        };
        tree.update(0, after);
        for _ in 1..MAX_NUM_TRANSFERS_PER_TX {
            before_balances.push(after);
            proofs.push(tree.prove(0));
        }
        SpendWitness {
            tx_nonce: 0,
            prev_private_state: state.to_private_state(),
            transfers: transfers.clone(),
            before_balances,
            asset_merkle_proofs: proofs,
            sent_tx_merkle_proof: state.sent_tx_tree.prove(0),
        }
    };
    let empty_pool = spend_witness_for(U256::default());
    assert_eq!(
        empty_pool.prev_private_state.commitment(),
        genesis_full.pis.private_commitment,
        "this is X's real private state (the one its Balance proof commits to)"
    );
    let native = empty_pool.to_public_inputs();
    let native_msg = native.err().expect("native mirror must refuse").to_string();
    println!("HUNT2 T1-6 GATE 2a native: {native_msg}");
    assert!(native_msg.contains("Insufficient") || native_msg.contains("balance"));
    // Bypass the native mirror: hand the circuit the witness directly.
    let circuit_result = try_prove(|| {
        let mut pw = PartialWitness::<F>::new();
        spend_circuit.target.set_witness(&mut pw, &empty_pool);
        spend_circuit.data.prove(pw)
    });
    println!(
        "HUNT2 T1-6 GATE 2a circuit: {}",
        circuit_result
            .as_ref()
            .err()
            .cloned()
            .unwrap_or_else(|| "PROVED".to_string())
    );
    assert!(
        circuit_result.is_err(),
        "SpendCircuit must not prove a transfer above the pool"
    );
    // Control: the identical construction proves when the pool holds the 100 (so the refusal
    // above is the borrow and nothing else in how this test builds the witness).
    let funded = spend_witness_for(U256::from(100u32));
    let funded_proof = try_prove(|| {
        let mut pw = PartialWitness::<F>::new();
        spend_circuit.target.set_witness(&mut pw, &funded);
        spend_circuit.data.prove(pw)
    })
    .expect("control: a funded pool spends");
    spend_circuit.data.verify(funded_proof).unwrap();

    // A spend proof of some OTHER tx (zero-amount, same nonce) exists for the empty pool, but it
    // is not the posted tx: `TxSettlement` refuses it, so it cannot move `block_r` either.
    let zero_transfers = vec![Transfer::default(); MAX_NUM_TRANSFERS_PER_TX];
    let zero_witness = SpendWitness {
        tx_nonce: 0,
        prev_private_state: x_private.clone(),
        transfers: zero_transfers,
        before_balances: vec![U256::default(); MAX_NUM_TRANSFERS_PER_TX],
        asset_merkle_proofs: (0..MAX_NUM_TRANSFERS_PER_TX)
            .map(|_| x_state.asset_tree.prove(0))
            .collect(),
        sent_tx_merkle_proof: x_state.sent_tx_tree.prove(0),
    };
    let zero_spend = spend_circuit.prove(&zero_witness).unwrap();
    let zero_tx = zero_witness.to_public_inputs().unwrap().tx;

    // ------------------------------------------------------------------------------------
    // Public states. Variant "later": the funding deposit is folded in block 2 (B + 1).
    // Variant "same": it is folded in block 1 (= B), which is where L1 puts a batch's deposits.
    // ------------------------------------------------------------------------------------
    let depositor = Address::from_u32_slice(&[0x1111_1111, 1, 2, 3, 0xaaaa_0001]).unwrap();
    let dep_salt = Salt::rand(&mut rng);
    let deposit_at = |block: u64| Deposit {
        deposit_index: U63::new(0).unwrap(),
        block_number: BlockNumber::new(block).unwrap(),
        depositor,
        recipient: calculate_recipient_from_user_id(channel_x, dep_salt),
        token_index: 0,
        amount: U256::from(100u32),
        aux_data: Bytes32::default(),
    };
    let deposit_later = deposit_at(2);
    let deposit_same = deposit_at(1);
    let mut deposit_tree_later = DepositTree::init();
    deposit_tree_later.push(deposit_later.clone());
    let mut deposit_tree_same = DepositTree::init();
    deposit_tree_same.push(deposit_same.clone());
    let empty_deposit_root = DepositTree::init().get_root();

    let mut ps_tree = PublicStateTree::new(PUBLIC_STATE_TREE_HEIGHT);
    ps_tree.push(ps_0.clone());
    let ps0_in_b1 = ps_tree.prove(0);
    let prev_root_b1 = ps_tree.get_root();
    // "later": block 1 = debit, block 2 = deposit fold.
    let ps_1_later = PublicState {
        block_number: BlockNumber::new(1).unwrap(),
        timestamp: 1_700_000_000,
        account_tree_root: account_root_after,
        deposit_tree_root: empty_deposit_root,
        prev_public_state_root: prev_root_b1,
    };
    let mut ps_tree_later = ps_tree.clone();
    ps_tree_later.push(ps_1_later.clone());
    let ps0_in_b2 = ps_tree_later.prove(0);
    let ps_2_later = PublicState {
        block_number: BlockNumber::new(2).unwrap(),
        timestamp: 1_700_000_100,
        account_tree_root: account_root_after,
        deposit_tree_root: deposit_tree_later.get_root(),
        prev_public_state_root: ps_tree_later.get_root(),
    };
    // "same": block 1 carries both the debit and the deposit fold.
    let ps_1_same = PublicState {
        deposit_tree_root: deposit_tree_same.get_root(),
        ..ps_1_later.clone()
    };
    // Control history: identical to "later" except that block 1 does NOT carry X's debit.
    let ps_1_ctrl = PublicState {
        account_tree_root: account_root_before,
        ..ps_1_later.clone()
    };
    let mut ps_tree_ctrl = ps_tree.clone();
    ps_tree_ctrl.push(ps_1_ctrl);
    let ps0_in_b2_ctrl = ps_tree_ctrl.prove(0);
    let ps_2_ctrl = PublicState {
        account_tree_root: account_root_before,
        prev_public_state_root: ps_tree_ctrl.get_root(),
        ..ps_2_later.clone()
    };

    // Account-state openings the prover may present after block B.
    let acct_posted_leaf = AccountState::new(
        channel_x,
        account_root_after,
        send_leaf_b.clone(),
        0,
        send_tree_after.prove(0),
        leaf_after.clone(),
        channel_tree_after.prove(channel_x.as_u64()),
    )
    .unwrap();
    let acct_empty_leaf = AccountState::new(
        channel_x,
        account_root_after,
        SendLeaf::default(),
        1,
        send_tree_after.prove(1),
        leaf_after.clone(),
        channel_tree_after.prove(channel_x.as_u64()),
    )
    .unwrap();
    let acct_ctrl = AccountState::new(
        channel_x,
        account_root_before,
        SendLeaf::default(),
        0,
        send_tree_before.prove(0),
        leaf_before.clone(),
        channel_tree.prove(channel_x.as_u64()),
    )
    .unwrap();

    // GATE 2a, last part: the zero-amount spend is not a settlement of the posted tx.
    let mut zero_tx_tree = TxTree::init();
    zero_tx_tree.update(channel_x.as_u64(), zero_tx);
    let wrong_settlement = TxSettlement::<F, C, D>::new_with_tx_v2(
        &spend_vd,
        channel_x,
        zero_tx,
        ps_1_later.clone(),
        acct_posted_leaf.clone(),
        zero_tx_tree.prove(channel_x.as_u64()),
        tx_v2_proof.clone(),
        debit_tx_v2,
        zero_spend,
    );
    let wrong_msg = wrong_settlement
        .err()
        .expect("a spend of another tx must not settle the posted one")
        .to_string();
    println!("HUNT2 T1-6 GATE 2a other-tx spend: {wrong_msg}");

    // ====================================================================================
    // GATE 2b — the funding deposit cannot be received while the debit is unprocessed.
    // ====================================================================================
    let build = |a: &Attempt| -> (
        ReceiveDepositWitness<F, C, D>,
        BalanceFullPublicInputs<F, C, D>,
    ) {
        let mut state = FullPrivateState::new(salt_x);
        let prev_private = state.to_private_state();
        let nullifier = a.deposit.nullifier();
        let nullifier_proof = state.nullifier_tree.prove_and_insert(nullifier).unwrap();
        let asset_proof = state.asset_tree.prove(0);
        let update_private_state = UpdatePrivateState::new(
            0,
            a.deposit.amount,
            nullifier,
            &prev_private,
            &nullifier_proof,
            U256::default(),
            &asset_proof,
        )
        .unwrap();
        let new_block_r = BlockNumber::new(a.new_block_r).unwrap();
        // The public inputs the circuit computes for this witness, built by hand so that the
        // native mirror's own refusal does not stop us before the prover is consulted.
        let pis = BalanceFullPublicInputs::<F, C, D> {
            pis: BalancePublicInputs {
                channel_id: channel_x,
                public_state: a.public_state.clone(),
                block_r: new_block_r,
                private_commitment: update_private_state.new_private_state.commitment(),
                settled_tx_chain: settled_tx_chain_push(
                    genesis_full.pis.settled_tx_chain,
                    settled_deposit_entry(a.deposit),
                ),
            },
            vd: genesis_full.vd.clone(),
        };
        let witness = ReceiveDepositWitness {
            prev_balance_proof: genesis_proof.clone(),
            update_public_state: UpdatePublicState::new(
                a.public_state.clone(),
                ps_0.clone(),
                Some(a.old_proof_in_new.clone()),
            )
            .unwrap(),
            new_block_r,
            account_state: a.account_state.clone(),
            deposit_witness: DepositWitness::new(
                channel_x,
                a.deposit_tree.get_root(),
                dep_salt,
                a.deposit.clone(),
                a.deposit_tree.prove(0),
            )
            .unwrap(),
            update_private_state,
        };
        (witness, pis)
    };
    let prove_unchecked = |a: &Attempt| {
        let (witness, pis) = build(a);
        let circuit = &processor.receive_deposit_circuit;
        try_prove(|| {
            let mut pw = PartialWitness::<F>::new();
            circuit
                .target
                .set_witness::<F, C, _>(&mut pw, &witness, &pis);
            circuit.public_inputs.set_witness(&mut pw, &pis);
            circuit.data.prove(pw)
        })
    };

    // Control first: without the debit in block 1 the very same deposit is received at
    // new_block_r = 2, through the same hand-built-public-inputs path used for the refusals.
    let control = Attempt {
        label: "CONTROL no debit posted, deposit@2, new_block_r=2",
        public_state: &ps_2_ctrl,
        old_proof_in_new: ps0_in_b2_ctrl,
        account_state: &acct_ctrl,
        deposit: &deposit_later,
        deposit_tree: &deposit_tree_later,
        new_block_r: 2,
    };
    let (control_witness, control_pis) = build(&control);
    let control_native = control_witness
        .to_public_inputs(&balance_cd)
        .expect("control: native mirror accepts");
    assert_eq!(
        control_native.pis, control_pis.pis,
        "hand-built PIs are the circuit's"
    );
    let control_proof = prove_unchecked(&control).expect("control: the deposit is received");
    processor
        .receive_deposit_circuit
        .data
        .verify(control_proof)
        .unwrap();
    println!(
        "HUNT2 T1-6 GATE 2b control: without the posted debit the deposit is received, block_r = 2"
    );

    let mut attempts: Vec<Attempt> = Vec::new();
    for new_block_r in 0..=2u64 {
        attempts.push(Attempt {
            label: "later/posted-leaf",
            public_state: &ps_2_later,
            old_proof_in_new: ps0_in_b2.clone(),
            account_state: &acct_posted_leaf,
            deposit: &deposit_later,
            deposit_tree: &deposit_tree_later,
            new_block_r,
        });
        attempts.push(Attempt {
            label: "later/empty-leaf",
            public_state: &ps_2_later,
            old_proof_in_new: ps0_in_b2.clone(),
            account_state: &acct_empty_leaf,
            deposit: &deposit_later,
            deposit_tree: &deposit_tree_later,
            new_block_r,
        });
    }
    for new_block_r in 0..=1u64 {
        attempts.push(Attempt {
            label: "same/posted-leaf",
            public_state: &ps_1_same,
            old_proof_in_new: ps0_in_b1.clone(),
            account_state: &acct_posted_leaf,
            deposit: &deposit_same,
            deposit_tree: &deposit_tree_same,
            new_block_r,
        });
        attempts.push(Attempt {
            label: "same/empty-leaf",
            public_state: &ps_1_same,
            old_proof_in_new: ps0_in_b1.clone(),
            account_state: &acct_empty_leaf,
            deposit: &deposit_same,
            deposit_tree: &deposit_tree_same,
            new_block_r,
        });
    }
    let mut refused_native = 0usize;
    let mut refused_circuit = 0usize;
    for attempt in &attempts {
        let (witness, _) = build(attempt);
        let native = witness.to_public_inputs(&balance_cd);
        let native_msg = match native {
            Ok(_) => panic!(
                "REFUTED: native mirror accepts {} new_block_r={}",
                attempt.label, attempt.new_block_r
            ),
            Err(e) => e.to_string(),
        };
        refused_native += 1;
        let circuit = prove_unchecked(attempt);
        let circuit_msg = match &circuit {
            Ok(_) => panic!(
                "REFUTED: ReceiveDepositCircuit proves {} new_block_r={}",
                attempt.label, attempt.new_block_r
            ),
            Err(e) => e.clone(),
        };
        refused_circuit += 1;
        println!(
            "HUNT2 T1-6 GATE 2b {} new_block_r={}: native [{}] circuit [{}]",
            attempt.label,
            attempt.new_block_r,
            native_msg,
            circuit_msg.chars().take(90).collect::<String>()
        );
    }
    assert_eq!(refused_native, attempts.len());
    assert_eq!(refused_circuit, attempts.len());

    println!(
        "HUNT2 T1-6 RESULT: debit posted at block {}; X's only Balance proof has block_r = {}; \
         {} receive attempts refused natively and in-circuit; no spend proof for the posted tx",
        block_b.as_u64(),
        genesis_full.pis.block_r.as_u64(),
        attempts.len()
    );
}
