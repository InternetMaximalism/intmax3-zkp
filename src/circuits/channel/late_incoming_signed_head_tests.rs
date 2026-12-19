//! Immunefi #105082, end to end on the real circuits: a finalized inter-channel payment to a
//! delegate who joined on a signed head that never became the close head.
//!
//! Destination channel D (id 7) has three co-signers. v1 is the head D closes on (no delegate).
//! v3 = `join_delegate(Del)` was N-of-N signed on top of an unposted own send, so it can never be
//! backed. Source channel S pays Del: the tx leaf's receiver wing commits Del's Regev key digest.
//! S's block finalizes, D closes on v1. At 8a126b95 no late-incoming statement for that payment
//! could pass `claimLateIncoming`: Del has no leaf under H1(v1), and a binding over H1(v3) was
//! refused by the `H1 == finalizedBalanceStateH1` rule.
//!
//! Everything below is production code except (as in `receive_transfer_circuit`'s own late test)
//! the two Balance proofs the receive step consumes, which are `TestCyclicCircuit` proofs
//! carrying chosen Balance public inputs, and L1, which is the native mirror
//! [`l1_recipient_head_rule`] of `CloseFundingMaterializer._requireLateRecipientHead`.
//!
//! ONE test function: the recipient binding (2^19), the late-incoming circuit and the Falcon
//! aggregation are each built once. Run it alone:
//! `cargo test --release --features authenticated-tail-receive --lib \
//!  "circuits::channel::late_incoming_signed_head_tests::" -- --test-threads=1 --nocapture`

use std::panic::{AssertUnwindSafe, catch_unwind};

use plonky2::{
    field::{goldilocks_field::GoldilocksField, types::Field as _},
    plonk::{
        circuit_data::{CircuitConfig, VerifierCircuitData},
        config::PoseidonGoldilocksConfig,
        proof::ProofWithPublicInputs,
    },
};

use crate::{
    circuits::{
        balance::{
            balance_pis::{
                BALANCE_PUBLIC_INPUTS_LEN, BalanceFullPublicInputs, BalancePublicInputs,
            },
            common::{
                account_state::AccountState, recipient::calculate_recipient_from_user_id,
                transfer_witness::TransferWitness, tx_settlement::TxSettlement,
                update_private_state::UpdatePrivateState, update_public_state::UpdatePublicState,
            },
            receive_transfer_circuit::ReceiveTransferWitness,
            spend_circuit::{SpendCircuit, SpendWitness},
        },
        channel::{
            late_incoming_circuit::{
                LATE_INCOMING_PUBLIC_INPUTS_LEN, LateIncomingCircuit, LateIncomingPublicInputs,
            },
            post_close_claim_circuit::{
                PostCloseClaimCircuit, PostCloseClaimFullWitness,
                test_fixture::build_full_witness as fixture_binding_witness,
            },
            signed_head_circuit::{
                SignedHeadCircuit, SignedHeadPublicInputs,
                test_fixture::{
                    aggregate, channel_state, fixture as signed_head_fixture, member_keys,
                    registered_member_set, signed_head_witness,
                },
            },
        },
        validity::block_hash_chain::ext_public_state::ExtendedPublicState,
    },
    common::{
        balance_state::{BalanceState, tx_leaf_hash, zero_token_row},
        channel::{ChannelId, ChannelState},
        private_state::FullPrivateState,
        public_state::PublicState,
        salt::Salt,
        transfer::{SettledTransfer, Transfer},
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
        ASSET_TREE_HEIGHT, CHANNEL_TREE_HEIGHT, MAX_CHANNEL_TOKENS, MAX_NUM_TRANSFERS_PER_TX,
        SEND_TREE_HEIGHT, TRANSFER_TREE_HEIGHT,
    },
    ethereum_types::{
        address::Address, bytes32::Bytes32, u32limb_trait::U32LimbTrait as _, u256::U256,
    },
    falcon_sig::FalconKeys,
    regev::{REGEV_N, REGEV_Q, RegevCiphertext, RegevPk},
    utils::{
        conversion::{ToField as _, ToU64 as _},
        cyclic::TestCyclicCircuit,
        poseidon_hash_out::PoseidonHashOut,
        trees::get_root::get_merkle_root_from_leaves,
    },
};

const D: usize = 2;
type F = GoldilocksField;
type C = PoseidonGoldilocksConfig;
type Proof = ProofWithPublicInputs<F, C, D>;

const CLUSTER: u64 = 0x105082;
const DEL_SLOT: usize = 3;

fn del_address() -> Address {
    Address::from_u32_slice(&[0xde1, 0xde1, 0xde1, 0xde1, 0xde1]).unwrap()
}

fn ciphertext(seed: u32) -> RegevCiphertext {
    RegevCiphertext {
        c1: (0..REGEV_N as u32)
            .map(|i| (seed.wrapping_mul(2_654_435_761).wrapping_add(i)) % REGEV_Q)
            .collect(),
        c2: (0..REGEV_N as u32)
            .map(|i| (seed.wrapping_mul(40_503).wrapping_add(1000 + i)) % REGEV_Q)
            .collect(),
    }
}

/// Channel `channel` with `members` co-signers and no delegate (the shape of v1 / v2).
fn head_without_delegate(channel: u64, members: usize, state_version: u64) -> BalanceState {
    BalanceState {
        channel_id: ChannelId::new(channel).unwrap(),
        member_count: members as u8,
        delegate_count: 0,
        enc_balances: BalanceState::pad_enc_balances_token0(
            &(0..members)
                .map(|i| ciphertext(i as u32 + 1))
                .collect::<Vec<_>>(),
        ),
        regev_pk_digests: BalanceState::pad_regev_pk_digests(
            &(0..members)
                .map(|i| Bytes32::from_u32_slice(&[0x9e00 + i as u32; 8]).unwrap())
                .collect::<Vec<_>>(),
        ),
        recipients: BalanceState::pad_recipients(
            &(0..members)
                .map(|i| Address::from_u32_slice(&[0x7e57_0000 + i as u32; 5]).unwrap())
                .collect::<Vec<_>>(),
        ),
        settled_tx_chain: Bytes32::default(),
        settled_tx_accumulator_root: Bytes32::default(),
        state_version,
        pending_adds: BalanceState::pad_pending_adds_token0(&vec![0u32; members]),
        token_registry: BalanceState::single_token_registry(0),
        token_count: 1,
    }
}

/// Mirror of `channel_member::join_delegate` on `prev`: one appended slot at the delegate
/// boundary holding the zero row, the joiner's Regev key digest and its L1 exit address.
fn join_delegate(prev: &BalanceState, pk_digest: Bytes32, recipient: Address) -> BalanceState {
    let mut next = prev.clone();
    let boundary = prev.member_count as usize + prev.delegate_count as usize;
    next.enc_balances.truncate(boundary);
    next.pending_adds.truncate(boundary);
    next.regev_pk_digests.truncate(boundary);
    next.recipients.truncate(boundary);
    next.delegate_count += 1;
    next.enc_balances.push(zero_token_row());
    next.pending_adds.push([0u32; MAX_CHANNEL_TOKENS]);
    next.regev_pk_digests.push(pk_digest);
    next.recipients.push(recipient);
    next.state_version += 1;
    next
}

/// The fixture payment's recipient binding witness, re-pointed at `slot` of `head` with the L1
/// exit address `recipient`. The payment (tx leaf, tx hash, amount, token, the payee's key) is
/// untouched: only the opened head changes.
fn binding_over(
    base: &PostCloseClaimFullWitness,
    head: &BalanceState,
    slot: usize,
    recipient: Address,
) -> PostCloseClaimFullWitness {
    let slot_tree = head.slot_tree();
    let mut w = base.clone();
    w.public_inputs.recipient = recipient;
    w.public_inputs.final_balance_state_h1 = head.h1();
    w.public_inputs.final_settled_tx_accumulator_root = head.settled_tx_accumulator_root;
    w.slot_tree_root = slot_tree.get_root();
    w.slot_inclusion = slot_tree.prove(slot as u64);
    // A slot past the active ones holds the padding leaf: the claimant can only offer the row a
    // freshly joined delegate would have (zero ciphertexts, zero counters).
    let active = slot < head.active_slots();
    w.slot_enc_balance_digests = if active {
        BalanceState::token_ct_digests(&head.enc_balances[slot])
    } else {
        BalanceState::token_ct_digests(&zero_token_row())
    };
    w.slot_pending_adds = if active {
        head.pending_adds[slot]
    } else {
        [0u32; MAX_CHANNEL_TOKENS]
    };
    w.token_count = head.token_count;
    w.token_registry = head.token_registry;
    w.settled_tx_chain = head.settled_tx_chain;
    w.state_version = head.state_version;
    w.member_count = head.member_count;
    w.delegate_count = head.delegate_count;
    w.receiver_member_index = slot;
    w
}

/// Native mirror of `CloseFundingMaterializer._requireLateRecipientHead` (statement v3).
///
/// hunt-2 T1-7: `l1_deployment` is the materializer's immutable deployment digest. In
/// signed-head mode limbs 67..75 must equal it; in closed-head mode they must be zero.
fn l1_recipient_head_rule(
    statement: &[u64],
    finalized_balance_state_h1: Bytes32,
    registered_member_set: Bytes32,
    l1_deployment: Bytes32,
) -> bool {
    let pis = LateIncomingPublicInputs::from_u64_slice(statement).expect("canonical statement");
    let deployment_limbs = Bytes32::from_u64_slice(&statement[67..75]).expect("u32 limbs");
    match LateIncomingPublicInputs::signed_head_member_set(statement).expect("canonical") {
        None => {
            deployment_limbs == Bytes32::default()
                && pis.final_balance_state_h1 == finalized_balance_state_h1
        }
        Some(member_set) => {
            member_set == registered_member_set && deployment_limbs == l1_deployment
        }
    }
}

/// `true` when the prover has no proof: an error, a witness-generation panic, or (never
/// observed, but it must not count as acceptance) an output that does not verify.
fn refused(
    circuit_vd: &VerifierCircuitData<F, C, D>,
    attempt: impl FnOnce() -> anyhow::Result<Proof>,
) -> bool {
    match catch_unwind(AssertUnwindSafe(attempt)) {
        Err(_) | Ok(Err(_)) => true,
        Ok(Ok(proof)) => circuit_vd.verify(proof).is_err(),
    }
}

pub(crate) struct ReceiveFixture {
    pub(crate) balance_vd: VerifierCircuitData<F, C, D>,
    pub(crate) spend_vd: VerifierCircuitData<F, C, D>,
    pub(crate) witness: ReceiveTransferWitness<F, C, D>,
    pub(crate) extended: ExtendedPublicState,
    /// The receiver's private state behind `witness.prev_balance_proof` (what a late-claim start
    /// keeps, `LateIncomingCheckpoint`).
    pub(crate) receiver_private_state: FullPrivateState,
}

/// A real `ReceiveTransfer` witness for the payment `binding` describes: S (channel 1) sends,
/// in the block at 5, a transfer whose `aux_data` is the tx leaf, whose amount and token are
/// the binding's, to the destination channel. Same construction as
/// `receive_transfer_circuit::tests::receive_transfer_case_shaped(tail = true, late = true)`.
pub(crate) fn receive_fixture(binding: &PostCloseClaimFullWitness) -> ReceiveFixture {
    let mut rng = rand::thread_rng();
    let receiver_id = binding.public_inputs.receiver_channel_id;
    let transfer_salt = Salt::rand(&mut rng);
    let recipient = calculate_recipient_from_user_id(receiver_id, transfer_salt);
    let tx_leaf = tx_leaf_hash(
        binding.source_pk_g,
        binding.sender_delta_digest,
        binding.public_inputs.receiver_pk_g,
        Bytes32::from(
            RegevPk {
                a: binding.regev_a.clone(),
                b: binding.regev_b.clone(),
            }
            .poseidon_digest(),
        ),
        binding.receiver_delta_digest,
    );

    let mut sender_state = FullPrivateState::new(Salt::rand(&mut rng));
    let mut asset_tree_initial = AssetTree::new(ASSET_TREE_HEIGHT);
    let mut transfers = Vec::with_capacity(MAX_NUM_TRANSFERS_PER_TX);
    for i in 0..MAX_NUM_TRANSFERS_PER_TX {
        let amount = if i == 0 {
            U256::from(binding.public_inputs.amount)
        } else {
            U256::from((i as u32) + 1)
        };
        let transfer = Transfer {
            recipient: if i == 0 {
                recipient
            } else {
                Bytes32::default()
            },
            token_index: if i == 0 {
                binding.public_inputs.token_index
            } else {
                1000 + i as u32
            },
            amount,
            aux_data: if i == 0 { tx_leaf } else { Bytes32::default() },
        };
        asset_tree_initial.update(transfer.token_index as u64, amount + U256::from(10u32));
        transfers.push(transfer);
    }
    let mut asset_tree_current = asset_tree_initial.clone();
    let mut before_balances = Vec::with_capacity(MAX_NUM_TRANSFERS_PER_TX);
    let mut asset_merkle_proofs = Vec::with_capacity(MAX_NUM_TRANSFERS_PER_TX);
    for transfer in &transfers {
        let index = transfer.token_index as u64;
        let balance = asset_tree_current.get_leaf(index);
        before_balances.push(balance);
        asset_merkle_proofs.push(asset_tree_current.prove(index));
        asset_tree_current.update(index, balance - transfer.amount);
    }
    let tx = Tx {
        transfer_tree_root: get_merkle_root_from_leaves(TRANSFER_TREE_HEIGHT, &transfers).unwrap(),
        nonce: sender_state.nonce,
    };
    let sent_tx_merkle_proof = sender_state.sent_tx_tree.prove(tx.nonce as u64);
    sender_state.asset_tree = asset_tree_initial;
    let sender_private = sender_state.to_private_state();
    let spend_witness = SpendWitness {
        tx_nonce: sender_private.nonce,
        prev_private_state: sender_private,
        transfers: transfers.clone(),
        before_balances,
        asset_merkle_proofs,
        sent_tx_merkle_proof,
    };
    let spend_circuit = SpendCircuit::<F, C, D>::new();
    let spend_vd = spend_circuit.data.verifier_data();
    let spend_proof = spend_circuit.prove(&spend_witness).expect("spend proof");
    let spend_pis = spend_witness
        .to_public_inputs()
        .expect("spend public inputs");
    let tx = spend_pis.tx.clone();

    let sender_id = ChannelId::new(1).unwrap();
    let mut tx_tree = TxTree::init();
    tx_tree.update(sender_id.as_u64(), tx.clone());
    let tx_merkle_proof = tx_tree.prove(sender_id.as_u64());
    let tx_tree_root: PoseidonHashOut = tx_tree.get_root();

    let send_leaf_sender = SendLeaf {
        prev: BlockNumber::new(2).unwrap(),
        cur: BlockNumber::new(5).unwrap(),
        tx_tree_root: tx_tree_root.into(),
    };
    let mut send_tree_sender = SendTree::new(SEND_TREE_HEIGHT);
    send_tree_sender.push(send_leaf_sender.clone());
    let send_leaf_receiver = SendLeaf {
        prev: BlockNumber::new(0).unwrap(),
        cur: BlockNumber::new(4).unwrap(),
        tx_tree_root: tx_tree_root.into(),
    };
    let mut send_tree_receiver = SendTree::new(SEND_TREE_HEIGHT);
    send_tree_receiver.push(send_leaf_receiver.clone());

    let leaf_sender = ChannelLeaf {
        index: send_tree_sender.len() as u32,
        prev: send_leaf_sender.cur,
        send_tree_root: send_tree_sender.get_root(),
        member_pubkeys_root: ChannelLeaf::default().member_pubkeys_root,
    };
    let leaf_receiver = ChannelLeaf {
        index: send_tree_receiver.len() as u32,
        prev: send_leaf_receiver.cur,
        send_tree_root: send_tree_receiver.get_root(),
        member_pubkeys_root: ChannelLeaf::default().member_pubkeys_root,
    };
    let mut channel_tree = ChannelTree::new(CHANNEL_TREE_HEIGHT);
    channel_tree.update(sender_id.as_u64(), leaf_sender.clone());
    channel_tree.update(receiver_id.as_u64(), leaf_receiver.clone());
    let account_tree_root = channel_tree.get_root();
    let account_state_sender = AccountState::new(
        sender_id,
        account_tree_root,
        send_leaf_sender,
        0,
        send_tree_sender.prove(0),
        leaf_sender,
        channel_tree.prove(sender_id.as_u64()),
    )
    .expect("sender account state");
    let account_state_receiver = AccountState::new(
        receiver_id,
        account_tree_root,
        send_leaf_receiver,
        0,
        send_tree_receiver.prove(0),
        leaf_receiver,
        channel_tree.prove(receiver_id.as_u64()),
    )
    .expect("receiver account state");

    let public_state = PublicState {
        block_number: BlockNumber::new(6).unwrap(),
        timestamp: 0,
        account_tree_root,
        deposit_tree_root: PoseidonHashOut::default(),
        prev_public_state_root: PoseidonHashOut::default(),
    };
    let update = || {
        UpdatePublicState::new(public_state.clone(), public_state.clone(), None)
            .expect("update public state")
    };
    let tx_settlement = TxSettlement::new(
        &spend_vd,
        sender_id,
        tx.clone(),
        public_state.clone(),
        account_state_sender,
        tx_merkle_proof,
        spend_proof,
    )
    .expect("tx settlement");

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

    let mut receiver_state = FullPrivateState::new(Salt::rand(&mut rng));
    receiver_state.asset_tree = AssetTree::new(ASSET_TREE_HEIGHT);
    let token = transfer_witness.transfer.token_index as u64;
    receiver_state.asset_tree.update(token, U256::from(11u32));
    receiver_state.nullifier_tree = NullifierTree::init();
    let receiver_private = receiver_state.to_private_state();
    let mut receiver_nullifier_tree = receiver_state.nullifier_tree.clone();
    let nullifier = SettledTransfer::new(
        transfer_witness.transfer.clone(),
        sender_id,
        transfer_witness.transfer_index,
        tx_settlement.tx.nonce,
    )
    .nullifier();
    let nullifier_proof = receiver_nullifier_tree
        .prove_and_insert(nullifier)
        .expect("nullifier proof");
    let update_private_state = UpdatePrivateState::new(
        transfer_witness.transfer.token_index,
        transfer_witness.transfer.amount,
        nullifier,
        &receiver_private,
        &nullifier_proof,
        receiver_state.asset_tree.get_leaf(token),
        &receiver_state.asset_tree.prove(token),
    )
    .expect("update private state");

    // Stand-in Balance proofs (see the module docs): chosen Balance public inputs.
    let balance_cd = TestCyclicCircuit::<F, C, D>::generate_cd(BALANCE_PUBLIC_INPUTS_LEN);
    let balance_circuit = TestCyclicCircuit::<F, C, D>::new(
        CircuitConfig::standard_recursion_config(),
        BALANCE_PUBLIC_INPUTS_LEN,
        &balance_cd,
    );
    let balance_vd = balance_circuit.data.verifier_data();
    let balance_proof = |pis: BalancePublicInputs| {
        let full = BalanceFullPublicInputs {
            pis,
            vd: balance_vd.verifier_only.clone(),
        };
        let fields = full
            .to_u64_vec(&balance_vd.common.config)
            .to_field_vec::<F>();
        balance_circuit
            .prove(Some(fields.as_slice()), None)
            .expect("stand-in balance proof")
    };
    let prev_balance_proof = balance_proof(BalancePublicInputs {
        channel_id: receiver_id,
        public_state: public_state.clone(),
        block_r: BlockNumber::new(4).unwrap(),
        private_commitment: receiver_private.commitment(),
        settled_tx_chain: Bytes32::from_u32_slice(&[9; 8]).unwrap(),
    });
    let sender_balance_proof = balance_proof(BalancePublicInputs {
        channel_id: sender_id,
        public_state: public_state.clone(),
        block_r: BlockNumber::new(3).unwrap(),
        private_commitment: spend_pis.prev_private_commitment,
        settled_tx_chain: Bytes32::default(),
    });

    let witness = ReceiveTransferWitness {
        prev_balance_proof,
        sender_balance_proof,
        sender_update_public_state: update(),
        receiver_update_public_state: update(),
        new_block_r: BlockNumber::new(6).unwrap(),
        account_state: account_state_receiver,
        tx_settlement,
        transfer_witness,
        transfer_salt,
        update_private_state,
    };
    let extended = ExtendedPublicState {
        inner: witness.receiver_update_public_state.new.clone(),
        ..Default::default()
    };
    ReceiveFixture {
        balance_vd,
        spend_vd,
        witness,
        extended,
        receiver_private_state: receiver_state,
    }
}

/// SIZE MEASUREMENT ONLY. The statement-version-1 constructor as it was at 8a126b95 (no
/// signed-head branch, 59 limbs), built with the same verifier keys, to see whether the branch
/// moved the circuit across a power of two. Nothing proves with it.
fn version_1_shape_degree_bits(
    balance_vd: &VerifierCircuitData<F, C, D>,
    spend_vd: &VerifierCircuitData<F, C, D>,
    binding_vd: &VerifierCircuitData<F, C, D>,
) -> usize {
    use crate::{
        circuits::{
            balance::{
                balance_pis::BalanceFullPublicInputsTarget,
                receive_transfer_circuit::ReceiveTransferTarget,
            },
            validity::block_hash_chain::ext_public_state::ExtendedPublicStateTarget,
        },
        ethereum_types::{bytes32::Bytes32Target, u32limb_trait::U32LimbTargetTrait as _},
        utils::recursively_verifiable::add_proof_target_and_verify,
    };
    use plonky2::plonk::circuit_builder::CircuitBuilder;
    let mut b = CircuitBuilder::<F, D>::new(CircuitConfig::standard_recursion_zk_config());
    let receive = ReceiveTransferTarget::new(&mut b, &balance_vd.common, spend_vd);
    let previous = BalanceFullPublicInputsTarget::from_pis(
        &receive.prev_balance_proof.public_inputs,
        &balance_vd.common.config,
    );
    let pinned = b.constant_verifier_data(&balance_vd.verifier_only);
    b.connect_verifier_data(&previous.vd, &pinned);
    let binding = add_proof_target_and_verify(binding_vd, &mut b);
    let q = &binding.public_inputs;
    let three = b.constant(F::from_canonical_u32(3));
    b.connect(q[57], three);
    b.connect(q[8], previous.pis.channel_id.value);
    b.connect(q[56], receive.transfer_witness.transfer.token_index);
    Bytes32Target::from_slice(&q[58..66])
        .connect(&mut b, receive.transfer_witness.transfer.aux_data);
    let amount = receive.transfer_witness.transfer.amount.to_vec();
    for limb in &amount[..6] {
        b.assert_zero(*limb);
    }
    b.connect(amount[6], q[38]);
    b.connect(amount[7], q[39]);
    let extended = ExtendedPublicStateTarget::new(&mut b, true);
    receive
        .new_full_pis
        .pis
        .public_state
        .connect(&mut b, &extended.inner);
    let root = extended.commitment(&mut b);
    let prev_hash = previous.commitment(&mut b, &balance_vd.common.config);
    let prev = Bytes32Target::from_hash_out(&mut b, prev_hash);
    let next_hash = receive
        .new_full_pis
        .commitment(&mut b, &balance_vd.common.config);
    let next = Bytes32Target::from_hash_out(&mut b, next_hash);
    let version = b.one();
    let pi = [
        vec![q[8]],
        q[0..8].to_vec(),
        q[40..48].to_vec(),
        prev.to_vec(),
        next.to_vec(),
        root.to_vec(),
        vec![extended.inner.block_number.value],
        receive.update_private_state.nullifier.to_vec(),
        q[25..30].to_vec(),
        vec![q[56]],
        q[38..40].to_vec(),
        vec![version],
    ]
    .concat();
    assert_eq!(pi.len(), 59);
    b.register_public_inputs(&pi);
    b.build::<C>().common.degree_bits()
}

fn signed_head_proof(state: &ChannelState, keys: &[FalconKeys]) -> Proof {
    signed_head_fixture()
        .circuit
        .prove(&signed_head_witness(state, keys))
        .expect("signed-head proof")
}

#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn immunefi_105082_payment_to_a_delegate_of_an_unbacked_signed_head_is_claimable() {
    // ── The channel. ──
    let keys = member_keys(CLUSTER, 3);
    let registered = registered_member_set(&keys);
    let base = fixture_binding_witness();
    let channel = base.public_inputs.receiver_channel_id.as_u64();
    let del_key_digest = Bytes32::from(
        RegevPk {
            a: base.regev_a.clone(),
            b: base.regev_b.clone(),
        }
        .poseidon_digest(),
    );
    let v1 = head_without_delegate(channel, 3, 20);
    let v2 = BalanceState {
        state_version: 21,
        settled_tx_chain: Bytes32::from_u32_slice(&[2; 8]).unwrap(),
        ..v1.clone()
    };
    let v3 = join_delegate(&v2, del_key_digest, del_address());
    let (h1_v1, h1_v3) = (v1.h1(), v3.h1());
    assert_ne!(h1_v1, h1_v3);
    assert!(
        !v1.regev_pk_digests.contains(&del_key_digest),
        "Del has no slot in the head the channel closes on"
    );
    let v2_state = channel_state(v2.clone());
    let v3_state = channel_state(v3.clone());

    // ── Circuits (each built once). ──
    let binding_circuit = PostCloseClaimCircuit::<F, C, D>::new_late_binding();
    let del_binding_witness = binding_over(&base, &v3, DEL_SLOT, del_address());
    let receive = receive_fixture(&del_binding_witness);
    let signed_head: &SignedHeadCircuit<F, C, D> = &signed_head_fixture().circuit;
    let late = LateIncomingCircuit::<F, C, D>::new_with_signed_head(
        &receive.balance_vd,
        &receive.spend_vd,
        &binding_circuit.data.verifier_data(),
        &signed_head.verifier_data(),
    );
    let late_vd = late.data.verifier_data();
    println!(
        "MEASURE late_incoming_circuit v3 degree=2^{} public_inputs={} (binding 2^{}, signed head 2^{})",
        late.data.common.degree_bits(),
        late.data.common.num_public_inputs,
        binding_circuit.data.common.degree_bits(),
        signed_head.data.common.degree_bits(),
    );
    // Circuit-size budget. The builder's own count excludes what `build` adds (the keccak STARK
    // verifier of the receive step's chain entry, ZK blinding), so the version-1 shape is built
    // too, with the same keys, and the padded degrees are compared.
    let (gates, signed_head_gates) = late.gate_counts();
    println!(
        "MEASURE late_incoming_circuit builder gates before build: v3={gates}, signed-head \
         branch={signed_head_gates}; version-1 shape degree=2^{}",
        version_1_shape_degree_bits(
            &receive.balance_vd,
            &receive.spend_vd,
            &binding_circuit.data.verifier_data()
        )
    );
    assert_eq!(
        late.data.common.num_public_inputs,
        LATE_INCOMING_PUBLIC_INPUTS_LEN
    );

    // ── The reported freeze: no binding for Del under the closed head. ──
    let under_closed_head = binding_over(&base, &v1, DEL_SLOT, del_address());
    assert!(
        catch_unwind(AssertUnwindSafe(
            || binding_circuit.prove(&under_closed_head)
        ))
        .map(|r| r.is_err())
        .unwrap_or(true),
        "slot 3 is not active under H1(v1)"
    );

    // ── Del's binding over the signed head it joined on, and that head's proof. ──
    let del_binding = binding_circuit
        .prove(&del_binding_witness)
        .expect("Del's recipient binding over H1(v3)");
    let v3_proof = signed_head_proof(&v3_state, &keys);
    let v3_pis =
        SignedHeadPublicInputs::from_u64_slice(&v3_proof.public_inputs.to_u64_vec()).unwrap();
    assert_eq!(v3_pis.balance_state_h1, h1_v3);
    assert_eq!(v3_pis.member_set_commitment, registered);

    // 1. SIGNED-HEAD MODE, honest. L1 accepts it although the channel closed on v1.
    let claim = late
        .prove_with_signed_head(&receive.witness, &del_binding, &receive.extended, &v3_proof)
        .expect("late-incoming proof over the signed head");
    late.data.verify(claim.clone()).expect("verify");
    let limbs = claim.public_inputs.to_u64_vec();
    let statement = LateIncomingPublicInputs::from_u64_slice(&limbs).unwrap();
    assert_eq!(limbs.len(), 75);
    assert_eq!(limbs[66], 3);
    assert_eq!(
        LateIncomingPublicInputs::signed_head_member_set(&limbs).unwrap(),
        Some(registered)
    );
    // hunt-2 T1-7: the statement names the deployment of the signed head (limbs 67..75); the
    // fixture head lives on the devnet deployment, which is L1's here.
    let l1_deployment = crate::common::channel::devnet_deployment();
    assert_eq!(v3_state.deployment, l1_deployment);
    assert_eq!(v3_pis.deployment, l1_deployment);
    assert_eq!(
        LateIncomingPublicInputs::signed_head_deployment(&limbs).unwrap(),
        Some(l1_deployment)
    );
    assert_eq!(limbs[67..75], l1_deployment.to_u64_vec()[..]);
    assert_eq!(statement.channel_id as u64, channel);
    assert_eq!(statement.final_balance_state_h1, h1_v3);
    assert_eq!(statement.recipient, del_address());
    assert_eq!(statement.amount, base.public_inputs.amount);
    assert_eq!(statement.token_index, base.public_inputs.token_index);
    assert_eq!(
        statement.receive_nullifier,
        receive.witness.update_private_state.nullifier
    );
    assert!(l1_recipient_head_rule(
        &limbs,
        h1_v1,
        registered,
        l1_deployment
    ));
    // Every signed-head limb, the version and the deployment word are authenticated by the proof.
    for offset in 58..LATE_INCOMING_PUBLIC_INPUTS_LEN {
        let mut forged = claim.clone();
        forged.public_inputs[offset] += F::ONE;
        assert!(late.data.verify(forged).is_err(), "public input {offset}");
    }

    // 2. CLOSED-HEAD MODE, honest: no signed-head proof, limbs 58..66 zero, and L1 applies the
    //    version-1 rule. For this payee that rule still refuses (the channel closed on v1), and it
    //    accepts exactly when the opened head IS the closed head.
    let closed_mode = late
        .prove(&receive.witness, &del_binding, &receive.extended)
        .expect("closed-head mode needs no signed-head proof");
    late.data.verify(closed_mode.clone()).expect("verify");
    let closed_limbs = closed_mode.public_inputs.to_u64_vec();
    assert_eq!(closed_limbs[66], 3);
    assert_eq!(closed_limbs[58..66], [0u64; 8]);
    assert_eq!(
        closed_limbs[67..75],
        [0u64; 8],
        "no deployment word in closed-head mode"
    );
    assert_eq!(
        LateIncomingPublicInputs::signed_head_member_set(&closed_limbs).unwrap(),
        None
    );
    assert_eq!(
        LateIncomingPublicInputs::signed_head_deployment(&closed_limbs).unwrap(),
        None
    );
    assert_eq!(closed_limbs[..58], limbs[..58], "same statement otherwise");
    assert!(!l1_recipient_head_rule(
        &closed_limbs,
        h1_v1,
        registered,
        l1_deployment
    ));
    assert!(l1_recipient_head_rule(
        &closed_limbs,
        h1_v3,
        registered,
        l1_deployment
    ));

    // 2b. hunt-2 T1-7: A SIGNED HEAD OF ANOTHER DEPLOYMENT. The same registered co-signers, with
    //     the same keys and the same channel id, signed this very balance state on another
    //     Rollup. Its member-set commitment is the registered one (IMCM is a hash of keys), its
    //     H1 is the one Del's binding opens, and under statement version 2 that was all L1 saw.
    //     The proof exists; its statement names the other deployment, and L1 refuses it.
    let other_deployment = crate::common::channel::deployment_digest(
        1,
        Address::from_u32_slice(&[0x1111_1111; 5]).unwrap(),
    );
    let mut foreign_state = v3_state.clone();
    foreign_state.deployment = other_deployment;
    let foreign_state = foreign_state.with_computed_digest();
    assert_ne!(foreign_state.digest, v3_state.digest);
    let foreign_proof = signed_head_proof(&foreign_state, &keys);
    let foreign_claim = late
        .prove_with_signed_head(
            &receive.witness,
            &del_binding,
            &receive.extended,
            &foreign_proof,
        )
        .expect("a true statement about a head of the other deployment");
    late.data.verify(foreign_claim.clone()).expect("verify");
    let foreign_limbs = foreign_claim.public_inputs.to_u64_vec();
    assert_eq!(
        LateIncomingPublicInputs::signed_head_member_set(&foreign_limbs).unwrap(),
        Some(registered),
        "the member set alone does not tell the two deployments apart"
    );
    assert_eq!(
        foreign_limbs[..67],
        limbs[..67],
        "identical up to the deployment word"
    );
    assert_eq!(
        LateIncomingPublicInputs::signed_head_deployment(&foreign_limbs).unwrap(),
        Some(other_deployment)
    );
    assert!(
        !l1_recipient_head_rule(&foreign_limbs, h1_v1, registered, l1_deployment),
        "a head signed on another deployment is not late-claim authority here"
    );
    assert!(l1_recipient_head_rule(
        &foreign_limbs,
        h1_v1,
        registered,
        other_deployment
    ));

    // 3. The relaxed L1 branch cannot be reached without a verified signed head. (a) Mode bit set,
    //    dummy proof.
    assert!(
        refused(&late_vd, || late.prove_unchecked(
            &receive.witness,
            &del_binding,
            &receive.extended,
            None,
            true
        )),
        "signed-head mode with the dummy proof"
    );
    //    (b) Mode bit clear, real proof: fine for the prover only as closed-head mode, and the
    //        dummy key does not accept a real proof, so there is no proof at all.
    assert!(
        refused(&late_vd, || late.prove_unchecked(
            &receive.witness,
            &del_binding,
            &receive.extended,
            Some(&v3_proof),
            false
        )),
        "a real signed-head proof under the dummy key"
    );

    // 4. A signed head of ANOTHER channel of the same sig-cluster (channel id 8, same rows).
    let other_channel = {
        let mut bs = v3.clone();
        bs.channel_id = ChannelId::new(channel + 1).unwrap();
        channel_state(bs)
    };
    let other_proof = signed_head_proof(&other_channel, &keys);
    assert_eq!(
        SignedHeadPublicInputs::from_u64_slice(&other_proof.public_inputs.to_u64_vec())
            .unwrap()
            .member_set_commitment,
        registered,
        "same sig-cluster"
    );
    assert!(
        late.prove_with_signed_head(
            &receive.witness,
            &del_binding,
            &receive.extended,
            &other_proof
        )
        .is_err()
    );
    assert!(
        refused(&late_vd, || late.prove_unchecked(
            &receive.witness,
            &del_binding,
            &receive.extended,
            Some(&other_proof),
            true
        )),
        "a signed head of another channel"
    );

    // 5. The recipient binding does not open under the signed H1: v2 is a genuine N-of-N head of
    //    this channel, but the binding opens v3.
    let v2_proof = signed_head_proof(&v2_state, &keys);
    assert!(
        late.prove_with_signed_head(&receive.witness, &del_binding, &receive.extended, &v2_proof)
            .is_err()
    );
    assert!(
        refused(&late_vd, || late.prove_unchecked(
            &receive.witness,
            &del_binding,
            &receive.extended,
            Some(&v2_proof),
            true
        )),
        "binding H1 != signed head H1"
    );

    // 6. A head signed by FEWER than N. Two of the three co-signers cannot make a signed-head proof
    //    of v3 (`signed_head_circuit::tests`); what they can sign alone is their own 2-member head,
    //    in which they pair Del's key with an address of their choice. Assume the worst, that they
    //    also hold Del's Regev key, so the binding over their head proves. The late-incoming proof
    //    exists, but its limbs 58..66 are the commitment of the two signers, not of the registered
    //    set, and L1 refuses it: a payment is redirected only by a head ALL registered co-signers
    //    signed.
    let colluders = &keys[..2];
    let thief = Address::from_u32_slice(&[0xbad; 5]).unwrap();
    let forged_head = join_delegate(
        &head_without_delegate(channel, 2, 30),
        del_key_digest,
        thief,
    );
    let forged_state = channel_state(forged_head.clone());
    let forged_binding = binding_circuit
        .prove(&binding_over(&base, &forged_head, 2, thief))
        .expect("the binding only shows a leaf under the H1 it is given");
    let forged_head_proof = signed_head_proof(&forged_state, colluders);
    let forged_claim = late
        .prove_with_signed_head(
            &receive.witness,
            &forged_binding,
            &receive.extended,
            &forged_head_proof,
        )
        .expect("a statement about the colluders' own member set");
    let forged_limbs = forged_claim.public_inputs.to_u64_vec();
    assert_eq!(
        LateIncomingPublicInputs::from_u64_slice(&forged_limbs)
            .unwrap()
            .recipient,
        thief
    );
    assert_eq!(
        LateIncomingPublicInputs::signed_head_member_set(&forged_limbs).unwrap(),
        Some(registered_member_set(colluders))
    );
    assert!(!l1_recipient_head_rule(
        &forged_limbs,
        h1_v1,
        registered,
        l1_deployment
    ));
    //    Nor can they attach the genuine v3 proof (registered commitment) to their binding ...
    assert!(
        refused(&late_vd, || late.prove_unchecked(
            &receive.witness,
            &forged_binding,
            &receive.extended,
            Some(&v3_proof),
            true
        )),
        "the registered set's head with a binding over another H1"
    );
    //    ... or aggregate two signatures of the real v3 into a proof of it.
    let two_of_three = crate::circuits::channel::signed_head_circuit::SignedHeadWitness {
        head: v3_state.header(),
        member_pk_gs: colluders.iter().map(FalconKeys::pk_g).collect(),
        agg_proof: aggregate(v3_state.digest, colluders),
    };
    assert!(signed_head.prove(&two_of_three).is_err());
}
