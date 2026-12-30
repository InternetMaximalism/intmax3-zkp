//! Channel-layer end-to-end flow tests on the v2 (Regev) types.
//!
//! Flow mapping (detail2 §H-1, abstract2 §3): two channels — sender channel A (members
//! alice/bob/carol) and receiver channel B (members dave/erin/frank) — drive the full life cycle:
//!
//! 1. keygen + L1-anchored `regev_pk_root` (abstract2 §2.1)
//! 2. in-channel `ChannelTx` alice→bob with the mandatory E-1 channelTxZKP (§3.1/§3.2)
//! 3. inter-channel send alice→dave: E-2 channelUpdateZKP, signed small block with `H2 =
//!    tx_tree_root` and `state_commitment_root = H1'`, settled-tx-chain push (§3.3)
//! 4. fund import on channel B (confirmed incoming, balances untouched)
//! 5. receiver bundle apply on channel B: public homomorphic add + E-2 re-verification with the
//!    sender-side witness ciphertexts (§3.4 flowReceive3)
//! 6. balance refresh: dave re-encrypts his accumulated slot, `pending_adds → 0` (detail2 §B-3,
//!    deviation D3)
//! 7. close: `CloseWithdrawal` + `CloseIntent` carrying `final_state_version` +
//!    `final_settled_tx_chain` (§3.5). The FULL P7 `ChannelCloseCircuit` (H1 recompute + recursive
//!    balance-proof verification + 3 real SPHINCS+ member signatures) is proven for channel A's
//!    post-in-channel state, whose settled_tx_chain is still genesis and therefore matches a REAL
//!    initial balance proof (the nonzero-chain close needs a base-layer balance flow whose chain
//!    leaves equal the channel-side ones — deferred to the full-stack integration)
//! 8. `WithdrawalClaim` via the E-3 decryption AIR (§3.5.4), `CancelClose` (§3.5.3) and
//!    `PostCloseIncomingClaim` (§3.5.5)
//!
//! plus the adversarial suite (missing ZKP / tampered slot / tx_tree_root == 0 / h2 mismatch /
//! H1 mismatch / version skip / pending_adds overflow / wrong chain leaf / prev-state replay /
//! cross-purpose proof / forged E-2 witness ciphertexts). All proofs run at
//! `RegevSecurityLevel::Test` with seeded RNGs; the expensive artifacts are built ONCE in a
//! shared `OnceLock` fixture and the negative tests tamper with clones, so the suite stays
//! bounded at one E-1 + one E-2 + one refresh proof (fixture) and two E-3 proofs + one plonky2
//! close proof (happy path).

use std::sync::OnceLock;

use plonky2::{
    field::{goldilocks_field::GoldilocksField, types::PrimeField64},
    plonk::config::PoseidonGoldilocksConfig,
};
use rand010::{SeedableRng, rngs::SmallRng};

use crate::{
    circuits::channel::{
        cancel_close_pis::CancelCloseWitness,
        close_circuit::{ChannelCloseFullWitness, test_fixture as close_fixture},
        close_pis::{
            CHANNEL_CLOSE_PUBLIC_INPUTS_LEN, ChannelClosePublicInputs, ChannelCloseWitness,
        },
        post_close_claim_pis::PostCloseClaimWitness,
        state_update_verifier::{
            BalanceRefreshUpdateWitness, ChannelProofEnvelope, ChannelProofVerifier,
            ChannelStateUpdateError, ChannelStateUpdatePublicInputs,
            InChannelTransferUpdateWitness, InterChannelFundImportUpdateWitness,
            InterChannelSendUpdateWitness, ReceiverBundleApplyUpdateWitness,
        },
        withdrawal_claim_pis::WithdrawalClaimWitness,
    },
    common::{
        balance_state::{BalanceState, settled_tx_chain_push, tx_leaf_hash},
        channel::{
            ChannelFund, ChannelId, ChannelMember, ChannelRecord, ChannelState, ChannelStatus,
            ChannelTransitionKind, ChannelTx, CloseIntent, CloseWithdrawal, InterChannelTx,
            MemberSignature, MerkleInclusionProof, PostCloseIncomingClaim, ProofBackend,
            ReceiverBalanceDelta, SignedSmallBlock, SmallBlockRootMessage, TransitionProofRole,
            WithdrawalClaim,
        },
    },
    ethereum_types::{
        address::Address, bytes32::Bytes32, u32limb_trait::U32LimbTrait as _, u256::U256,
    },
    regev::{
        MAX_HOMO_ADDS_BEFORE_REFRESH, RealRegevProofVerifier, RegevPk, RegevSecurityLevel, RegevSk,
        add_ciphertexts, channel_keygen, decrypt_amount, encrypt_amount, prove_balance_refresh,
        prove_channel_tx_decrypted, prove_channel_update_decrypted, prove_withdraw_claim,
    },
};

const D: usize = 2;
type F = GoldilocksField;
type C = PoseidonGoldilocksConfig;

const LEVEL: RegevSecurityLevel = RegevSecurityLevel::Test;
const VERIFIER: RealRegevProofVerifier = RealRegevProofVerifier { level: LEVEL };

/// alice → bob (hidden) in-channel amount.
const IN_CHANNEL_AMOUNT: u64 = 7;
/// alice → dave (public) inter-channel amount.
const INTER_CHANNEL_AMOUNT: u64 = 5;
/// Active member count for this e2e flow (pad-to-MAX D6: 3 active members per channel, the rest
/// padding slots).
const E2E_ACTIVE: usize = 3;
/// Genesis balances of channel A: alice / bob / carol (the 3 active members).
const A_GENESIS: [u64; E2E_ACTIVE] = [50, 10, 30];
/// Genesis balances of channel B: dave / erin / frank.
const B_GENESIS: [u64; E2E_ACTIVE] = [10, 20, 30];

/// Pad an active prefix of Regev pubkeys to the full MAX_CHANNEL_MEMBERS array (padding =
/// `RegevPk::padding()`, pad-to-MAX D6).
fn pad_pks(active: &[RegevPk]) -> Vec<RegevPk> {
    active.to_vec()
}

/// Pad an active prefix of member pubkey hashes to the full MAX_CHANNEL_MEMBERS array (padding =
/// `Bytes32::default()`).
fn pad_hashes(active: &[Bytes32]) -> Vec<Bytes32> {
    active.to_vec()
}

/// Transport-level (Plonky2 intmax) proof verifier for this flow.
///
/// INTENTIONALLY SIMPLE: the intmax transport proof is a BASE-layer artifact whose real
/// verification lives in the balance/validity circuit tests (plan §P5/§P6); at the channel
/// witness layer the binding under test is structural (role/backend tags are enforced by
/// `verify_proof` before this is called, and the envelope bytes must match the signed
/// `InterChannelTx.transport_proof`). This mirrors the fixed-behavior helper pattern that
/// CLAUDE.md explicitly allows in tests.
struct StructuralTransportVerifier;

impl ChannelProofVerifier for StructuralTransportVerifier {
    fn verify(
        &self,
        proof: &ChannelProofEnvelope,
        _public_inputs: &ChannelStateUpdatePublicInputs,
    ) -> Result<(), ChannelStateUpdateError> {
        if !proof.proof.is_empty() {
            return Err(ChannelStateUpdateError::ProofVerification(
                "retired transport proof must be empty".to_string(),
            ));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Fixture helpers (patterns carried over from the SIS-era flow, on the new types)
// ---------------------------------------------------------------------------

/// A member's SPHINCS+ pubkey hash, deterministic in (channel_id, member value). One key per
/// member: this IS the member identity (no KeyId/UserId).
fn user(channel_id: ChannelId, value: u64) -> Bytes32 {
    member_keys(channel_id, value).pk_g()
}

/// The full key set behind `user(channel_id, value)`: a real Falcon identity (so a channel head
/// can carry real N-of-N signatures), a hash-signature key (the sender signature of an
/// inter-channel tx) — deterministic in `(channel_id, value)` and generated once.
fn member_keys(
    channel_id: ChannelId,
    value: u64,
) -> std::sync::Arc<crate::wallet_core::MemberKeys> {
    static KEYS: OnceLock<
        std::sync::Mutex<
            std::collections::HashMap<(u64, u64), std::sync::Arc<crate::wallet_core::MemberKeys>>,
        >,
    > = OnceLock::new();
    let mut keys = KEYS.get_or_init(Default::default).lock().unwrap();
    keys.entry((channel_id.as_u64(), value))
        .or_insert_with(|| {
            let mut rng = rand010::rngs::StdRng::seed_from_u64(
                0x6b65_7900_0000_0000 ^ (channel_id.as_u64() << 32) ^ value,
            );
            std::sync::Arc::new(crate::wallet_core::MemberKeys::generate(&mut rng))
        })
        .clone()
}

/// Anchor the record's `member_pubkeys_root` to its members' real `(pk_g, pk_b, regev_pk)`
/// leaves and return the `pk_b` list in slot order (`InterChannelSendUpdateWitness::
/// member_pk_bs`). `member_values[slot]` is the `user(...)` value of the slot.
fn anchor_member_root(
    record: &mut ChannelRecord,
    member_values: [u64; E2E_ACTIVE],
    pks: &[RegevPk],
) -> Vec<Bytes32> {
    let members: Vec<crate::wallet_core::MemberInfo> = (0..E2E_ACTIVE)
        .map(|slot| crate::wallet_core::MemberInfo {
            slot: slot as u32,
            pk_g: record.member_pk_gs[slot],
            pk_b: member_keys(record.channel_id, member_values[slot]).pk_b(),
            regev_pk: pks[slot].clone(),
        })
        .collect();
    record.member_pubkeys_root = crate::wallet_core::member_pubkeys_root(record, &members).unwrap();
    members.iter().map(|member| member.pk_b).collect()
}

/// Replace the structural placeholders of `state` with the members' REAL Falcon signatures.
fn sign_head(state: &mut ChannelState, member_values: [u64; E2E_ACTIVE]) {
    state.member_signatures = (0..E2E_ACTIVE)
        .map(|slot| {
            crate::wallet_core::sign_state(
                &member_keys(state.channel_id, member_values[slot]),
                slot as u8,
                state,
            )
            .unwrap()
        })
        .collect();
}

/// The canonical base transfer of a C2C descriptor in this module (token 0, zero salt), its
/// commitment, the root of its 1-leaf `TxV2` tree at base nonce 1 and the leaf's inclusion.
fn c2c_tx_tree(
    source: ChannelId,
    destination: ChannelId,
    tx_leaf: Bytes32,
    amount: u64,
) -> (
    Bytes32,
    Bytes32,
    crate::common::trees::tx_v2_tree::TxV2MerkleProof,
) {
    let transfer = crate::common::transfer::Transfer {
        recipient: crate::circuits::balance::common::recipient::calculate_recipient_from_user_id(
            destination,
            crate::common::salt::Salt::default(),
        ),
        token_index: 0,
        amount: u256_from_u64(amount),
        aux_data: tx_leaf,
    };
    let (_tx_v2, tree) = crate::wallet_core::inter_channel_tx_v2(source, &transfer, 1);
    (
        Bytes32::from(transfer.poseidon_hash()),
        Bytes32::from(tree.get_root()),
        tree.prove(source.as_u64()),
    )
}

/// Sign the inter-channel tx as its sender (detail2 §P-2).
fn sign_as_sender(tx: &mut InterChannelTx, sender_value: u64) {
    let keys = member_keys(tx.source_channel_id, sender_value);
    tx.sender_pk_b = keys.pk_b();
    tx.sender_hash_sig =
        crate::wallet_core::sign_channel_tx_sender(&keys, &tx.signing_digest(), LEVEL).unwrap();
}

/// The append of `leaf` at position 0 of an empty settled-tx accumulator: `(next root, proof)`.
fn first_accumulator_append(
    leaf: Bytes32,
) -> (
    Bytes32,
    crate::circuits::channel::state_update_verifier::AccumulatorAppendProof,
) {
    let mut tree = crate::wallet_core::default_settled_tx_accumulator();
    tree.push(leaf);
    (
        Bytes32::from(tree.get_root()),
        crate::circuits::channel::state_update_verifier::AccumulatorAppendProof::open(&tree, 0),
    )
}

fn bytes32_word(word: u32) -> Bytes32 {
    Bytes32::from_u32_slice(&[word, 0, 0, 0, 0, 0, 0, 0]).unwrap()
}

fn address_word(word: u32) -> Address {
    Address::from_u32_slice(&[0, 0, 0, 0, word]).unwrap()
}

/// Build an `E2E_ACTIVE`-member channel record (pad-to-MAX D6). `active_member_pubkey_hashes` are
/// the active prefix in slot order; padding slots are `Bytes32::default()`. `bp_member_slot`
/// selects the block proposer.
fn channel_record(
    channel_id: ChannelId,
    bp_member_slot: u8,
    active_member_pubkey_hashes: [Bytes32; E2E_ACTIVE],
    regev_pk_root: Bytes32,
) -> ChannelRecord {
    ChannelRecord {
        channel_id,
        member_count: E2E_ACTIVE as u8,
        delegate_count: 0,
        member_pk_gs: pad_hashes(&active_member_pubkey_hashes),
        member_pubkeys_root: bytes32_word(100 + channel_id.as_u64() as u32),
        set_version: 0,
        bp_member_slot,
        special_close_penalty: U256::from(9u32),
        close_freeze_nonce: 0,
        status: ChannelStatus::Active,
        regev_pk_root,
    }
}

fn signatures_for(record: &ChannelRecord) -> Vec<MemberSignature> {
    // pad-to-MAX D6: only the ACTIVE members (0..member_count) sign.
    record
        .member_pk_gs
        .iter()
        .enumerate()
        .take(record.member_count as usize)
        .map(|(idx, hash)| MemberSignature {
            member_slot: idx as u8,
            pk_g: *hash,
            signature: crate::common::channel::structural_cosign_placeholder(1 + idx as u8),
        })
        .collect()
}

fn state_update_envelope(proof: Vec<u8>) -> ChannelProofEnvelope {
    ChannelProofEnvelope {
        role: TransitionProofRole::ChannelStateUpdate,
        backend: ProofBackend::Plonky3,
        proof,
    }
}

fn transport_envelope() -> ChannelProofEnvelope {
    ChannelProofEnvelope {
        role: TransitionProofRole::IntmaxTransport,
        backend: ProofBackend::Plonky2,
        proof: vec![],
    }
}

/// Genesis channel state: fresh encryptions of the initial balances, `settled_tx_chain = 0`,
/// `state_version = 0`, `pending_adds = [0; 3]` (abstract2 §2.1).
fn genesis_state(
    rng: &mut SmallRng,
    record: &ChannelRecord,
    pks: &[RegevPk],
    balances: [u64; E2E_ACTIVE],
    fund_amount: u32,
    nullifier_root: Bytes32,
) -> (ChannelState, [crate::regev::AmountWitness; E2E_ACTIVE]) {
    let enc: Vec<_> = (0..E2E_ACTIVE)
        .map(|i| encrypt_amount(rng, &pks[i], balances[i]).unwrap())
        .collect();
    let mut enc = enc.into_iter();
    let (ct0, w0) = enc.next().unwrap();
    let (ct1, w1) = enc.next().unwrap();
    let (ct2, w2) = enc.next().unwrap();
    let state = ChannelState {
        channel_id: record.channel_id,
        epoch: 1,
        small_block_number: 0,
        close_freeze_nonce: 0,
        channel_fund: ChannelFund {
            channel_id: record.channel_id,
            amounts: ChannelFund::single_token_amounts(U256::from(fund_amount)),
            intmax_state_root: bytes32_word(200 + fund_amount),
        },
        balance_state: BalanceState {
            channel_id: record.channel_id,
            member_count: E2E_ACTIVE as u8,
            delegate_count: 0,
            enc_balances: BalanceState::pad_enc_balances_token0(&[ct0, ct1, ct2]),
            regev_pk_digests: BalanceState::pad_regev_pk_digests(
                &(0..E2E_ACTIVE)
                    .map(|i| Bytes32::from(pks[i].poseidon_digest()))
                    .collect::<Vec<_>>(),
            ),
            // B-1b: nonzero per-active-slot exit addresses (validate() rejects zero actives);
            // carried UNCHANGED by every later state in this flow.
            recipients: BalanceState::pad_recipients(
                &(0..E2E_ACTIVE)
                    .map(|i| {
                        crate::ethereum_types::address::Address::from_u32_slice(
                            &[0x7E57_0000u32.wrapping_add(i as u32); 5],
                        )
                        .unwrap()
                    })
                    .collect::<Vec<_>>(),
            ),
            settled_tx_chain: Bytes32::default(),
            settled_tx_accumulator_root: Bytes32::from(
                crate::wallet_core::default_settled_tx_accumulator().get_root(),
            ),
            state_version: 0,
            pending_adds: BalanceState::pad_pending_adds_token0(&[0; E2E_ACTIVE]),
            token_registry: BalanceState::single_token_registry(0),
            token_count: 1,
        },
        h2_tag: Bytes32::default(),
        shared_native_nullifier_root: nullifier_root,
        unallocated_confirmed_incoming: U256::zero(),
        prev_digest: Bytes32::default(),
        deployment: crate::common::channel::devnet_deployment(),
        digest: Bytes32::default(),
        member_signatures: signatures_for(record),
    }
    .with_computed_digest();
    (state, [w0, w1, w2])
}

/// The settled-tx-chain entries of one canonical C2C transfer (token 0, zero transfer salt, base
/// nonce 1, as every descriptor in this module): `(the source's IMTS entry, the destination's
/// IMTR entry)`. Rebuilt here from the base-layer objects, independently of
/// `InterChannelTx::settled_send_entry` / `settled_receive_entry`, which the gates under test
/// call (Immunefi #105989 / #106841).
fn c2c_chain_entries(
    source: ChannelId,
    destination: ChannelId,
    tx_leaf: Bytes32,
    amount: u64,
) -> (Bytes32, Bytes32) {
    use crate::{
        circuits::balance::common::recipient::calculate_recipient_from_user_id,
        common::{
            balance_state::{settled_receive_entry, settled_send_entry_for_transfers},
            transfer::{SettledTransfer, Transfer},
        },
    };
    let transfer = Transfer {
        recipient: calculate_recipient_from_user_id(
            destination,
            crate::common::salt::Salt::default(),
        ),
        token_index: 0,
        amount: u256_from_u64(amount),
        aux_data: tx_leaf,
    };
    (
        settled_send_entry_for_transfers(&[transfer.clone()], 1),
        settled_receive_entry(&SettledTransfer::new(transfer, source, 0, 1)),
    )
}

fn u256_from_u64(value: u64) -> U256 {
    U256::from_u32_slice(&[0, 0, 0, 0, 0, 0, (value >> 32) as u32, value as u32]).unwrap()
}

// ---------------------------------------------------------------------------
// Shared flow fixture
// ---------------------------------------------------------------------------

/// All happy-path artifacts of the two-channel flow, built once. The witnesses already passed a
/// dry-run construction here; tests verify clones (happy path) or tampered clones (negatives),
/// so the proof generation count stays bounded.
struct FlowFixture {
    a_pks: Vec<RegevPk>,
    a_sks: Vec<RegevSk>,
    b_pks: Vec<RegevPk>,
    b_sks: Vec<RegevSk>,
    in_channel: InChannelTransferUpdateWitness,
    send: InterChannelSendUpdateWitness,
    import: InterChannelFundImportUpdateWitness,
    bundle: ReceiverBundleApplyUpdateWitness,
    refresh: BalanceRefreshUpdateWitness,
    tx_leaf: Bytes32,
    tx_tree_root: Bytes32,
}

fn flow() -> &'static FlowFixture {
    static FLOW: OnceLock<FlowFixture> = OnceLock::new();
    FLOW.get_or_init(build_flow)
}

fn build_flow() -> FlowFixture {
    let mut rng = SmallRng::seed_from_u64(0x9434);
    let a_id = ChannelId::new(5).unwrap();
    let b_id = ChannelId::new(7).unwrap();

    // Channel A: alice (key 10, slot 0), bob (key 11, slot 1), carol (key 12, slot 2).
    let (a_pk0, a_sk0) = channel_keygen(&mut rng);
    let (a_pk1, a_sk1) = channel_keygen(&mut rng);
    let (a_pk2, a_sk2) = channel_keygen(&mut rng);
    let a_pks = pad_pks(&[a_pk0, a_pk1, a_pk2]);
    let mut sender_record = channel_record(
        a_id,
        0,
        [user(a_id, 10), user(a_id, 11), user(a_id, 12)],
        crate::regev::channel_regev_pk_root(&a_pks),
    );
    let a_pk_bs = anchor_member_root(&mut sender_record, [10, 11, 12], &a_pks);

    // Channel B: dave (key 21, slot 0), erin (key 22, slot 1), frank (key 23, slot 2).
    let (b_pk0, b_sk0) = channel_keygen(&mut rng);
    let (b_pk1, b_sk1) = channel_keygen(&mut rng);
    let (b_pk2, b_sk2) = channel_keygen(&mut rng);
    let b_pks = pad_pks(&[b_pk0, b_pk1, b_pk2]);
    let receiver_record = channel_record(
        b_id,
        0,
        [user(b_id, 21), user(b_id, 22), user(b_id, 23)],
        crate::regev::channel_regev_pk_root(&b_pks),
    );

    let (a0, _a_genesis_witnesses) = genesis_state(
        &mut rng,
        &sender_record,
        &a_pks,
        A_GENESIS,
        100,
        bytes32_word(402),
    );
    let (b0, _) = genesis_state(
        &mut rng,
        &receiver_record,
        &b_pks,
        B_GENESIS,
        200,
        bytes32_word(602),
    );

    // -- step (a): in-channel ChannelTx alice -> bob, amount 7 (abstract2 §3.1/§3.2) ----------
    // The sender re-encrypts their own slot (50 - 7 = 43) and proves the decrypted E-1 over
    // (before, enc_amount, after); the recipient slot is the PUBLIC homomorphic sum.
    let enc_amount = encrypt_amount(&mut rng, &a_pks[1], IN_CHANNEL_AMOUNT).unwrap();
    let alice_after_tx =
        encrypt_amount(&mut rng, &a_pks[0], A_GENESIS[0] - IN_CHANNEL_AMOUNT).unwrap();
    let bob_after = add_ciphertexts(&a0.balance_state.enc_balances[1][0], &enc_amount.0).unwrap();
    let e1_proof = prove_channel_tx_decrypted(
        LEVEL,
        &a_pks[0],
        &a_sk0,
        &a_pks[1],
        &a0.balance_state.enc_balances[0][0],
        (&enc_amount.0, &enc_amount.1),
        (&alice_after_tx.0, &alice_after_tx.1),
    )
    .unwrap();

    let a1 = ChannelState {
        epoch: 2,
        balance_state: BalanceState {
            channel_id: a_id,
            member_count: E2E_ACTIVE as u8,
            delegate_count: 0,
            enc_balances: BalanceState::pad_enc_balances_token0(&[
                alice_after_tx.0.clone(),
                bob_after,
                a0.balance_state.enc_balances[2][0].clone(),
            ]),
            regev_pk_digests: a0.balance_state.regev_pk_digests.clone(),
            // B-1b: recipients are carried UNCHANGED across a transition.
            recipients: a0.balance_state.recipients.clone(),
            settled_tx_chain: a0.balance_state.settled_tx_chain,
            settled_tx_accumulator_root: a0.balance_state.settled_tx_accumulator_root,
            state_version: 1,
            pending_adds: BalanceState::pad_pending_adds_token0(&[0, 1, 0]),
            token_registry: BalanceState::single_token_registry(0),
            token_count: 1,
        },
        prev_digest: a0.digest,
        ..a0.clone()
    }
    .with_computed_digest();

    let channel_tx = ChannelTx {
        token_slot: 0,
        recipient_pk_g: user(a_id, 11),
        enc_amount: enc_amount.0.clone(),
        nonce: bytes32_word(777),
        channel_tx_zkp: state_update_envelope(e1_proof),
        sender_pk_g: user(a_id, 10),
        sender_hash_sig: vec![1, 2, 3],
        sender_pk_b: user(a_id, 40),
    };
    let in_channel = InChannelTransferUpdateWitness {
        channel_record: sender_record.clone(),
        regev_pks: a_pks.clone(),
        prev_state: a0,
        next_state: a1.clone(),
        channel_tx,
        sender_index: 0,
        recipient_index: 1,
        recipient_sk: None,
        expected_amount: None,
    };

    // -- step (b): inter-channel send alice -> dave, public amount 5 (abstract2 §3.3) ---------
    // Sender rebind (43 - 5 = 38) + own-key delta + receiver-key delta, all bound by ONE E-2.
    let alice_after_send = encrypt_amount(
        &mut rng,
        &a_pks[0],
        A_GENESIS[0] - IN_CHANNEL_AMOUNT - INTER_CHANNEL_AMOUNT,
    )
    .unwrap();
    let sender_delta = encrypt_amount(&mut rng, &a_pks[0], INTER_CHANNEL_AMOUNT).unwrap();
    let receiver_delta = encrypt_amount(&mut rng, &b_pks[0], INTER_CHANNEL_AMOUNT).unwrap();
    let e2_proof = prove_channel_update_decrypted(
        LEVEL,
        &a_pks[0],
        &a_sk0,
        &b_pks[0],
        &alice_after_tx.0,
        (&alice_after_send.0, &alice_after_send.1),
        (&sender_delta.0, &sender_delta.1),
        (&receiver_delta.0, &receiver_delta.1),
        INTER_CHANNEL_AMOUNT,
        // Base token_index (TM-6): the genesis token — both channels' registries map it to
        // local slot 0.
        0,
    )
    .unwrap();

    // The chain leaf binds sender id + receiver id + both hidden delta digests (detail2 §C-6).
    let tx_leaf = tx_leaf_hash(
        user(a_id, 10),
        sender_delta.0.digest(),
        user(b_id, 21),
        Bytes32::from(b_pks[0].poseidon_digest()),
        receiver_delta.0.digest(),
    );
    // H2 is the root of the canonical 1-leaf TxV2 tree of this transfer.
    let (transfer_commitment, tx_tree_root, tx_v2_merkle_proof) =
        c2c_tx_tree(a_id, b_id, tx_leaf, INTER_CHANNEL_AMOUNT);
    let tx_hash =
        crate::common::channel::inter_channel_tx_hash(a_id, b_id, 0, tx_tree_root, tx_leaf);
    let (a2_accumulator_root, a2_accumulator_append) = first_accumulator_append(tx_hash);
    let (send_entry, receive_entry) = c2c_chain_entries(a_id, b_id, tx_leaf, INTER_CHANNEL_AMOUNT);

    let mut a2 = ChannelState {
        epoch: 3,
        small_block_number: 1,
        channel_fund: ChannelFund {
            amounts: ChannelFund::single_token_amounts(
                a1.channel_fund.amounts[0] - u256_from_u64(INTER_CHANNEL_AMOUNT),
            ),
            ..a1.channel_fund.clone()
        },
        balance_state: BalanceState {
            channel_id: a_id,
            member_count: E2E_ACTIVE as u8,
            delegate_count: 0,
            enc_balances: BalanceState::pad_enc_balances_token0(&[
                alice_after_send.0.clone(),
                a1.balance_state.enc_balances[1][0].clone(),
                a1.balance_state.enc_balances[2][0].clone(),
            ]),
            regev_pk_digests: a1.balance_state.regev_pk_digests.clone(),
            // B-1b: recipients are carried UNCHANGED across a transition.
            recipients: a1.balance_state.recipients.clone(),
            settled_tx_chain: settled_tx_chain_push(a1.balance_state.settled_tx_chain, send_entry),
            settled_tx_accumulator_root: a2_accumulator_root,
            state_version: 2,
            pending_adds: a1.balance_state.pending_adds.clone(),
            token_registry: BalanceState::single_token_registry(0),
            token_count: 1,
        },
        // detail2 §C-2: the send version is finalized with H2 = own small block tx_tree_root.
        h2_tag: tx_tree_root,
        shared_native_nullifier_root: bytes32_word(412),
        prev_digest: a1.digest,
        ..a1.clone()
    }
    .with_computed_digest();
    // The source head carries its members' REAL signatures: the destination's import and
    // bundle witnesses verify them N-of-N.
    sign_head(&mut a2, [10, 11, 12]);

    let signed_small_block = SignedSmallBlock {
        message: SmallBlockRootMessage {
            channel_id: a_id,
            bp_member_slot: 0,
            bp_pk_g: user(a_id, 10),
            small_block_number: 1,
            prev_small_block_root: bytes32_word(300),
            tx_tree_root,
            // detail2 §C-7: state_commitment_root IS H1' of the post-debit balance state.
            state_commitment_root: a2.balance_state.h1(),
            medium_epoch_hint: 0,
            close_freeze_nonce: 0,
        },
        signatures: signatures_for(&sender_record),
        aggregated_signature_proof: vec![],
        medium_block_number: 0,
        confirmation_proof: vec![],
    };
    let transport = transport_envelope();
    let mut inter_channel_tx = InterChannelTx {
        tx_inclusion_proof: MerkleInclusionProof::default(),
        signed_small_block,
        sender_delta_ct: sender_delta.0.clone(),
        source_channel_id: a_id,
        destination_channel_id: b_id,
        token_index: 0,
        base_nonce: 1,
        destination_base_transfer_salt: crate::common::salt::Salt::default(),
        source_pk_g: user(a_id, 10),
        seal: Bytes32::default(),
        // TM-16: the REAL token-bearing tx_hash (the witnesses now refuse a descriptor whose
        // carried hash is not the recompute over its own fields).
        tx_hash,
        intmax_transfer_commitment: transfer_commitment,
        recipient_memo: vec![],
        receiver_deltas: vec![ReceiverBalanceDelta {
            receiver_pk_g: user(b_id, 21),
            receiver_regev_pk_digest: Bytes32::from(b_pks[0].poseidon_digest()),
            amount: receiver_delta.0.clone(),
        }],
        channel_update_zkp: state_update_envelope(e2_proof),
        transport_proof: transport.proof.clone(),
        sender_hash_sig: Vec::new(),
        sender_pk_b: Bytes32::default(),
    };
    sign_as_sender(&mut inter_channel_tx, 10);
    let send = InterChannelSendUpdateWitness {
        channel_record: sender_record,
        regev_pks: a_pks.clone(),
        destination_recipient_pk: b_pks[0].clone(),
        prev_state: a1,
        next_state: a2.clone(),
        inter_channel_tx: inter_channel_tx.clone(),
        amount: INTER_CHANNEL_AMOUNT,
        transport_proof: transport.clone(),
        member_pk_bs: a_pk_bs,
        aggregate_manifest: None,
        foreign_members: Vec::new(),
        accumulator_append: a2_accumulator_append,
    };

    // -- step (c): fund import on channel B (confirmed incoming; balances untouched) ----------
    let mut incoming_tree = crate::utils::trees::incremental_merkle_tree::IncrementalMerkleTree::<
        Bytes32,
    >::new(crate::wallet_core::SETTLED_TX_ACCUMULATOR_HEIGHT);
    incoming_tree.push(crate::common::balance_state::unapplied_incoming_leaf(
        inter_channel_tx.tx_hash,
    ));
    let incoming_proof = incoming_tree.prove(0);
    let pending_root = Bytes32::from(incoming_tree.get_root());
    incoming_tree.update(0, inter_channel_tx.tx_hash).unwrap();
    let applied_root = Bytes32::from(incoming_tree.get_root());
    let b1 = ChannelState {
        epoch: 2,
        small_block_number: 1,
        channel_fund: ChannelFund {
            amounts: ChannelFund::single_token_amounts(
                b0.channel_fund.amounts[0] + u256_from_u64(INTER_CHANNEL_AMOUNT),
            ),
            ..b0.channel_fund.clone()
        },
        balance_state: BalanceState {
            // One base receive folds the IMTR entry of the transfer carrying the tx leaf.
            settled_tx_chain: settled_tx_chain_push(
                b0.balance_state.settled_tx_chain,
                receive_entry,
            ),
            state_version: 1,
            settled_tx_accumulator_root: pending_root,
            ..b0.balance_state.clone()
        },
        shared_native_nullifier_root: bytes32_word(603),
        unallocated_confirmed_incoming: u256_from_u64(INTER_CHANNEL_AMOUNT),
        prev_digest: b0.digest,
        ..b0.clone()
    }
    .with_computed_digest();
    let import = InterChannelFundImportUpdateWitness {
        source_channel_record: send.channel_record.clone(),
        source_signed_head: a2.clone(),
        tx_v2_merkle_proof: tx_v2_merkle_proof.clone(),
        receiver_channel_record: receiver_record.clone(),
        prev_state: b0,
        next_state: b1.clone(),
        inter_channel_tx: inter_channel_tx.clone(),
        amount: INTER_CHANNEL_AMOUNT,
        transport_proof: transport,
        accumulator_append:
            crate::circuits::channel::state_update_verifier::AccumulatorAppendProof::open(
                &incoming_tree,
                0,
            ),
    };

    // -- step (d): receiver bundle apply on channel B (abstract2 §3.4 flowReceive3) -----------
    let dave_after =
        add_ciphertexts(&b1.balance_state.enc_balances[0][0], &receiver_delta.0).unwrap();
    let b2 = ChannelState {
        epoch: 3,
        balance_state: BalanceState {
            enc_balances: BalanceState::pad_enc_balances_token0(&[
                dave_after.clone(),
                b1.balance_state.enc_balances[1][0].clone(),
                b1.balance_state.enc_balances[2][0].clone(),
            ]),
            // The import already chained this logical receive; bundle application is not another
            // base settlement.
            regev_pk_digests: b1.balance_state.regev_pk_digests.clone(),
            settled_tx_chain: b1.balance_state.settled_tx_chain,
            settled_tx_accumulator_root: applied_root,
            state_version: 2,
            pending_adds: BalanceState::pad_pending_adds_token0(&[1, 0, 0]),
            token_registry: BalanceState::single_token_registry(0),
            token_count: 1,
            ..b1.balance_state.clone()
        },
        unallocated_confirmed_incoming: U256::zero(),
        prev_digest: b1.digest,
        ..b1.clone()
    }
    .with_computed_digest();
    let bundle = ReceiverBundleApplyUpdateWitness {
        incoming_tx_index: 0,
        incoming_tx_inclusion: incoming_proof,
        receiver_channel_record: receiver_record.clone(),
        regev_pks: b_pks.clone(),
        source_sender_pk: a_pks[0].clone(),
        // Witness-only sender-side ciphertexts shared off-chain (bound by the E-2 transcript).
        sender_before_ct: alice_after_tx.0.clone(),
        sender_after_ct: alice_after_send.0.clone(),
        source_pre_debit:
            crate::circuits::channel::state_update_verifier::SourcePreDebitOpening::of(
                &send.prev_state,
                0,
                0,
            ),
        source_channel_record: send.channel_record.clone(),
        source_signed_head: a2,
        tx_v2_merkle_proof,
        prev_state: b1,
        next_state: b2.clone(),
        inter_channel_tx,
        amount: INTER_CHANNEL_AMOUNT,
        recipient_index: 0,
        recipient_sk: None,
        expected_amount: None,
    };

    // -- step (e): balance refresh (detail2 §B-3 / D3): dave re-encrypts his accumulated slot --
    let (dave_refreshed, refresh_proof) =
        prove_balance_refresh(&mut rng, LEVEL, &b_pks[0], &b_sk0, &dave_after).unwrap();
    let b3 = ChannelState {
        epoch: 4,
        balance_state: BalanceState {
            enc_balances: BalanceState::pad_enc_balances_token0(&[
                dave_refreshed,
                b2.balance_state.enc_balances[1][0].clone(),
                b2.balance_state.enc_balances[2][0].clone(),
            ]),
            state_version: 3,
            pending_adds: BalanceState::pad_pending_adds_token0(&[0, 0, 0]),
            token_registry: BalanceState::single_token_registry(0),
            token_count: 1,
            ..b2.balance_state.clone()
        },
        prev_digest: b2.digest,
        ..b2.clone()
    }
    .with_computed_digest();
    let refresh = BalanceRefreshUpdateWitness {
        channel_record: receiver_record,
        regev_pks: b_pks.clone(),
        prev_state: b2,
        next_state: b3,
        member_index: 0,
        token_slot: 0,
        refresh_proof: state_update_envelope(refresh_proof),
    };

    FlowFixture {
        a_pks,
        a_sks: vec![a_sk0, a_sk1, a_sk2],
        b_pks,
        b_sks: vec![b_sk0, b_sk1, b_sk2],
        in_channel,
        send,
        import,
        bundle,
        refresh,
        tx_leaf,
        tx_tree_root,
    }
}

fn close_withdrawal_for(state: &ChannelState) -> CloseWithdrawal {
    CloseWithdrawal {
        channel_id: state.channel_id,
        final_channel_state_digest: state.digest,
        final_balance_state_h1: state.balance_state.h1(),
        intmax_state_root: state.channel_fund.intmax_state_root,
        burn_tx_hash: Bytes32::default(),
        burn_amount: state.channel_fund.amounts[0],
        zkp: vec![1, 2, 3],
    }
}

// ---------------------------------------------------------------------------
// Happy-path E2E
// ---------------------------------------------------------------------------

/// Full v2 life cycle (abstract2 §3 flows a–h), NATIVE layers: every state transition is
/// accepted by the corresponding witness verifier with the REAL Regev STARKs, the
/// chain/version/H2 bindings advance exactly as specified, and the close/claim layer reproduces
/// them on L1-facing digests. These flows all run on the multi-token v2 state layout.
///
/// The FULL CLOSE CIRCUIT proof over the same fixture lives in the split-out
/// `channel_full_close_circuit_proof_e2e` below (security-review MINOR 5), re-enabled with the
/// multitoken Phase 2 gadget migration.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn channel_native_regev_full_flow_e2e() {
    let f = flow();
    let transport_verifier = StructuralTransportVerifier;
    let b_id = ChannelId::new(7).unwrap();

    // (a) In-channel ChannelTx alice -> bob, verified first as a non-recipient co-signer
    // (no secret key: E-1 + public recomputation only)…
    let pis = f.in_channel.verify(&VERIFIER).unwrap();
    assert_eq!(pis.kind, ChannelTransitionKind::InChannelTransfer);
    assert_eq!(pis.amount, 0, "in-channel amounts stay hidden");
    assert_eq!((pis.prev_state_version, pis.next_state_version), (0, 1));
    assert_eq!(
        pis.h2_tag,
        Bytes32::default(),
        "H2 = 0 is the in-channel tag"
    );
    assert_eq!(
        pis.prev_settled_tx_chain, pis.next_settled_tx_chain,
        "in-channel transfers never advance the settled-tx chain"
    );
    assert_eq!(
        f.in_channel.next_state.balance_state.pending_adds[..E2E_ACTIVE]
            .iter()
            .map(|row| row[0])
            .collect::<Vec<_>>(),
        [0, 1, 0]
    );
    // …then as the recipient (decryption check, abstract2 §3.1).
    let mut as_recipient = f.in_channel.clone();
    as_recipient.recipient_sk = Some(f.a_sks[1].clone());
    as_recipient.expected_amount = Some(IN_CHANNEL_AMOUNT);
    as_recipient.verify(&VERIFIER).unwrap();
    assert_eq!(
        decrypt_amount(
            &f.a_sks[1],
            &f.in_channel.next_state.balance_state.enc_balances[1][0]
        )
        .unwrap(),
        A_GENESIS[1] + IN_CHANNEL_AMOUNT,
        "bob's homomorphically credited slot decrypts to 10 + 7"
    );

    // (b) Inter-channel send alice -> dave.
    let pis = f.send.verify(&transport_verifier, &VERIFIER).unwrap();
    assert_eq!(pis.kind, ChannelTransitionKind::InterChannelSend);
    assert_eq!(
        pis.amount, INTER_CHANNEL_AMOUNT,
        "inter-channel amount is public"
    );
    assert_eq!((pis.prev_state_version, pis.next_state_version), (1, 2));
    assert_eq!(
        pis.h2_tag, f.tx_tree_root,
        "H2 = own small block tx_tree_root"
    );
    assert_eq!(f.send.inter_channel_tx.tx_leaf_hash().unwrap(), f.tx_leaf);
    let (send_entry, receive_entry) = c2c_chain_entries(
        f.send.inter_channel_tx.source_channel_id,
        f.send.inter_channel_tx.destination_channel_id,
        f.tx_leaf,
        INTER_CHANNEL_AMOUNT,
    );
    assert_eq!(
        pis.next_settled_tx_chain,
        settled_tx_chain_push(pis.prev_settled_tx_chain, send_entry),
        "the sender chain absorbs the IMTS entry of its base send"
    );
    // Immunefi #106841: the send and the receipt of ONE transfer are different chain steps,
    // and neither is the bare tx leaf both sides used to fold.
    assert_ne!(send_entry, receive_entry);
    assert_ne!(send_entry, f.tx_leaf);
    assert_ne!(receive_entry, f.tx_leaf);
    assert_eq!(
        decrypt_amount(
            &f.a_sks[0],
            &f.send.next_state.balance_state.enc_balances[0][0]
        )
        .unwrap(),
        A_GENESIS[0] - IN_CHANNEL_AMOUNT - INTER_CHANNEL_AMOUNT,
        "alice's rebound slot decrypts to 50 - 7 - 5"
    );

    // (c) Fund import on channel B.
    let pis = f.import.verify(&transport_verifier).unwrap();
    assert_eq!(pis.kind, ChannelTransitionKind::InterChannelFundImport);
    assert_eq!(pis.unallocated_after, u256_from_u64(INTER_CHANNEL_AMOUNT));
    assert_eq!(
        pis.next_settled_tx_chain,
        settled_tx_chain_push(pis.prev_settled_tx_chain, receive_entry),
        "the import chains the IMTR entry of the received base transfer"
    );

    // (d) Receiver bundle apply on channel B, first as a co-signer, then as dave (recipient).
    let pis = f.bundle.verify(&VERIFIER).unwrap();
    assert_eq!(pis.kind, ChannelTransitionKind::ReceiverBundleApply);
    assert_eq!((pis.prev_state_version, pis.next_state_version), (1, 2));
    assert_eq!(pis.h2_tag, Bytes32::default());
    assert_eq!(pis.unallocated_after, U256::zero());
    assert_eq!(
        pis.next_settled_tx_chain, pis.prev_settled_tx_chain,
        "the bundle does not double-count the import's base settlement"
    );
    assert_eq!(
        f.bundle.next_state.balance_state.pending_adds[..E2E_ACTIVE]
            .iter()
            .map(|row| row[0])
            .collect::<Vec<_>>(),
        [1, 0, 0]
    );
    let mut as_dave = f.bundle.clone();
    as_dave.recipient_sk = Some(f.b_sks[0].clone());
    as_dave.expected_amount = Some(INTER_CHANNEL_AMOUNT);
    as_dave.verify(&VERIFIER).unwrap();
    assert_eq!(
        decrypt_amount(
            &f.b_sks[0],
            &f.bundle.next_state.balance_state.enc_balances[0][0]
        )
        .unwrap(),
        B_GENESIS[0] + INTER_CHANNEL_AMOUNT,
        "dave's accumulated slot decrypts to 10 + 5"
    );

    // (e) Balance refresh: dave's slot is replaced by a fresh re-encryption, counter reset (D3).
    let pis = f.refresh.verify(&VERIFIER).unwrap();
    assert_eq!(pis.kind, ChannelTransitionKind::BalanceRefresh);
    assert_eq!((pis.prev_state_version, pis.next_state_version), (2, 3));
    assert_eq!(
        pis.prev_settled_tx_chain, pis.next_settled_tx_chain,
        "a refresh never advances the settled-tx chain"
    );
    assert_eq!(
        f.refresh.next_state.balance_state.pending_adds[..E2E_ACTIVE]
            .iter()
            .map(|row| row[0])
            .collect::<Vec<_>>(),
        [0, 0, 0]
    );
    let final_state = f.refresh.next_state.clone();
    assert_eq!(
        decrypt_amount(&f.b_sks[0], &final_state.balance_state.enc_balances[0][0]).unwrap(),
        B_GENESIS[0] + INTER_CHANNEL_AMOUNT,
        "the refreshed slot still decrypts to the same hidden balance"
    );

    // (f) Close on channel B: CloseWithdrawal + CloseIntent carry the v2 chain/version bindings.
    let close_tx = close_withdrawal_for(&final_state);
    let close_intent = CloseIntent::new(&final_state, &close_tx).unwrap();
    assert_eq!(close_intent.final_state_version, 3);
    assert_eq!(
        close_intent.final_settled_tx_chain,
        settled_tx_chain_push(Bytes32::default(), receive_entry),
        "the close intent pins one base settle event for channel B"
    );
    // IMCS identity stability: rebuilding the intent from the same state reproduces the ID.
    assert_eq!(
        close_intent.signing_digest(),
        CloseIntent::new(&final_state, &close_tx)
            .unwrap()
            .signing_digest()
    );
    // (g) WithdrawalClaim for dave: the E-3 decryption AIR opens his final slot publicly.
    let final_amount = B_GENESIS[0] + INTER_CHANNEL_AMOUNT;
    let dave_member = ChannelMember {
        pk_g: user(b_id, 21),
        member_slot: 0,
        // B-1b: the claim recipient MUST equal the cosigner-signed leaf-bound recipient at the
        // claimed slot (withdrawal_claim_pis fail-closes on a mismatch). Dave withdraws to the
        // address bound in his own signed slot-0 leaf, not an arbitrary one.
        l1_withdrawal_recipient: final_state.balance_state.recipients[0],
    };
    let dave_slot = final_state.balance_state.enc_balances[0][0].clone();
    let claim_proof =
        prove_withdraw_claim(LEVEL, &f.b_pks[0], &f.b_sks[0], &dave_slot, final_amount).unwrap();
    let withdrawal_claim = WithdrawalClaim {
        token_slot: 0,
        close_intent_digest: close_intent.signing_digest(),
        member_pk_g: dave_member.pk_g,
        l1_recipient: dave_member.l1_withdrawal_recipient,
        user_amount_ct: dave_slot,
        withdrawal_nullifier: WithdrawalClaim::derive_nullifier(
            close_intent.signing_digest(),
            Bytes32::from(f.b_pks[0].poseidon_digest()),
            0,
        ),
        claim_proof,
    };
    let withdrawal_witness = WithdrawalClaimWitness {
        close_intent: close_intent.clone(),
        close_tx,
        member: dave_member,
        claim: withdrawal_claim,
        final_balance_state: final_state.balance_state.clone(),
        member_index: 0,
        user_pk: f.b_pks[0].clone(),
        amount: final_amount,
    };
    let pis = withdrawal_witness.to_public_inputs(LEVEL).unwrap();
    assert_eq!(pis.amount, final_amount);
    assert_eq!(pis.final_balance_state_h1, final_state.balance_state.h1());

    // (h) CancelClose on channel A (CORRECTED statement, Phase C1): a member who tried to close a
    // STALE state is overridden because the members N-of-N kept operating at a HIGHER
    // state_version. The close was built off the post-in-channel state `a1` (version 1); the
    // members signed `f.send.next_state` (version 2 > 1, same era) ⇒ the close is superseded ⇒
    // cancel. This is a native `to_public_inputs` smoke test (the in-circuit version is exercised
    // in `cancel_close_circuit::tests`).
    let revived_state = f.send.next_state.clone();
    let stale_close_state = f.in_channel.next_state.clone();
    let stale_close_tx = close_withdrawal_for(&stale_close_state);
    let stale_close_intent = CloseIntent::new(&stale_close_state, &stale_close_tx).unwrap();
    assert!(
        revived_state.balance_state.state_version > stale_close_intent.final_state_version,
        "revived state must post-date the stale close"
    );
    let cancel_witness = CancelCloseWitness {
        revived_state,
        close_intent: stale_close_intent,
    };
    cancel_witness.to_public_inputs().unwrap();

    // …and PostCloseIncomingClaim on channel B: a late inbound delta is claimed directly on L1
    // with the E-3 proof over the signed receiver delta ciphertext (abstract2 §3.5.5).
    let late_delta_ct = f.send.inter_channel_tx.receiver_deltas[0].amount.clone();
    let late_claim_proof = prove_withdraw_claim(
        LEVEL,
        &f.b_pks[0],
        &f.b_sks[0],
        &late_delta_ct,
        INTER_CHANNEL_AMOUNT,
    )
    .unwrap();
    let post_close_claim = PostCloseIncomingClaim {
        close_intent_digest: close_intent.signing_digest(),
        incoming_tx_hash: f.send.inter_channel_tx.tx_hash,
        receiver_pk_g: user(b_id, 21),
        // B-1b: the claim recipient MUST equal the cosigner-signed leaf-bound recipient at the
        // receiver's slot (post_close_claim_pis fail-closes on a mismatch). Slot 0's leaf recipient
        // is carried from the bundle's final state into `closed_b_state` below.
        l1_recipient: f.bundle.next_state.balance_state.recipients[0],
        receiver_amount: late_delta_ct,
        shared_native_nullifier: bytes32_word(801),
        recipient_memo: f.send.inter_channel_tx.recipient_memo.clone(),
        claim_proof: late_claim_proof,
    };
    // Stage 3: the closed channel (B) final balance state. Its `regev_pk_digests[0]` is the
    // receiver's (b_pks[0]) Poseidon digest so the receiver-pk bind validates; the accumulator root
    // and H1 are exposed as PIs by `to_public_inputs`.
    let mut closed_b_state = f.bundle.next_state.balance_state.clone();
    closed_b_state.regev_pk_digests = BalanceState::pad_regev_pk_digests(&[
        Bytes32::from(f.b_pks[0].poseidon_digest()),
        Bytes32::from(f.b_pks[1].poseidon_digest()),
        Bytes32::from(f.b_pks[2].poseidon_digest()),
    ]);
    let post_close_witness = PostCloseClaimWitness {
        close_intent_digest: close_intent.signing_digest(),
        closed_channel_id: b_id,
        source_tx: f.send.inter_channel_tx.clone(),
        claim: post_close_claim,
        receiver_pk: f.b_pks[0].clone(),
        amount: INTER_CHANNEL_AMOUNT,
        final_balance_state: closed_b_state,
        receiver_member_index: 0,
    };
    let pis = post_close_witness.to_public_inputs(LEVEL).unwrap();
    assert_eq!(pis.amount, INTER_CHANNEL_AMOUNT);
}

/// The FULL P7 close circuit (detail2 §F-3, D4) proven for channel A at a1 — the
/// post-in-channel state of the shared flow fixture. Its settled_tx_chain is still genesis
/// (= 0x00…00; in-channel transfers never advance the chain), so the REAL initial balance proof
/// carries the matching `settled_tx_chain` / `channel_id` public inputs that the circuit
/// constrains against the close PIs. On top of the IMCH/IMCL checks and canonical IMCS identity,
/// the circuit
/// recomputes H1 from the witnessed ciphertext digests and binds the recursively verified
/// `FalconAggCircuit` proof carrying 3 REAL Falcon member signatures over the recomputed IMCH
/// digest (falcon-sig Phase 2).
// Multitoken Phase 2: the close circuit's h1 gadget now computes the v2 header/leaf, so this
// full close-circuit proof runs against the v2-signed flow state (ignore gate lifted). The
// native steps (a)-(h) run in `channel_native_regev_full_flow_e2e` above (MINOR 5 split).
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn channel_full_close_circuit_proof_e2e() {
    let f = flow();
    let a1 = f.in_channel.next_state.clone();
    let a1_close_tx = close_withdrawal_for(&a1);
    let a1_close_intent = CloseIntent::new(&a1, &a1_close_tx).unwrap();
    assert_eq!(a1_close_intent.final_settled_tx_chain, Bytes32::default());
    let expected_close_state_id = a1_close_intent.state_id();
    let close_fx = close_fixture::fixture();
    let t_balance = std::time::Instant::now();
    let initial_balance_proof = close_fx
        .balance_processor
        .prove_initial(
            a1.channel_id,
            crate::common::salt::Salt::rand(&mut rand::thread_rng()),
        )
        .unwrap();
    println!("[e2e] initial balance proof: {:?}", t_balance.elapsed());
    let (a1_member_auth, a1_agg_proof) = close_fixture::member_auth_for_digest(a1.digest, 0xe2ec);
    let close_witness: ChannelCloseFullWitness<F, C, D> = ChannelCloseFullWitness {
        close: ChannelCloseWitness {
            final_channel_state: a1.clone(),
            close_tx: a1_close_tx,
            close_intent: a1_close_intent,
        },
        final_balance_proof: initial_balance_proof,
        member_auth: a1_member_auth,
        agg_proof: a1_agg_proof,
    };
    let t_close = std::time::Instant::now();
    let close_proof = close_fx.close_circuit.prove(&close_witness).unwrap();
    println!("[e2e] full close proof: {:?}", t_close.elapsed());
    let limbs = close_proof.public_inputs[..CHANNEL_CLOSE_PUBLIC_INPUTS_LEN]
        .iter()
        .map(|value| value.to_canonical_u64())
        .collect::<Vec<_>>();
    let close_pis = ChannelClosePublicInputs::from_u64_slice(&limbs).unwrap();
    assert_eq!(
        close_pis.close_intent_digest, expected_close_state_id,
        "the proven circuit PI must equal Rust's canonical IMCS close-state ID"
    );
    close_fx.close_circuit.data.verify(close_proof).unwrap();
}

// ---------------------------------------------------------------------------
// Negative suite — every test states the security property it demonstrates
// ---------------------------------------------------------------------------

/// E-1 is MANDATORY (abstract2 §3.1): a `ChannelTx` whose proof envelope carries no bytes must
/// be refused by every co-signer — there is no "trust the sender" path for hidden amounts.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn in_channel_tx_without_zkp_is_rejected() {
    let mut witness = flow().in_channel.clone();
    witness.channel_tx.channel_tx_zkp.proof = vec![];
    assert!(matches!(
        witness.verify(&VERIFIER),
        Err(ChannelStateUpdateError::ProofVerification(_))
    ));
}

/// The receiving slot is recomputed publicly: crediting the delta twice (or anything other than
/// the exact homomorphic sum) is caught by every co-signer without any key material.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn bundle_apply_rejects_tampered_recipient_slot() {
    let mut witness = flow().bundle.clone();
    let double_credit = add_ciphertexts(
        &witness.next_state.balance_state.enc_balances[0][0],
        &witness.inter_channel_tx.receiver_deltas[0].amount,
    )
    .unwrap();
    witness.next_state.balance_state.enc_balances[0][0] = double_credit;
    witness.next_state = witness.next_state.clone().with_computed_digest();
    assert!(matches!(
        witness.verify(&VERIFIER),
        Err(ChannelStateUpdateError::InvalidCiphertextTransition(_))
    ));
}

/// TM-6 (multitoken Phase 2b, fail-closed on BOTH sides): a C2C descriptor whose base
/// `token_index` is NOT in the verifying channel's active registry is rejected by the SOURCE
/// send witness, the DESTINATION fund-import witness, and the DESTINATION bundle-apply witness.
/// (The signed IMI2 digest binds `token_index`, so a relay cannot doctor it either — this test
/// attacks the resolution itself.)
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn c2c_rejects_unregistered_token_index_on_both_sides() {
    // Source side.
    let mut witness = flow().send.clone();
    witness.inter_channel_tx.token_index = 999;
    assert!(matches!(
        witness.verify(&StructuralTransportVerifier, &VERIFIER),
        Err(ChannelStateUpdateError::InvalidAmountRelation(_))
    ));
    // Destination fund import.
    let mut witness = flow().import.clone();
    witness.inter_channel_tx.token_index = 999;
    assert!(matches!(
        witness.verify(&StructuralTransportVerifier),
        Err(ChannelStateUpdateError::InvalidAmountRelation(_))
    ));
    // Destination bundle apply.
    let mut witness = flow().bundle.clone();
    witness.inter_channel_tx.token_index = 999;
    assert!(matches!(
        witness.verify(&VERIFIER),
        Err(ChannelStateUpdateError::InvalidAmountRelation(_))
    ));
}

/// TM-6 (cross-token credit): on a TWO-token destination channel, a bundle apply whose next
/// state lands the credit at a DIFFERENT local position than the one the destination registry
/// resolves the descriptor's token_index to is rejected (the resolved position's recomputation
/// fails, and the wrong position trips the "others unchanged" leg).
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn bundle_apply_rejects_credit_at_wrong_local_position() {
    let mut witness = flow().bundle.clone();
    // Register a second token on BOTH sides of the transition (prev and next agree, so the
    // registry-immutability equality holds and validate() stays clean).
    for state in [&mut witness.prev_state, &mut witness.next_state] {
        state.balance_state.token_registry[1] = 55;
        state.balance_state.token_count = 2;
    }
    witness.prev_state = witness.prev_state.clone().with_computed_digest();
    witness.next_state.prev_digest = witness.prev_state.digest;
    // Move the credit from the resolved position 0 to position 1: revert position 0 to prev and
    // install the homomorphic sum at position 1 instead.
    let delta = witness.inter_channel_tx.receiver_deltas[0].amount.clone();
    witness.next_state.balance_state.enc_balances[0][0] =
        witness.prev_state.balance_state.enc_balances[0][0].clone();
    witness.next_state.balance_state.enc_balances[0][1] =
        add_ciphertexts(&witness.prev_state.balance_state.enc_balances[0][1], &delta).unwrap();
    witness.next_state.balance_state.pending_adds[0][0] = 0;
    witness.next_state.balance_state.pending_adds[0][1] = 1;
    witness.next_state = witness.next_state.clone().with_computed_digest();
    assert!(matches!(
        witness.verify(&VERIFIER),
        Err(ChannelStateUpdateError::InvalidCiphertextTransition(_))
    ));
}

/// IMCK structural re-check (multitoken Phase 2b, Phase 1 carried obligation): ONE C2C
/// descriptor can never credit TWO token positions of the recipient row — the type carries one
/// `token_index` and the bundle-apply witness proves every position except the resolved one
/// bit-identical. This is what keeps the unversioned per-tx IMCK post-close nullifier sound
/// (`PostCloseIncomingClaim::derive_shared_native_nullifier`).
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn receiver_bundle_apply_rejects_second_token_position_credit() {
    let mut witness = flow().bundle.clone();
    for state in [&mut witness.prev_state, &mut witness.next_state] {
        state.balance_state.token_registry[1] = 55;
        state.balance_state.token_count = 2;
    }
    witness.prev_state = witness.prev_state.clone().with_computed_digest();
    witness.next_state.prev_digest = witness.prev_state.digest;
    // Keep the VALID credit at the resolved position 0, and ALSO credit position 1.
    let delta = witness.inter_channel_tx.receiver_deltas[0].amount.clone();
    witness.next_state.balance_state.enc_balances[0][1] =
        add_ciphertexts(&witness.prev_state.balance_state.enc_balances[0][1], &delta).unwrap();
    witness.next_state = witness.next_state.clone().with_computed_digest();
    assert!(matches!(
        witness.verify(&VERIFIER),
        Err(ChannelStateUpdateError::InvalidCiphertextTransition(_))
    ));
}

/// TM-16 (obligations 1/2/5, multitoken Phase 5a): a token-RELABELED descriptor — the carried
/// `tx_hash` was anchored under token 0 but the descriptor's `token_index` says a DIFFERENT
/// (registered!) token 55 — is rejected by the source send witness AND both destination
/// witnesses via the token-bearing tx_hash recompute. Registry resolution alone would ACCEPT it
/// (55 is registered), so this isolates the TM-16 binding: the absorbed accumulator leaf can
/// never commit a different token than the one the gates resolved/credited. This is also the
/// gate leg of the cross-token double-credit defense: a SECOND, fully-consistent token-55
/// variant of the same debit (token-55 anchored hash) shares the token-free
/// `InterChannelTx::replay_identity` with the first credit, so the CLI/cosigner consumed ledger
/// (keyed on that identity) refuses it as a replay.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn c2c_rejects_token_relabeled_descriptor_on_all_gates() {
    // Source side: register 55 on the SOURCE channel so resolution succeeds, then relabel.
    let mut witness = flow().send.clone();
    for state in [&mut witness.prev_state, &mut witness.next_state] {
        state.balance_state.token_registry[1] = 55;
        state.balance_state.token_count = 2;
    }
    witness.prev_state = witness.prev_state.clone().with_computed_digest();
    witness.next_state.prev_digest = witness.prev_state.digest;
    witness.next_state = witness.next_state.clone().with_computed_digest();
    // Keep the §C-7 structural-atomicity binding intact (state_commitment_root == next h1), so
    // the failure isolates to the TM-16 tx_hash recompute.
    witness
        .inter_channel_tx
        .signed_small_block
        .message
        .state_commitment_root = witness.next_state.balance_state.h1();
    witness.inter_channel_tx.token_index = 55;
    assert!(matches!(
        witness.verify(&StructuralTransportVerifier, &VERIFIER),
        Err(ChannelStateUpdateError::InvalidSettledTxChain(_))
    ));
    // Destination fund import.
    let mut witness = flow().import.clone();
    for state in [&mut witness.prev_state, &mut witness.next_state] {
        state.balance_state.token_registry[1] = 55;
        state.balance_state.token_count = 2;
    }
    witness.prev_state = witness.prev_state.clone().with_computed_digest();
    witness.next_state.prev_digest = witness.prev_state.digest;
    witness.next_state = witness.next_state.clone().with_computed_digest();
    witness.inter_channel_tx.token_index = 55;
    assert!(matches!(
        witness.verify(&StructuralTransportVerifier),
        Err(ChannelStateUpdateError::InvalidSettledTxChain(_))
    ));
    // Destination bundle apply.
    let mut witness = flow().bundle.clone();
    for state in [&mut witness.prev_state, &mut witness.next_state] {
        state.balance_state.token_registry[1] = 55;
        state.balance_state.token_count = 2;
    }
    witness.prev_state = witness.prev_state.clone().with_computed_digest();
    witness.next_state.prev_digest = witness.prev_state.digest;
    witness.next_state = witness.next_state.clone().with_computed_digest();
    witness.inter_channel_tx.token_index = 55;
    assert!(matches!(
        witness.verify(&VERIFIER),
        Err(ChannelStateUpdateError::InvalidSettledTxChain(_))
    ));
}

/// Pass-2 Regev B1 (2026-10-16): the inter-channel debit and the fund import may move one fund
/// amount, never the fund's identity. A sender that wrote an arbitrary `intmax_state_root` into
/// the debit head made that head (and every successor) unclosable: the close circuit folds the
/// root into IMCH and L1 requires it to be finalized, while the posted debit had already raised
/// `lastPostedBlock`. Both gates now refuse a changed root.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn c2c_refuses_a_fund_root_change_on_send_and_import() {
    let foreign = bytes32_word(0x7007);

    let mut witness = flow().send.clone();
    witness.next_state.channel_fund.intmax_state_root = foreign;
    witness.next_state = witness.next_state.clone().with_computed_digest();
    let err = witness
        .verify(&StructuralTransportVerifier, &VERIFIER)
        .expect_err("a changed fund root must be refused at the source send gate");
    assert!(
        format!("{err:?}").contains("intmax_state_root"),
        "expected the fund-identity rejection, got {err:?}"
    );

    let mut witness = flow().import.clone();
    witness.next_state.channel_fund.intmax_state_root = foreign;
    witness.next_state = witness.next_state.clone().with_computed_digest();
    let err = witness
        .verify(&StructuralTransportVerifier)
        .expect_err("a changed fund root must be refused at the fund-import gate");
    assert!(
        format!("{err:?}").contains("intmax_state_root"),
        "expected the fund-identity rejection, got {err:?}"
    );
}

/// Negative (TM-16 obligation 1/5) — SYNTHETIC `tx_hash`: `tx_hash` is a DERIVED field, so a
/// descriptor carrying a value that is not `compute_tx_hash()` over its own fields (a builder that
/// invented an identifier, or one left over from a pre-TM-16 formula) must be refused at ALL THREE
/// inter-channel gates BEFORE the chain/accumulator absorbs it. Without this the anchored
/// accumulator leaf — the only artifact a post-close claim can open — would commit an attacker-
/// chosen value rather than the (source, dest, token, tx) tuple the gates actually validated.
///
/// The token-relabel negative above holds `tx_hash` fixed and moves `token_index`; this one holds
/// every resolvable field fixed and moves `tx_hash`, so the two cover both directions of the
/// equality. Each leg asserts on the TM-16 message text, not merely on the error VARIANT:
/// `InvalidSettledTxChain` is also raised by the plain chain-push check, and an assertion that
/// accepted either would pass for the wrong reason (the fund-import leg below re-derives the
/// pushed chain precisely so the earlier push check cannot be what fires).
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn c2c_rejects_synthetic_tx_hash_on_all_gates() {
    const TM16: &str = "token-bearing recompute";
    // Not the canonical fold of anything — the shape a stale/hand-written fixture takes.
    let synthetic = Bytes32::from_u32_slice(&[0, 0, 0, 0, 0, 0, 0, 0x502]).unwrap();

    // Source send: the source chain absorbs `tx_leaf`, so nothing but TM-16 can fire here.
    let mut witness = flow().send.clone();
    witness.inter_channel_tx.tx_hash = synthetic;
    let err = witness
        .verify(&StructuralTransportVerifier, &VERIFIER)
        .expect_err("synthetic tx_hash must be refused at the source send gate");
    assert!(
        matches!(&err, ChannelStateUpdateError::InvalidSettledTxChain(m) if m.contains(TM16)),
        "expected the TM-16 recompute rejection, got {err:?}"
    );

    // Destination fund import: its chain push absorbs the independently recomputed `tx_leaf`, so
    // changing only `tx_hash` leaves the chain check valid and isolates the TM-16 recompute gate.
    let mut witness = flow().import.clone();
    witness.inter_channel_tx.tx_hash = synthetic;
    let err = witness
        .verify(&StructuralTransportVerifier)
        .expect_err("synthetic tx_hash must be refused at the fund-import gate");
    assert!(
        matches!(&err, ChannelStateUpdateError::InvalidSettledTxChain(m) if m.contains(TM16)),
        "expected the TM-16 recompute rejection, got {err:?}"
    );

    // Destination bundle apply leaves the settle chain unchanged. Since the Stage-3 accumulator
    // consumption (`require_incoming_application`) runs before the TM-16 recompute on this leg, a
    // synthetic tx_hash is refused there first: the IMUI leaf under the witnessed path is
    // `unapplied_incoming_leaf(real tx_hash)`, not of the synthetic value. Either rejection is
    // the authenticated-leaf gate; the TM-16 gate itself is pinned on the send and import legs.
    let mut witness = flow().bundle.clone();
    witness.inter_channel_tx.tx_hash = synthetic;
    let err = witness
        .verify(&VERIFIER)
        .expect_err("synthetic tx_hash must be refused at the bundle-apply gate");
    const IMUI_GATE: &str = "exactly one authenticated unapplied incoming leaf";
    assert!(
        matches!(&err, ChannelStateUpdateError::InvalidSettledTxChain(m)
            if m.contains(TM16) || m.contains(IMUI_GATE)),
        "expected the TM-16 recompute or the IMUI consumption rejection, got {err:?}"
    );
}

/// H2 = 0 is RESERVED for in-channel updates (detail2 §C-2): an inter-channel send whose small
/// block claims `tx_tree_root = 0` would alias the in-channel signing target and must be refused.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn inter_channel_send_rejects_zero_tx_tree_root() {
    let mut witness = flow().send.clone();
    witness
        .inter_channel_tx
        .signed_small_block
        .message
        .tx_tree_root = Bytes32::default();
    assert!(matches!(
        witness.verify(&StructuralTransportVerifier, &VERIFIER),
        Err(ChannelStateUpdateError::InvalidH2Tag(_))
    ));
}

/// The signed next state's `h2_tag` must equal the small block's `tx_tree_root` (detail2 §D):
/// decoupling them would detach the member signatures from the block that settles the debit.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn inter_channel_send_rejects_h2_tag_mismatch() {
    let mut witness = flow().send.clone();
    witness.next_state.h2_tag = bytes32_word(999);
    witness.next_state = witness.next_state.clone().with_computed_digest();
    assert!(matches!(
        witness.verify(&StructuralTransportVerifier, &VERIFIER),
        Err(ChannelStateUpdateError::InvalidH2Tag(_))
    ));
}

/// `state_commitment_root` of the signed small block IS H1' of the post-debit balance state
/// (detail2 §C-7, structural atomicity §D-3): a root that does not match the recomputed h1()
/// breaks the binding between the settled block and the signed hidden balances.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn inter_channel_send_rejects_state_commitment_root_mismatch() {
    let mut witness = flow().send.clone();
    witness
        .inter_channel_tx
        .signed_small_block
        .message
        .state_commitment_root = bytes32_word(998);
    assert!(matches!(
        witness.verify(&StructuralTransportVerifier, &VERIFIER),
        Err(ChannelStateUpdateError::InvalidSmallBlock(_))
    ));
}

/// `state_version` is strictly monotone +1 (OneStatePerVersion, ChannelSafety2.lean): a version
/// skip would open a gap for a parallel, equally "newest" state in the L1 close ordering.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn inter_channel_send_rejects_version_skip() {
    let mut witness = flow().send.clone();
    witness.next_state.balance_state.state_version += 1; // prev + 2 overall
    witness.next_state = witness.next_state.clone().with_computed_digest();
    assert!(matches!(
        witness.verify(&StructuralTransportVerifier, &VERIFIER),
        Err(ChannelStateUpdateError::InvalidStateVersion(_))
    ));
}

/// D3 exit-liveness defense: once a slot's `pending_adds` hits `MAX_HOMO_ADDS_BEFORE_REFRESH`
/// (64), one more homomorphic add must be refused until the member refreshes — co-signers
/// enforce the budget before the noise/digit headroom can be flooded.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn bundle_apply_rejects_pending_adds_over_budget() {
    let mut witness = flow().bundle.clone();
    witness.prev_state.balance_state.pending_adds[0][0] = MAX_HOMO_ADDS_BEFORE_REFRESH;
    witness.prev_state = witness.prev_state.clone().with_computed_digest();
    witness.next_state.prev_digest = witness.prev_state.digest;
    witness.next_state.balance_state.pending_adds[0][0] = MAX_HOMO_ADDS_BEFORE_REFRESH + 1;
    witness.next_state = witness.next_state.clone().with_computed_digest();
    // Either the budget gate or the balance-state validate() (counter above MAX) must fire.
    assert!(matches!(
        witness.verify(&VERIFIER),
        Err(ChannelStateUpdateError::InvalidPendingAdds(_)
            | ChannelStateUpdateError::InvalidCiphertextTransition(_))
    ));
}

/// Bundle application may change only the authenticated incoming leaf from IMUI to raw tx hash;
/// an arbitrary replacement root must be rejected.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn bundle_apply_rejects_accumulator_root_rewrite() {
    let mut witness = flow().bundle.clone();
    witness.next_state.balance_state.settled_tx_accumulator_root = bytes32_word(0xacc0);
    witness.next_state = witness.next_state.clone().with_computed_digest();
    assert!(matches!(
        witness.verify(&VERIFIER),
        Err(ChannelStateUpdateError::InvalidSettledTxChain(_))
    ));
}

/// The settled-tx chain must absorb EXACTLY the tx leaf recomputed from the signed transfer
/// (detail2 §C-6/F-1): pushing any other leaf detaches the signed state from the settle history
/// that the close game replays on L1.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn inter_channel_send_rejects_wrong_chain_leaf() {
    let mut witness = flow().send.clone();
    witness.next_state.balance_state.settled_tx_chain = settled_tx_chain_push(
        witness.prev_state.balance_state.settled_tx_chain,
        bytes32_word(666),
    );
    // Keep the (earlier-checked) H1 binding consistent so the chain check itself is exercised.
    witness
        .inter_channel_tx
        .signed_small_block
        .message
        .state_commitment_root = witness.next_state.balance_state.h1();
    witness.next_state = witness.next_state.clone().with_computed_digest();
    assert!(matches!(
        witness.verify(&StructuralTransportVerifier, &VERIFIER),
        Err(ChannelStateUpdateError::InvalidSettledTxChain(_))
    ));
}

/// The chain-push rejection text of `require_chain_push`, so the regressions below cannot pass
/// on another `InvalidSettledTxChain` (the TM-16 recompute raises the same variant).
const CHAIN_PUSH_GATE: &str = "settled_tx_chain must equal push(prev_chain, leaf)";

/// The send gate with `entry` as the next state's chain step (H1 binding kept consistent).
fn send_gate_with_chain_entry(entry: Bytes32) -> Result<(), ChannelStateUpdateError> {
    let mut witness = flow().send.clone();
    witness.next_state.balance_state.settled_tx_chain =
        settled_tx_chain_push(witness.prev_state.balance_state.settled_tx_chain, entry);
    witness
        .inter_channel_tx
        .signed_small_block
        .message
        .state_commitment_root = witness.next_state.balance_state.h1();
    witness.next_state = witness.next_state.clone().with_computed_digest();
    witness
        .verify(&StructuralTransportVerifier, &VERIFIER)
        .map(|_| ())
}

/// The fund-import gate with `entry` as the next state's chain step.
fn import_gate_with_chain_entry(entry: Bytes32) -> Result<(), ChannelStateUpdateError> {
    let mut witness = flow().import.clone();
    witness.next_state.balance_state.settled_tx_chain =
        settled_tx_chain_push(witness.prev_state.balance_state.settled_tx_chain, entry);
    witness.next_state = witness.next_state.clone().with_computed_digest();
    witness.verify(&StructuralTransportVerifier).map(|_| ())
}

fn assert_chain_push_refused(result: Result<(), ChannelStateUpdateError>, what: &str) {
    match result {
        Err(ChannelStateUpdateError::InvalidSettledTxChain(message))
            if message.contains(CHAIN_PUSH_GATE) => {}
        other => panic!("{what}: expected the chain-push rejection, got {other:?}"),
    }
}

/// SECURITY regression (Immunefi #106841): the co-signers no longer sign the same chain step for
/// "this channel sent L" and "this channel received L". At 8a126b95 both gates accepted the bare
/// tx leaf, so a forged Balance history that RECEIVED a transfer reusing the leaf matched a head
/// that had SENT it (a head whose send block never reached L1 became closable). Each gate now
/// accepts only its own kind-tagged entry.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn immunefi_106841_send_and_receipt_are_distinct_signed_chain_steps() {
    let f = flow();
    let tx = &f.send.inter_channel_tx;
    let (send_entry, receive_entry) = c2c_chain_entries(
        tx.source_channel_id,
        tx.destination_channel_id,
        f.tx_leaf,
        INTER_CHANNEL_AMOUNT,
    );
    // Controls: each gate accepts its own entry, and the descriptor methods the gates call agree
    // with the independent base-layer rebuild.
    assert_eq!(
        tx.settled_send_entry(INTER_CHANNEL_AMOUNT).unwrap(),
        send_entry
    );
    assert_eq!(
        tx.settled_receive_entry(INTER_CHANNEL_AMOUNT).unwrap(),
        receive_entry
    );
    send_gate_with_chain_entry(send_entry).expect("the send gate accepts the IMTS entry");
    import_gate_with_chain_entry(receive_entry).expect("the import gate accepts the IMTR entry");

    assert_chain_push_refused(
        send_gate_with_chain_entry(receive_entry),
        "send gate, receipt entry",
    );
    assert_chain_push_refused(
        send_gate_with_chain_entry(f.tx_leaf),
        "send gate, bare tx leaf",
    );
    assert_chain_push_refused(
        import_gate_with_chain_entry(send_entry),
        "import gate, send entry",
    );
    assert_chain_push_refused(
        import_gate_with_chain_entry(f.tx_leaf),
        "import gate, bare tx leaf",
    );
}

/// SECURITY regression (Immunefi #106725, #106841, #105989): the signed receipt step names the
/// transfer's token, amount, sender nonce and source. The bare tx leaf named none of them, so a
/// Balance history that received the same leaf fields in ANOTHER token (token swap), at ANOTHER
/// amount (10 ETH signed, 6.3 ETH + 0 ETH received) or as a zero-amount transfer matched the
/// signed head. Every such receipt is a different entry and the import gate refuses it.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn immunefi_106725_receipt_entry_binds_token_amount_nonce_and_source() {
    use crate::{
        circuits::balance::common::recipient::calculate_recipient_from_user_id,
        common::{
            balance_state::settled_receive_entry,
            transfer::{SettledTransfer, Transfer},
        },
    };
    let f = flow();
    let tx = &f.import.inter_channel_tx;
    let signed = tx.settled_receive_entry(INTER_CHANNEL_AMOUNT).unwrap();
    let canonical = Transfer {
        recipient: calculate_recipient_from_user_id(
            tx.destination_channel_id,
            tx.destination_base_transfer_salt,
        ),
        token_index: tx.token_index,
        amount: u256_from_u64(INTER_CHANNEL_AMOUNT),
        aux_data: f.tx_leaf,
    };
    let entry = |transfer: Transfer, from: ChannelId, nonce: u32| {
        settled_receive_entry(&SettledTransfer::new(transfer, from, 0, nonce))
    };
    assert_eq!(
        entry(canonical.clone(), tx.source_channel_id, tx.base_nonce),
        signed
    );
    // The id word is the base-layer receive nullifier the late-incoming lane spends.
    assert_eq!(
        tx.base_receive_nullifier(INTER_CHANNEL_AMOUNT).unwrap(),
        SettledTransfer::new(canonical.clone(), tx.source_channel_id, 0, tx.base_nonce).nullifier()
    );
    let forged = [
        (
            "token swap",
            entry(
                Transfer {
                    token_index: tx.token_index + 1,
                    ..canonical.clone()
                },
                tx.source_channel_id,
                tx.base_nonce,
            ),
        ),
        (
            "another amount",
            entry(
                Transfer {
                    amount: u256_from_u64(INTER_CHANNEL_AMOUNT - 1),
                    ..canonical.clone()
                },
                tx.source_channel_id,
                tx.base_nonce,
            ),
        ),
        (
            "zero amount",
            entry(
                Transfer {
                    amount: U256::default(),
                    ..canonical.clone()
                },
                tx.source_channel_id,
                tx.base_nonce,
            ),
        ),
        (
            "another sender nonce",
            entry(canonical.clone(), tx.source_channel_id, tx.base_nonce + 1),
        ),
        (
            "another source channel",
            entry(canonical.clone(), tx.destination_channel_id, tx.base_nonce),
        ),
    ];
    for (what, forged_entry) in forged {
        assert_ne!(forged_entry, signed, "{what} equals the signed entry");
        assert_chain_push_refused(import_gate_with_chain_entry(forged_entry), what);
    }
}

/// A `ChannelTx` (and its E-1 proof) is bound to the prev state it was authored against: the
/// E-1 transcript absorbs the sender's prev-slot ciphertext, so replaying the same signed tx
/// against any other prev state (here: same balance, different encryption) fails verification.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn in_channel_tx_replay_against_other_prev_state_is_rejected() {
    let fixture = flow();
    let mut rng = SmallRng::seed_from_u64(0xdead);
    let mut witness = fixture.in_channel.clone();
    let (other_before, _) = encrypt_amount(&mut rng, &fixture.a_pks[0], A_GENESIS[0]).unwrap();
    witness.prev_state.balance_state.enc_balances[0][0] = other_before;
    witness.prev_state = witness.prev_state.clone().with_computed_digest();
    witness.next_state.prev_digest = witness.prev_state.digest;
    witness.next_state = witness.next_state.clone().with_computed_digest();
    assert!(matches!(
        witness.verify(&VERIFIER),
        Err(ChannelStateUpdateError::ProofVerification(_))
    ));
}

/// Cross-purpose replay (F2-B): a valid E-1 channelTxZKP smuggled into the `channel_update_zkp`
/// slot must fail — the verifier rebuilds the E-2 statement with ITS purpose domain word, so the
/// transcript diverges even though the bytes are a genuine proof.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn inter_channel_send_rejects_e1_proof_in_channel_update_slot() {
    let fixture = flow();
    let mut witness = fixture.send.clone();
    witness.inter_channel_tx.channel_update_zkp.proof =
        fixture.in_channel.channel_tx.channel_tx_zkp.proof.clone();
    assert!(matches!(
        witness.verify(&StructuralTransportVerifier, &VERIFIER),
        Err(ChannelStateUpdateError::ProofVerification(_))
    ));
}

/// The sender-side before/after ciphertexts of flowReceive3 are witness-only data, but they
/// CANNOT be forged: the E-2 transcript binds all four ciphertexts, so any pair other than the
/// genuine one (here: before/after swapped) fails the re-verification on the receiver side.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn bundle_apply_rejects_forged_sender_cts() {
    let mut witness = flow().bundle.clone();
    std::mem::swap(&mut witness.sender_before_ct, &mut witness.sender_after_ct);
    assert!(matches!(
        witness.verify(&VERIFIER),
        Err(ChannelStateUpdateError::ProofVerification(_))
    ));
}

// ---------------------------------------------------------------------------
// Adversarial: degenerate sender key × witnessed E-2 (2026-10-15 review)
// ---------------------------------------------------------------------------

/// Channel A where alice registered the degenerate key `(0, Δ·1)` and holds the canonical ZERO
/// position, "opened" to u64::MAX under the witnessed E-2 AIR to debit `DEGENERATE_AMOUNT` the
/// channel never allotted her; channel B's import + bundle apply of that very tx. Mirrors the
/// happy-path fixture's steps (b)–(d) field for field, so the only thing that can refuse the two
/// witnesses is the E-2 purpose policy.
const DEGENERATE_AMOUNT: u64 = 30;

fn degenerate_sender_e2_witnesses() -> (
    InterChannelSendUpdateWitness,
    ReceiverBundleApplyUpdateWitness,
) {
    use crate::regev::{
        prove_channel_update,
        transfer_stark::adversarial::{degenerate_pk, forged_zero_opening},
        verify_channel_update,
    };
    let mut rng = SmallRng::seed_from_u64(0xde6e_0002);
    let a_id = ChannelId::new(5).unwrap();
    let b_id = ChannelId::new(7).unwrap();

    // Channel A: alice (slot 0) registers the degenerate key; bob and carol are honest.
    let a_pk0 = degenerate_pk(0);
    let (a_pk1, _a_sk1) = channel_keygen(&mut rng);
    let (a_pk2, _a_sk2) = channel_keygen(&mut rng);
    let a_pks = pad_pks(&[a_pk0, a_pk1, a_pk2]);
    let sender_record = channel_record(
        a_id,
        0,
        [user(a_id, 10), user(a_id, 11), user(a_id, 12)],
        crate::regev::channel_regev_pk_root(&a_pks),
    );
    // Channel B: dave / erin / frank, honest.
    let (b_pk0, _b_sk0) = channel_keygen(&mut rng);
    let (b_pk1, _b_sk1) = channel_keygen(&mut rng);
    let (b_pk2, _b_sk2) = channel_keygen(&mut rng);
    let b_pks = pad_pks(&[b_pk0, b_pk1, b_pk2]);
    let receiver_record = channel_record(
        b_id,
        0,
        [user(b_id, 21), user(b_id, 22), user(b_id, 23)],
        crate::regev::channel_regev_pk_root(&b_pks),
    );

    // Alice's position is the canonical ZERO ciphertext; the fund (40) is bob's and carol's.
    let (mut a0, _) = genesis_state(
        &mut rng,
        &sender_record,
        &a_pks,
        [0, A_GENESIS[1], A_GENESIS[2]],
        (A_GENESIS[1] + A_GENESIS[2]) as u32,
        bytes32_word(402),
    );
    a0.balance_state.enc_balances[0][0] = crate::regev::RegevCiphertext::padding();
    let a0 = a0.with_computed_digest();
    let (b0, _) = genesis_state(
        &mut rng,
        &receiver_record,
        &b_pks,
        B_GENESIS,
        200,
        bytes32_word(602),
    );

    // The forged E-2: `before` = the zero position opened to u64::MAX, deltas = the public
    // amount, `after` = u64::MAX - amount, all "well-formed" under the degenerate key.
    let zero = a0.balance_state.enc_balances[0][0].clone();
    let alice_after = encrypt_amount(&mut rng, &a_pks[0], u64::MAX - DEGENERATE_AMOUNT).unwrap();
    let sender_delta = encrypt_amount(&mut rng, &a_pks[0], DEGENERATE_AMOUNT).unwrap();
    let receiver_delta = encrypt_amount(&mut rng, &b_pks[0], DEGENERATE_AMOUNT).unwrap();
    let e2_proof = prove_channel_update(
        LEVEL,
        &a_pks[0],
        &b_pks[0],
        (&zero, &forged_zero_opening(0, u64::MAX)),
        (&alice_after.0, &alice_after.1),
        (&sender_delta.0, &sender_delta.1),
        (&receiver_delta.0, &receiver_delta.1),
        DEGENERATE_AMOUNT,
        0,
    )
    .expect("the witnessed E-2 AIR proves the forged opening");
    // Control: a valid witnessed E-2 over exactly the statement both gates rebuild.
    verify_channel_update(
        LEVEL,
        &a_pks[0],
        &b_pks[0],
        &zero,
        &alice_after.0,
        &sender_delta.0,
        &receiver_delta.0,
        DEGENERATE_AMOUNT,
        0,
        &e2_proof,
    )
    .expect("control: the witnessed verifier accepts the forged proof");

    let tx_leaf = tx_leaf_hash(
        user(a_id, 10),
        sender_delta.0.digest(),
        user(b_id, 21),
        Bytes32::from(b_pks[0].poseidon_digest()),
        receiver_delta.0.digest(),
    );
    let tx_tree_root = bytes32_word(301);
    let (send_entry, receive_entry) = c2c_chain_entries(a_id, b_id, tx_leaf, DEGENERATE_AMOUNT);
    let a1 = ChannelState {
        epoch: 2,
        small_block_number: 1,
        channel_fund: ChannelFund {
            amounts: ChannelFund::single_token_amounts(
                a0.channel_fund.amounts[0] - u256_from_u64(DEGENERATE_AMOUNT),
            ),
            ..a0.channel_fund.clone()
        },
        balance_state: BalanceState {
            channel_id: a_id,
            member_count: E2E_ACTIVE as u8,
            delegate_count: 0,
            enc_balances: BalanceState::pad_enc_balances_token0(&[
                alice_after.0.clone(),
                a0.balance_state.enc_balances[1][0].clone(),
                a0.balance_state.enc_balances[2][0].clone(),
            ]),
            regev_pk_digests: a0.balance_state.regev_pk_digests.clone(),
            recipients: a0.balance_state.recipients.clone(),
            settled_tx_chain: settled_tx_chain_push(a0.balance_state.settled_tx_chain, send_entry),
            settled_tx_accumulator_root: a0.balance_state.settled_tx_accumulator_root,
            state_version: 1,
            pending_adds: a0.balance_state.pending_adds.clone(),
            token_registry: BalanceState::single_token_registry(0),
            token_count: 1,
        },
        h2_tag: tx_tree_root,
        shared_native_nullifier_root: bytes32_word(412),
        prev_digest: a0.digest,
        ..a0.clone()
    }
    .with_computed_digest();

    let signed_small_block = SignedSmallBlock {
        message: SmallBlockRootMessage {
            channel_id: a_id,
            bp_member_slot: 0,
            bp_pk_g: user(a_id, 10),
            small_block_number: 1,
            prev_small_block_root: bytes32_word(300),
            tx_tree_root,
            state_commitment_root: a1.balance_state.h1(),
            medium_epoch_hint: 0,
            close_freeze_nonce: 0,
        },
        signatures: signatures_for(&sender_record),
        aggregated_signature_proof: vec![],
        medium_block_number: 0,
        confirmation_proof: vec![],
    };
    let transport = transport_envelope();
    let inter_channel_tx = InterChannelTx {
        tx_inclusion_proof: MerkleInclusionProof::default(),
        signed_small_block,
        sender_delta_ct: sender_delta.0.clone(),
        source_channel_id: a_id,
        destination_channel_id: b_id,
        token_index: 0,
        base_nonce: 1,
        destination_base_transfer_salt: crate::common::salt::Salt::default(),
        source_pk_g: user(a_id, 10),
        seal: Bytes32::default(),
        tx_hash: crate::common::channel::inter_channel_tx_hash(
            a_id,
            b_id,
            0,
            tx_tree_root,
            tx_leaf,
        ),
        intmax_transfer_commitment: bytes32_word(503),
        recipient_memo: vec![],
        receiver_deltas: vec![ReceiverBalanceDelta {
            receiver_pk_g: user(b_id, 21),
            receiver_regev_pk_digest: Bytes32::from(b_pks[0].poseidon_digest()),
            amount: receiver_delta.0.clone(),
        }],
        channel_update_zkp: state_update_envelope(e2_proof),
        transport_proof: transport.proof.clone(),
        sender_hash_sig: Vec::new(),
        sender_pk_b: Bytes32::default(),
    };
    let send = InterChannelSendUpdateWitness {
        channel_record: sender_record,
        regev_pks: a_pks.clone(),
        destination_recipient_pk: b_pks[0].clone(),
        prev_state: a0,
        next_state: a1.clone(),
        inter_channel_tx: inter_channel_tx.clone(),
        amount: DEGENERATE_AMOUNT,
        transport_proof: transport,
        // Both gates refuse this fixture at the E-2 purpose check, before the sender
        // signature, tx tree, accumulator and source-head checks: these are placeholders.
        member_pk_bs: Vec::new(),
        aggregate_manifest: None,
        foreign_members: Vec::new(),
        accumulator_append: first_accumulator_append(inter_channel_tx.tx_hash).1,
    };

    // Channel B: the import (balances untouched) and the bundle apply that re-verifies the E-2.
    let mut incoming_tree = crate::utils::trees::incremental_merkle_tree::IncrementalMerkleTree::<
        Bytes32,
    >::new(crate::wallet_core::SETTLED_TX_ACCUMULATOR_HEIGHT);
    incoming_tree.push(crate::common::balance_state::unapplied_incoming_leaf(
        inter_channel_tx.tx_hash,
    ));
    let incoming_proof = incoming_tree.prove(0);
    let pending_root = Bytes32::from(incoming_tree.get_root());
    incoming_tree.update(0, inter_channel_tx.tx_hash).unwrap();
    let applied_root = Bytes32::from(incoming_tree.get_root());
    let b1 = ChannelState {
        epoch: 2,
        small_block_number: 1,
        channel_fund: ChannelFund {
            amounts: ChannelFund::single_token_amounts(
                b0.channel_fund.amounts[0] + u256_from_u64(DEGENERATE_AMOUNT),
            ),
            ..b0.channel_fund.clone()
        },
        balance_state: BalanceState {
            settled_tx_chain: settled_tx_chain_push(
                b0.balance_state.settled_tx_chain,
                receive_entry,
            ),
            state_version: 1,
            settled_tx_accumulator_root: pending_root,
            ..b0.balance_state.clone()
        },
        shared_native_nullifier_root: bytes32_word(603),
        unallocated_confirmed_incoming: u256_from_u64(DEGENERATE_AMOUNT),
        prev_digest: b0.digest,
        ..b0.clone()
    }
    .with_computed_digest();
    let dave_after =
        add_ciphertexts(&b1.balance_state.enc_balances[0][0], &receiver_delta.0).unwrap();
    let b2 = ChannelState {
        epoch: 3,
        balance_state: BalanceState {
            enc_balances: BalanceState::pad_enc_balances_token0(&[
                dave_after,
                b1.balance_state.enc_balances[1][0].clone(),
                b1.balance_state.enc_balances[2][0].clone(),
            ]),
            regev_pk_digests: b1.balance_state.regev_pk_digests.clone(),
            settled_tx_chain: b1.balance_state.settled_tx_chain,
            settled_tx_accumulator_root: applied_root,
            state_version: 2,
            pending_adds: BalanceState::pad_pending_adds_token0(&[1, 0, 0]),
            token_registry: BalanceState::single_token_registry(0),
            token_count: 1,
            ..b1.balance_state.clone()
        },
        unallocated_confirmed_incoming: U256::zero(),
        prev_digest: b1.digest,
        ..b1.clone()
    }
    .with_computed_digest();
    let bundle = ReceiverBundleApplyUpdateWitness {
        incoming_tx_index: 0,
        incoming_tx_inclusion: incoming_proof,
        receiver_channel_record: receiver_record,
        regev_pks: b_pks,
        source_sender_pk: a_pks[0].clone(),
        sender_before_ct: zero,
        sender_after_ct: alice_after.0,
        source_pre_debit:
            crate::circuits::channel::state_update_verifier::SourcePreDebitOpening::of(
                &send.prev_state,
                0,
                0,
            ),
        source_channel_record: send.channel_record.clone(),
        source_signed_head: a1,
        tx_v2_merkle_proof: crate::common::trees::tx_v2_tree::TxV2MerkleProof::dummy(
            crate::constants::TX_TREE_HEIGHT,
        ),
        prev_state: b1,
        next_state: b2,
        inter_channel_tx,
        amount: DEGENERATE_AMOUNT,
        recipient_index: 0,
        recipient_sk: None,
        expected_amount: None,
    };
    (send, bundle)
}

/// SECURITY (2026-10-15 adversarial review — degenerate key × witnessed fallback, E-2 shape):
/// the sender-side co-signer gate (`InterChannelSendUpdateWitness::verify`, which debits the
/// channel fund for value alice never deposited) and the destination's re-verification
/// (`ReceiverBundleApplyUpdateWitness::verify`) must both refuse a witnessed E-2 whose `before`
/// is the zero position of a degenerate key. RED on the fallback-era gates: both accepted the
/// witnessed proof once the decrypted check failed.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn degenerate_key_witnessed_e2_is_refused_by_the_send_and_bundle_gates() {
    let (send, bundle) = degenerate_sender_e2_witnesses();
    let result = send.verify(&StructuralTransportVerifier, &VERIFIER);
    assert!(
        matches!(result, Err(ChannelStateUpdateError::ProofVerification(_))),
        "the sender-side E-2 gate must refuse a witnessed E-2 from a degenerate key: {result:?}"
    );
    let result = bundle.verify(&VERIFIER);
    assert!(
        matches!(result, Err(ChannelStateUpdateError::ProofVerification(_))),
        "the destination bundle gate must refuse a witnessed E-2 from a degenerate key: {result:?}"
    );
}
