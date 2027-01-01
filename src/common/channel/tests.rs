use super::*;

/// `hash_words` is `solidity_keccak256` over the words, at every length around the 34-word
/// (136-byte) rate boundary.
#[test]
fn hash_words_matches_solidity_keccak256() {
    let word = |i: usize| (i as u32).wrapping_mul(0x9E37_79B9) ^ 0xA5A5_0F0F;
    for len in (0..=140).chain([1000, 4099]) {
        let words: Vec<u32> = (0..len).map(word).collect();
        let expected = Bytes32::from_u32_slice(&solidity_keccak256(&words)).unwrap();
        assert_eq!(hash_words(&words), expected, "len {len}");
    }
}

/// Shared Rust<->Solidity golden vector of the deployment digest (hunt-2 T1-7). The Foundry
/// side pins the SAME two constants for `DeploymentDigest.ofRollup` (chain 1 with Rollup
/// `0x1111…1111`, and chain 31337 with any Rollup). The two values were first computed
/// outside this crate, as `keccak256` of the 56 packed bytes
/// `494d4450 || uint256(chain id) || address`.
///
/// SECURITY: if a constant changes, the Rust and Solidity encodings of `D` have diverged and
/// every lane that compares the two (validity seal, close, cancel, signed-head late claim)
/// stops accepting honest heads. Do not update it blindly.
#[test]
fn deployment_digest_golden_vectors() {
    let ones = Address::from_u32_slice(&[0x1111_1111; 5]).unwrap();
    let mainnet = deployment_digest(1, ones);
    println!("deployment_digest(1, 0x1111111111111111111111111111111111111111) = {mainnet}");
    assert_eq!(
        mainnet,
        Bytes32::from_hex("0xad151a8de6adaf355d4ca8c473fa8aee746e8a2db3d07b07b87761b11d3caaac")
            .unwrap()
    );
    let devnet = deployment_digest(LOCAL_DEVNET_CHAIN_ID, ones);
    println!("deployment_digest(31337, any) = {devnet}");
    assert_eq!(
        devnet,
        Bytes32::from_hex("0xd29ada7b3e2aef9da667109027521778e4f3b9f59ede9d1816039f6e2f4fb0f1")
            .unwrap()
    );
    // The devnet rule: the Rollup address is not part of `D` on chain 31337 ...
    assert_eq!(
        devnet,
        deployment_digest(LOCAL_DEVNET_CHAIN_ID, Address::default())
    );
    assert_eq!(devnet, devnet_deployment());
    // ... and on that chain only.
    assert_ne!(mainnet, deployment_digest(1, Address::default()));
    let other = Address::from_u32_slice(&[
        0x1111_1111,
        0x1111_1111,
        0x1111_1111,
        0x1111_1111,
        0x1111_1112,
    ])
    .unwrap();
    assert_ne!(
        mainnet,
        deployment_digest(1, other),
        "another Rollup, same chain"
    );
    assert_ne!(
        mainnet,
        deployment_digest(11_155_111, ones),
        "same Rollup address, another chain"
    );
    // The preimage is the 14 words the docs state, chain id big-endian in its low two limbs.
    let words = [
        vec![u32::from_be_bytes(*b"IMDP")],
        vec![0, 0, 0, 0, 0, 0, 0x0000_0001, 0x0000_0002],
        ones.to_u32_vec(),
    ]
    .concat();
    assert_eq!(deployment_digest((1 << 32) | 2, ones), hash_words(&words));
}

/// The IMCR preimage is exactly the fixed fields around the ACTIVE `pk_g` hashes — no padding
/// tail — so its cost does not depend on `MAX_CHANNEL_MEMBERS`.
#[test]
fn imcr_digest_hashes_only_the_active_identities() {
    let record = record_with_members(5);
    let words = [
        vec![CHANNEL_RECORD_DOMAIN],
        record.channel_id.to_u32_vec(),
        vec![record.bp_member_slot as u32],
        split_u64(record.close_freeze_nonce),
        split_u64(record.set_version),
        vec![
            record.status as u32,
            record.member_count as u32,
            record.delegate_count as u32,
        ],
        record
            .member_pk_gs
            .iter()
            .flat_map(Bytes32::to_u32_vec)
            .collect::<Vec<_>>(),
        record.member_pubkeys_root.to_u32_vec(),
        record.special_close_penalty.to_u32_vec(),
        record.regev_pk_root.to_u32_vec(),
    ]
    .concat();
    assert_eq!(words.len(), 1 + 1 + 1 + 2 + 2 + 3 + 5 * 8 + 3 * 8);
    assert_eq!(
        record.signing_digest(),
        Bytes32::from_u32_slice(&solidity_keccak256(&words)).unwrap()
    );
}

/// Without the padding tail the preimage length carries the identity count: moving one
/// identity between the cosigner and delegate counts, or appending a zero identity, changes
/// the digest.
#[test]
fn imcr_digest_separates_counts_and_identity_lists() {
    let record = record_with_members(5);
    let digest = record.signing_digest();
    let mut appended = record.clone();
    appended.member_pk_gs.push(Bytes32::default());
    assert_ne!(appended.signing_digest(), digest);
    let mut shifted = record.clone();
    shifted.member_count -= 1;
    shifted.delegate_count += 1;
    assert_ne!(shifted.signing_digest(), digest);
    let mut dropped = record.clone();
    dropped.member_pk_gs.pop();
    dropped.delegate_count = dropped.delegate_count.saturating_sub(1);
    assert_ne!(dropped.signing_digest(), digest);
}
use crate::{
    ethereum_types::u32limb_trait::U32LimbTrait,
    regev::{REGEV_N, REGEV_Q},
};

/// Deterministic canonical ciphertext (raw seed-derived coefficients < q). Not decryptable —
/// digest-level tests only need canonical, distinct ring elements.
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

fn envelope(role: TransitionProofRole, seed: u8) -> ChannelProofEnvelope {
    ChannelProofEnvelope {
        role,
        backend: ProofBackend::Plonky3,
        proof: vec![seed; 5],
    }
}

fn sample_channel_id() -> ChannelId {
    ChannelId::new(7).unwrap()
}

#[test]
fn burn_descriptor_matches_frozen_cross_language_vector() {
    // Solidity: keccak256(abi.encodePacked(bytes4("IMD2"), uint32(1), uint32(9), txLeaf,
    //                                      baseRecipient, uint32(7), uint256(20))).
    let source_channel_id = ChannelId::new(1).unwrap();
    let base_nonce = 9;
    let tx_leaf =
        Bytes32::from_hex("0x0000000000000000000000000000000000000000000000000000000000000001")
            .unwrap();
    let base_recipient =
        Bytes32::from_hex("0x02000000000000000000000000000000000000000000000000000000000000aa")
            .unwrap();
    let expected =
        Bytes32::from_hex("0xb6753ec0eaf281f39942bbc2293983db8369713fc8a3f9446f6c86c8b5c737f5")
            .unwrap();
    assert_eq!(
        burn_descriptor(
            source_channel_id,
            base_nonce,
            tx_leaf,
            base_recipient,
            7,
            U256::from(20u64),
        ),
        expected
    );
}

#[test]
fn burn_descriptor_v2_binds_source_channel_and_base_nonce() {
    let tx_leaf = Bytes32::from_u32_slice(&[1; 8]).unwrap();
    let recipient = Bytes32::from_u32_slice(&[2; 8]).unwrap();
    let amount = U256::from(20u64);
    let base = burn_descriptor(ChannelId::new(7).unwrap(), 9, tx_leaf, recipient, 3, amount);
    assert_ne!(
        base,
        burn_descriptor(ChannelId::new(8).unwrap(), 9, tx_leaf, recipient, 3, amount,),
        "source channel must bind the IMD2 identity"
    );
    assert_ne!(
        base,
        burn_descriptor(
            ChannelId::new(7).unwrap(),
            10,
            tx_leaf,
            recipient,
            3,
            amount,
        ),
        "base-account nonce must bind the IMD2 identity"
    );
}

/// A distinct, canonical member SPHINCS+ pubkey hash (Bytes32) per seed.
fn pubkey_hash(seed: u32) -> Bytes32 {
    Bytes32::from_u32_slice(&[
        seed,
        seed + 1,
        seed + 2,
        seed + 3,
        seed + 4,
        seed + 5,
        seed + 6,
        seed + 7,
    ])
    .unwrap()
}

fn sample_balance_state(version: u64) -> BalanceState {
    BalanceState {
        channel_id: sample_channel_id(),
        member_count: 3,
        delegate_count: 0,
        enc_balances: BalanceState::pad_enc_balances_token0(&[
            ciphertext(1),
            ciphertext(2),
            ciphertext(3),
        ]),
        regev_pk_digests: BalanceState::pad_regev_pk_digests(&[Bytes32::default(); 3]),
        // B-1b: nonzero per-active-slot L1 exit addresses (validate() rejects zero actives).
        recipients: BalanceState::pad_recipients(&[
            Address::from_u32_slice(&[11, 12, 13, 14, 15]).unwrap(),
            Address::from_u32_slice(&[21, 22, 23, 24, 25]).unwrap(),
            Address::from_u32_slice(&[31, 32, 33, 34, 35]).unwrap(),
        ]),
        settled_tx_chain: Bytes32::default(),
        settled_tx_accumulator_root: Bytes32::default(),
        state_version: version,
        pending_adds: BalanceState::pad_pending_adds_token0(&[0, 0, 0]),
        token_registry: BalanceState::single_token_registry(0),
        token_count: 1,
    }
}

fn sample_state() -> ChannelState {
    ChannelState {
        channel_id: sample_channel_id(),
        epoch: 3,
        small_block_number: 11,
        close_freeze_nonce: 0,
        channel_fund: ChannelFund {
            channel_id: sample_channel_id(),
            amounts: ChannelFund::single_token_amounts(U256::from(15u32)),
            intmax_state_root: Bytes32::default(),
        },
        balance_state: sample_balance_state(4),
        h2_tag: Bytes32::default(),
        shared_native_nullifier_root: Bytes32::from_u32_slice(&[5, 6, 7, 8, 0, 0, 0, 0]).unwrap(),
        unallocated_confirmed_incoming: U256::zero(),
        prev_digest: Bytes32::default(),
        deployment: devnet_deployment(),
        digest: Bytes32::default(),
        member_signatures: vec![
            MemberSignature {
                member_slot: 0,
                pk_g: pubkey_hash(10),
                signature: structural_cosign_placeholder(1),
            },
            MemberSignature {
                member_slot: 1,
                pk_g: pubkey_hash(11),
                signature: structural_cosign_placeholder(3),
            },
            MemberSignature {
                member_slot: 2,
                pk_g: pubkey_hash(12),
                signature: structural_cosign_placeholder(5),
            },
        ],
    }
    .with_computed_digest()
}

/// Pad an active prefix of member pubkey hashes to the full MAX_CHANNEL_MEMBERS array
/// (the balance-slot capacity, used for `ChannelRecord.member_pk_gs`).
fn pad_hashes(active: &[Bytes32]) -> Vec<Bytes32> {
    active.to_vec()
}

/// Pad an active prefix of COSIGNER pubkey hashes to the MAX_SIG_CLUSTER array (the cosigner
/// cap, used for `close_member_set_commitment`).
fn pad_cosigner_hashes(active: &[Bytes32]) -> [Bytes32; MAX_SIG_CLUSTER] {
    std::array::from_fn(|i| active.get(i).copied().unwrap_or_default())
}

fn sample_record() -> ChannelRecord {
    ChannelRecord {
        channel_id: sample_channel_id(),
        member_count: 3,
        delegate_count: 0,
        member_pk_gs: pad_hashes(&[pubkey_hash(10), pubkey_hash(11), pubkey_hash(12)]),
        member_pubkeys_root: Bytes32::from_u32_slice(&[7, 7, 7, 7, 0, 0, 0, 0]).unwrap(),
        set_version: 0,
        bp_member_slot: 0,
        special_close_penalty: U256::from(5u32),
        close_freeze_nonce: 0,
        status: ChannelStatus::Active,
        regev_pk_root: Bytes32::from_u32_slice(&[9, 9, 9, 9, 0, 0, 0, 0]).unwrap(),
    }
}

fn sample_close_withdrawal(state: &ChannelState) -> CloseWithdrawal {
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

/// M-9 regression: close metadata is derived canonically from the member-signed state. This
/// preserves unilateral close without letting a coordinator mint misleading proof-bound
/// metadata from one N-of-N IMCH signature set.
#[test]
fn m9_close_metadata_is_canonical_and_nonzero_burn_is_rejected() {
    let state = sample_state();
    let close_tx = sample_close_withdrawal(&state);
    let intent = CloseIntent::new(&state, &close_tx).unwrap();
    assert_eq!(intent.close_nonce, state.close_freeze_nonce + 1);
    assert_eq!(intent.close_freeze_nonce, intent.close_nonce);
    assert_eq!(intent.snapshot_medium_block_number, 0);
    assert_eq!(intent.burn_tx_hash, Bytes32::default());
    assert_eq!(intent.close_withdrawal_digest, close_tx.signing_digest());
    assert_eq!(intent.state_id(), intent.signing_digest());

    // The close circuit has no live withdrawal proof, so accepting a caller-chosen burn hash
    // would falsely present arbitrary telemetry as member-authorized withdrawal data.
    let mut burn_tx = close_tx.clone();
    burn_tx.burn_tx_hash = Bytes32::from_u32_slice(&[0xdead, 0xbeef, 0, 0, 0, 0, 0, 0]).unwrap();
    assert!(matches!(
        CloseIntent::new(&state, &burn_tx),
        Err(ChannelError::InvalidCloseBinding(_))
    ));

    let mut exhausted = state.clone();
    exhausted.close_freeze_nonce = u64::MAX;
    let exhausted = exhausted.with_computed_digest();
    let exhausted_tx = sample_close_withdrawal(&exhausted);
    assert!(matches!(
        CloseIntent::new(&exhausted, &exhausted_tx),
        Err(ChannelError::InvalidCloseBinding(_))
    ));
}

/// M-9 separation control: changing either signed state or freeze era changes the canonical
/// ID. Both coordinates are member-authorized: IMCH commits the state and its current nonce;
/// `CloseIntent::new` deterministically advances that nonce by one.
#[test]
fn m9_state_or_freeze_change_produces_a_distinct_close_state_id() {
    let state = sample_state();
    let close_tx = sample_close_withdrawal(&state);
    let baseline = CloseIntent::new(&state, &close_tx).unwrap();

    let mut next_era = state.clone();
    next_era.close_freeze_nonce += 1;
    let next_era = next_era.with_computed_digest();
    assert_ne!(
        next_era.digest, state.digest,
        "close_freeze_nonce IS inside IMCH: a new era needs a new signature set"
    );
    let next_era_tx = sample_close_withdrawal(&next_era);
    let next_era_intent = CloseIntent::new(&next_era, &next_era_tx).unwrap();
    assert_ne!(baseline.state_id(), next_era_intent.state_id());

    let mut next_version = state.clone();
    next_version.balance_state.state_version += 1;
    let next_version = next_version.with_computed_digest();
    assert_ne!(
        next_version.digest, state.digest,
        "state_version IS inside IMCH: a new version needs a new signature set"
    );
    let next_version_tx = sample_close_withdrawal(&next_version);
    let next_version_intent = CloseIntent::new(&next_version, &next_version_tx).unwrap();
    assert_ne!(baseline.state_id(), next_version_intent.state_id());
}

#[test]
fn close_intent_is_stable_and_carries_balance_state_bindings() {
    let state = sample_state();
    let close_tx = sample_close_withdrawal(&state);
    let intent_a = CloseIntent::new(&state, &close_tx).unwrap();
    let intent_b = CloseIntent::new(&state, &close_tx).unwrap();
    assert_eq!(intent_a, intent_b);
    assert_eq!(
        intent_a.final_state_version,
        state.balance_state.state_version
    );
    assert_eq!(
        intent_a.final_settled_tx_chain,
        state.balance_state.settled_tx_chain
    );

    // Legacy metadata fields no longer mint a different identity by themselves.
    let mut tampered = intent_a.clone();
    tampered.final_state_version += 1;
    assert_eq!(tampered.signing_digest(), intent_a.signing_digest());
    let mut tampered = intent_a.clone();
    tampered.final_settled_tx_chain = Bytes32::from_u32_slice(&[1, 0, 0, 0, 0, 0, 0, 0]).unwrap();
    assert_eq!(tampered.signing_digest(), intent_a.signing_digest());
}

/// Shared Rust<->Solidity/circuit test vector: the same canonical state coordinates are hashed
/// by `ChannelSettlementManager.computeCloseIntentDigest` /
/// `ChannelSettlementVerifier._closeIntentDigest` in
/// contracts/test/ChannelSettlementManager.t.sol
/// (`test_close_intent_digest_matches_rust_shared_vector`) and MUST produce the same
/// constant. If the two sides disagree, the Solidity `abi.encodePacked` mirror of the IMCS
/// preimage is stale — fix Solidity, not this digest.
#[test]
fn close_intent_digest_matches_solidity_shared_vector() {
    let words = |base: u32| -> Vec<u32> { (base..base + 8).collect() };
    let intent = CloseIntent {
        channel_id: ChannelId::new(9).unwrap(),
        close_nonce: 0x1111_1111_2222_2222,
        final_epoch: 0x3333_3333_4444_4444,
        final_small_block_number: 0x5555_5555_6666_6666,
        close_freeze_nonce: 0x7777_7777_8888_8888,
        final_channel_state_digest: Bytes32::from_u32_slice(&words(1)).unwrap(),
        final_balance_state_h1: Bytes32::from_u32_slice(&words(9)).unwrap(),
        channel_fund_snapshot: ChannelFund {
            channel_id: ChannelId::new(9).unwrap(),
            amounts: ChannelFund::single_token_amounts(U256::from_u32_slice(&words(17)).unwrap()),
            intmax_state_root: Bytes32::from_u32_slice(&words(25)).unwrap(),
        },
        burn_tx_hash: Bytes32::from_u32_slice(&words(33)).unwrap(),
        close_withdrawal_digest: Bytes32::from_u32_slice(&words(41)).unwrap(),
        snapshot_medium_block_number: 0x9999_9999_aaaa_aaaa,
        final_state_version: 0xbbbb_bbbb_cccc_cccc,
        final_settled_tx_chain: Bytes32::from_u32_slice(&words(49)).unwrap(),
    };
    let expected =
        Bytes32::from_hex("0x02dd6084b2c3921fb635639fab58406994068a7cdfca286992eac9e57c373778")
            .unwrap();
    assert_eq!(intent.signing_digest(), expected);
}

/// Shared Rust<->Solidity test vector for the F7 close-circuit member-set commitment. The
/// SAME 3 member pubkey hashes (h0 = limbs 1..8, h1 = 9..16, h2 = 17..24) are hashed by
/// `ChannelSettlementVerifier.closeMemberSetCommitment` in
/// contracts/test/ChannelSettlementManager.t.sol
/// (`test_member_set_commitment_matches_rust_shared_vector`) and MUST produce the same
/// constant. If the two sides disagree, the Solidity `abi.encodePacked` mirror of the IMCM
/// preimage is stale — fix Solidity, not this digest.
#[test]
fn close_member_set_commitment_matches_solidity_shared_vector() {
    let words = |base: u32| -> Vec<u32> { (base..base + 8).collect() };
    // 3 ACTIVE member hashes padded to MAX_SIG_CLUSTER. The commitment is the FIXED 8-slot
    // form (pad-to-MAX D6): keccak([IMCM, member_count, h_0..h_7]) with padding slots zeroed
    // (66 u32 words). This pinned constant is mirrored by the Foundry test
    // `test_member_set_commitment_matches_rust_shared_vector` in
    // contracts/test/ChannelSettlementManager.t.sol — if they disagree, fix Solidity, not this
    // digest.
    let active = vec![
        Bytes32::from_u32_slice(&words(1)).unwrap(),
        Bytes32::from_u32_slice(&words(9)).unwrap(),
        Bytes32::from_u32_slice(&words(17)).unwrap(),
    ];
    let hashes = pad_cosigner_hashes(&active);
    let committed = close_member_set_commitment(&hashes, 3);
    let expected =
        Bytes32::from_hex("0x826fa6c83e36ef8f4537ce2bdd5873faa8e861dd7a4d3b072b77990cbfd7b886")
            .unwrap();
    assert_eq!(committed, expected);
    // Padding slots (>= member_count) are zeroed INTERNALLY, so a nonzero padding slot in the
    // input array does NOT change the commitment — the value depends only on member_count and
    // the active hashes. This makes the FIXED-form commitment injective on the active set
    // (and `validate()` independently forbids nonzero padding on real records).
    let mut tampered_padding = hashes;
    tampered_padding[3] = Bytes32::from_u32_slice(&words(25)).unwrap();
    assert_eq!(
        close_member_set_commitment(&tampered_padding, 3),
        committed,
        "padding slots are zeroed internally and must not affect member_set_commitment"
    );
    // member_count is part of the preimage: a different count changes the value.
    assert_ne!(close_member_set_commitment(&hashes, 4), committed);
}

#[test]
fn close_intent_rejects_mismatched_balance_state_h1() {
    let state = sample_state();
    let mut close_tx = sample_close_withdrawal(&state);
    close_tx.final_balance_state_h1 = Bytes32::from_u32_slice(&[1, 0, 0, 0, 0, 0, 0, 0]).unwrap();
    assert!(matches!(
        CloseIntent::new(&state, &close_tx),
        Err(ChannelError::InvalidCloseBinding(_))
    ));
}

#[test]
fn duplicate_or_zero_member_pubkey_hashes_are_rejected() {
    // One key per member: the 3 pubkey hashes must be nonzero and pairwise distinct.
    let mut dup = sample_record();
    dup.member_pk_gs[1] = dup.member_pk_gs[0];
    assert!(matches!(
        dup.validate(),
        Err(ChannelError::InvalidChannelRecord(_))
    ));

    let mut zero = sample_record();
    zero.member_pk_gs[2] = Bytes32::default();
    assert!(matches!(
        zero.validate(),
        Err(ChannelError::InvalidChannelRecord(_))
    ));

    // bp_member_slot must be in range (< member_count, here 3).
    let mut bad_bp = sample_record();
    bad_bp.bp_member_slot = bad_bp.member_count;
    assert!(matches!(
        bad_bp.validate(),
        Err(ChannelError::InvalidChannelRecord(_))
    ));
}

/// Build a `ChannelRecord` with `count` ACTIVE members (distinct nonzero pubkey hashes in
/// slots 0..count, padding = default) for the multi-N native `validate()` coverage below.
fn record_with_members(count: u8) -> ChannelRecord {
    let active: Vec<Bytes32> = (0..count as u32)
        .map(|i| pubkey_hash(100 + i * 8))
        .collect();
    ChannelRecord {
        channel_id: sample_channel_id(),
        member_count: count,
        delegate_count: 0,
        member_pk_gs: pad_hashes(&active),
        member_pubkeys_root: Bytes32::from_u32_slice(&[7, 7, 7, 7, 0, 0, 0, 0]).unwrap(),
        set_version: 0,
        bp_member_slot: 0,
        special_close_penalty: U256::from(5u32),
        close_freeze_nonce: 0,
        status: ChannelStatus::Active,
        regev_pk_root: Bytes32::from_u32_slice(&[9, 9, 9, 9, 0, 0, 0, 0]).unwrap(),
    }
}

/// Multi-N (D6 pad-to-MAX): `ChannelRecord::validate()` ACCEPTS member_count = 2 / 5 / 8
/// (the boundary and an interior value) when active slots are distinct + nonzero and padding
/// slots are `Bytes32::default()`, and REJECTS the D6 boundary violations.
#[test]
fn channel_record_validate_multi_n() {
    // Accepts 2 (min), 5 (interior), 8 (max, all slots active, no padding).
    // 16-era rot: the cap became MAX_SIG_CLUSTER = 8 in `fd467ea`, so the old `16` made this
    // test fail on its own first iteration — i.e. the max-width case was going UNTESTED, the
    // same defect class as the `..._n16` close-circuit test the 2026-08-28 audit found (§6).
    for count in [2u8, 5, MAX_SIG_CLUSTER as u8] {
        record_with_members(count)
            .validate()
            .unwrap_or_else(|e| panic!("member_count {count} must validate: {e}"));
    }

    // member_count < 2 is rejected.
    let mut too_few = record_with_members(2);
    too_few.member_count = 1;
    // slot 1 is now a "padding" slot but nonzero — but the count check fires first regardless.
    assert!(matches!(
        too_few.validate(),
        Err(ChannelError::InvalidChannelRecord(_))
    ));

    // member_count > MAX_SIG_CLUSTER is rejected (the old `(MAX_CHANNEL_MEMBERS + 1) as u8`
    // truncated to 1 at MAX=1024 and passed for the wrong reason — count 1 fails the `>= 2`
    // check, not the cap).
    let mut too_many = record_with_members(16);
    too_many.member_count = (MAX_SIG_CLUSTER + 1) as u8;
    assert!(matches!(
        too_many.validate(),
        Err(ChannelError::InvalidChannelRecord(_))
    ));

    // A nonzero PADDING slot (>= member_count) is rejected (would smuggle a non-member key).
    let mut nonzero_pad = record_with_members(8);
    // Padding is never stored: an identity past the active prefix is a shape violation.
    nonzero_pad.member_pk_gs.push(pubkey_hash(500));
    assert!(matches!(
        nonzero_pad.validate(),
        Err(ChannelError::InvalidChannelRecord(_))
    ));

    // A duplicate ACTIVE hash is rejected (no shared-key / duplicate-member forgery).
    let mut dup = record_with_members(8);
    dup.member_pk_gs[5] = dup.member_pk_gs[2];
    assert!(matches!(
        dup.validate(),
        Err(ChannelError::InvalidChannelRecord(_))
    ));

    // bp_member_slot >= member_count is rejected.
    let mut bad_bp = record_with_members(8);
    bad_bp.bp_member_slot = 8;
    assert!(matches!(
        bad_bp.validate(),
        Err(ChannelError::InvalidChannelRecord(_))
    ));

    // bp_member_slot < member_count (e.g. last active slot) is accepted.
    let mut ok_bp = record_with_members(8);
    ok_bp.bp_member_slot = 7;
    ok_bp.validate().unwrap();
}

/// `close_member_set_commitment` binds `member_count`: with the SAME 8-slot cosigner hash
/// array, the digest for count = 2 differs from count = 3. Proves member_count is genuinely
/// part of the preimage (not ignored), so two active sets that share a hash prefix cannot
/// collide.
#[test]
fn close_member_set_commitment_binds_member_count() {
    let hashes = pad_cosigner_hashes(&[
        pubkey_hash(10),
        pubkey_hash(20),
        pubkey_hash(30),
        pubkey_hash(40),
    ]);
    let c2 = close_member_set_commitment(&hashes, 2);
    let c3 = close_member_set_commitment(&hashes, 3);
    assert_ne!(
        c2, c3,
        "member_count must be bound into close_member_set_commitment (count=2 vs count=3)"
    );
    // And across the full supported COSIGNER range every adjacent count is distinct on the same
    // array. `hashes` above only fills 4 active slots, so counts beyond 4 hash extra zero
    // slots — still distinct preimages because `member_count` (the limb after the domain)
    // differs.
    for count in 2u8..MAX_SIG_CLUSTER as u8 {
        assert_ne!(
            close_member_set_commitment(&hashes, count),
            close_member_set_commitment(&hashes, count + 1),
            "count {count} vs {} must differ",
            count + 1
        );
    }
}

#[test]
fn three_member_record_validates_signatures() {
    let record = sample_record();
    record.validate().unwrap();
    validate_all_member_signatures(&record, &sample_state().member_signatures).unwrap();

    // A signature whose pubkey hash does not match the channel member at its slot is rejected.
    let mut sigs = sample_state().member_signatures;
    sigs[1].pk_g = pubkey_hash(99);
    assert!(validate_all_member_signatures(&record, &sigs).is_err());

    // A signature with the wrong slot index is rejected.
    let mut sigs = sample_state().member_signatures;
    sigs[2].member_slot = 0;
    assert!(validate_all_member_signatures(&record, &sigs).is_err());

    // SECURITY (TM-C8 / O-9, falcon-sig Phase 4): the structural gate is now a FIXED LENGTH,
    // not "non-empty". A retired-scheme blob (a ~76 KB `SingleSigCircuit` proof) and a
    // one-byte stub are both rejected here, before any crypto runs.
    let mut sigs = sample_state().member_signatures;
    sigs[1].signature = vec![1];
    assert!(
        validate_all_member_signatures(&record, &sigs).is_err(),
        "a short signature blob must fail the fixed-length structural gate"
    );
    let mut sigs = sample_state().member_signatures;
    sigs[1].signature = vec![0x52u8; 77_872];
    assert!(
        validate_all_member_signatures(&record, &sigs).is_err(),
        "a legacy-sized proof blob must fail the fixed-length structural gate"
    );
    // The slot-only variant is deliberately looser (the small-block artifact uses it).
    assert!(validate_member_signature_slots(&record, &sigs).is_ok());

    // A zero regev_pk_root unanchors the member keys and must be rejected.
    let mut unanchored = record.clone();
    unanchored.regev_pk_root = Bytes32::default();
    assert!(matches!(
        unanchored.validate(),
        Err(ChannelError::InvalidChannelRecord(_))
    ));

    // regev_pk_root is signature-binding (IMCR preimage tail).
    let mut other_root = record.clone();
    other_root.regev_pk_root = Bytes32::from_u32_slice(&[8, 8, 8, 8, 0, 0, 0, 0]).unwrap();
    assert_ne!(other_root.signing_digest(), record.signing_digest());

    // The member pubkey hashes are signature-binding (IMCR member segment).
    let mut other_member = record.clone();
    other_member.member_pk_gs[0] = pubkey_hash(77);
    assert_ne!(other_member.signing_digest(), record.signing_digest());
}

#[test]
fn channel_state_signing_digest_internalizes_h1_and_h2() {
    let state = sample_state();
    let digest = state.signing_digest();

    // H1 components are binding through balance_state.h1().
    let mut s = state.clone();
    s.balance_state.enc_balances[1][0] = ciphertext(42);
    assert_ne!(s.signing_digest(), digest);
    let mut s = state.clone();
    s.balance_state.pending_adds[0][0] += 1;
    assert_ne!(s.signing_digest(), digest);

    // The appended H2 tag and state_version are binding.
    let mut s = state.clone();
    s.h2_tag = Bytes32::from_u32_slice(&[3, 0, 0, 0, 0, 0, 0, 0]).unwrap();
    assert_ne!(s.signing_digest(), digest);
    let mut s = state.clone();
    s.balance_state.state_version += 1;
    assert_ne!(s.signing_digest(), digest);

    // hunt-2 T1-7: the deployment word is binding, the header agrees with the full state,
    // and it is the LAST eight limbs of the 147-limb preimage.
    assert_eq!(state.deployment, devnet_deployment());
    assert_eq!(state.header().signing_digest(), digest);
    let other = deployment_digest(1, Address::from_u32_slice(&[7; 5]).unwrap());
    let mut s = state.clone();
    s.deployment = other;
    assert_ne!(s.signing_digest(), digest);
    assert_eq!(s.header().signing_digest(), s.signing_digest());
    let mut s = state.clone();
    s.deployment = Bytes32::default();
    assert_ne!(s.signing_digest(), digest);
    let preimage = [
        vec![CHANNEL_STATE_DOMAIN],
        state.channel_id.to_u32_vec(),
        split_u64(state.epoch),
        split_u64(state.small_block_number),
        split_u64(state.close_freeze_nonce),
        state.channel_fund.channel_id.to_u32_vec(),
        state
            .channel_fund
            .amounts
            .iter()
            .flat_map(U256::to_u32_vec)
            .collect(),
        state.channel_fund.intmax_state_root.to_u32_vec(),
        state.balance_state.h1().to_u32_vec(),
        state.shared_native_nullifier_root.to_u32_vec(),
        state.unallocated_confirmed_incoming.to_u32_vec(),
        state.prev_digest.to_u32_vec(),
        state.h2_tag.to_u32_vec(),
        split_u64(state.balance_state.state_version),
    ]
    .concat();
    assert_eq!(preimage.len(), 139);
    let with_deployment = [preimage.clone(), state.deployment.to_u32_vec()].concat();
    assert_eq!(with_deployment.len(), 147);
    assert_eq!(hash_words(&with_deployment), digest);
    assert_ne!(hash_words(&preimage), digest);

    // A pre-change JSON state (no `deployment` key) still parses, to the zero word.
    let mut json = serde_json::to_value(&state).unwrap();
    assert_eq!(json["deployment"], serde_json::json!(state.deployment));
    json.as_object_mut().unwrap().remove("deployment");
    let parsed: ChannelState = serde_json::from_value(json).unwrap();
    assert_eq!(parsed.deployment, Bytes32::default());
}

fn sample_inter_channel_tx(state: &ChannelState) -> InterChannelTx {
    let small_block = SignedSmallBlock {
        message: SmallBlockRootMessage {
            channel_id: sample_channel_id(),
            bp_member_slot: 0,
            bp_pk_g: pubkey_hash(10),
            small_block_number: 12,
            prev_small_block_root: Bytes32::default(),
            tx_tree_root: Bytes32::from_u32_slice(&[4, 0, 0, 0, 0, 0, 0, 0]).unwrap(),
            state_commitment_root: Bytes32::default(),
            medium_epoch_hint: 3,
            close_freeze_nonce: 0,
        },
        signatures: state.member_signatures.clone(),
        aggregated_signature_proof: vec![1],
        medium_block_number: 4,
        confirmation_proof: vec![2],
    };
    InterChannelTx {
        tx_inclusion_proof: MerkleInclusionProof {
            siblings: vec![],
            leaf_index: U256::zero(),
        },
        signed_small_block: small_block,
        sender_delta_ct: ciphertext(31),
        source_channel_id: sample_channel_id(),
        destination_channel_id: ChannelId::new(8).unwrap(),
        token_index: 0,
        base_nonce: 12,
        destination_base_transfer_salt: Salt::default(),
        source_pk_g: pubkey_hash(10),
        seal: Bytes32::default(),
        tx_hash: Bytes32::from_u32_slice(&[3, 0, 0, 0, 0, 0, 0, 0]).unwrap(),
        intmax_transfer_commitment: Bytes32::default(),
        recipient_memo: vec![],
        receiver_deltas: vec![ReceiverBalanceDelta {
            receiver_pk_g: pubkey_hash(21),
            receiver_regev_pk_digest: pubkey_hash(31),
            amount: ciphertext(32),
        }],
        channel_update_zkp: envelope(TransitionProofRole::ChannelStateUpdate, 7),
        transport_proof: vec![3],
        sender_hash_sig: Vec::new(),
        sender_pk_b: Bytes32::default(),
    }
}

#[test]
fn cancel_close_binds_small_block_root() {
    let state = sample_state();
    let tx = sample_inter_channel_tx(&state);
    let close_tx = sample_close_withdrawal(&state);
    let close_intent = CloseIntent::new(&state, &close_tx).unwrap();
    let cancel = CancelClose::new(&close_intent, &tx, vec![9]);
    assert_eq!(
        cancel.revived_small_block_root,
        tx.signed_small_block.message.signing_digest()
    );
}

#[test]
fn inter_channel_tx_digest_binds_envelope_and_delta() {
    let state = sample_state();
    let tx = sample_inter_channel_tx(&state);
    let digest = tx.signing_digest();

    let mut tampered = tx.clone();
    tampered.sender_delta_ct = ciphertext(99);
    assert_ne!(tampered.signing_digest(), digest);

    // The unified channel_update_zkp envelope segment is digest-binding: proof bytes,
    // role tag, and backend tag each matter.
    let mut tampered = tx.clone();
    tampered.channel_update_zkp.proof = vec![9; 5];
    assert_ne!(tampered.signing_digest(), digest);
    let mut tampered = tx.clone();
    tampered.channel_update_zkp.role = TransitionProofRole::IntmaxTransport;
    assert_ne!(tampered.signing_digest(), digest);
    let mut tampered = tx.clone();
    tampered.channel_update_zkp.backend = ProofBackend::Plonky2;
    assert_ne!(tampered.signing_digest(), digest);
}

/// TM-6/TM-15: the IMI3 digest binds the base `token_index` in its own
/// canonical limb — descriptors differing only in token_index have distinct digests, and the
/// limb cannot alias its neighbors (own-limb discipline: swapping content between the
/// token_index limb and an adjacent word changes the digest).
#[test]
fn inter_channel_tx_digest_binds_token_index_own_limb() {
    let state = sample_state();
    let tx = sample_inter_channel_tx(&state);
    let digest = tx.signing_digest();

    // token_index is digest-binding.
    let mut tampered = tx.clone();
    tampered.token_index = 5;
    assert_ne!(tampered.signing_digest(), digest);

    // Own-limb non-aliasing: moving the value into the adjacent source_pk_g word while
    // zeroing token_index (a bit-packing-style confusion) must NOT reproduce the digest.
    let mut aliased = tx.clone();
    aliased.token_index = 0;
    let mut pk_words = aliased.source_pk_g.to_u32_vec();
    pk_words[0] = 5;
    aliased.source_pk_g = Bytes32::from_u32_slice(&pk_words).unwrap();
    let mut original_with_token5 = tx.clone();
    original_with_token5.token_index = 5;
    assert_ne!(
        aliased.signing_digest(),
        original_with_token5.signing_digest()
    );
}

/// TM-16 (multitoken Phase 5a): the token-bearing `tx_hash` binds the base `token_index` in
/// ids limb 5 (own canonical limb), while the replay-ledger identity is token-FREE — two
/// descriptors over the SAME debit that differ only in token_index have DISTINCT anchored
/// hashes (so a post-close claim proves the absorbed token) but the SAME ledger identity (so
/// the second one is refused at the gate; the cross-token double-credit is structurally a
/// replay). Also pins identity == hash-with-token-0 == the pre-TM-16 v1 formula (backward-
/// consistent reading of v1 leaves, TM-16 note 6).
#[test]
fn inter_channel_tx_hash_binds_token_and_replay_identity_strips_it() {
    let state = sample_state();
    let mut tx = sample_inter_channel_tx(&state);
    tx.token_index = 55;
    let mut other_token = tx.clone();
    other_token.token_index = 7;

    // Token limb is hash-binding (the post-close claim's anchored token).
    let hash_55 = tx.compute_tx_hash().unwrap();
    let hash_7 = other_token.compute_tx_hash().unwrap();
    assert_ne!(hash_55, hash_7, "token_index must be tx_hash-binding");

    // The replay identity is token-free: both variants collide in the consumed ledger
    // (TM-16 obligation 1 — the double-credit across tokens is refused as a replay).
    assert_eq!(
        tx.replay_identity().unwrap(),
        other_token.replay_identity().unwrap(),
        "replay identity must be identical across token variants of the same debit"
    );

    // Identity == the token-0 hash == the v1 formula (limb 5 was constant zero in v1).
    let mut token0 = tx.clone();
    token0.token_index = 0;
    assert_eq!(
        tx.replay_identity().unwrap(),
        token0.compute_tx_hash().unwrap()
    );

    // Own-limb placement: the token limb (ids[5]) must not alias the destination id limb
    // (ids[6]) — a token value moved into the dest limb hashes differently.
    let leaf = tx.tx_leaf_hash().unwrap();
    let root = tx.signed_small_block.message.tx_tree_root;
    let confused = inter_channel_tx_hash(
        tx.source_channel_id,
        ChannelId::new(55).unwrap(),
        0,
        root,
        leaf,
    );
    assert_ne!(
        inter_channel_tx_hash(
            tx.source_channel_id,
            tx.destination_channel_id,
            55,
            root,
            leaf
        ),
        confused,
        "token limb must not alias the destination-id limb"
    );

    // Dest binding (HIGH-1) preserved in the identity.
    assert_ne!(
        inter_channel_tx_identity(tx.source_channel_id, tx.destination_channel_id, root, leaf),
        inter_channel_tx_identity(tx.source_channel_id, ChannelId::new(9).unwrap(), root, leaf),
    );
}

#[test]
fn inter_channel_tx_leaf_hash_requires_a_receiver() {
    let state = sample_state();
    let tx = sample_inter_channel_tx(&state);
    let leaf = tx.tx_leaf_hash().unwrap();
    assert_eq!(
        leaf,
        tx_leaf_hash(
            tx.source_pk_g,
            tx.sender_delta_ct.digest(),
            tx.receiver_deltas[0].receiver_pk_g,
            tx.receiver_deltas[0].receiver_regev_pk_digest,
            tx.receiver_deltas[0].amount.digest(),
        )
    );

    let mut empty = tx.clone();
    empty.receiver_deltas.clear();
    assert!(matches!(
        empty.tx_leaf_hash(),
        Err(ChannelError::InvalidInterChannelTx(_))
    ));
}

/// Immunefi #107669: `tx_leaf_hash` / `compute_tx_hash` must reject non-canonical ciphertexts
/// with an error instead of panicking inside `RegevCiphertext::digest`.
#[test]
fn inter_channel_tx_leaf_hash_refuses_non_canonical_ciphertexts_instead_of_aborting() {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    let state = sample_state();
    let tx = sample_inter_channel_tx(&state);

    let mut bad_sender = tx.clone();
    bad_sender.sender_delta_ct.c1[0] = crate::regev::REGEV_Q;
    for res in [
        catch_unwind(AssertUnwindSafe(|| bad_sender.tx_leaf_hash())),
        catch_unwind(AssertUnwindSafe(|| bad_sender.compute_tx_hash())),
    ] {
        match res {
            Ok(Err(ChannelError::InvalidInterChannelTx(reason))) => {
                assert!(reason.contains("not canonical"), "{reason}");
            }
            Ok(other) => panic!("expected InvalidInterChannelTx, got {other:?}"),
            Err(_) => panic!("non-canonical sender_delta_ct must return Err, not abort"),
        }
    }

    let mut bad_receiver = tx.clone();
    bad_receiver.receiver_deltas[0].amount.c2[0] = crate::regev::REGEV_Q;
    for res in [
        catch_unwind(AssertUnwindSafe(|| bad_receiver.tx_leaf_hash())),
        catch_unwind(AssertUnwindSafe(|| bad_receiver.compute_tx_hash())),
    ] {
        match res {
            Ok(Err(ChannelError::InvalidInterChannelTx(reason))) => {
                assert!(reason.contains("not canonical"), "{reason}");
            }
            Ok(other) => panic!("expected InvalidInterChannelTx, got {other:?}"),
            Err(_) => panic!("non-canonical receiver delta must return Err, not abort"),
        }
    }
}

#[test]
fn channel_tx_signing_digest_binds_all_components_except_zkp() {
    let state = sample_state();
    let enc_amount = ciphertext(50);
    let nonce = Bytes32::from_u32_slice(&[6, 0, 0, 0, 0, 0, 0, 0]).unwrap();
    let digest = ChannelTx::signing_digest(
        state.channel_id,
        state.digest,
        &enc_amount,
        nonce,
        1,
        pubkey_hash(10),
        pubkey_hash(11),
    );
    // Sensitive to amount ciphertext, nonce, parties, prev state.
    assert_ne!(
        digest,
        ChannelTx::signing_digest(
            state.channel_id,
            state.digest,
            &ciphertext(51),
            nonce,
            1,
            pubkey_hash(10),
            pubkey_hash(11),
        )
    );
    assert_ne!(
        digest,
        ChannelTx::signing_digest(
            state.channel_id,
            state.digest,
            &enc_amount,
            Bytes32::default(),
            1,
            pubkey_hash(10),
            pubkey_hash(11),
        )
    );
    assert_ne!(
        digest,
        ChannelTx::signing_digest(
            state.channel_id,
            state.digest,
            &enc_amount,
            nonce,
            1,
            pubkey_hash(11),
            pubkey_hash(10),
        )
    );
    assert_ne!(
        digest,
        ChannelTx::signing_digest(
            state.channel_id,
            Bytes32::default(),
            &enc_amount,
            nonce,
            1,
            pubkey_hash(10),
            pubkey_hash(11),
        )
    );
}

#[test]
fn withdrawal_nullifier_depends_on_slot_regev_digest() {
    // B-2 blocker fix (regression direction 1): the nullifier keys on the slot's LEAF-BOUND
    // Regev pk digest (here stood in by distinct 32-byte values), NOT the slot-free
    // member_pk_g. Distinct slot identities ⇒ distinct nullifiers; a shared identity ⇒ the
    // SAME nullifier (double-spend guard) — see `WithdrawalClaim::derive_nullifier`.
    //
    // REGRESSION (TM-5): the preimage does NOT include `member_pk_g` — the function takes no
    // such argument, so grinding member_pk_g provably cannot mint fresh nullifiers
    // (type-level guarantee; any future signature change reintroducing a pk_g argument must
    // trip this comment in review).
    let close_digest = Bytes32::from_u32_slice(&[7, 0, 0, 0, 0, 0, 0, 0]).unwrap();
    let a = WithdrawalClaim::derive_nullifier(close_digest, pubkey_hash(10), 0);
    let b = WithdrawalClaim::derive_nullifier(close_digest, pubkey_hash(11), 0);
    assert_ne!(a, b);
    // Same slot identity + same close + same token ⇒ identical nullifier (one withdrawal
    // per (slot, token)).
    assert_eq!(
        a,
        WithdrawalClaim::derive_nullifier(close_digest, pubkey_hash(10), 0)
    );
    // The close-intent digest (which embeds channel_id) is part of the nullifier preimage.
    let other_close = Bytes32::from_u32_slice(&[8, 0, 0, 0, 0, 0, 0, 0]).unwrap();
    assert_ne!(
        a,
        WithdrawalClaim::derive_nullifier(other_close, pubkey_hash(10), 0)
    );
}

/// TM-5 (regression direction 2, per-(slot, token) separation): the SAME slot with two
/// different token slots yields DISTINCT nullifiers (without this, only one of a member's 10
/// tokens would be claimable per close — completeness break), and two different slots with
/// the SAME token slot yield distinct nullifiers. Every token slot 0..10 is pairwise
/// distinct for a fixed identity.
#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn withdrawal_nullifier_distinct_per_slot_and_token() {
    let close_digest = Bytes32::from_u32_slice(&[7, 0, 0, 0, 0, 0, 0, 0]).unwrap();
    // Same slot identity, two tokens ⇒ distinct.
    let t0 = WithdrawalClaim::derive_nullifier(close_digest, pubkey_hash(10), 0);
    let t1 = WithdrawalClaim::derive_nullifier(close_digest, pubkey_hash(10), 1);
    assert_ne!(t0, t1, "same slot, different token must differ");
    // Two slots, same token ⇒ distinct.
    let other_slot = WithdrawalClaim::derive_nullifier(close_digest, pubkey_hash(11), 1);
    assert_ne!(t1, other_slot, "different slot, same token must differ");
    // All 10 token slots pairwise distinct for one identity.
    let all: Vec<Bytes32> = (0..MAX_CHANNEL_TOKENS as u8)
        .map(|t| WithdrawalClaim::derive_nullifier(close_digest, pubkey_hash(10), t))
        .collect();
    for i in 0..all.len() {
        for j in (i + 1)..all.len() {
            assert_ne!(all[i], all[j], "token slots {i} and {j} must differ");
        }
    }
    // Exact 18-limb preimage layout: [IMW2, close(8), regev_pk_digest(8), token_slot].
    let expected = hash_words(
        &[
            vec![WITHDRAWAL_CLAIM_DOMAIN_V2],
            close_digest.to_u32_vec(),
            pubkey_hash(10).to_u32_vec(),
            vec![1u32],
        ]
        .concat(),
    );
    assert_eq!(t1, expected, "IMW2 nullifier preimage layout");
}

/// TM-15 own-limb discipline for the IMCW claim SIGNING digest (multitoken Phase 2, closing
/// Phase 1 review MINOR 7): `token_slot` occupies its own canonical limb immediately after
/// `member_pk_g`, so two claims differing ONLY in token_slot (identical nullifier field
/// included — the adversarial aliasing shape) sign DIFFERENT digests, and the exact preimage
/// layout is pinned.
#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn withdrawal_claim_signing_digest_binds_token_slot_own_limb() {
    let claim = |token_slot: u8| WithdrawalClaim {
        close_intent_digest: pubkey_hash(1),
        member_pk_g: pubkey_hash(2),
        token_slot,
        l1_recipient: Address::from_u32_slice(&[5, 6, 7, 8, 9]).unwrap(),
        user_amount_ct: ciphertext(3),
        // Deliberately the SAME nullifier bytes in both claims: token_slot must separate the
        // digests through its OWN limb, not merely transitively via the nullifier.
        withdrawal_nullifier: pubkey_hash(4),
        claim_proof: vec![1, 2, 3],
    };
    let d0 = claim(0).signing_digest();
    let d1 = claim(1).signing_digest();
    assert_ne!(
        d0, d1,
        "token_slot must alter the IMCW signing digest via its own limb"
    );
    // Exact preimage layout: [IMCW, close_intent(8), member_pk_g(8), token_slot(1),
    // l1_recipient(5), ct_digest(8), nullifier(8), proof_len, proof words].
    let c = claim(1);
    let expected = hash_words(
        &[
            vec![WITHDRAWAL_CLAIM_DOMAIN],
            c.close_intent_digest.to_u32_vec(),
            c.member_pk_g.to_u32_vec(),
            vec![1u32],
            c.l1_recipient.to_u32_vec(),
            c.user_amount_ct.digest().to_u32_vec(),
            c.withdrawal_nullifier.to_u32_vec(),
            vec![3u32],
            bytes_to_u32_words(&[1, 2, 3]),
        ]
        .concat(),
    );
    assert_eq!(d1, expected, "IMCW v2 signing-digest preimage layout");
}

/// GOLDEN (detail2 §N-3, TM-2/TM-15): IMPA-v2 exact 43-word preimage layout
/// `[IMP2, channel_id, prev_state_digest(8), enc_amount.digest()(8), nonce(8),
/// token_slot(1), sender_pk(8), recipient_pk(8)]`, and the own-limb aliasing negative: two
/// distinct token_slot values produce distinct digests with everything else fixed.
#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn impa_v2_digest_layout_golden() {
    let channel_id = sample_channel_id();
    let prev = pubkey_hash(40);
    let enc = ciphertext(50);
    let nonce = Bytes32::from_u32_slice(&[6, 0, 0, 0, 0, 0, 0, 0]).unwrap();
    let sender = pubkey_hash(10);
    let recipient_pk = pubkey_hash(11);

    let expected_words = [
        vec![u32::from_be_bytes(*b"IMP2")],
        channel_id.to_u32_vec(),
        prev.to_u32_vec(),
        enc.digest().to_u32_vec(),
        nonce.to_u32_vec(),
        vec![3u32], // token_slot: its OWN limb, directly after the nonce
        sender.to_u32_vec(),
        recipient_pk.to_u32_vec(),
    ]
    .concat();
    assert_eq!(expected_words.len(), 43, "IMPA-v2 preimage is 43 u32 words");
    assert_eq!(
        ChannelTx::signing_digest(channel_id, prev, &enc, nonce, 3, sender, recipient_pk),
        hash_words(&expected_words),
        "IMPA-v2 layout must match the documented preimage exactly"
    );

    // Aliasing negative (TM-15): token_slot is binding on its own limb.
    let d3 = ChannelTx::signing_digest(channel_id, prev, &enc, nonce, 3, sender, recipient_pk);
    let d4 = ChannelTx::signing_digest(channel_id, prev, &enc, nonce, 4, sender, recipient_pk);
    assert_ne!(
        d3, d4,
        "distinct token_slot values must produce distinct digests"
    );
    // All 10 slots pairwise distinct.
    let all: Vec<Bytes32> = (0..MAX_CHANNEL_TOKENS as u8)
        .map(|t| ChannelTx::signing_digest(channel_id, prev, &enc, nonce, t, sender, recipient_pk))
        .collect();
    for i in 0..all.len() {
        for j in (i + 1)..all.len() {
            assert_ne!(all[i], all[j]);
        }
    }
}

/// GOLDEN (detail2 §N-5, TM-7/TM-15): IMLD-v2 exact 13-word preimage layout
/// `[IML2, channel_id, deposit_nullifier(8), token_index, amount_lo, amount_hi,
/// depositor_slot]`, plus the own-limb aliasing negatives: distinct `(token_index, slot)`
/// pairs — including the swapped pair a bit-packed encoding would alias — produce distinct
/// digests.
#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn imld_v2_digest_layout_golden() {
    let channel_id = sample_channel_id();
    let nullifier = pubkey_hash(60);
    let amount: u64 = 0x1234_5678_9abc_def0;

    let expected_words = [
        vec![u32::from_be_bytes(*b"IML2")],
        channel_id.to_u32_vec(),
        nullifier.to_u32_vec(),
        vec![7u32],                                 // token_index: its OWN limb
        vec![amount as u32, (amount >> 32) as u32], // amount_lo, amount_hi
        vec![2u32],                                 // depositor_slot
    ]
    .concat();
    assert_eq!(expected_words.len(), 14, "IMLD-v2 preimage is 14 u32 words");
    assert_eq!(
        l1_deposit_import_digest(channel_id, nullifier, 7, amount, 2),
        hash_words(&expected_words),
        "IMLD-v2 layout must match the documented preimage exactly"
    );

    // Aliasing negatives (TM-15): (token_index, depositor_slot) pairs are bound on separate
    // limbs — the swapped pair (2, 7) vs (7, 2), which `(token << 16) | slot`-style packing
    // could confuse with reordered fields, and single-coordinate changes, all differ.
    let base = l1_deposit_import_digest(channel_id, nullifier, 7, amount, 2);
    assert_ne!(
        base,
        l1_deposit_import_digest(channel_id, nullifier, 2, amount, 7),
        "swapped (token_index, slot) must differ"
    );
    assert_ne!(
        base,
        l1_deposit_import_digest(channel_id, nullifier, 8, amount, 2),
        "token_index is binding"
    );
    assert_ne!(
        base,
        l1_deposit_import_digest(channel_id, nullifier, 7, amount, 3),
        "depositor_slot is binding"
    );
}

/// GOLDEN (detail2 §N-6, TM-11): `token_funds_digest` exact 92-word preimage layout
/// `[IMTF, registry(10), token_count, amounts(10 x 8)]`, ALWAYS full width — the omission
/// negatives prove positions beyond `token_count` are still bound (no variable-length
/// truncation), and registry/count/amounts are each binding.
#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn token_funds_digest_golden_vector() {
    let registry: [u32; MAX_CHANNEL_TOKENS] = std::array::from_fn(|t| 100 + t as u32);
    let amounts: [U256; MAX_CHANNEL_TOKENS] = std::array::from_fn(|t| U256::from(1000 + t as u32));
    let token_count = 4u8;

    let mut expected_words = vec![u32::from_be_bytes(*b"IMTF")];
    expected_words.extend_from_slice(&registry);
    expected_words.push(token_count as u32);
    for amount in &amounts {
        expected_words.extend(amount.to_u32_vec());
    }
    assert_eq!(expected_words.len(), 92, "TFD preimage is 92 u32 words");
    let digest = token_funds_digest(&registry, token_count, &amounts);
    assert_eq!(
        digest,
        hash_words(&expected_words),
        "TFD layout must match the documented preimage exactly"
    );
    // Rust<->Solidity shared vector (multitoken Phase 3, TM-11): the SAME (registry, count,
    // amounts) are hashed by `ChannelSettlementVerifier.tokenFundsDigest` in
    // contracts/test/MultiTokenSettlement.t.sol
    // (`test_tokenFundsDigest_matchesRustSharedVector`) and MUST produce this constant.
    // Generated FROM THIS RUST SIDE — if the two sides disagree, fix Solidity, not this
    // digest.
    assert_eq!(
        digest,
        Bytes32::from_hex("0x44987e3ca1c57257dfd4e9f5d6cc165f341cc4a9e5e0de7b6c06595105d27278")
            .unwrap(),
        "TFD Rust<->Solidity shared-vector constant"
    );

    // OMISSION NEGATIVE (TM-11): with token_count = 4, positions >= 4 are STILL hashed —
    // changing an "unused" registry limb or amount changes the digest (full-width preimage;
    // a variable-length encoding would ignore them and alias).
    let mut registry_tail = registry;
    registry_tail[7] = 9999;
    assert_ne!(
        digest,
        token_funds_digest(&registry_tail, token_count, &amounts),
        "registry position beyond token_count must still be bound (full width)"
    );
    let mut amounts_tail = amounts;
    amounts_tail[9] = U256::from(1u32);
    assert_ne!(
        digest,
        token_funds_digest(&registry, token_count, &amounts_tail),
        "amount position beyond token_count must still be bound (full width)"
    );
    // token_count itself is binding (same arrays, different active boundary).
    assert_ne!(digest, token_funds_digest(&registry, 5, &amounts));
    // And each active coordinate is binding.
    let mut registry_head = registry;
    registry_head[0] = 1;
    assert_ne!(
        digest,
        token_funds_digest(&registry_head, token_count, &amounts)
    );
    let mut amounts_head = amounts;
    amounts_head[0] = U256::from(1u32);
    assert_ne!(
        digest,
        token_funds_digest(&registry, token_count, &amounts_head)
    );
}

/// Multi-token close (§N-6, Phase 4 gate lift): `CloseIntent::new` now ACCEPTS a state
/// carrying nonzero non-genesis-token funds — those settle via per-token withdrawal claims
/// (Manager per-base-token accounting, Phase 3), NOT the burn leg. The intent must still
/// (a) bind the burn amount to `amounts[0]` (the genesis-token burn denomination) and
/// (b) snapshot the FULL fund vector for the TFD/IMCH bindings checked on-chain/in-circuit.
#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn close_intent_accepts_nonzero_non_genesis_funds_and_binds_the_full_vector() {
    let mut state = sample_state();
    // Register a second token so amounts[1] is a REGISTERED position (§N-1 semantics).
    state.balance_state.apply_token_register(55).unwrap();
    state.channel_fund.amounts[1] = U256::from(5u32);
    let state = state.with_computed_digest();
    let close_tx = sample_close_withdrawal(&state);
    let intent = CloseIntent::new(&state, &close_tx)
        .expect("multi-token close intent must build (per-token settlement landed, Phase 3)");
    // The full per-token vector is snapshotted (TFD/IMCH binding source).
    assert_eq!(
        intent.channel_fund_snapshot.amounts,
        state.channel_fund.amounts
    );
    // The burn leg still denominates EXACTLY amounts[0]: a burn_amount covering the non-
    // genesis fund too must be refused (the non-ETH funds are claim-settled, never burned).
    let mut bad_burn = sample_close_withdrawal(&state);
    bad_burn.burn_amount = state.channel_fund.amounts[0] + state.channel_fund.amounts[1];
    assert!(matches!(
        CloseIntent::new(&state, &bad_burn),
        Err(ChannelError::InvalidCloseBinding(_))
    ));
    // The states' member-signed IMCH digests differ, so their canonical close-state IDs differ;
    // TFD separately binds the widened 80-limb settlement vector.
    let mut state_b = sample_state();
    state_b.balance_state.apply_token_register(55).unwrap();
    state_b.channel_fund.amounts[1] = U256::from(6u32);
    let state_b = state_b.with_computed_digest();
    let close_tx_b = sample_close_withdrawal(&state_b);
    let intent_b = CloseIntent::new(&state_b, &close_tx_b).unwrap();
    assert_ne!(intent.signing_digest(), intent_b.signing_digest());
}

/// detail2 §N-1: `token_register_next_state` is the canonical header-only registration step —
/// registry append + `state_version`/`epoch` bump with EVERYTHING else frozen; duplicate and
/// overflow registrations are refused by the underlying `apply_token_register` (TM-1).
#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn token_register_next_state_is_header_only_and_fail_closed() {
    let prev = sample_state();
    let next = token_register_next_state(&prev, 55).unwrap();
    assert_eq!(
        next.balance_state.token_count,
        prev.balance_state.token_count + 1
    );
    assert_eq!(
        next.balance_state.token_registry[prev.balance_state.token_count as usize],
        55
    );
    assert_eq!(next.epoch, prev.epoch + 1);
    assert_eq!(
        next.balance_state.state_version,
        prev.balance_state.state_version + 1
    );
    assert_eq!(next.prev_digest, prev.digest);
    assert_eq!(next.digest, next.signing_digest());
    assert!(next.member_signatures.is_empty());
    // Full freeze of everything else.
    assert_eq!(next.channel_fund, prev.channel_fund);
    assert_eq!(
        next.balance_state.enc_balances,
        prev.balance_state.enc_balances
    );
    assert_eq!(
        next.balance_state.pending_adds,
        prev.balance_state.pending_adds
    );
    assert_eq!(next.balance_state.recipients, prev.balance_state.recipients);
    assert_eq!(
        next.balance_state.settled_tx_chain,
        prev.balance_state.settled_tx_chain
    );
    assert_eq!(next.small_block_number, prev.small_block_number);
    assert_eq!(next.h2_tag, Bytes32::default());
    // Duplicate base index refused (the genesis registry already holds token 0).
    assert!(token_register_next_state(&prev, 0).is_err());
}
