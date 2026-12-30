//! Building a channel: member lookups, the record and the genesis state.

use super::*;

/// The Regev pk of every ACTIVE slot, indexed by slot (`len` = one past the highest member slot;
/// a slot with no member — never the case for a validated member list — holds
/// `RegevPk::padding()`). Padding slots past the active region are not materialized, and the
/// channel key root ([`crate::regev::channel_regev_pk_root`]) hashes the active keys only.
/// The hash-signature key `pk_b` of every active slot, indexed by slot (the shape
/// `InterChannelSendUpdateWitness::member_pk_bs` takes). A slot with no member holds zero and
/// fails the witness's member-root check.
pub(super) fn pk_bs_by_slot(record: &ChannelRecord, members: &[MemberInfo]) -> Vec<Bytes32> {
    let active = record.member_count as usize + record.delegate_count as usize;
    let mut pk_bs = vec![Bytes32::default(); active];
    for m in members {
        if let Some(entry) = pk_bs.get_mut(m.slot as usize) {
            *entry = m.pk_b;
        }
    }
    pk_bs
}

pub fn regev_pks_array(members: &[MemberInfo]) -> Vec<RegevPk> {
    let len = members
        .iter()
        .map(|m| m.slot as usize + 1)
        .max()
        .unwrap_or(0)
        .min(MAX_CHANNEL_MEMBERS);
    let mut arr: Vec<RegevPk> = vec![RegevPk::padding(); len];
    for m in members {
        if (m.slot as usize) < len {
            arr[m.slot as usize] = m.regev_pk.clone();
        }
    }
    arr
}

pub(super) fn member_at(members: &[MemberInfo], slot: usize) -> WResult<&MemberInfo> {
    members
        .iter()
        .find(|m| m.slot as usize == slot)
        .ok_or_else(|| WalletError(format!("no member at slot {slot}")))
}

/// The wallet's LIVE-membership Poseidon `MemberTree` root over the channel's member leaves
/// `MemberLeaf{pk_g, pk_b, regev_pk_digest}`, in slot order (active slots
/// `0..member_count+delegate_count`; padding slots are empty leaves, pad-to-MAX D6). Built over
/// the height-`WALLET_MEMBER_TREE_HEIGHT` wallet tree (`MAX_CHANNEL_MEMBERS` slots).
///
/// SECURITY (P4-1, A11): anchoring the wallet's `ChannelRecord.member_pubkeys_root` to this root
/// (instead of the previous keccak-over-`pk_g`-only) commits the FULL `(pk_g, pk_b, regev_pk)`
/// triple jointly, so a peer cannot substitute one member's `pk_b` (or Regev key) independently of
/// their `pk_g`. The off-chain channel-tx A11 check then reads `pk_b` from this AUTHENTICATED set.
///
/// SECURITY (Option B divergence — INTENTIONAL, tasks/reg-chain-1024-threat-model.md): this is
/// NOT the on-chain REGISTERED root. The registered root (`channel_reg_step`'s
/// `member_pubkeys_root_for`, height `MEMBER_TREE_HEIGHT`) covers ONLY the genesis cosigners and
/// never changes; THIS root covers the LIVE membership (cosigners + delegates) and evolves with
/// every `join_delegate`. The two roots are equal for no channel with a delegate and are NEVER
/// compared anywhere: this one anchors the off-chain member set peers verify
/// (`verify_snapshot` / payload checks), the registered one authenticates the block producer in
/// the validity circuit. Delegates are authenticated by the cosigner-signed H1 slot tree, not by
/// L1 registration.
///
/// `members` MUST cover slots `0..member_count+delegate_count` bijectively (the caller checks this
/// via `verify_snapshot` / `check_slot`); `pk_g` for each slot is taken from the record (the value
/// the member signatures are bound to), while `pk_b` and the Regev digest come from the per-member
/// `MemberInfo`.
///
/// SECURITY (delegate account): the loop covers ACTIVE participants = members
/// (`0..member_count`) AND delegates (`member_count..member_count+delegate_count`). Delegates
/// carry a real `MemberLeaf{pk_g, pk_b, regev_pk_digest}` identity so they can send (A11) and
/// withdraw at close, distinguished from members ONLY by slot index. With `delegate_count = 0`
/// this is byte-for-byte the legacy `0..member_count` loop.
/// SECURITY (soundness review 2026-10-18): `member_pubkeys_root` hashes
/// `record.member_pk_gs[slot]`, never `members[i].pk_g`, so a peer-supplied member list anchored by
/// both roots may still carry ANOTHER participant's Falcon identity at a slot.
/// `verify_inter_channel_tx_sender_hash_sig` resolves the sender through that field (A11), so every
/// gate that anchors a member list to a record must also bind each entry's `pk_g` to the registered
/// one. Callers have already made the slots bijective over the active region.
pub(super) fn require_member_pk_gs_match_record(
    record: &ChannelRecord,
    members: &[MemberInfo],
) -> WResult<()> {
    for m in members {
        let slot = m.slot as usize;
        if record.member_pk_gs.get(slot) != Some(&m.pk_g) {
            return bail(format!(
                "members[slot {slot}].pk_g is not the record's registered pk_g for that slot"
            ));
        }
    }
    Ok(())
}

pub(crate) fn member_pubkeys_root(
    record: &ChannelRecord,
    members: &[MemberInfo],
) -> WResult<Bytes32> {
    let mut tree = MemberTree::init_wallet_membership();
    let active = record.member_count as usize + record.delegate_count as usize;
    // Index the list by slot once (a per-slot linear search is quadratic in the participants).
    let mut by_slot: Vec<Option<&MemberInfo>> = vec![None; active];
    for m in members {
        if let Some(entry) = by_slot.get_mut(m.slot as usize) {
            *entry = Some(m);
        }
    }
    for (slot, entry) in by_slot.iter().enumerate() {
        let m = entry.ok_or_else(|| WalletError(format!("no member at slot {slot}")))?;
        tree.push(MemberLeaf {
            pk_g: record.member_pk_gs[slot].reduce_to_hash_out(),
            pk_b: m.pk_b.reduce_to_hash_out(),
            regev_pk_digest: m.regev_pk.poseidon_digest(),
        });
    }
    Ok(Bytes32::from(tree.get_root()))
}

// ---------------------------------------------------------------------------
// Channel construction (CLI assembles the genesis from member contributions)
// ---------------------------------------------------------------------------

/// Build the `ChannelRecord` for a channel from its ACTIVE participants' pubkeys (delegate
/// account). `members` covers slots `0..active` (active = co-signing members `0..member_count`
/// followed by `delegate_count` delegates `member_count..active`), bijectively. `bp_member_slot` is
/// the block proposer and MUST be a co-signing member (`< member_count`). Pass `delegate_count = 0`
/// for a classic member-only channel (byte-for-byte the legacy build).
/// Admission for new channel compositions, not a retroactive rewrite of a signed head.
/// Claim nullifiers identify a Regev key, so two active slots must not share that key.
pub fn validate_new_participant_exit_keys(members: &[MemberInfo]) -> WResult<()> {
    let mut seen = std::collections::HashSet::new();
    for member in members {
        // Canonical shape, then the degenerate-family screen (2026-10-15 review). The screen is
        // defense in depth ONLY: the sound guard against a chosen key is that every co-signer
        // gate accepts just the decrypted proof purposes (`verify_decrypted_transfer_proof`),
        // whose AIR binds `b = a·s + e_pk`; see `RegevPk::reject_degenerate` for why no native
        // test on `(a, b)` could carry that weight.
        member
            .regev_pk
            .reject_degenerate()
            .map_err(|error| WalletError(format!("active slot {}: {error}", member.slot)))?;
        if !seen.insert(Bytes32::from(member.regev_pk.poseidon_digest())) {
            return bail(
                "active participants must have distinct Regev keys for independently claimable balances",
            );
        }
    }
    Ok(())
}

pub fn validate_new_exit_key_digests(digests: &[Bytes32]) -> WResult<()> {
    let mut seen = std::collections::HashSet::new();
    for digest in digests {
        if *digest == Bytes32::default() || !seen.insert(*digest) {
            return bail("new active exit-key digests must be nonzero and distinct");
        }
    }
    Ok(())
}

pub fn build_record(
    channel_id: u32,
    members: &[MemberInfo],
    bp_member_slot: u8,
    delegate_count: u32,
) -> WResult<ChannelRecord> {
    let active = members.len();
    let dc = delegate_count as usize;
    // active = member_count + delegate_count. Require active <= MAX, delegate_count <= active, and
    // member_count = active - delegate_count >= 2 (the channel must keep >= 2 co-signing members).
    if active > MAX_CHANNEL_MEMBERS || dc > active || active - dc < 2 {
        return bail(format!(
            "invalid active {active} / delegate_count {dc} (need member_count >= 2 and active <= \
             {MAX_CHANNEL_MEMBERS})"
        ));
    }
    let member_count = active - dc;
    // Cosigner cap: member_count must fit the N-of-N close signer space. Checked EXPLICITLY here
    // (before the `as u8` narrowing below) so an oversized cosigner count fails loudly instead of
    // truncating — e.g. 258 would otherwise wrap to 2 and pass `record.validate()`.
    if member_count > crate::constants::MAX_SIG_CLUSTER {
        return bail(format!(
            "member_count {member_count} exceeds MAX_SIG_CLUSTER ({}); extra participants must join \
             as delegates",
            crate::constants::MAX_SIG_CLUSTER
        ));
    }
    // bp must be a co-signing member, not a delegate.
    if bp_member_slot as usize >= member_count {
        return bail(format!(
            "bp_member_slot {bp_member_slot} must be a co-signing member (< member_count {member_count})"
        ));
    }
    validate_new_participant_exit_keys(members)?;
    let mut by_slot: Vec<Option<&MemberInfo>> = vec![None; active];
    for m in members {
        if let Some(entry) = by_slot.get_mut(m.slot as usize) {
            *entry = Some(m);
        }
    }
    let mut hashes: Vec<Bytes32> = vec![Bytes32::default(); active];
    for (slot, hash) in hashes.iter_mut().enumerate() {
        let m = by_slot[slot].ok_or_else(|| WalletError(format!("no member at slot {slot}")))?;
        // Each active participant's identity = its Goldilocks signing public key `pk_g`.
        *hash = m.pk_g;
    }
    let regev_pks = regev_pks_array(members);
    let mut record = ChannelRecord {
        channel_id: ChannelId::new(channel_id as u64).map_err(|e| WalletError(format!("{e:?}")))?,
        member_count: member_count as u8,
        delegate_count,
        member_pk_gs: hashes,
        member_pubkeys_root: Bytes32::default(),
        // §Q: build_record constructs the set at ITS CURRENT composition; the caller that applies
        // a MemberSetUpdate (or preserves an existing record's version, e.g. delegate join) is
        // responsible for carrying `set_version` forward.
        set_version: 0,
        bp_member_slot,
        special_close_penalty: U256::from(0u32),
        close_freeze_nonce: 0,
        status: ChannelStatus::Active,
        regev_pk_root: crate::regev::channel_regev_pk_root(&regev_pks),
    };
    record.member_pubkeys_root = member_pubkeys_root(&record, members)?;
    record
        .validate()
        .map_err(|e| WalletError(format!("{e:?}")))?;
    Ok(record)
}

/// Assemble an UNSIGNED genesis `ChannelState` from per-ACTIVE-participant genesis ciphertexts
/// (slot order: members then delegates). `enc_balances_active` must have one ciphertext per active
/// slot (`member_count + delegate_count`); with `delegate_count = 0` this equals the legacy
/// member-only behavior. `recipients_active` (B-1b) must carry one NONZERO L1 exit address per
/// active slot — `BalanceState::validate()` refuses a zero active recipient fail-closed.
pub fn assemble_genesis_state(
    record: &ChannelRecord,
    enc_balances_active: &[RegevCiphertext],
    regev_pk_digests_active: &[Bytes32],
    recipients_active: &[Address],
    fund_amount: u64,
) -> WResult<ChannelState> {
    // Legacy/UNBACKED genesis: zero settle-chain + zero intmax_state_root. A channel assembled this
    // way has NO deposit backing, so `verify_channel_backing` REFUSES to co-sign it (fail-closed).
    //
    // hunt-2 T1-7: it also names the LOCAL DEVNET deployment (chain 31337), never a public one.
    // This is the test/devnet convenience entry; every production genesis goes through
    // `assemble_genesis_state_backed` with the deployment of its own Rollup, and a signer on a
    // public chain refuses a devnet head at its signing choke point.
    assemble_genesis_state_backed(
        crate::common::channel::devnet_deployment(),
        record,
        enc_balances_active,
        regev_pk_digests_active,
        recipients_active,
        fund_amount,
        Bytes32::default(),
        Bytes32::default(),
    )
}

/// Genuine deposit-BACKED genesis (detail2 §F-1). `settled_tx_chain` MUST equal the channel's
/// base-layer `balanceProof.PI.settled_tx_chain` (the deposit settle-history that funds the
/// channel), and `intmax_state_root` anchors the `ChannelFund` to that intmax state. The resulting
/// genesis reconciles with the channel's [`ChannelBalanceAttestation`], so co-signers accept it.
/// `fund_amount` should equal the deposited native value (the close `withdrawCap`).
///
/// SECURITY (hunt-2 T1-7): `deployment` is `common::channel::deployment_digest(chain id, Rollup)`
/// of the Rollup this channel is registered on. It becomes `ChannelState::deployment`, the tail
/// of every IMCH digest of the channel: every successor builder copies it and every transition
/// verifier refuses a change, so it is chosen exactly once, here. A zero word is refused: a
/// state that names no deployment is never signable.
pub fn assemble_genesis_state_backed(
    deployment: Bytes32,
    record: &ChannelRecord,
    enc_balances_active: &[RegevCiphertext],
    regev_pk_digests_active: &[Bytes32],
    recipients_active: &[Address],
    fund_amount: u64,
    settled_tx_chain: Bytes32,
    intmax_state_root: Bytes32,
) -> WResult<ChannelState> {
    if deployment == Bytes32::default() {
        return bail(
            "genesis needs the deployment digest of its Rollup (deployment_digest(chain id, \
             rollup)); a channel state that names no deployment is never signed (hunt-2 T1-7)",
        );
    }
    let active = record.member_count as usize + record.delegate_count as usize;
    if enc_balances_active.len() != active {
        return bail("genesis ciphertext count must equal member_count + delegate_count");
    }
    // Decryption Stage 1: one Regev pk Poseidon digest per ACTIVE slot (members then delegates),
    // each `Bytes32::from(member.regev_pk.poseidon_digest())`. Folded into the signed H1 so the
    // claim circuit can bind the witnessed `(a, b)` to the member's registered key.
    if regev_pk_digests_active.len() != active {
        return bail("genesis Regev pk digest count must equal member_count + delegate_count");
    }
    validate_new_exit_key_digests(regev_pk_digests_active)?;
    for ciphertext in enc_balances_active {
        ciphertext
            .validate_balance_exit_shape()
            .map_err(|error| WalletError(error.to_string()))?;
    }
    // B-1b: one NONZERO L1 exit address per ACTIVE slot (members then delegates), folded into the
    // signed H1 via the slot leaves. FAIL-CLOSED here (before the state is even assembled): a
    // zero/missing recipient must never enter a signable genesis — for delegates this leaf field
    // is the ONLY payout binding under Option B.
    if recipients_active.len() != active {
        return bail("genesis recipient count must equal member_count + delegate_count (B-1b)");
    }
    if let Some(i) = recipients_active
        .iter()
        .position(|r| *r == Address::default())
    {
        return bail(format!(
            "genesis recipient for active slot {i} is the zero address — refusing (B-1b \
             fail-closed: the slot could never exit on L1)"
        ));
    }
    let state = ChannelState {
        channel_id: record.channel_id,
        epoch: 1,
        small_block_number: 0,
        close_freeze_nonce: 0,
        channel_fund: ChannelFund {
            channel_id: record.channel_id,
            // Genesis funds live at token slot 0 (the genesis token; registry = [ETH]).
            amounts: ChannelFund::single_token_amounts(U256::from(fund_amount)),
            intmax_state_root,
        },
        balance_state: BalanceState {
            channel_id: record.channel_id,
            member_count: record.member_count,
            delegate_count: record.delegate_count,
            enc_balances: BalanceState::pad_enc_balances_token0(enc_balances_active),
            regev_pk_digests: BalanceState::pad_regev_pk_digests(regev_pk_digests_active),
            recipients: BalanceState::pad_recipients(recipients_active),
            settled_tx_chain,
            // Stage 3: genesis seeds the EMPTY-tree accumulator root. Each subsequent inter-channel
            // advancement pushes `tx_hash` and sets the new root (see the build_* sites below).
            settled_tx_accumulator_root: empty_settled_tx_accumulator_root(),
            state_version: 0,
            pending_adds: BalanceState::pad_pending_adds_token0(&vec![0u32; active]),
            // detail2 §N owner decision 5: a fresh channel is definitionally single-token —
            // registry = [genesis token 0 (ETH)], all balances at token slot 0.
            token_registry: BalanceState::single_token_registry(0),
            token_count: 1,
        },
        h2_tag: Bytes32::default(),
        shared_native_nullifier_root: Bytes32::default(),
        unallocated_confirmed_incoming: U256::zero(),
        prev_digest: Bytes32::default(),
        deployment,
        digest: Bytes32::default(),
        member_signatures: Vec::new(),
    }
    .with_computed_digest();
    Ok(state)
}
