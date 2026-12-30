//! Building a channel: members, the genesis state, delegate joins.

use super::*;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct BrowserContribution {
    pub(crate) regev_pk: RegevPk,
    /// The browser member's Goldilocks signing public key `pk_g` (canonical Bytes32 hex, P4-2).
    pub(crate) pk_g: String,
    /// P3: the browser member's BabyBear hash-sig public key `pk_b` (canonical Bytes32 hex, A11).
    pub(crate) pk_b: String,
    /// SECURITY (A-1): ACCEPTED FOR WIRE COMPATIBILITY AND THEN IGNORED. This used to be installed
    /// verbatim as the delegate's opening balance at genesis (`create_channel`) and at join
    /// (`join_delegate`) — a self-declared, Regev-encrypted, unbacked amount that no cosigner can
    /// inspect and that `cmd_setup_backing`'s `fund` never accounted for. Both paths now open the
    /// delegate's slot at the canonical zero ciphertext instead, so this field has NO effect on
    /// state. It stays REQUIRED (no serde default) so existing browsers/relays that send it are
    /// unaffected. Do not start reading it again without a backing proof alongside it.
    #[allow(dead_code)]
    pub(crate) genesis_ct: RegevCiphertext,
    /// B-1b: the joining delegate's L1 exit address (hex, 0x-prefixed 20 bytes; the browser
    /// passes the user's MetaMask address). REQUIRED and NONZERO — serde has no default, so an
    /// absent field fails deserialization, and `parse_contribution_recipient` rejects the zero
    /// address (fail-closed: under Option B this leaf-bound address is the delegate's ONLY
    /// payout binding; a zero recipient could never exit).
    pub(crate) recipient: String,
}

/// Parse + fail-closed-validate a contribution's B-1b recipient: must parse as a 20-byte L1
/// address and must be NONZERO. The cosigners REFUSE to assemble/sign a state otherwise.
pub(crate) fn parse_contribution_recipient(recipient_hex: &str) -> Address {
    let recipient = Address::from_hex(recipient_hex)
        .unwrap_or_else(|e| die(format!("parse browser recipient: {e:?}")));
    if recipient == Address::default() {
        die(
            "REFUSING contribution: recipient is the zero address (B-1b fail-closed — the \
             delegate's leaf-bound L1 exit address is its only payout binding and address(0) \
             could never exit)",
        );
    }
    recipient
}

/// The three CLI co-signing members (deterministic keys + genesis balances).
pub(crate) fn cli_members() -> (
    Vec<MemberInfo>,
    Vec<(u32, RegevCiphertext)>,
    Vec<ControlledMember>,
) {
    let mut members = Vec::new();
    let mut enc = Vec::new();
    let mut controlled = Vec::new();
    // An EMPTY-genesis backing (`setup-backing` with `SETUP_BACKING_EMPTY_GENESIS`, fund 0) funds
    // nobody at genesis: every cosigner slot opens at 0 so that Σ(genesis balances) == fund.
    let zero_genesis = backing_exists() && load_backing().2.fund == 0;
    for slot in cli_slots() {
        let keygen_seed = 0xC1_0000 + slot as u64;
        let keys = keys_for(keygen_seed);
        members.push(member_info_for(slot, &keys));
        let amount = if zero_genesis {
            0
        } else {
            genesis_amount(slot)
        };
        let balance_seed = 0xBA_0000 + slot as u64;
        let (ct, _w) = encrypt_amount(
            &mut StdRng::seed_from_u64(balance_seed),
            &keys.regev_pk,
            amount,
        )
        .unwrap_or_else(|e| die(e));
        enc.push((slot, ct));
        controlled.push(ControlledMember {
            slot,
            keygen_seed,
            balance_amount: amount,
            balance_seed,
            has_witness: true,
            token_witnesses: Vec::new(),
        });
    }
    (members, enc, controlled)
}

/// CREATE the channel: `cli_cosigner_count()` members + this delegate at the first delegate slot,
/// genesis (v0), returned unsigned so `cmd_init` can route every signature through its durable
/// anti-equivocation ledger before publication.
/// `new_recipient` (B-1b) is the delegate's NONZERO L1 exit address, leaf-bound in the genesis H1.
///
/// SECURITY (A-1 conservation control, GENESIS half — doc/tasks/b2-implementation-notes.md §7):
/// this function takes NO caller-supplied delegate ciphertext. It used to install
/// `contrib.genesis_ct` verbatim at the delegate slot, which is the SAME unbacked-value-injection
/// lane that was closed at `join_delegate`, and it is the lane the PRODUCT actually reaches: the
/// relay forwards the browser's contribution body verbatim (`hosting/wallet/wallet-relay.js`) and
/// the standard single-delegate channel is created, not joined, so `join_delegate` is never
/// entered on that path. `cmd_setup_backing` computes the L1-deposited `fund` as
/// `Σ genesis_amount(cosigner slots) + DELEGATE_GENESIS` with `DELEGATE_GENESIS == 0` — it
/// EXCLUDES the delegate's contribution — and nothing anywhere binds `Σ slot balances <= channel
/// fund` (R3). A creator-supplied nonzero delegate ciphertext therefore made `Σ balances > fund`
/// at genesis, and after close that surplus is claimed out of the real pot ahead of the honest
/// participants (bounded by `finalizedChannelFundAmount`, so it is MISALLOCATION — theft from
/// co-participants, first-come-first-served — not minting).
///
/// The control is the same as at join and for the same reason: the amount is Regev-encrypted, so
/// no cosigner can decide "does this encrypt zero?", and the contribution payload carries neither
/// a declared amount nor the encryption randomness. So the untrusted input is REMOVED rather than
/// validated — the delegate's genesis slot opens at the canonical zero ciphertext, which decrypts
/// to 0 under any key. `Σ genesis balances == fund` then holds by construction instead of by
/// assumption (the comment below said it; now it is true).
///
/// COMPLETENESS: this MATCHES PRODUCTION — `hosting/wallet/wallet-live.html` already passes
/// `balance: toBase('0')`, so the live browser flow contributes exactly what is now installed. The
/// delegate's real funding lanes are unchanged and are the conservation-preserving ones (L1
/// deposit import, which moves `channel_fund` and the slot leaf together, and in-channel transfers
/// proven by the E-1/E-2 STARK). If some future flow genuinely needs a NONZERO opening balance for
/// the delegate, it must arrive with backing — do not restore a caller-supplied ciphertext here.
pub(crate) fn create_channel(
    mut nd: MemberInfo,
    new_recipient: Address,
) -> (
    ChannelRecord,
    ChannelState,
    Vec<MemberInfo>,
    Vec<ControlledMember>,
    u32,
) {
    let delegate_slot = first_delegate_slot();
    nd.slot = delegate_slot;
    let (mut members, mut enc, controlled) = cli_members();
    members.push(nd);
    // SECURITY (A-1, genesis half): the delegate's genesis ciphertext is the CANONICAL ZERO, not a
    // caller-supplied one. See the conservation argument on this function. `zero_ciphertext()`
    // decrypts to 0 under every Regev key, so the delegate contributes exactly `DELEGATE_GENESIS`
    // (== 0) — the amount `cmd_setup_backing` actually put into `fund`. Do NOT reintroduce a
    // caller-supplied ciphertext here without an accompanying backing proof — that is the R3 hole.
    enc.push((
        delegate_slot,
        intmax3_zkp::common::balance_state::zero_ciphertext().clone(),
    ));
    members.sort_by_key(|m| m.slot);
    let record = build_record(channel_id_env(), &members, BP_SLOT, 1).unwrap_or_else(|e| die(e));
    enc.sort_by_key(|(s, _)| *s);
    let encs: Vec<RegevCiphertext> = enc.into_iter().map(|(_, c)| c).collect();

    // detail2 §F-1: the genesis is funded by the REAL L1 deposit backing (no self-minted fund).
    // `fund` == the deposited native value; `settled_tx_chain` ties the state to that deposit so
    // the co-sign gate reconciles.
    // SECURITY (A-1): `Σ(genesis balances) == fund` now holds BY CONSTRUCTION, not by assumption —
    // the cosigner slots carry exactly `genesis_amount(slot)` (the same values `cmd_setup_backing`
    // summed) and the delegate slot carries the canonical zero (== `DELEGATE_GENESIS`). Before
    // A-1 this line was an unchecked claim that a caller-supplied delegate ciphertext could
    // falsify.
    let (_, _, backing) = load_backing();
    let settled = Bytes32::from_hex(&backing.settled_tx_chain)
        .unwrap_or_else(|e| die(format!("backing settled_tx_chain: {e:?}")));
    let intmax_root = Bytes32::from_hex(&backing.intmax_state_root)
        .unwrap_or_else(|e| die(format!("backing intmax_state_root: {e:?}")));
    // Decryption Stage 1: the per-active-slot Regev pk Poseidon digests, in the SAME slot order as
    // `members`/`encs` (members then delegates), folded into the signed genesis H1.
    let regev_pk_digests: Vec<Bytes32> = members
        .iter()
        .map(|m| Bytes32::from(m.regev_pk.poseidon_digest()))
        .collect();
    // B-1b: per-active-slot L1 exit addresses, in slot order. Production CLI COSIGNERS require an
    // explicit per-slot recipient; only insecure fixtures retain test defaults. The
    // browser DELEGATE's slot carries its contribution recipient (already fail-closed nonzero).
    // All folded into the cosigner-signed genesis H1 via the slot leaves.
    let channel_id = channel_id_env();
    let recipients: Vec<Address> = members
        .iter()
        .map(|m| {
            if m.slot == delegate_slot {
                new_recipient
            } else {
                cosigner_leaf_recipient(channel_id, m.slot)
            }
        })
        .collect();
    // hunt-2 T1-7: the genesis names the deployment this directory is bound to; every successor
    // copies it and `ledgered_state_signature_with` signs for no other.
    let state = assemble_genesis_state_backed(
        channel_deployment().unwrap_or_else(|e| die(e)),
        &record,
        &encs,
        &regev_pk_digests,
        &recipients,
        backing.fund,
        settled,
        intmax_root,
    )
    .unwrap_or_else(|e| die(e));

    (record, state, members, controlled, delegate_slot)
}

/// The join gate of the Regev key: `Ok` only when no ACTIVE slot of the signed state already
/// commits `joiner_key_digest`. A second slot with the same key digest and another exit address
/// would let the key holder choose where a late incoming payment is paid (Immunefi #105082);
/// two existing slots that already share the digest are refused as well.
pub(crate) fn require_unbound_regev_key_for_join(
    balance_state: &BalanceState,
    joiner_key_digest: Bytes32,
) -> Result<(), String> {
    match active_slot_of_regev_key(balance_state, joiner_key_digest) {
        Ok(None) => Ok(()),
        Ok(Some(slot)) => Err(format!(
            "REFUSING contribution: this Regev public key (digest {joiner_key_digest}) is ALREADY \
             the key of ACTIVE slot {slot}. One key has one slot and one signed exit address; a \
             second slot would let the key holder choose where late incoming payments are paid."
        )),
        Err(error) => Err(format!("REFUSING contribution: {}", error.0)),
    }
}

/// JOIN the existing channel as a NEW delegate, PRESERVING the current state (balances + sends).
/// The new delegate's slot is added at a ZERO opening balance, `delegate_count` and
/// `state_version` are bumped, and the members re-sign the new state. Existing delegates'
/// ciphertexts are untouched, so their browser send-witnesses stay valid.
/// `new_recipient` (B-1b) is the joining delegate's NONZERO L1 exit address — written into the
/// new slot's `recipients` entry so it enters the cosigner-signed H1 (the delegate's ONLY payout
/// binding under Option B; the caller has already rejected zero/absent recipients fail-closed).
///
/// SECURITY (A-1 conservation control, doc/tasks/b2-delegate-close-threat-model.md §9 /
/// doc/tasks/b2-implementation-notes.md):
/// This function takes NO joiner-supplied ciphertext. It used to write `contrib.genesis_ct`
/// verbatim into the new slot and have the cosigners re-sign with plain `sign_state`. That is an
/// UNBACKED VALUE INJECTION: the contribution is Regev-encrypted, so the cosigners cannot see the
/// amount they are attesting to, and no layer anywhere binds `Σ slot balances <= channel fund`
/// (R3). A joining stranger could therefore self-declare an arbitrary opening balance and, after
/// close, claim against the real pot ahead of honest participants (bounded by
/// `finalizedChannelFundAmount` / `receivedChannelFunds`, so it is MISALLOCATION of the real pot,
/// not minting — but misallocation is the whole loss for the victims).
///
/// It cannot be fixed by CHECKING the ciphertext: Regev is semantically secure, so "does this
/// ciphertext encrypt zero?" is undecidable for the cosigners without the joiner's secret key or
/// its encryption witness, and the contribution payload carries neither (a declared-amount + seed
/// rebuild-equality scheme would work, but it means a schema change across the browser/relay/API
/// and publishing the opening balance). The control used instead REMOVES the untrusted input
/// rather than validating it: the new slot opens at the CANONICAL ZERO ciphertext, which decrypts
/// to 0 under every Regev key (`balance_state::zero_ciphertext`). A join then provably changes no
/// slot's balance, so `Σ balances` is invariant across it and the genesis-anchored backing that
/// `cmd_setup_backing` computed (`Σ cosigner genesis amounts + DELEGATE_GENESIS`, where
/// `DELEGATE_GENESIS == 0`) still holds afterwards. This is strictly stronger than any check the
/// cosigners could perform, and it is exactly what the fund accounting already assumed.
///
/// COMPLETENESS (this must not wrongly reject or strand a legitimate joiner): opening at zero costs
/// the delegate nothing it could legitimately have had. The two lanes by which a delegate actually
/// receives value both work from a zero slot and are themselves conservation-preserving:
///   * L1 deposit import (`cosign-l1-deposit-import`) reads amount/depositor/token from the CHAIN
///     and moves `channel_fund` and the slot leaf TOGETHER (`wallet_core.rs`), and
///     `add_ciphertexts(zero, x) == x`;
///   * an in-channel transfer from an existing slot, whose E-1/E-2 STARK proves `before == after +
///     amount`.
/// The delegate needs no encryption witness for the zero ciphertext: sending requires a refresh
/// (which needs only the delegate's SECRET KEY, `wallet_refresh`), and a withdrawal/post-close
/// claim decrypts in-circuit under the secret key. The production browser flow already contributes
/// 0 (`hosting/wallet/wallet-live.html`), and the CLI's own `DELEGATE_GENESIS` is already 0, so no
/// legitimate join loses anything it has today.
///
/// The GENESIS half of the same lane is closed too — `create_channel` no longer installs a
/// caller-supplied delegate ciphertext either. That is the path the shipped product actually
/// takes, so fixing only this one would have left the product untouched; see the argument there.
///
/// NOT FIXED HERE (tracked, pre-existing): R3 itself — there is still no in-circuit
/// `Σ slot balances <= channel fund`. Removing the two injection lanes means the CLI/browser flow
/// never creates a state that violates conservation, but it is not a proof that no state can.
/// The header of a delegate-join successor: the fields a join changes that are not slot rows.
///
/// A delegate join is a header-only (H2=0) re-signed transition, exactly like a balance refresh,
/// and every such transition MUST advance `epoch` by one. Omitting it left the join head with an
/// epoch equal to its parent's, which is malformed as an off-chain advance: the producer's
/// replay-fenced public head (`sync_offchain_heads`) and the live balance's signed-head bind
/// both require `epoch == previous.epoch + 1`, so a post-join deposit could never be journaled
/// ("stale/skipped counters" at the producer; "channel record changed" at the live balance).
/// Small block and every base asset cursor stay put — a join moves no funds. See the refresh
/// next-state in `wallet_core` for the canonical header-only shape this mirrors.
///
/// SECURITY: `h2_tag` is RESET, never inherited. When the predecessor is a block-carrying head
/// (an inter-channel debit or a burn) its tag is that block's tx-tree root. A join that kept it
/// was a second N-of-N head carrying the same block authorization, and one the honest stack can
/// never use: the producer refuses an off-chain head with a nonzero tag and then refuses every
/// later state for a broken `prev_digest` link, and the live balance's signed-head bind refuses
/// it too, so one join request right after a send or a withdrawal left the channel able only to
/// close. The pending block is authorized by the predecessor itself, which keeps its tag.
pub(crate) fn join_successor_header(prev: &ChannelState) -> ChannelState {
    let mut state = prev.clone();
    state.prev_digest = state.digest;
    state.epoch += 1;
    state.h2_tag = Bytes32::default();
    state
}

pub(crate) fn join_delegate(
    prev: &CliState,
    mut nd: MemberInfo,
    new_recipient: Address,
) -> (
    ChannelRecord,
    ChannelState,
    Vec<MemberInfo>,
    Vec<ControlledMember>,
    u32,
) {
    // SECURITY (B-1b uniqueness, adversarial review finding 1): a joining member declares its own
    // L1 exit address. If it were allowed to declare an address ALREADY bound to another active
    // slot, the L1-deposit import's depositor->slot resolution would become ambiguous: the joiner
    // could capture the victim's genuine deposits (or, at minimum, make them permanently
    // unimportable — an irreversible exit-wedge). Exit addresses must therefore be DISTINCT across
    // active slots. Refused fail-closed at the join, where the collision is introduced.
    {
        let bs = &prev.snapshot.state.balance_state;
        let active = bs.member_count as usize + bs.delegate_count as usize;
        if let Some(clash) = (0..active).find(|&i| bs.recipients[i] == new_recipient) {
            die(format!(
                "REFUSING contribution: recipient {} is ALREADY the bound (B-1b) L1 exit address \
                 of ACTIVE slot {clash}. Exit addresses must be distinct — a duplicate would make \
                 L1 deposit crediting ambiguous and could capture that member's deposits.",
                new_recipient.to_hex()
            ));
        }
    }
    // SECURITY (Immunefi #105082): a late-incoming claim names its payee by Regev key digest
    // alone and may open any N-of-N signed head, so a key digest must have at most one slot (one
    // signed exit address) for the whole life of the channel. Checked against the SIGNED slot
    // leaves, which are what a claim opens; `build_record` below screens the member list.
    require_unbound_regev_key_for_join(
        &prev.snapshot.state.balance_state,
        Bytes32::from(nd.regev_pk.poseidon_digest()),
    )
    .unwrap_or_else(|refusal| die(refusal));
    let delegate_slot = first_delegate_slot();
    let existing = prev
        .snapshot
        .members
        .iter()
        .filter(|m| m.slot >= delegate_slot)
        .count();
    // Check capacity BEFORE computing the slot (u32 arithmetic; the old `as u8` add wrapped at
    // slot 256 — the 2026-07-18 storm bug).
    if delegate_slot as usize + existing + 1 > MAX_CHANNEL_MEMBERS {
        die("channel is full (member_count + delegate_count would exceed MAX_CHANNEL_MEMBERS)");
    }
    let new_slot = delegate_slot + existing as u32;
    nd.slot = new_slot;
    // SECURITY (A-1 finding 1 — THE EXIT LANE): capture the joiner's Regev pk digest BEFORE `nd` is
    // moved into `members`. Until now `join_delegate` never wrote `balance_state.regev_pk_digests`
    // for the new slot, so it stayed at the padding zero while the slot was fully ACTIVE.
    // `BalanceState::validate()` cannot catch that — it only constrains PADDING slots to the zero
    // digest and treats active-slot digests as arbitrary — and `verify_snapshot` checks
    // `record.regev_pk_root`, never `balance_state.regev_pk_digests`. The consequence was
    // permanent: the withdrawal-claim circuit derives `pk_digest = poseidon(a, b)` from the
    // witnessed key and hashes it INTO the slot leaf it must Merkle-verify against the
    // cosigner-signed slot tree root, so a leaf built over a zero digest can only be reproduced by
    // a Regev key whose Poseidon digest is zero. Any value that ever reached a joined delegate's
    // slot — an honest L1 deposit import, an honest in-channel transfer — was UNCLAIMABLE at close.
    // The A-1 conservation argument (a joined slot is fundable only through those two lanes)
    // depends on this exit lane working, so it is fixed here rather than merely documented.
    let new_pk_digest = Bytes32::from(nd.regev_pk.poseidon_digest());
    // SECURITY: fail closed rather than sign an unclaimable slot. A zero digest is exactly the
    // padding value, so it would reproduce the very bug above; it is also what a degenerate or
    // malformed key would have to produce. Poseidon preimage resistance makes this unreachable for
    // a real key — this is the assertion that keeps it that way.
    if new_pk_digest == Bytes32::default() {
        die(
            "REFUSING join: the contributed Regev public key hashes to the ZERO Poseidon digest, \
             which is the reserved PADDING value — the slot's balance would be permanently \
             unclaimable at close (the claim circuit binds poseidon(a,b) into the signed slot leaf)",
        );
    }
    let mut members = prev.snapshot.members.clone();
    members.push(nd);
    members.sort_by_key(|m| m.slot);
    let new_delegate_count = (existing + 1) as u32;
    let mut record = build_record(channel_id_env(), &members, BP_SLOT, new_delegate_count)
        .unwrap_or_else(|e| die(e));
    // §Q: a delegate join does not change the registered co-signer set — carry the version.
    record.set_version = prev.snapshot.record.set_version;

    // Membership add: keep the CURRENT balance state (preserving every slot's ciphertext + any
    // sends), add the new delegate's slot, bump epoch + delegate_count + state_version, clear sigs,
    // members re-sign.
    let mut state = join_successor_header(&prev.snapshot.state);
    state.balance_state.delegate_count = new_delegate_count;
    // SECURITY (A-1): a JOINING delegate opens at the canonical ZERO ciphertext in EVERY token
    // position — including position 0, which used to receive the joiner-supplied `genesis_ct`. See
    // the conservation argument on this function. `zero_token_row()` is the all-zero Regev
    // ciphertext, which decrypts to 0 under any key, so the join adds no balance to the channel and
    // `Σ balances` is provably unchanged by it. Do NOT reintroduce a caller-supplied ciphertext
    // here without an accompanying backing proof — that is the R3 hole.
    // The state stores only active slots: the joiner's row is APPENDED at the old boundary.
    if state.balance_state.enc_balances.len() != new_slot as usize {
        die("join: the balance state does not end at the delegate boundary");
    }
    state
        .balance_state
        .enc_balances
        .push(intmax3_zkp::common::balance_state::zero_token_row());
    state
        .balance_state
        .pending_adds
        .push([0u32; intmax3_zkp::constants::MAX_CHANNEL_TOKENS]);
    // SECURITY (A-1 finding 1): bind the JOINER'S OWN Regev pk digest into its slot leaf, so the
    // slot is claimable at close. The value is not free: it is `poseidon(a, b)` over the very key
    // `nd.regev_pk` that `build_record` above already folded into the record's `regev_pk_root`, so
    // the balance state and the record commit to ONE key per slot and the joiner cannot name a
    // different key here than the one it is registered under.
    //
    // SECURITY (why this write is not itself an unbacked-value lane): the digest decides only WHO
    // can decrypt and claim this slot, never HOW MUCH it holds — the amount comes from the slot's
    // ciphertext, which the line above pins to the canonical zero. Naming a victim's public key
    // would hand the joiner a slot it cannot decrypt (claiming needs the secret `s` with
    // `b = a·s + e`), so it can only harm itself, and the balance it would be "stealing" is
    // provably 0. The recipient-uniqueness guard at the top of this function is what prevents a
    // duplicate-identity join from capturing another slot's L1 deposits.
    state.balance_state.regev_pk_digests.push(new_pk_digest);
    // B-1b: bind the new delegate's L1 exit address into its slot leaf (cosigner-signed H1).
    state.balance_state.recipients.push(new_recipient);
    state.balance_state.state_version += 1;
    state.member_signatures = Vec::new();
    let state = state.with_computed_digest();
    // `cmd_init` performs the N-of-N through the durable anti-equivocation ledger. Returning an
    // unsigned child is intentional: no join signature is ever minted before the sibling check.
    (record, state, members, prev.controlled.clone(), new_slot)
}

/// 32 bytes from the OS CSPRNG (`rand010::rng()` is a cryptographically secure, OS-seeded thread
/// RNG). Used to seed the `StdRng` that produces Regev encryption randomness, so that no two
/// invocations can reuse it: reusing one `r` across two DIFFERENT plaintexts under one Regev key
/// leaks their difference (`c2 - c2' = Δ·(m - m')`), which for balances is the balance itself.
pub(crate) fn fresh_seed32() -> [u8; 32] {
    let mut rng = rand010::rng();
    let mut seed = [0u8; 32];
    for chunk in seed.chunks_mut(4) {
        chunk.copy_from_slice(&rand010::Rng::next_u32(&mut rng).to_le_bytes());
    }
    seed
}

/// Record that `(member, token_slot)` was spent: the store's reproducible witness (if any) no
/// longer opens the position's ciphertext, and the new plaintext balance is noted. Since the
/// refresh-free decrypted send, the witness store is informational — sending never needs it.
pub(crate) fn invalidate_witness(cm: &mut ControlledMember, token_slot: u8, new_balance: u64) {
    if let Some(w) = cm
        .token_witnesses
        .iter_mut()
        .find(|w| w.token_slot == token_slot)
    {
        w.has_witness = false;
        w.amount = new_balance;
    }
    if token_slot == 0 {
        cm.has_witness = false;
        cm.balance_amount = new_balance;
    }
}

/// The joining delegate described by a browser contribution; its slot is assigned by create/join.
pub(crate) fn contribution_member(contrib: &BrowserContribution) -> MemberInfo {
    let new_delegate = MemberInfo {
        slot: 0, // assigned by create/join
        pk_g: Bytes32::from_hex(&contrib.pk_g)
            .unwrap_or_else(|e| die(format!("parse browser pk_g: {e:?}"))),
        pk_b: Bytes32::from_hex(&contrib.pk_b)
            .unwrap_or_else(|e| die(format!("parse browser pk_b: {e:?}"))),
        regev_pk: contrib.regev_pk.clone(),
    };
    new_delegate
}

/// IDEMPOTENT RE-JOIN (pk_g dedup): republish the unchanged snapshot for a pk_g that is already
/// a member. Returns whether it was.
pub(crate) fn republish_existing_delegate(
    prev: &CliState,
    new_delegate: &MemberInfo,
    out_path: &str,
) -> bool {
    if let Some(existing) = prev
        .snapshot
        .members
        .iter()
        .find(|m| m.pk_g == new_delegate.pk_g)
    {
        let slot = existing.slot;
        let dc = prev.snapshot.record.delegate_count;
        let v = prev.snapshot.state.balance_state.state_version;
        // Re-publish the UNCHANGED snapshot so the caller's out_path is current; cli_state is
        // left exactly as-is (no state bump, no ledger change).
        write_json(out_path, &prev.snapshot);
        let mc = prev.snapshot.record.member_count;
        println!(
            "delegate at slot {slot} (idempotent re-join: pk_g already present; member_count={mc}, delegate_count={dc}, state_version={v}). Browser: wallet_import_channel(<{out_path}>)."
        );
        return true;
    }
    false
}

/// A NEW delegate may not join while a settlement deployment is in flight.
pub(crate) fn refuse_join_during_deployment(prev: &CliState) {
    // Delegates join after settlement deployment (appended at the delegate boundary; the
    // deployed participant snapshot stays a prefix of every later state — see
    // `require_active_settlement_binding`). The only window that refuses a NEW pk_g is a
    // deployment in flight: a PREPARED binding pins the exact snapshot being deployed, and a
    // join then would make the resumed deployment register a different participant set.
    // This concerns delegates only; the sig-cluster (cosigners) never changes after deployment.
    if let Some(binding) = &prev.settlement_binding {
        if binding.status == SettlementBindingStatus::Prepared {
            die(format!(
                "delegate join is paused while settlement {:?} is being deployed (PREPARED for \
                     participant root {} / {} slots at state {}). Retry after deploy-settlement \
                     completes; re-running init with an EXISTING pk_g remains idempotent.",
                binding.manager,
                binding.participant_root,
                binding.participant_count,
                binding.snapshot_state_digest,
            ));
        }
    }
}

/// Sign the opening state with every controlled member: genesis under the deposit-backing gate,
/// a delegate join under the ordinary successor gate. The result is N-of-N verified.
pub(crate) fn sign_opening_state(
    cli: &mut CliState,
    record: &ChannelRecord,
    controlled: &[ControlledMember],
    genesis: bool,
) -> ChannelState {
    let mut signed_state = cli.snapshot.state.clone();
    if genesis {
        let (balance_vd, attestation, _) = load_backing();
        for member in controlled {
            let signature = ledgered_state_signature_with(
                cli,
                record,
                member,
                &signed_state,
                StateSigningPurpose::Genesis,
                None,
                None,
                |keys| {
                    sign_state_if_backed(
                        keys,
                        member.slot as u8,
                        record,
                        &signed_state,
                        &attestation,
                        &balance_vd,
                    )
                    .map_err(|e| format!("REFUSING TO SIGN genesis — {e}"))
                },
            )
            .unwrap_or_else(|error| die(error));
            add_signature(&mut signed_state, signature);
        }
    } else {
        for member in controlled {
            let signature = ledgered_state_signature(
                cli,
                record,
                member,
                &signed_state,
                StateSigningPurpose::DelegateJoin,
                None,
            )
            .unwrap_or_else(|error| die(error));
            add_signature(&mut signed_state, signature);
        }
    }
    verify_all_signatures(record, &cli.snapshot.members, &signed_state)
        .unwrap_or_else(|e| die(format!("state not fully/validly member-signed: {e}")));
    signed_state
}

/// The CLI state of a freshly created channel, or of an existing one after a delegate join.
///
/// SECURITY: every replay ledger must SURVIVE a delegate join — dropping one here would let a
/// join re-open an already-consumed transfer or L1 deposit for a second credit.
pub(crate) fn opening_cli_state(
    previous: Option<&CliState>,
    controlled: Vec<ControlledMember>,
    snapshot: ChannelSnapshot,
) -> CliState {
    CliState {
        state_schema_version: STATE_SCHEMA_VERSION,
        controlled,
        snapshot,
        accepted_send_receipts: previous
            .map(|s| s.accepted_send_receipts.clone())
            .unwrap_or_default(),
        credit_safety_bounds: previous
            .map(|p| p.credit_safety_bounds.clone())
            .unwrap_or_default(),
        deposit_capacity_reservations: previous
            .map(|p| p.deposit_capacity_reservations.clone())
            .unwrap_or_default(),
        applied_tx_identities: previous
            .map(|p| p.applied_tx_identities.clone())
            .unwrap_or_default(),
        spent_tx_identities: previous
            .map(|p| p.spent_tx_identities.clone())
            .unwrap_or_default(),
        imported_deposits: previous
            .map(|p| p.imported_deposits.clone())
            .unwrap_or_default(),
        state_signing_ledger: previous
            .map(|p| p.state_signing_ledger.clone())
            .unwrap_or_default(),
        // A join after deployment must keep the ACTIVE binding: it names the deployed manager, and
        // dropping it would lose the channel's exit path and re-allow a second deployment.
        settlement_binding: previous.and_then(|s| s.settlement_binding.clone()),
        // A delegate join changes the authenticated channel record. Even though its balance row
        // opens at zero, do not carry an archive verified against the older record: the new head
        // must be exported, verified and installed before any subsequent signature is released.
        signer_exit_kit_receipt: None,
        prepared_exit_kit_receipt: None,
        prepared_exit_kit_receipt_verified: false,
        admitted_credit_sources: HashSet::new(),
        signer_exit_kit_receipt_verified: false,
    }
}
