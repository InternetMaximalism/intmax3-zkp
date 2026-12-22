//! Browser/Node wallet `#[wasm_bindgen]` entry points (Regev channel model).
//!
//! Thin JSON wrappers over [`crate::wallet_core`]. All secret material (SPHINCS+ seeds, Regev
//! secret key, balance encryption witnesses) lives ONLY in the in-memory [`Session`] and is never
//! returned to JS or serialized. The worker drives these in order: `wallet_keygen` →
//! `wallet_genesis_contribution` → (CLI assembles + sends back genesis) → `wallet_sign_state` →
//! `wallet_import_view` (delegates: own slot view only; co-signers may `wallet_import_channel`) →
//! `wallet_balance` / `wallet_send` / `wallet_cosign` (co-signers) / `wallet_finalize`.
//!
//! SECURITY: `RegevSecurityLevel::Production` is used for all real proving. Keys are session-only
//! (lost on reload) per the approved threat-model default.

use std::{cell::RefCell, collections::BTreeMap};

use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::{JsValue, wasm_bindgen};

use crate::{
    channel_credit_safety::{ChannelCreditBounds, OwnedPlaintexts},
    claim_delegation::{
        CLAIM_DELEGATION_FORMAT, ClaimDelegation, FinalizedClaimContext, claim_witness,
        prove_withdrawal_claim,
    },
    common::{
        channel::{ChannelState, MemberSignature},
        channel_id::ChannelId,
    },
    ethereum_types::{bytes32::Bytes32, u32limb_trait::U32LimbTrait},
    regev::{AmountWitness, RegevCiphertext, RegevSecurityLevel, decrypt_amount, encrypt_amount},
    slot_view::{
        CreditNeed, CreditRecord, SlimInterChannelDebitPayload, SlotView, VerifiedHead,
        build_view_burn_send, build_view_inter_channel_send, build_view_refresh, build_view_send,
    },
    wallet_core::{
        ChannelSnapshot, InterChannelTransferDescriptor, MemberInfo, MemberKeys, SendPayload,
        SlimSendPayload, add_signature, sign_state, verify_exit_kit_preserving_successor,
        verify_send_transition, verify_snapshot,
    },
};

/// SECURITY: real funds ⇒ Production STARK parameters (≈100-bit), never the fast `Test` level.
const LEVEL: RegevSecurityLevel = RegevSecurityLevel::Production;

/// In-memory wallet session (single member). Holds all secrets; never serialized.
struct Session {
    keys: MemberKeys,
    /// BALANCE-SLOT index (member OR delegate) of this wallet in the imported channel.
    slot: Option<u32>,
    /// This wallet's view of the channel head: the signed header, its own slot row and the row's
    /// Merkle path. A DELEGATE never holds more than this (it never sees another participant's
    /// row); every send/refresh/burn/claim is built from it.
    view: Option<SlotView>,
    /// CO-SIGNER sessions only (slot < member_count): the full verified head, needed to verify
    /// and co-sign other participants' transitions. Always `None` for a delegate.
    cosigner_snapshot: Option<ChannelSnapshot>,
    /// The channel id and co-signer identities seen at the first import. The sig-cluster cannot
    /// change after deployment, so every later view must name the same set.
    pinned: Option<(ChannelId, Vec<Bytes32>)>,
    /// The deployment digest (`deployment_digest(chain id, Rollup)`) this session works on
    /// (hunt-2 T1-7). Set only by [`wallet_set_deployment`], which a genesis signature and every
    /// import require. Every head this session imports, adopts or signs must name it.
    deployment: Option<Bytes32>,
    /// The member's current balance + its encryption witness AT ONE token position:
    /// `(token_slot, amount, witness)`. `None` after a homomorphic receive.
    balance: Option<(u8, u64, AmountWitness)>,
    /// A send/refresh/burn awaiting the co-signed head that installs it.
    pending: Option<PendingDebit>,
    /// SECURITY (B-1b, obligation 1): the L1 exit address this wallet SUBMITTED in its genesis
    /// contribution; every import asserts the slot's signed recipient equals it.
    expected_recipient: Option<crate::ethereum_types::address::Address>,
    /// Signer-side credit-safety bounds (co-signer sessions only).
    credit_safety_bounds: BTreeMap<String, ChannelCreditBounds>,
    /// This wallet's own account of its slot at the head in `view`: the cells it verified and
    /// the ciphertexts it built. A withdrawal claim decrypts and publishes only a cell recorded
    /// here. The host persists it ([`wallet_verified_head`]) and hands it back after a reload
    /// ([`wallet_restore_verified_head`]).
    verified: Option<VerifiedHead>,
}

/// A debit this wallet built and is waiting to see installed: once a verified head carries
/// `expected_ct` at `token_slot` of this wallet's row, `witness` opens it with `new_balance`.
struct PendingDebit {
    token_slot: u8,
    expected_ct: RegevCiphertext,
    new_balance: u64,
    witness: AmountWitness,
}

fn owned_credit_plaintexts(
    session: &Session,
    state: &ChannelState,
    slot: u32,
) -> Result<OwnedPlaintexts, JsValue> {
    state.balance_state.validate().map_err(js_err)?;
    let active =
        state.balance_state.member_count as usize + state.balance_state.delegate_count as usize;
    if slot as usize >= active {
        return Err(js_err("credit-safety: own slot is not active"));
    }
    let mut known = OwnedPlaintexts::new();
    for row in 0..active {
        for token in 0..state.balance_state.token_count as usize {
            let ciphertext = &state.balance_state.enc_balances[row][token];
            if ciphertext == crate::common::balance_state::zero_ciphertext() {
                known.insert((row, token), 0);
            } else if row == slot as usize {
                let amount = crate::regev::decrypt_amount(&session.keys.regev_sk, ciphertext)
                    .map_err(js_err)?;
                known.insert((row, token), amount);
            }
        }
    }
    Ok(known)
}

fn credit_bounds_for(
    session: &Session,
    state: &ChannelState,
    slot: u32,
) -> Result<ChannelCreditBounds, JsValue> {
    if let Some(bounds) = session.credit_safety_bounds.get(&state.digest.to_hex()) {
        bounds.validate_for(state).map_err(js_err)?;
        return Ok(bounds.clone());
    }
    ChannelCreditBounds::bootstrap(state, &owned_credit_plaintexts(session, state, slot)?)
        .map_err(js_err)
}

fn remember_credit_head(
    session: &mut Session,
    state: &ChannelState,
    slot: u32,
) -> Result<(), JsValue> {
    let bounds = credit_bounds_for(session, state, slot)?;
    session.credit_safety_bounds.clear();
    session
        .credit_safety_bounds
        .insert(state.digest.to_hex(), bounds);
    Ok(())
}

thread_local! {
    static SESSION: RefCell<Option<Session>> = const { RefCell::new(None) };
}

fn js_err(m: impl std::fmt::Display) -> JsValue {
    JsValue::from_str(&m.to_string())
}

fn with_session<T>(f: impl FnOnce(&mut Session) -> Result<T, JsValue>) -> Result<T, JsValue> {
    SESSION.with(|s| {
        let mut guard = s.borrow_mut();
        let session = guard
            .as_mut()
            .ok_or_else(|| js_err("wallet not initialized: call wallet_keygen first"))?;
        f(session)
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Identity {
    /// The member's Goldilocks signing public key `pk_g` (canonical Bytes32 hex, P4-2 — the member
    /// identity stored in the channel record and committed in the registered `MemberLeaf`).
    pk_g: String,
    /// P3: the member's BabyBear hash-sig public key `pk_b` (canonical Bytes32 hex). Published so
    /// the CLI can build the `MemberInfo` / registration record that commits it (A11).
    pk_b: String,
    regev_pk: crate::regev::RegevPk,
}

/// Generate this member's Goldilocks + BabyBear + Regev key material and start a fresh session.
#[wasm_bindgen]
pub fn wallet_keygen() -> Result<String, JsValue> {
    let mut rng = rand010::rng();
    keygen_with_rng(&mut rng)
}

/// Like [`wallet_keygen`], but derives ALL key material DETERMINISTICALLY from a caller-supplied
/// 32-byte master seed (hex). Same seed ⇒ same `(pk_g, pk_b, regev_pk)` ⇒ same channel slot on
/// re-import, so the browser can restore the SAME account/slot across reloads.
///
/// SECURITY: this relaxes the module's "secrets are session-only, never persisted" default. The
/// caller is responsible for the recovery seed: anyone who reads it controls the account, while
/// losing it makes the signed slot unspendable. Browser `localStorage` persistence is testnet-only;
/// a production Node daemon must inject the seed from an operator-controlled secret store. The
/// derived secret keys remain inside this WASM session and are never serialized.
#[wasm_bindgen]
pub fn wallet_keygen_seeded(seed_hex: String) -> Result<String, JsValue> {
    use rand010::SeedableRng;
    let seed = parse_seed32(&seed_hex)?;
    let mut rng = rand010::rngs::StdRng::from_seed(seed);
    keygen_with_rng(&mut rng)
}

fn keygen_with_rng(rng: &mut impl rand010::Rng) -> Result<String, JsValue> {
    let keys = MemberKeys::generate(rng);
    let identity = Identity {
        pk_g: keys.pk_g().to_hex(),
        pk_b: keys.pk_b().to_hex(),
        regev_pk: keys.regev_pk.clone(),
    };
    let json = serde_json::to_string(&identity).map_err(js_err)?;
    SESSION.with(|s| {
        *s.borrow_mut() = Some(Session {
            keys,
            slot: None,
            view: None,
            cosigner_snapshot: None,
            pinned: None,
            deployment: None,
            balance: None,
            pending: None,
            expected_recipient: None,
            credit_safety_bounds: BTreeMap::new(),
            verified: None,
        });
    });
    Ok(json)
}

/// Parse a `0x`-optional 64-hex-char string into a 32-byte seed.
fn parse_seed32(seed_hex: &str) -> Result<[u8; 32], JsValue> {
    let h = seed_hex.strip_prefix("0x").unwrap_or(seed_hex);
    if h.len() != 64 {
        return Err(js_err("seed must be exactly 32 bytes (64 hex chars)"));
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&h[2 * i..2 * i + 2], 16)
            .map_err(|e| js_err(format!("invalid seed hex: {e}")))?;
    }
    Ok(out)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GenesisContribution {
    regev_pk: crate::regev::RegevPk,
    /// The member's Goldilocks signing public key `pk_g` (canonical Bytes32 hex, P4-2).
    pk_g: String,
    /// P3: the member's BabyBear hash-sig public key `pk_b` (canonical Bytes32 hex, A11).
    pk_b: String,
    genesis_ct: crate::regev::RegevCiphertext,
    /// B-1b: this member's L1 exit address (canonical 0x-hex). Leaf-bound into the
    /// cosigner-signed H1 balance slot — a delegate's ONLY payout binding under Option B.
    recipient: String,
}

/// Encrypt this member's own genesis balance to their own Regev key, retaining the witness so the
/// member can later send. Returns the ciphertext (to hand to the CLI assembling the channel).
///
/// B-1b API CHANGE (minimal, documented): `recipient` is the member's L1 exit address (hex,
/// 0x-prefixed 20 bytes — the browser passes the user's MetaMask address). It is REQUIRED and
/// must be NONZERO: this address is folded into the cosigner-signed H1 balance-slot leaf and is
/// the ONLY thing binding a delegate's L1 payout (no L1 registration for delegates under
/// Option B). Fail-closed: a malformed or zero address is rejected here, before any contribution
/// leaves the wallet.
#[wasm_bindgen]
pub fn wallet_genesis_contribution(balance: u64, recipient: String) -> Result<String, JsValue> {
    with_session(|session| {
        // SECURITY (B-1b fail-closed): parse + reject the zero address BEFORE emitting a
        // contribution the cosigners could sign.
        let recipient_addr =
            crate::ethereum_types::address::Address::from_hex(&recipient).map_err(js_err)?;
        if recipient_addr == crate::ethereum_types::address::Address::default() {
            return Err(js_err(
                "recipient must be a NONZERO L1 address (B-1b: the leaf-bound exit address is \
                 this slot's only payout binding; address(0) could never exit)",
            ));
        }
        // SECURITY (A-1): `genesis_ct` is emitted for WIRE COMPATIBILITY only — the cosigners no
        // longer install it. Both `create_channel` and `join_delegate`
        // (src/bin/channel_member.rs) open a new delegate slot at the CANONICAL ZERO ciphertext,
        // because a self-declared, Regev-encrypted opening balance is unbacked value that no
        // cosigner can inspect. A wallet therefore ALWAYS opens at 0 regardless of the `balance`
        // argument (production already passes 0), and it is funded afterwards through the L1
        // deposit import or an in-channel transfer. `wallet_import_channel` detects the installed
        // canonical zero and adopts the matching public zero witness, so the witness cached here is
        // superseded rather than relied on — see the note there.
        let mut rng = rand010::rng();
        let (ct, witness) =
            encrypt_amount(&mut rng, &session.keys.regev_pk, balance).map_err(js_err)?;
        // Genesis contributions fund the GENESIS token position (0).
        session.balance = Some((0, balance, witness));
        // SECURITY (B-1b, obligation 1): remember the exact address we asked to be paid, so import
        // can prove the cosigner-signed leaf binds THIS address and not a relay-substituted one.
        session.expected_recipient = Some(recipient_addr);
        let out = GenesisContribution {
            regev_pk: session.keys.regev_pk.clone(),
            pk_g: session.keys.pk_g().to_hex(),
            pk_b: session.keys.pk_b().to_hex(),
            genesis_ct: ct,
            recipient: recipient_addr.to_hex(),
        };
        serde_json::to_string(&out).map_err(js_err)
    })
}

/// Tell this session which deployment it works on: the L1 chain id (decimal string) and the
/// `IntmaxRollup` address. Returns the deployment digest (`0x`-hex) every head of this session
/// must name.
///
/// SECURITY (hunt-2 T1-7): the wallet signs channel states only for this deployment. A genesis
/// signature ([`wallet_sign_state`]) and every import of a channel head are refused until this
/// was called: the deployment is never learned from the state being signed or imported. The host
/// must pass the chain id and Rollup it verified with its own L1 provider, never values taken from
/// the state it is about to have signed. One session, one deployment: a second, different value is
/// refused.
#[wasm_bindgen]
pub fn wallet_set_deployment(chain_id: String, rollup: String) -> Result<String, JsValue> {
    with_session(|session| {
        let chain_id: u64 = chain_id
            .trim()
            .parse()
            .map_err(|e| js_err(format!("chain id must be a decimal integer: {e}")))?;
        if chain_id == 0 {
            return Err(js_err("chain id must be nonzero"));
        }
        // Exactly 20 bytes: `Address::from_hex` left-pads a shorter string, which would silently
        // name another deployment.
        let rollup_hex = rollup.trim();
        let rollup_digits = rollup_hex.strip_prefix("0x").unwrap_or(rollup_hex);
        if rollup_digits.len() != 40 {
            return Err(js_err(
                "rollup must be a 20-byte hex address (40 hex digits)",
            ));
        }
        let rollup = crate::ethereum_types::address::Address::from_hex(rollup_hex)
            .map_err(|e| js_err(format!("rollup must be a 20-byte hex address: {e}")))?;
        if rollup == crate::ethereum_types::address::Address::default()
            && chain_id != crate::common::channel::LOCAL_DEVNET_CHAIN_ID
        {
            return Err(js_err("rollup must be a nonzero address on a public chain"));
        }
        let deployment = crate::common::channel::deployment_digest(chain_id, rollup);
        match session.deployment {
            Some(existing) if existing != deployment => Err(js_err(format!(
                "SECURITY: this session works on deployment {existing}; refusing to switch to \
                 {deployment} (chain {chain_id})"
            ))),
            _ => {
                session.deployment = Some(deployment);
                Ok(deployment.to_hex())
            }
        }
    })
}

/// Sign a proposed (e.g. genesis) `ChannelState` after confirming our own balance slot decrypts.
/// Returns this member's `MemberSignature`. Requires the slot to be known (via a prior import) or
/// inferable; here the caller passes the slot explicitly.
#[wasm_bindgen]
pub fn wallet_sign_state(slot: u32, state_json: String) -> Result<String, JsValue> {
    with_session(|session| {
        let state: ChannelState = serde_json::from_str(&state_json).map_err(js_err)?;
        if state.digest != state.signing_digest() {
            return Err(js_err(
                "state.digest does not match recomputed signing_digest()",
            ));
        }
        // SECURITY (hunt-2 T1-7): a genesis has no earlier head, so the deployment it names is
        // compared with the one the host configured from its own L1 view. Unconfigured, or a
        // genesis of another Rollup or chain (or of none), is refused before any other check.
        let deployment = session.deployment.ok_or_else(|| {
            js_err(
                "call wallet_set_deployment(chainId, rollup) before signing a genesis: the \
                 wallet signs only for a deployment it was told to work on",
            )
        })?;
        if state.deployment != deployment {
            return Err(js_err(format!(
                "SECURITY: the genesis names deployment {}, this wallet signs only for {deployment}",
                state.deployment
            )));
        }
        // SECURITY: this entry signs WITHOUT head/linkage checks, so restrict it to genesis only
        // (epoch 1, version 0). All later states are signed via `wallet_cosign`, which verifies the
        // transition. Bound-check the slot before indexing the fixed-size balance array.
        let mc = state.balance_state.member_count as usize;
        if slot as usize >= mc {
            return Err(js_err(format!(
                "slot {slot} is not an active member (member_count {mc})"
            )));
        }
        if !(state.epoch == 1 && state.balance_state.state_version == 0) {
            return Err(js_err(
                "wallet_sign_state is genesis-only (epoch 1, state_version 0)",
            ));
        }
        state.balance_state.validate().map_err(js_err)?;
        let active = mc + state.balance_state.delegate_count as usize;
        crate::wallet_core::validate_new_exit_key_digests(
            &state.balance_state.regev_pk_digests[..active],
        )
        .map_err(js_err)?;
        for slot in 0..active {
            for token in 0..state.balance_state.token_count as usize {
                state.balance_state.enc_balances[slot][token]
                    .validate_balance_exit_shape()
                    .map_err(js_err)?;
            }
        }
        let expected_recipient = session.expected_recipient.ok_or_else(|| {
            js_err("set your recoverable L1 recipient in a genesis contribution before signing")
        })?;
        if state.balance_state.recipients[slot as usize] != expected_recipient
            || state.balance_state.regev_pk_digests[slot as usize]
                != Bytes32::from(session.keys.regev_pk.poseidon_digest())
        {
            return Err(js_err(
                "genesis does not bind this wallet's expected recipient and Regev key",
            ));
        }
        // Confirm our slot decrypts at EVERY active token position (sanity: we are signing a
        // state we can read; unused positions are the canonical zero ct — decrypts to 0 under
        // any key, so this cannot false-negative on a token we do not hold).
        for t in 0..state.balance_state.token_count as usize {
            crate::regev::decrypt_amount(
                &session.keys.regev_sk,
                &state.balance_state.enc_balances[slot as usize][t],
            )
            .map_err(|e| js_err(format!("cannot decrypt own slot {slot} token {t}: {e}")))?;
        }
        // SECURITY: a genesis has no predecessor and no transition proof, so nothing bounds a
        // cell this signer cannot open. Every active cell must be the canonical zero ciphertext
        // or this wallet's own (decrypted above): a foreign non-zero cell could hold a plaintext
        // at or above 2^64, which no decrypted send can spend and no withdrawal claim can open.
        ChannelCreditBounds::opening(&state, &owned_credit_plaintexts(session, &state, slot)?)
            .map_err(|e| js_err(format!("genesis refused: {e}")))?;
        // Cosigner space: slot < member_count <= MAX_SIG_CLUSTER (checked above), so u8 fits.
        let sig: MemberSignature = sign_state(&session.keys, slot as u8, &state).map_err(js_err)?;
        serde_json::to_string(&sig).map_err(js_err)
    })
}

/// Serialize a `u64` amount as a DECIMAL STRING rather than a JSON number.
///
/// CORRECTNESS: these reports cross the wasm → JavaScript boundary as JSON text, and `JSON.parse`
/// coerces every JSON number to an IEEE-754 double — so any integer above 2^53 (≈9.007e15) is
/// silently rounded at PARSE time, before a single line of wallet code runs. Real wei balances
/// routinely exceed that (0.05 ETH = 5e16 wei), so a numeric wire value cannot carry a real
/// balance exactly and the browser would display a value off by a few wei. A decimal string
/// crosses exactly and the page parses it with `BigInt`.
///
/// INTENTIONALLY SIMPLE: this is a display-only DTO. These fields are never re-signed, re-proved,
/// or fed back into a co-sign payload (send/burn amounts are re-derived from user input), so this
/// is a wire-format fix, not a protocol change.
fn ser_u64_dec_string<S: serde::Serializer>(v: &u64, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&v.to_string())
}

/// One active token position's decrypted balance (multitoken §N-2).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TokenBalanceEntry {
    /// LOCAL token slot (position in this channel's registry).
    token_slot: u8,
    /// BASE-layer token index the slot is registered for (`registry[token_slot]`).
    token_index: u32,
    /// Base units, wire-encoded as a decimal string — see [`ser_u64_dec_string`].
    #[serde(serialize_with = "ser_u64_dec_string")]
    balance: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BalanceReport {
    slot: u32,
    /// GENESIS-token (local slot 0) balance — the wire-compat scalar kept for existing callers;
    /// the per-token view is `balances`. Base units, wire-encoded as a decimal string — see
    /// [`ser_u64_dec_string`].
    #[serde(serialize_with = "ser_u64_dec_string")]
    balance: u64,
    /// Always `true` since the decrypted send: every position this wallet's key decrypts is
    /// spendable directly, with or without pending homomorphic credits (kept for wire compat).
    can_send: bool,
    state_version: u64,
    /// Per-token balances over ALL active registry positions (multitoken Phase 4).
    balances: Vec<TokenBalanceEntry>,
    /// The token position a held encryption witness backs, if any (informational — the
    /// decrypted send does not need one; kept for wire compat with older pages).
    witness_token_slot: Option<u8>,
}

/// Build the standard per-token balance report for `slot` from a verified snapshot.
fn balance_report(session: &Session, view: &SlotView) -> Result<BalanceReport, JsValue> {
    let header = &view.state.balance_state;
    let mut balances = Vec::with_capacity(header.token_count as usize);
    for t in 0..header.token_count {
        balances.push(TokenBalanceEntry {
            token_slot: t,
            token_index: header.token_registry[t as usize],
            balance: decrypt_amount(&session.keys.regev_sk, &view.row.enc_balances[t as usize])
                .map_err(js_err)?,
        });
    }
    let balance = balances.first().map(|b| b.balance).unwrap_or(0);
    Ok(BalanceReport {
        slot: view.slot,
        balance,
        can_send: true,
        state_version: header.state_version,
        balances,
        witness_token_slot: session.balance.as_ref().map(|(t, _, _)| *t),
    })
}

fn assert_own_recipient_bound(session: &Session, view: &SlotView) -> Result<(), JsValue> {
    if session
        .expected_recipient
        .is_some_and(|expected| view.row.recipient != expected)
    {
        return Err(js_err(
            "SECURITY: my slot's cosigner-signed L1 recipient does not match the address I \
             submitted — the relay may have substituted my exit address; refusing import",
        ));
    }
    Ok(())
}

/// The credit evidence a host passed with a view: JSON text of a [`CreditRecord`] array, or
/// nothing.
fn parse_credit_evidence(evidence_json: Option<String>) -> Result<Vec<CreditRecord>, JsValue> {
    match evidence_json {
        Some(text) if !text.trim().is_empty() => serde_json::from_str(&text)
            .map_err(|e| js_err(format!("credit evidence is not a record array: {e}"))),
        _ => Ok(Vec::new()),
    }
}

/// Verify `view` for this wallet and make it the session head. Shared by import and finalize.
/// `evidence` is the co-signers' proof of each credit the view applies to this slot since the
/// session's record; a credited cell is accepted only with it.
fn adopt_view(
    session: &mut Session,
    view: SlotView,
    evidence: &[CreditRecord],
) -> Result<BalanceReport, JsValue> {
    // SECURITY: no decryption here. The secret key is applied to the row only after
    // `VerifiedHead::advance` below accounted for every cell of it.
    view.verify_owned_by(&session.keys).map_err(js_err)?;
    let identity = (view.record.channel_id, view.record.cosigner_pk_gs.clone());
    match &session.pinned {
        Some(pinned) if *pinned != identity => {
            return Err(js_err(
                "SECURITY: the view names a different channel or co-signer set than this wallet \
                 joined; refusing it",
            ));
        }
        _ => {}
    }
    // SECURITY (hunt-2 T1-7): one session, one deployment. The verified head's deployment word
    // (part of the digest its co-signers signed) must be the one this session was configured
    // for; a head that names none is not a head of any Rollup.
    let head_deployment = view.state.deployment;
    if head_deployment == Bytes32::default() {
        return Err(js_err(
            "SECURITY: the signed head names no deployment; refusing it",
        ));
    }
    // No trust on first import: whoever serves the view must not choose the deployment, so an
    // unconfigured session adopts nothing.
    let Some(deployment) = session.deployment else {
        return Err(js_err(
            "call wallet_set_deployment(chainId, rollup) before importing a channel head: the \
             wallet adopts only heads of the deployment it was told to work on",
        ));
    };
    if deployment != head_deployment {
        return Err(js_err(
            "SECURITY: the view is a head of another deployment (chain / Rollup) than this \
             wallet works on; refusing it",
        ));
    }
    assert_own_recipient_bound(session, &view)?;
    if session.slot.is_some_and(|slot| slot != view.slot) {
        return Err(js_err("the view is for another slot than this wallet's"));
    }
    // SECURITY: every cell of the head must be one this wallet can account for (built by it,
    // the public zero, or credits on such a cell that each come with verified evidence). A
    // head that fails is not adopted, and the session keeps the head and record it had: a
    // later claim would decrypt and publish the cell.
    let verified = VerifiedHead::advance(
        session.verified.as_ref(),
        &view,
        &session.keys,
        evidence,
        LEVEL,
    )
    .map_err(js_err)?;
    // A pending debit commits once a verified head installs exactly the ciphertext we built.
    if let Some(p) = session.pending.take() {
        let ts = p.token_slot as usize;
        if view.row.enc_balances[ts] == p.expected_ct && view.row.pending_adds[ts] == 0 {
            session.balance = Some((p.token_slot, p.new_balance, p.witness));
        } else if view.state.balance_state.state_version
            <= session
                .view
                .as_ref()
                .map(|v| v.state.balance_state.state_version)
                .unwrap_or(0)
        {
            // Not installed yet and the head did not move past it: keep waiting.
            session.pending = Some(p);
        }
    }
    // Keep the witness only while it still opens the installed ciphertext. A canonical-zero
    // position adopts the public all-zero witness (A-1 finding 4), which opens only 0.
    let held_token_slot = session.balance.as_ref().map(|(t, _, _)| *t);
    let can_send = match &session.balance {
        Some((token_slot, amt, _w)) => {
            let ts = *token_slot as usize;
            let bal_at = decrypt_amount(&session.keys.regev_sk, &view.row.enc_balances[ts])
                .map_err(js_err)?;
            *amt == bal_at && view.row.pending_adds[ts] == 0
        }
        None => false,
    };
    let ts = held_token_slot.unwrap_or(0) as usize;
    let installed_is_canonical_zero = view.row.enc_balances[ts]
        == *crate::common::balance_state::zero_ciphertext()
        && view.row.pending_adds[ts] == 0;
    if installed_is_canonical_zero {
        session.balance = Some((ts as u8, 0, crate::regev::encrypt::zero_amount_witness()));
    } else if !can_send {
        session.balance = None;
    }
    let report = balance_report(session, &view)?;
    session.pinned = Some(identity);
    session.slot = Some(view.slot);
    session.view = Some(view);
    session.verified = Some(verified);
    Ok(report)
}

/// Record a post-debit ciphertext this wallet just encrypted, so the head that installs it is
/// accounted for. The host must persist [`wallet_verified_head`] before it submits the payload.
fn note_built(session: &mut Session, token_slot: u8, ct: &RegevCiphertext, amount: u64) {
    if let Some(verified) = session.verified.as_mut() {
        verified.note_built(&session.keys, token_slot, ct, amount);
    }
}

/// The verified cell a claim over the session's view may decrypt at `token_slot`.
fn claim_cell(
    session: &Session,
    view: &SlotView,
    token_slot: u8,
) -> Result<crate::slot_view::VerifiedCell, JsValue> {
    session
        .verified
        .as_ref()
        .ok_or_else(|| js_err("no verified head: import the slot view first"))?
        .cell_for_claim(view, token_slot)
        .cloned()
        .map_err(js_err)
}

/// This wallet's record of the cells it verified at its current head and of the ciphertexts it
/// built (JSON, `null` before the first import). It is authenticated under the wallet's key and
/// holds no secret beyond this slot's own plaintext balances.
///
/// The host MUST persist the latest value: after every import/finalize, and after every
/// send/refresh/burn BEFORE submitting the payload. A wallet that comes back without it cannot
/// tell a ciphertext it built from an earlier one replayed to it.
#[wasm_bindgen]
pub fn wallet_verified_head() -> Result<String, JsValue> {
    with_session(|session| serde_json::to_string(&session.verified).map_err(js_err))
}

/// Hand back a record [`wallet_verified_head`] returned to this key (after a reload, or to
/// claim on an earlier head the wallet verified). Refused unless this wallet's key issued it.
#[wasm_bindgen]
pub fn wallet_restore_verified_head(record_json: String) -> Result<(), JsValue> {
    with_session(|session| {
        let record: VerifiedHead = serde_json::from_str(&record_json).map_err(js_err)?;
        record.authenticate(&session.keys).map_err(js_err)?;
        session.verified = Some(record);
        Ok(())
    })
}

fn current_view(session: &Session) -> Result<SlotView, JsValue> {
    session
        .view
        .clone()
        .ok_or_else(|| js_err("no channel imported"))
}

/// Import this wallet's view of the channel head (the only import a DELEGATE may make): the
/// signed header, its own slot row and the row's Merkle path. Verifies the co-signatures over
/// the recomputed digest, the row under the signed slot root, the slot's Regev key and L1
/// recipient, and that every own token position decrypts.
///
/// `evidence_json` (OPTIONAL): the evidence records the co-signers serve for this view
/// ([`wallet_credit_evidence_request`] says which). A view that credits this slot, or whose
/// cell this session has no record of having built, is refused without them; the session then
/// keeps the head it had.
#[wasm_bindgen]
pub fn wallet_import_view(
    view_json: String,
    evidence_json: Option<String>,
) -> Result<String, JsValue> {
    with_session(|session| {
        let view: SlotView = serde_json::from_str(&view_json).map_err(js_err)?;
        let evidence = parse_credit_evidence(evidence_json)?;
        let report = adopt_view(session, view, &evidence)?;
        serde_json::to_string(&report).map_err(js_err)
    })
}

/// Which evidence records this session needs before it can adopt `view_json`: `{ channel, slot,
/// need: [{ tokenSlot, cell, count, from, query }] }` — per token position, the records that lead
/// to the cell with ciphertext digest `cell` from a cell this session accounts for (`from`; empty
/// when the session holds no record of the slot, e.g. right after a keygen from the seed: it then
/// needs the evidence of its own last debit as well as the credits on it). The host fetches
/// `/api/credit-evidence?...&need=<query>` from a co-signer host for each entry and passes the
/// records to [`wallet_import_view`] / [`wallet_finalize`]. An empty `need`: nothing to fetch.
/// This verifies nothing and changes nothing.
#[wasm_bindgen]
pub fn wallet_credit_evidence_request(view_json: String) -> Result<String, JsValue> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Request {
        channel: u64,
        slot: u32,
        need: Vec<CreditNeed>,
    }
    with_session(|session| {
        let view: SlotView = serde_json::from_str(&view_json).map_err(js_err)?;
        let need =
            VerifiedHead::evidence_needed(session.verified.as_ref(), &view, session.keys.pk_g());
        serde_json::to_string(&Request {
            channel: view.state.channel_id.as_u64(),
            slot: view.slot,
            need,
        })
        .map_err(js_err)
    })
}

/// CO-SIGNER import of the full signed snapshot (a co-signer verifies other participants'
/// transitions, so it holds the whole state). Refused for a delegate slot: a delegate imports
/// only its slot view ([`wallet_import_view`]).
#[wasm_bindgen]
pub fn wallet_import_channel(snapshot_json: String) -> Result<String, JsValue> {
    with_session(|session| {
        let snapshot: ChannelSnapshot = serde_json::from_str(&snapshot_json).map_err(js_err)?;
        let slot = snapshot
            .members
            .iter()
            .find(|m| m.regev_pk == session.keys.regev_pk)
            .map(|m| m.slot)
            .ok_or_else(|| js_err("this wallet's key is not a member of the imported channel"))?;
        if slot >= snapshot.record.member_count as u32 {
            return Err(js_err(
                "delegates hold only their own slot: import the slot view (wallet_import_view), \
                 not the full channel snapshot",
            ));
        }
        verify_snapshot(&snapshot, Some((&session.keys, slot))).map_err(js_err)?;
        let view = SlotView::from_snapshot(&snapshot, slot).map_err(js_err)?;
        // A co-signer's own head carries its own signature: no credit evidence is needed.
        let report = adopt_view(session, view, &[])?;
        remember_credit_head(session, &snapshot.state, slot)?;
        session.cosigner_snapshot = Some(snapshot);
        serde_json::to_string(&report).map_err(js_err)
    })
}

#[wasm_bindgen]
pub fn wallet_balance() -> Result<String, JsValue> {
    with_session(|session| {
        let view = current_view(session)?;
        let report = balance_report(session, &view)?;
        serde_json::to_string(&report).map_err(js_err)
    })
}

/// Produce a complete on-chain withdrawal-claim artifact without exporting the Regev secret.
/// The bindings and self-verification are [`crate::claim_delegation::prove_withdrawal_claim`]'s.
///
/// The plonky2 claim circuit does not fit a wasm32 address space, so a deployed wallet uses
/// [`wallet_claim_delegation`] and a prover it chooses; this entry point remains for a WASM
/// target that can hold the circuit.
#[wasm_bindgen]
pub fn wallet_withdrawal_claim(
    finalized_context_json: String,
    token_slot: u8,
) -> Result<String, JsValue> {
    with_session(|session| {
        let finalized: FinalizedClaimContext =
            serde_json::from_str(&finalized_context_json).map_err(js_err)?;
        let view = current_view(session)?;
        let verified = claim_cell(session, &view, token_slot)?;
        let artifact = prove_withdrawal_claim(
            &view,
            token_slot,
            session.keys.pk_g(),
            &session.keys.regev_pk,
            &session.keys.regev_sk,
            &finalized,
            &verified,
        )
        .map_err(js_err)?;
        serde_json::to_string(&artifact).map_err(js_err)
    })
}

/// Export what a prover needs to build this wallet's withdrawal claim for `token_slot` of the
/// finalized close: the slot view, the finalized context and the slot's Regev key pair.
///
/// SECURITY: the returned JSON contains the Regev SECRET key. Whoever receives it can decrypt
/// this slot's amounts under that key; it cannot move funds (the claim pays only the slot's
/// signed recipient, and the signing key stays in this session). The same bindings as the proof
/// itself are checked first, so a delegation is only produced for a claim that can be paid, and
/// only for a cell this wallet's own record ([`wallet_verified_head`]) accounts for.
#[wasm_bindgen]
pub fn wallet_claim_delegation(
    finalized_context_json: String,
    token_slot: u8,
) -> Result<String, JsValue> {
    with_session(|session| {
        let finalized: FinalizedClaimContext =
            serde_json::from_str(&finalized_context_json).map_err(js_err)?;
        let view = current_view(session)?;
        // SECURITY: the key is released only for a cell this wallet verified; the final state
        // is whatever the sig-cluster signed.
        let verified = claim_cell(session, &view, token_slot)?;
        claim_witness(
            &view,
            token_slot,
            session.keys.pk_g(),
            &session.keys.regev_pk,
            &session.keys.regev_sk,
            &finalized,
            &verified,
        )
        .map_err(js_err)?;
        let delegation = ClaimDelegation {
            format: CLAIM_DELEGATION_FORMAT,
            view,
            member_pk_g: session.keys.pk_g(),
            regev_pk: session.keys.regev_pk.clone(),
            regev_sk: session.keys.regev_sk.s.clone(),
            token_slot,
            finalized,
        };
        serde_json::to_string(&delegation).map_err(js_err)
    })
}

/// Send `amount` of LOCAL token position `token_slot` (OPTIONAL — `undefined`/omitted = 0, the
/// genesis token; multitoken §N-3) to `recipient_slot`: builds the refresh-free decrypted-send
/// proof (the current balance ciphertext is opened by decryption under this wallet's Regev secret
/// key — no encryption witness, no refresh, even right after a homomorphic credit), signs the
/// `ChannelTx` (IMPA-v2 binds the token slot) and the proposed next state, and returns the
/// `SendPayload` for the co-signers. The new balance is committed only once `wallet_finalize`
/// receives the fully-signed state.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Recipient {
    slot: u32,
    pk_g: String,
    pk_b: String,
    regev_pk: crate::regev::RegevPk,
}

impl Recipient {
    fn into_member(self) -> Result<MemberInfo, JsValue> {
        Ok(MemberInfo {
            slot: self.slot,
            pk_g: Bytes32::from_hex(&self.pk_g).map_err(js_err)?,
            pk_b: Bytes32::from_hex(&self.pk_b).map_err(js_err)?,
            regev_pk: self.regev_pk,
        })
    }
}

fn fresh_bytes32(rng: &mut impl rand010::Rng) -> Result<Bytes32, JsValue> {
    let mut words = [0u32; 8];
    for w in words.iter_mut() {
        *w = rand010::Rng::next_u32(rng);
    }
    Bytes32::from_u32_slice(&words).map_err(js_err)
}

/// In-channel send from this wallet's slot view. `recipient_json` is the recipient slot's public
/// participant record (`{slot, pkG, pkB, regevPk}`) as the relay serves it. Returns the SLIM send
/// payload (no proposed state: the co-signers build the successor from their own head).
#[wasm_bindgen]
pub fn wallet_send(
    recipient_json: String,
    amount: u64,
    token_slot: Option<u8>,
) -> Result<String, JsValue> {
    let token_slot = token_slot.unwrap_or(0);
    with_session(|session| {
        let view = current_view(session)?;
        let recipient: Recipient = serde_json::from_str(&recipient_json).map_err(js_err)?;
        let recipient = recipient.into_member()?;
        let mut rng = rand010::rng();
        let nonce = fresh_bytes32(&mut rng)?;
        let built = build_view_send(
            &session.keys,
            &view,
            &recipient,
            token_slot,
            amount,
            nonce,
            LEVEL,
            &mut rng,
        )
        .map_err(js_err)?;
        note_built(
            session,
            token_slot,
            &built.payload.after_ct,
            built.new_balance,
        );
        session.pending = Some(PendingDebit {
            token_slot,
            expected_ct: built.payload.after_ct.clone(),
            new_balance: built.new_balance,
            witness: built.after_witness,
        });
        serde_json::to_string(&built.payload).map_err(js_err)
    })
}

/// Encode a slim send payload (as returned by [`wallet_send`]) into the versioned binary slim
/// wire, so the browser never re-encodes Regev coefficient vectors as decimal JSON.
#[wasm_bindgen]
pub fn wallet_slim_send_wire(payload_json: String) -> Result<Vec<u8>, JsValue> {
    let payload: SlimSendPayload = serde_json::from_str(&payload_json).map_err(js_err)?;
    payload.to_wire_bytes().map_err(js_err)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct InterChannelOut<'a> {
    debit_payload: &'a SlimInterChannelDebitPayload,
    transfer_descriptor: &'a InterChannelTransferDescriptor,
}

/// Inter-channel send from this wallet's slot view. `dest_recipient_json` = `{ "regevPk": ..,
/// "pkG": "0x.." }` of the destination channel's recipient slot. Returns `{ debitPayload (slim),
/// transferDescriptor }`. The debit commits when a co-signed head installs it.
/// `token_index` defaults to this channel's genesis token; `base_nonce` is required (read the
/// live base head immediately before proving).
#[wasm_bindgen]
pub fn wallet_send_inter_channel(
    to_channel: u32,
    to_slot: u32,
    amount: u64,
    dest_recipient_json: String,
    token_index: Option<u32>,
    base_nonce: Option<u32>,
) -> Result<String, JsValue> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct DestRecipient {
        regev_pk: crate::regev::RegevPk,
        pk_g: String,
    }
    with_session(|session| {
        let view = current_view(session)?;
        let token_index = token_index.unwrap_or(view.state.balance_state.token_registry[0]);
        let base_nonce = base_nonce.ok_or_else(|| {
            js_err("base nonce is required: read the current live base head immediately before proving")
        })?;
        let local_slot = view.local_token_slot(token_index).map_err(js_err)?;
        let dest: DestRecipient = serde_json::from_str(&dest_recipient_json).map_err(js_err)?;
        let dest_pk_g = Bytes32::from_hex(&dest.pk_g).map_err(js_err)?;
        let dest_channel = ChannelId::new(to_channel as u64).map_err(js_err)?;
        let mut rng = rand010::rng();
        let new_nullifier_root = fresh_bytes32(&mut rng)?;
        // `Salt::rand` is bound to the rand-0.8 `Rng`; see wallet_core's callers.
        let destination_base_transfer_salt =
            crate::common::salt::Salt::rand(&mut rand::thread_rng());
        let built = build_view_inter_channel_send(
            &session.keys,
            &view,
            dest_channel,
            to_slot,
            dest.regev_pk,
            dest_pk_g,
            destination_base_transfer_salt,
            token_index,
            base_nonce,
            amount,
            new_nullifier_root,
            LEVEL,
            &mut rng,
        )
        .map_err(js_err)?;
        note_built(
            session,
            local_slot as u8,
            &built.debit_payload.after_ct,
            built.new_balance,
        );
        session.pending = Some(PendingDebit {
            token_slot: local_slot as u8,
            expected_ct: built.debit_payload.after_ct.clone(),
            new_balance: built.new_balance,
            witness: built.new_balance_witness.clone(),
        });
        let out = InterChannelOut {
            debit_payload: &built.debit_payload,
            transfer_descriptor: &built.transfer_descriptor,
        };
        serde_json::to_string(&out).map_err(js_err)
    })
}

/// L1 partial withdrawal (burn) from this wallet's slot view: an inter-channel send to
/// `BURN_CHANNEL_ID` paid to `withdrawal_address_hex`.
#[wasm_bindgen]
pub fn wallet_burn_send(
    amount: u64,
    withdrawal_address_hex: String,
    token_index: Option<u32>,
    base_nonce: Option<u32>,
) -> Result<String, JsValue> {
    with_session(|session| {
        let view = current_view(session)?;
        let token_index = token_index.unwrap_or(view.state.balance_state.token_registry[0]);
        let base_nonce = base_nonce.ok_or_else(|| {
            js_err("base nonce is required: read the current live base head immediately before proving")
        })?;
        let local_slot = view.local_token_slot(token_index).map_err(js_err)?;
        let address = crate::ethereum_types::address::Address::from_hex(&withdrawal_address_hex)
            .map_err(js_err)?;
        let mut rng = rand010::rng();
        let new_nullifier_root = fresh_bytes32(&mut rng)?;
        let built = build_view_burn_send(
            &session.keys,
            &view,
            address,
            token_index,
            base_nonce,
            amount,
            new_nullifier_root,
            LEVEL,
            &mut rng,
        )
        .map_err(js_err)?;
        note_built(
            session,
            local_slot as u8,
            &built.debit_payload.after_ct,
            built.new_balance,
        );
        session.pending = Some(PendingDebit {
            token_slot: local_slot as u8,
            expected_ct: built.debit_payload.after_ct.clone(),
            new_balance: built.new_balance,
            witness: built.new_balance_witness.clone(),
        });
        let out = InterChannelOut {
            debit_payload: &built.debit_payload,
            transfer_descriptor: &built.transfer_descriptor,
        };
        serde_json::to_string(&out).map_err(js_err)
    })
}

/// Re-encrypt one own token position to a fresh ciphertext (value unchanged). Returns the slim
/// refresh payload; the refreshed witness commits when a co-signed head installs it.
#[wasm_bindgen]
pub fn wallet_refresh(token_slot: Option<u8>) -> Result<String, JsValue> {
    let token_slot = token_slot.unwrap_or(0);
    with_session(|session| {
        let view = current_view(session)?;
        let value = decrypt_amount(
            &session.keys.regev_sk,
            view.row
                .enc_balances
                .get(token_slot as usize)
                .ok_or_else(|| js_err("token_slot out of range"))?,
        )
        .map_err(js_err)?;
        let mut rng = rand010::rng();
        let (payload, new_witness) =
            build_view_refresh(&session.keys, &view, token_slot, LEVEL, &mut rng)
                .map_err(js_err)?;
        note_built(session, token_slot, &payload.new_ct, value);
        session.pending = Some(PendingDebit {
            token_slot,
            expected_ct: payload.new_ct.clone(),
            new_balance: value,
            witness: new_witness,
        });
        serde_json::to_string(&payload).map_err(js_err)
    })
}

/// Co-sign an incoming `SendPayload`: verify the transition + E-1 proof (decrypting the incoming
/// amount if we are the recipient), then add this member's signature. Returns the updated next
/// state carrying our signature.
#[wasm_bindgen]
pub fn wallet_cosign(payload_json: String) -> Result<String, JsValue> {
    with_session(|session| {
        let payload: SendPayload = serde_json::from_str(&payload_json).map_err(js_err)?;
        let slot = session.slot.ok_or_else(|| js_err("no channel imported"))?;
        let snapshot = session
            .cosigner_snapshot
            .as_ref()
            .ok_or_else(|| js_err("only a co-signer session (full snapshot import) can co-sign"))?;
        // Must extend our current head.
        if payload.proposed_next_state.prev_digest != snapshot.state.digest {
            return Err(js_err("payload does not extend the wallet's current head"));
        }
        let am_recipient = payload.recipient_index == slot;
        // SECURITY (review C02, 2026-10-16): the complete public verification (sender hash-sig,
        // decrypted E-1, structural fold) runs BEFORE the session's secret key touches the
        // payload; an unauthenticated payload is rejected without any decryption.
        if am_recipient {
            crate::wallet_core::verify_send_transition_as_recipient(
                &snapshot.state,
                &snapshot.record,
                &payload,
                LEVEL,
                &session.keys.regev_sk,
            )
            .map_err(js_err)?;
        } else {
            verify_send_transition(
                &snapshot.state,
                &snapshot.record,
                &payload,
                LEVEL,
                None,
                None,
            )
            .map_err(js_err)?;
        }

        let mut next = payload.proposed_next_state.clone();
        // Co-signing is COSIGNER-only: a delegate session must not emit a state signature
        // (send-only model; a delegate sig would be structurally ignored anyway).
        let mc = snapshot.record.member_count;
        if slot >= mc as u32 {
            return Err(js_err(format!(
                "slot {slot} is a delegate (member_count {mc}); delegates do not co-sign state"
            )));
        }
        // Signer-independent exit: the browser holds no pre-sign exit-kit receipt, so it may only
        // release a signature over an H2=0 successor whose exact backing statement equals the
        // durable head's. This is the same refusal the CLI applies at its signing primitive.
        verify_exit_kit_preserving_successor(&snapshot.state, &next).map_err(js_err)?;
        // SECURITY (hunt-2 T1-7): the successor names this session's deployment. The check
        // above already ties it to the durable head's word; this one ties it to the word the
        // session was configured for or pinned to at its first verified import, so a signature
        // is never released for another Rollup or chain.
        if session.deployment != Some(next.deployment) {
            return Err(js_err(
                "SECURITY: the proposed state names another deployment than this wallet works on",
            ));
        }
        let before_bounds = credit_bounds_for(session, &snapshot.state, slot)?;
        let after_bounds = before_bounds
            .advance_authenticated(
                &snapshot.state,
                &next,
                &owned_credit_plaintexts(session, &next, slot)?,
            )
            .map_err(js_err)?;
        let sig = sign_state(&session.keys, slot as u8, &next).map_err(js_err)?;
        add_signature(&mut next, sig);
        // The shipped worker persists the exact signing decision in IndexedDB before posting
        // this result outside the worker. SDK hosts must provide the same durable boundary.
        session
            .credit_safety_bounds
            .retain(|key, _| key == &snapshot.state.digest.to_hex());
        session
            .credit_safety_bounds
            .insert(next.digest.to_hex(), after_bounds);
        serde_json::to_string(&next).map_err(js_err)
    })
}

/// Adopt a fully-signed next state as the new head after verifying every member's real signature.
/// Updates the balance view; if this wallet was the sender, commits the pending send witness.
/// Adopt the co-signed head returned for an operation this wallet started (or any later head):
/// `view_json` is this wallet's slot view of it. It must verify like an import and advance the
/// wallet's head; a pending debit commits when the view installs the ciphertext it built.
/// `evidence_json` is as for [`wallet_import_view`].
#[wasm_bindgen]
pub fn wallet_finalize(
    view_json: String,
    evidence_json: Option<String>,
) -> Result<String, JsValue> {
    with_session(|session| {
        let view: SlotView = serde_json::from_str(&view_json).map_err(js_err)?;
        let evidence = parse_credit_evidence(evidence_json)?;
        let current = current_view(session)?;
        if view.state.balance_state.state_version <= current.state.balance_state.state_version {
            return Err(js_err(
                "finalized view does not advance the wallet's current head",
            ));
        }
        if view.state.balance_state.state_version == current.state.balance_state.state_version + 1
            && view.state.prev_digest != current.state.digest
        {
            return Err(js_err(
                "finalized view does not extend the wallet's current head",
            ));
        }
        let report = adopt_view(session, view, &evidence)?;
        serde_json::to_string(&report).map_err(js_err)
    })
}

/// CO-SIGNER finalize: adopt the full co-signed successor state of the held snapshot.
#[wasm_bindgen]
pub fn wallet_finalize_state(state_json: String) -> Result<String, JsValue> {
    with_session(|session| {
        let next_state: ChannelState = serde_json::from_str(&state_json).map_err(js_err)?;
        let slot = session.slot.ok_or_else(|| js_err("no channel imported"))?;
        let mut snapshot = session.cosigner_snapshot.clone().ok_or_else(|| {
            js_err("only a co-signer session holds the full state; delegates finalize a view")
        })?;
        if next_state.prev_digest != snapshot.state.digest {
            return Err(js_err(
                "finalized state does not extend the wallet's current head",
            ));
        }
        if next_state.balance_state.state_version != snapshot.state.balance_state.state_version + 1
        {
            return Err(js_err("state_version must increment by exactly 1"));
        }
        snapshot.state = next_state;
        verify_snapshot(&snapshot, Some((&session.keys, slot))).map_err(js_err)?;
        let view = SlotView::from_snapshot(&snapshot, slot).map_err(js_err)?;
        // A co-signer's own head carries its own signature: no credit evidence is needed.
        let report = adopt_view(session, view, &[])?;
        remember_credit_head(session, &snapshot.state, slot)?;
        session.cosigner_snapshot = Some(snapshot);
        serde_json::to_string(&report).map_err(js_err)
    })
}

// --- Phase-0 feasibility probe (kept for diagnostics) ----------------------------------------

/// SECURITY: `Test` level — NOT secure; diagnostic probe only. Gated behind the
/// `diagnostics` cargo feature (off by default) so it is NOT exported in the
/// production wallet WASM — a shipped Test-level prover would be a misuse footgun.
/// Build the diagnostic page with `--features diagnostics`.
#[cfg(feature = "diagnostics")]
#[wasm_bindgen]
pub async fn wallet_feasibility_check() -> Result<String, JsValue> {
    // The witnessed E-1 prover/verifier this probe used are test-only since C2 (co-signers accept
    // only the decrypted purposes); the probe measures the DECRYPTED E-1 the wallet actually ships.
    use crate::regev::{channel_keygen, prove_channel_tx_decrypted, verify_channel_tx_decrypted};
    let mut rng = rand010::rng();
    let (sender_pk, sender_sk) = channel_keygen(&mut rng);
    let (recipient_pk, _r) = channel_keygen(&mut rng);
    let before = encrypt_amount(&mut rng, &sender_pk, 100).map_err(js_err)?;
    let amount = encrypt_amount(&mut rng, &recipient_pk, 30).map_err(js_err)?;
    let after = encrypt_amount(&mut rng, &sender_pk, 70).map_err(js_err)?;
    let proof = prove_channel_tx_decrypted(
        RegevSecurityLevel::Test,
        &sender_pk,
        &sender_sk,
        &recipient_pk,
        &before.0,
        (&amount.0, &amount.1),
        (&after.0, &after.1),
    )
    .map_err(js_err)?;
    verify_channel_tx_decrypted(
        RegevSecurityLevel::Test,
        &sender_pk,
        &recipient_pk,
        &before.0,
        &amount.0,
        &after.0,
        &proof,
    )
    .map_err(js_err)?;
    Ok(format!(
        "E-1 prove+verify OK in wasm; proof = {} bytes",
        proof.len()
    ))
}
