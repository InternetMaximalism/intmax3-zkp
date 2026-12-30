//! Withdrawal claims against a closed channel.

use super::*;

/// A-3 P4: the withdrawal-claim descriptor (the on-chain `ChannelSettlementManager.WithdrawalClaim`
/// fields, every value a PROVED withdrawal-claim public input).
#[derive(Serialize, Deserialize)]
pub(crate) struct WithdrawalClaimDescriptor {
    pub(crate) close_intent_digest: String,
    pub(crate) member_pk_g: String,
    pub(crate) recipient: String,
    pub(crate) user_amount_digest: String,
    pub(crate) amount: u64,
    pub(crate) withdrawal_nullifier: String,
    /// Multi-token (§N-6): the claimed LOCAL token slot (claim PI limb 48).
    pub(crate) token_slot: u8,
    /// Multi-token (§N-6, m8): the PROVED base `token_index = registry[token_slot]` the Manager
    /// pays this claim in (claim PI limb 49).
    pub(crate) token_index: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WithdrawalPayoutView {
    pub(crate) recipient: Address,
    pub(crate) token_index: u32,
    pub(crate) amount: U256,
}

pub(crate) fn read_withdrawal_payout(
    rpc: &str,
    manager: &str,
    withdrawal_nullifier: Bytes32,
) -> WithdrawalPayoutView {
    let raw = cast_call(
        rpc,
        manager,
        "withdrawalPayouts(bytes32)(address,uint32,uint256)",
        &[&withdrawal_nullifier.to_hex()],
    );
    let normalized = raw.replace(['(', ')', '[', ']', ','], " ");
    let fields: Vec<&str> = normalized.split_whitespace().collect();
    if fields.len() != 3 {
        die(format!(
            "withdrawalPayouts({withdrawal_nullifier}) returned an unexpected tuple {raw:?}"
        ));
    }
    let recipient = Address::from_hex(fields[0])
        .unwrap_or_else(|e| die(format!("parse withdrawal payout recipient: {e:?}")));
    let parse_u32 = |raw: &str| -> u32 {
        let value = if let Some(hex) = raw.strip_prefix("0x") {
            u64::from_str_radix(hex, 16)
        } else {
            raw.parse::<u64>()
        }
        .unwrap_or_else(|e| die(format!("parse withdrawal payout token index: {e}")));
        u32::try_from(value).unwrap_or_else(|_| die("withdrawal payout token index exceeds uint32"))
    };
    let amount = fields[2]
        .parse::<U256>()
        .unwrap_or_else(|e| die(format!("parse withdrawal payout amount: {e:?}")));
    WithdrawalPayoutView {
        recipient,
        token_index: parse_u32(fields[1]),
        amount,
    }
}

pub(crate) fn validate_withdrawal_claimed_receipt(
    receipt_raw: &str,
    manager: &str,
    withdrawal_nullifier: Bytes32,
    recipient: Address,
    token_index: u32,
    amount: u64,
) -> Result<(), String> {
    fn checked_abi_u64(word: &str, what: &str) -> Result<u64, String> {
        let body = word.strip_prefix("0x").unwrap_or(word);
        if body.len() != 64 || !body.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(format!(
                "{what} is not one canonical 32-byte ABI word: {word:?}"
            ));
        }
        if body[..48].chars().any(|c| c != '0') {
            return Err(format!("{what} exceeds u64"));
        }
        u64::from_str_radix(&body[48..], 16).map_err(|e| format!("parse {what}: {e}"))
    }

    let receipt: serde_json::Value = serde_json::from_str(receipt_raw.trim())
        .map_err(|e| format!("parse claim receipt: {e}"))?;
    let status = receipt["status"]
        .as_str()
        .map(|raw| raw == "0x1" || raw == "1")
        .or_else(|| receipt["status"].as_u64().map(|status| status == 1))
        .unwrap_or(false);
    if !status {
        return Err("claimWithdrawalCredit receipt is not successful".into());
    }
    if !receipt["to"]
        .as_str()
        .is_some_and(|to| same_hex_value(to, manager))
    {
        return Err("claimWithdrawalCredit receipt target differs from the bound manager".into());
    }

    let topic0 = format!(
        "0x{}",
        hex::encode(keccak_hash::keccak(b"WithdrawalClaimed(bytes32,address,uint32,uint256)").0)
    );
    let logs = receipt["logs"]
        .as_array()
        .ok_or_else(|| "claimWithdrawalCredit receipt has no logs array".to_string())?;
    let mut matched = 0usize;
    for log in logs {
        if !log["address"]
            .as_str()
            .is_some_and(|address| same_hex_value(address, manager))
        {
            continue;
        }
        let Some(topics) = log["topics"].as_array() else {
            continue;
        };
        if !topics
            .first()
            .and_then(serde_json::Value::as_str)
            .is_some_and(|topic| same_hex_value(topic, &topic0))
        {
            continue;
        }
        if log["removed"].as_bool() == Some(true) || topics.len() != 4 {
            return Err("WithdrawalClaimed event is removed or has the wrong topic count".into());
        }
        let topic = |index: usize| -> Result<&str, String> {
            topics[index]
                .as_str()
                .ok_or_else(|| format!("WithdrawalClaimed topic {index} is not a string"))
        };
        let recipient_topic = topic(2)?.trim_start_matches("0x");
        let recipient_hex = recipient.to_hex();
        let recipient_body = recipient_hex.trim_start_matches("0x");
        let data = log["data"]
            .as_str()
            .ok_or_else(|| "WithdrawalClaimed data is not a string".to_string())?
            .trim_start_matches("0x");
        if !same_hex_value(topic(1)?, &withdrawal_nullifier.to_hex())
            || recipient_topic.len() != 64
            || !recipient_topic[..24].bytes().all(|byte| byte == b'0')
            || !recipient_topic[24..].eq_ignore_ascii_case(recipient_body)
            || checked_abi_u64(topic(3)?, "WithdrawalClaimed.tokenIndex")? != u64::from(token_index)
            || data.len() != 64
            || checked_abi_u64(data, "WithdrawalClaimed.amount")? != amount
        {
            return Err(
                "WithdrawalClaimed event differs from the bound nullifier/recipient/token/amount"
                    .into(),
            );
        }
        matched += 1;
    }
    if matched != 1 {
        return Err(format!(
            "expected exactly one bound WithdrawalClaimed event, observed {matched}"
        ));
    }
    Ok(())
}

/// Pay exactly one proof-scoped payout. Both the pre-call getter and the emitted event bind the
/// same nullifier, recipient, token and amount; aggregate withdrawal credit is never used as a
/// selector. The post-call getter must be deleted, proving this exact payout cannot be replayed.
pub(crate) fn claim_withdrawal_credit_bound(
    rpc: &str,
    signer: &L1Signer,
    manager: &str,
    withdrawal_nullifier: Bytes32,
    recipient: Address,
    token_index: u32,
    amount: u64,
) {
    let signer_address = signer.address();
    if !same_hex_value(&signer_address, &recipient.to_hex()) {
        die(format!(
            "claimWithdrawalCredit signer {signer_address} is not the proof-bound recipient {}",
            recipient.to_hex()
        ));
    }
    let expected = WithdrawalPayoutView {
        recipient,
        token_index,
        amount: U256::from(amount),
    };
    let before = read_withdrawal_payout(rpc, manager, withdrawal_nullifier);
    if before != expected {
        die(format!(
            "withdrawalPayouts({withdrawal_nullifier}) = {before:?}, expected the exact \
             proof-scoped payout {expected:?}"
        ));
    }

    let receipt = cast_signed(
        rpc,
        signer,
        &[
            "send",
            manager,
            "claimWithdrawalCredit(bytes32)",
            &withdrawal_nullifier.to_hex(),
            "--json",
        ],
    );
    validate_withdrawal_claimed_receipt(
        &receipt,
        manager,
        withdrawal_nullifier,
        recipient,
        token_index,
        amount,
    )
    .unwrap_or_else(|error| die(format!("claimWithdrawalCredit receipt mismatch: {error}")));

    let after = read_withdrawal_payout(rpc, manager, withdrawal_nullifier);
    if after.recipient != Address::default()
        || after.token_index != 0
        || after.amount != U256::default()
    {
        die(format!(
            "withdrawalPayouts({withdrawal_nullifier}) was not consumed after its exact claim"
        ));
    }
}

/// Env override naming the keygen LABEL to derive the claimant's key from, when it is not the
/// label this binary would infer. Fail-closed either way: the derived identity is still checked
/// against the signed slot leaf below, so a wrong label is a refusal, never a wrong claim.
pub(crate) const CLAIM_KEYGEN_LABEL_ENV: &str = "CLAIM_KEYGEN_LABEL";

/// Resolve the `MemberKeys` that OWN balance slot `slot`, and REFUSE unless the derived identity is
/// the one the channel's signed state actually committed to that slot.
///
/// F8 (doc/audit/exit-path-facade-sweep.md). `claim` and `post-close-claim` used to hard-code
/// `keys_for(CLI_COSIGNER_SEED_BASE + slot)` — the OPERATOR's co-signer derivation — for whatever
/// slot the caller named. For a CLI co-signer slot that is the right key. For a BROWSER DELEGATE it
/// is a different key entirely: a delegate generates its own Regev keypair in the browser
/// (`wasm_wallet::wallet_keygen`) and the secret never leaves it, so the operator's derivation can
/// never reproduce it. The old code then spent the entire heavy claim proof before the in-circuit
/// slot-leaf bind rejected it, with an error that named neither the cause nor the fact that the
/// delegate has no working path at all.
///
/// SECURITY: this is the NATIVE MIRROR of a binding the circuit already enforces — the claim
/// circuit opens slot leaf `slot` by inclusion and one-hot-binds the witnessed Regev `(a, b)` to
/// the H1-committed `regev_pk_digests[slot]` (`withdrawal_claim_pis.rs`,
/// `post_close_claim_pis.rs:160-172`). It REPLACES NOTHING and WEAKENS NOTHING; it moves the same
/// predicate to before the proof so an impossible claim fails in milliseconds with an explanation
/// instead of in minutes without one. `post_close_claim_pis` already carries this check natively;
/// `withdrawal_claim_pis` binds it in-circuit only, which is why the CLI-side check matters most
/// for `claim`.
pub(crate) fn claim_keys_for_slot(
    cmd: &str,
    controlled: &[ControlledMember],
    final_balance_state: &BalanceState,
    slot: u32,
) -> MemberKeys {
    let active =
        final_balance_state.member_count as usize + final_balance_state.delegate_count as usize;
    if slot as usize >= active {
        die(format!(
            "`{cmd}`: slot {slot} is a PADDING slot of the signed final state (active slots are \
             0..{active} = member_count {} + delegate_count {}). Padding slots hold the canonical \
             zero ciphertext and are not claimable.",
            final_balance_state.member_count, final_balance_state.delegate_count
        ));
    }

    // Which keygen label owns this slot, in order of authority:
    //   1. an explicit operator override (still gated by the leaf check below);
    //   2. the slot's OWN recorded label in `cli_state.controlled` — the same single source of
    //      truth every co-signing command uses (`keys_for(c.keygen_seed)`), rather than a second
    //      copy of the `CLI_COSIGNER_SEED_BASE + slot` formula (the Phase-3 finding-7 shape);
    //   3. the DEMO delegate's label, for a slot past the co-signer range;
    //   4. the historical co-signer formula, so a state file predating `controlled` still resolves.
    // NONE of these is a fallback in the dangerous sense: whichever label is chosen, the identity
    // it derives is checked against the signed leaf and a mismatch is fatal.
    let (label, label_src) = match std::env::var(CLAIM_KEYGEN_LABEL_ENV) {
        Ok(raw) if !raw.trim().is_empty() => (
            raw.trim().parse::<u64>().unwrap_or_else(|_| {
                die(format!(
                    "{CLAIM_KEYGEN_LABEL_ENV}={raw:?} is not a u64 keygen label"
                ))
            }),
            format!("{CLAIM_KEYGEN_LABEL_ENV} override"),
        ),
        _ => match controlled.iter().find(|c| c.slot == slot) {
            Some(c) => (c.keygen_seed, "cli_state.controlled".to_string()),
            None if slot >= cli_cosigner_count() => {
                (delegate_seed(), "DELEGATE_SEED (demo delegate)".to_string())
            }
            None => (
                CLI_COSIGNER_SEED_BASE + slot as u64,
                "CLI co-signer slot formula".to_string(),
            ),
        },
    };

    let keys = keys_for(label);
    let derived = Bytes32::from(keys.regev_pk.poseidon_digest());
    let committed = final_balance_state.regev_pk_digests[slot as usize];
    if derived != committed {
        die(format!(
            "`{cmd}`: THIS CLI CANNOT CLAIM FOR BALANCE SLOT {slot}.\n\
             \n\
             The channel's signed state commits slot {slot}'s Regev public key as\n  \
               {}\n\
             but the key this host derives for it (label {label}, chosen from {label_src}) is\n  \
               {}\n\
             so this process does NOT hold the secret key that slot {slot}'s balance ciphertext is \
             encrypted under. Every claim proof it could build would be rejected — by the E-3 \
             decryption proof, or by the circuit's slot-leaf Regev-pk bind.\n\
             \n\
             WHO CAN USE `{cmd}`: a slot whose key material comes from THIS host's co-signer \
             master ({COSIGNER_KEYFILE_ENV}) — i.e. the CLI co-signer slots this process controls \
             (0..{}), plus a DEMO delegate created by `gen-contribution` with a DELEGATE_SEED this \
             host can reproduce.\n\
             WHO CANNOT USE THIS CLI: a REAL BROWSER/NODE DELEGATE. It generates its own Regev \
             keypair with `wallet_keygen[_seeded]` and that secret NEVER leaves the WASM session. \
             Such a delegate exports a claim delegation (`wallet_claim_delegation`) and has it \
             proved with `prove-claim-delegation`; this command cannot reproduce that secret.\n\
             \n\
             REFUSING before proving rather than spending minutes building a claim for an identity \
             that is not the slot owner's. If you believe this host does own the slot under a \
             different keygen label, set {CLAIM_KEYGEN_LABEL_ENV}=<u64> — it is checked against the \
             same signed leaf and cannot be used to claim someone else's balance.",
            committed.to_hex(),
            derived.to_hex(),
            cli_cosigner_count(),
        ));
    }
    eprintln!(
        "[{cmd}] slot {slot} identity confirmed against the signed slot leaf (label from \
         {label_src})"
    );
    keys
}

pub(crate) fn claim_recipient_from_env() -> Address {
    std::env::var("CLAIM_RECIPIENT")
        .ok()
        .and_then(|s| Address::from_hex(&s).ok())
        .unwrap_or_else(|| {
            die("set CLAIM_RECIPIENT=0x<20-byte member L1 recipient> (must equal the registered recipient)")
        })
}

/// Broadcasts one `RunClose.s.sol` step with the L1 signer. `step` is the script entry point and
/// the name it is reported under; a step that does not succeed ends the process with `failure`.
pub(crate) fn broadcast_run_close_step(
    contracts_dir: &Path,
    rpc: &str,
    signer: &L1Signer,
    step: (&str, &str),
    environment: &[(&str, &str)],
    failure: &str,
) {
    let (entry_point, name) = step;
    let mut forge = Command::new("forge");
    forge.current_dir(contracts_dir).args([
        "script",
        "script/RunClose.s.sol",
        "--sig",
        entry_point,
        "--rpc-url",
        rpc,
        "--broadcast",
    ]);
    signer.append_to_command(&mut forge);
    for (variable, value) in environment {
        forge.env(variable, value);
    }
    let status = forge
        .status()
        .unwrap_or_else(|e| die(format!("forge {name} failed to start: {e}")));
    if !status.success() {
        die(failure);
    }
}

/// A34 submitPostCloseClaim descriptor — the on-chain `ChannelSettlementManager.PostCloseClaim`
/// fields. `shared_native_nullifier` is advisory only (the manager RECOMPUTES it, HAZARD #8);
/// `recipient` is emitted as `to_hex()` so the forge `vm.parseJsonAddress` matches the tested
/// withdrawal-claim path. Every value is a PROVED post-close-claim public input.
#[derive(Serialize)]
pub(crate) struct PostCloseClaimDescriptor {
    pub(crate) receiver_channel_id: u32,
    pub(crate) close_intent_digest: String,
    pub(crate) incoming_tx_hash: String,
    pub(crate) receiver_pk_g: String,
    pub(crate) recipient: String,
    pub(crate) shared_native_nullifier: String,
    pub(crate) amount: u64,
    /// TM-16 (multi-token §N-6): the PROVED base token_index (PI limb 56) — the asset the
    /// Manager credits. Descriptor-derived by the prover, never a caller choice.
    pub(crate) token_index: u32,
}
