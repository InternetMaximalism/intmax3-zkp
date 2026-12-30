//! The co-sign gate and adoption of a co-signed head.

use super::*;

/// The co-sign GATE shared by `cosign`, `cosign-partial` and `cosign-merge`: require a
/// `SendPayload` that extends the current head, and re-verify the whole transition (E-1 / its
/// decrypted twin, A11 sender signature, structural fold, recipient decryption when a controlled
/// slot receives) BEFORE any signature is produced or accepted. Returns the proposed successor.
pub(crate) fn cosign_gate(state: &CliState, payload: &SendPayload) -> ChannelState {
    let next_state = payload.proposed_next_state.clone();
    if next_state.prev_digest != state.snapshot.state.digest {
        die("payload does not extend the current head");
    }
    // Verify the transition + E-1 proof once. SECURITY (review C02, 2026-10-16): the PUBLIC
    // verification (sender A11 hash-sig, decrypted E-1, structural fold) runs BEFORE any
    // secret-key operation; only an authenticated payload addressed to a CLI slot is decrypted.
    let recipient_is_cli = state
        .controlled
        .iter()
        .find(|c| c.slot == payload.recipient_index);
    if let Some(c) = recipient_is_cli {
        let keys = keys_for(c.keygen_seed);
        verify_send_transition_as_recipient(
            &state.snapshot.state,
            &state.snapshot.record,
            payload,
            LEVEL,
            &keys.regev_sk,
        )
        .unwrap_or_else(|e| die(format!("transition invalid: {e}")));
    } else {
        verify_send_transition(
            &state.snapshot.state,
            &state.snapshot.record,
            payload,
            LEVEL,
            None,
            None,
        )
        .unwrap_or_else(|e| die(format!("transition invalid: {e}")));
    }
    next_state
}

/// Advance this CLI's head to a FULLY co-signed successor and publish it (`channel_snapshot.json`
/// is the browsers' re-import source; without the sync the next send fails "payload does not
/// extend the current head").
pub(crate) fn adopt_cosigned_head(
    state: &mut CliState,
    next_state: ChannelState,
    out_path: &str,
    request: &SendPayload,
) {
    verify_all_signatures(&state.snapshot.record, &state.snapshot.members, &next_state)
        .unwrap_or_else(|e| {
            die(format!(
                "refusing to adopt a head that is not N-of-N signed: {e}"
            ))
        });
    let signed: Vec<u8> = next_state
        .member_signatures
        .iter()
        .map(|s| s.member_slot)
        .collect();
    send_receipts::record(
        state,
        &next_state,
        &[send_receipts::canonical_id(&request.to_slim())],
    );
    state.snapshot.state = next_state;
    save_state(state);
    write_json("channel_snapshot.json", &state.snapshot);
    write_json(out_path, &state.snapshot.state);
    println!(
        "co-signed → {out_path}. Signatures now present for slots {signed:?} (need 0..{}).",
        state.snapshot.record.member_count
    );
}

/// Cosigner slots this host signs for. Default: every controlled slot (the single-host
/// deployment). `INTMAX_CLUSTER_SIGN_SLOTS=0,3` restricts signing to the listed slots — the
/// per-host half of the cluster co-signing protocol, where each host holds and signs only its own
/// slot(s) and receives the others' signatures over the network.
pub(crate) fn cluster_sign_slots(cli: &CliState) -> Vec<u32> {
    let all: Vec<u32> = cli.controlled.iter().map(|c| c.slot).collect();
    match std::env::var("INTMAX_CLUSTER_SIGN_SLOTS") {
        Ok(v) if !v.trim().is_empty() => {
            let wanted: Vec<u32> = v
                .split(',')
                .map(|t| {
                    t.trim()
                        .parse()
                        .unwrap_or_else(|_| die("INTMAX_CLUSTER_SIGN_SLOTS: bad slot"))
                })
                .collect();
            for w in &wanted {
                if !all.contains(w) {
                    die(format!(
                        "INTMAX_CLUSTER_SIGN_SLOTS names slot {w}, which this CLI does not control"
                    ));
                }
            }
            wanted
        }
        _ => all,
    }
}
