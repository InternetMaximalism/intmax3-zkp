use super::*;

fn word_u64(v: u64) -> String {
    format!("{v:064x}")
}

fn word_hex<const N: usize>(
    v: &impl intmax3_zkp::ethereum_types::u32limb_trait::U32LimbTrait<N>,
) -> String {
    v.to_hex().trim_start_matches("0x").to_string()
}

fn sample(channel: u64) -> CloseIntent {
    let channel_id = ChannelId::new(channel).unwrap();
    let mut amounts = [U256::default(); intmax3_zkp::constants::MAX_CHANNEL_TOKENS];
    amounts[0] = U256::from(10_000u32);
    amounts[3] = U256::from(77u32);
    CloseIntent {
        channel_id,
        close_nonce: 3,
        final_epoch: 11,
        final_small_block_number: 5,
        close_freeze_nonce: 3,
        final_channel_state_digest: Bytes32::from_u32_slice(&[1, 2, 3, 4, 5, 6, 7, 8]).unwrap(),
        final_balance_state_h1: Bytes32::from_u32_slice(&[9; 8]).unwrap(),
        channel_fund_snapshot: ChannelFund {
            channel_id,
            amounts,
            intmax_state_root: Bytes32::from_u32_slice(&[4; 8]).unwrap(),
        },
        burn_tx_hash: Bytes32::default(),
        close_withdrawal_digest: Bytes32::from_u32_slice(&[6; 8]).unwrap(),
        snapshot_medium_block_number: 0,
        final_state_version: 9,
        final_settled_tx_chain: Bytes32::from_u32_slice(&[8; 8]).unwrap(),
    }
}

/// `getPendingClose()` as the Manager encodes it for `intent`.
fn encode(intent: &CloseIntent, digest: Bytes32) -> Vec<String> {
    let mut w = vec![
        word_u64(1),
        word_u64(intent.close_nonce),
        word_u64(intent.final_epoch),
        word_u64(intent.final_small_block_number),
        word_u64(intent.close_freeze_nonce),
        word_u64(1_900_000_000),
        word_hex(&digest),
        word_hex(&intent.final_channel_state_digest),
        word_hex(&intent.final_balance_state_h1),
    ];
    w.extend(intent.channel_fund_snapshot.amounts.iter().map(word_hex));
    w.extend((0..10).map(|t| word_u64(t as u64)));
    w.push(word_u64(4));
    w.push(word_hex(&intent.channel_fund_snapshot.intmax_state_root));
    w.push(word_hex(&intent.burn_tx_hash));
    w.push(word_hex(&intent.close_withdrawal_digest));
    w.push(word_u64(intent.snapshot_medium_block_number));
    w.push(word_u64(intent.final_state_version));
    w.push(word_hex(&intent.final_settled_tx_chain));
    w.push(word_hex(&Bytes32::from_u32_slice(&[5; 8]).unwrap()));
    assert_eq!(w.len(), PENDING_CLOSE_ABI_WORDS);
    w
}

#[test]
fn a_foreign_pending_close_is_rebuilt_from_l1_alone() {
    let intent = sample(7);
    let digest = intent.signing_digest();
    let abi = format!("0x{}", encode(&intent, digest).concat());
    let (got_digest, got) = close_intent_from_pending_close_abi(intent.channel_id, &abi)
        .unwrap()
        .expect("a close is pending");
    assert_eq!(got_digest, digest);
    assert_eq!(got, intent);
}

#[test]
fn no_pending_close_is_none() {
    let abi = format!("0x{}", "0".repeat(PENDING_CLOSE_ABI_WORDS * 64));
    assert_eq!(
        close_intent_from_pending_close_abi(ChannelId::new(7).unwrap(), &abi).unwrap(),
        None
    );
}

#[test]
fn an_inconsistent_answer_is_refused() {
    let intent = sample(7);
    let digest = intent.signing_digest();
    let words = encode(&intent, digest);
    // Another channel's Manager: same fields, the digest does not belong to this channel.
    let abi = format!("0x{}", words.concat());
    let err = close_intent_from_pending_close_abi(ChannelId::new(8).unwrap(), &abi).unwrap_err();
    assert!(err.contains("not the Manager of this channel"), "{err}");
    // One field changed under the same digest.
    let mut bent = words.clone();
    bent[4] = word_u64(intent.close_freeze_nonce + 1);
    let err =
        close_intent_from_pending_close_abi(intent.channel_id, &format!("0x{}", bent.concat()))
            .unwrap_err();
    assert!(err.contains("hash to"), "{err}");
    // A different struct layout.
    let mut longer = words.clone();
    longer.push(word_u64(0));
    let err =
        close_intent_from_pending_close_abi(intent.channel_id, &format!("0x{}", longer.concat()))
            .unwrap_err();
    assert!(err.contains("layout"), "{err}");
    // A u64 field that does not fit.
    let mut wide = words;
    wide[2] = "f".repeat(64);
    let err =
        close_intent_from_pending_close_abi(intent.channel_id, &format!("0x{}", wide.concat()))
            .unwrap_err();
    assert!(err.contains("does not fit u64"), "{err}");
}
