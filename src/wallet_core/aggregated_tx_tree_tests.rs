use super::*;

fn leaf(nonce: u32) -> TxV2 {
    inter_channel_tx_v2_leaf(
        &Transfer {
            recipient: Bytes32::from_u32_slice(&[9, 9, 9, 9, 9, 9, 9, nonce]).unwrap(),
            token_index: 0,
            amount: u64_to_u256(5),
            aux_data: Bytes32::default(),
        },
        nonce,
    )
}

#[test]
fn one_leaf_window_reproduces_the_legacy_tree_root() {
    let ch = crate::common::channel_id::ChannelId::new(7).unwrap();
    let t = Transfer {
        recipient: Bytes32::from_u32_slice(&[1, 2, 3, 4, 5, 6, 7, 8]).unwrap(),
        token_index: 0,
        amount: u64_to_u256(42),
        aux_data: Bytes32::default(),
    };
    let (legacy_leaf, legacy_tree) = inter_channel_tx_v2(ch, &t, 3);
    let (agg_tree, agg_root) =
        build_aggregated_tx_v2_tree(&[(ch, inter_channel_tx_v2_leaf(&t, 3))]).unwrap();
    assert_eq!(
        inter_channel_tx_v2_leaf(&t, 3),
        legacy_leaf,
        "leaf construction is shared"
    );
    assert_eq!(
        Bytes32::from(legacy_tree.get_root()),
        agg_root,
        "§P-5: K = 1 degenerates to today's tree"
    );
    assert_eq!(agg_tree.get_root(), legacy_tree.get_root());
}

#[test]
fn duplicate_source_channel_is_refused() {
    let ch = crate::common::channel_id::ChannelId::new(7).unwrap();
    assert!(
        build_aggregated_tx_v2_tree(&[(ch, leaf(1)), (ch, leaf(2))]).is_err(),
        "§P-1: one tx per source channel per window"
    );
}

#[test]
fn multi_leaf_root_contains_each_leaf_at_its_channel_index() {
    let ch7 = crate::common::channel_id::ChannelId::new(7).unwrap();
    let ch8 = crate::common::channel_id::ChannelId::new(8).unwrap();
    let (tree, root) = build_aggregated_tx_v2_tree(&[(ch7, leaf(1)), (ch8, leaf(2))]).unwrap();
    for (ch, l) in [(ch7, leaf(1)), (ch8, leaf(2))] {
        let proof = tree.prove(ch.as_u64());
        proof
            .verify(&l, ch.as_u64(), root.reduce_to_hash_out())
            .expect("each leaf verifies at its channel-id index under the aggregated root");
    }
    assert!(
        build_aggregated_tx_v2_tree(&[]).is_err(),
        "empty window refused"
    );
}
