use super::require_incoming_application;
use crate::{
    common::balance_state::unapplied_incoming_leaf,
    ethereum_types::{bytes32::Bytes32, u32limb_trait::U32LimbTrait},
    utils::trees::incremental_merkle_tree::IncrementalMerkleTree,
    wallet_core::SETTLED_TX_ACCUMULATOR_HEIGHT,
};

#[test]
fn unapplied_incoming_consumption_is_exact_and_one_shot() {
    let tx = Bytes32::from_u32_slice(&[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
    let other = Bytes32::from_u32_slice(&[9, 2, 3, 4, 5, 6, 7, 8]).unwrap();
    let mut tree = IncrementalMerkleTree::new(SETTLED_TX_ACCUMULATOR_HEIGHT);
    tree.push(other);
    tree.push(unapplied_incoming_leaf(tx));
    let pending_root = Bytes32::from(tree.get_root());
    let proof = tree.prove(1);
    tree.update(1, tx).unwrap();
    let applied_root = Bytes32::from(tree.get_root());
    assert!(require_incoming_application(pending_root, applied_root, tx, 1, &proof).is_ok());
    // Leaving the entitlement live while crediting the slot would double-pay at close.
    assert!(require_incoming_application(pending_root, pending_root, tx, 1, &proof).is_err());
    // Reapplication, another tx, another position, and a wrapped index all fail.
    assert!(require_incoming_application(applied_root, applied_root, tx, 1, &proof).is_err());
    assert!(require_incoming_application(pending_root, applied_root, other, 1, &proof).is_err());
    assert!(require_incoming_application(pending_root, applied_root, tx, 0, &proof).is_err());
    assert!(
        require_incoming_application(
            pending_root,
            applied_root,
            tx,
            1 + (1u64 << SETTLED_TX_ACCUMULATOR_HEIGHT),
            &proof
        )
        .is_err()
    );
    let mut truncated = proof.clone();
    truncated.0.siblings.pop();
    assert!(require_incoming_application(pending_root, applied_root, tx, 1, &truncated).is_err());
    // A pending claim's inclusion cannot be reused against the final applied root.
    assert_ne!(
        Bytes32::from(proof.get_root(&unapplied_incoming_leaf(tx), 1)),
        applied_root
    );
    tree.update(0, tx).unwrap();
    assert!(
        require_incoming_application(pending_root, Bytes32::from(tree.get_root()), tx, 1, &proof)
            .is_err()
    );
}
