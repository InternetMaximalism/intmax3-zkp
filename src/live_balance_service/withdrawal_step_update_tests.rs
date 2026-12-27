use super::*;
use crate::{
    circuits::balance::common::update_public_state::UpdatePublicState,
    common::{
        public_state::PublicState,
        trees::public_state_tree::{PublicStateMerkleProof, PublicStateTree},
    },
};

/// Immunefi #108060: when the Balance proof ends below the proof anchor, the single
/// withdrawal's update is `old -> new` with `old != new`. The step that consumes the
/// single-withdrawal proof (public state `new`) must start at `new`; the single's own update
/// starts at `old` and is what the step refused.
#[test]
fn the_step_update_starts_where_the_single_withdrawal_ends() {
    let old = PublicState::default();
    let mut tree = PublicStateTree::init();
    tree.push(old.clone());
    let proof: PublicStateMerkleProof = tree.prove(0);
    let new = PublicState {
        block_number: crate::common::u63::BlockNumber::new(1).unwrap(),
        prev_public_state_root: tree.get_root(),
        ..PublicState::default()
    };
    let single = UpdatePublicState::new(new.clone(), old.clone(), Some(proof)).unwrap();
    assert_ne!(single.old, single.new);

    let step = withdrawal_step_update(&single).unwrap();
    assert_eq!(
        step.old, single.new,
        "the step starts at the single's state"
    );
    assert_eq!(step.new, single.new, "one chain, one anchor");
    step.verify().unwrap();
}
