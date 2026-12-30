use super::*;

/// An L1 view that answers `isFinalizedStateRoot` and fails every other read.
struct FinalityOnlyL1(bool);

impl ExitKitL1View for FinalityOnlyL1 {
    fn is_finalized_state_root(&self, _root: Bytes32) -> Result<bool, String> {
        Ok(self.0)
    }
    fn latest_finalized(&self) -> Result<(u64, Bytes32), String> {
        Err("not read".into())
    }
    fn posted_head(&self) -> Result<(u64, Bytes32), String> {
        Err("not read".into())
    }
    fn pending_chains_recorded(&self, _: Bytes32, _: Bytes32) -> Result<bool, String> {
        Err("not read".into())
    }
}

/// hunt-3 H4-04: a kit whose root the Rollup reports finalized is anchored without replaying
/// the producer journal, so a missing, oversized or slow journal cannot stop that signature.
/// A root that is not finalized still needs the journal, and a journal that cannot be
/// replayed is still a refusal.
#[test]
fn finalized_root_is_anchored_without_replaying_the_journal() {
    let root = Bytes32::from_bytes_be(&[0x5a; 32]).unwrap();
    let anchor = anchor_exit_kit_root_finality_first(root, &FinalityOnlyL1(true), || {
        panic!("the journal must not be replayed for a finalized root")
    })
    .expect("a finalized root is anchored by L1 alone");
    assert_eq!(anchor, ExitKitAnchor::L1Finalized);

    let refusal = anchor_exit_kit_root_finality_first(root, &FinalityOnlyL1(false), || {
        Err("journal is 600 MiB".to_string())
    })
    .unwrap_err();
    assert!(
        refusal.contains("EXIT KIT NOT ANCHORED") && refusal.contains("600 MiB"),
        "{refusal}"
    );
    let refusal =
        anchor_exit_kit_root_finality_first(root, &FinalityOnlyL1(false), || Ok(None)).unwrap_err();
    assert!(refusal.contains("no producer journal"), "{refusal}");
}

/// hunt-3 H4-08: `l1-call` signs only the proof-carrying satellite calls the tree sends
/// through it, never an arbitrary call of the L1 signer's account.
#[test]
fn l1_call_signs_only_the_allowed_selectors() {
    let selector = |signature: &str| {
        format!(
            "0x{}{}",
            hex::encode(&keccak_hash::keccak(signature.as_bytes()).0[..4]),
            "00".repeat(64)
        )
    };
    for signature in L1_CALL_ALLOWED_SIGNATURES {
        require_l1_call_selector(&selector(signature)).expect(signature);
    }
    for signature in [
        "transfer(address,uint256)",
        "withdrawBond(uint256)",
        "setBlockProducer(address,bool)",
        "cancelClose((uint32,bytes32,bytes32,uint64,bytes32),bytes)",
    ] {
        let refusal = require_l1_call_selector(&selector(signature)).unwrap_err();
        assert!(
            refusal.contains("REFUSING selector"),
            "{signature}: {refusal}"
        );
    }
    assert!(require_l1_call_selector("0x").is_err());
}
