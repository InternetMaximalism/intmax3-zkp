use super::*;

fn digest(byte: u8) -> Bytes32 {
    Bytes32::from_hex(&format!("0x{}", format!("{byte:02x}").repeat(32))).unwrap()
}

fn link(digest_byte: u8, prev_byte: u8, root_byte: u8, debit: bool) -> CloseHeadLink {
    CloseHeadLink {
        digest: digest(digest_byte),
        prev_digest: if prev_byte == 0 {
            Bytes32::default()
        } else {
            digest(prev_byte)
        },
        backing_root: Some(digest(root_byte)),
        h2_tag: if debit {
            digest(0xd0 + digest_byte)
        } else {
            Bytes32::default()
        },
    }
}

/// A head whose signed state is archived but whose kit is not retained (kit-pending).
fn kitless(digest_byte: u8, prev_byte: u8) -> CloseHeadLink {
    CloseHeadLink {
        backing_root: None,
        ..link(digest_byte, prev_byte, 0, false)
    }
}

fn archive(links: &[CloseHeadLink]) -> impl Fn(&Bytes32) -> Option<CloseHeadLink> + '_ {
    move |digest| links.iter().find(|link| link.digest == *digest).cloned()
}

fn finalized(roots: &[u8]) -> impl Fn(&Bytes32) -> bool + '_ {
    move |root| roots.iter().any(|byte| digest(*byte) == *root)
}

#[test]
fn a_kit_pending_latest_head_falls_back_to_its_backed_predecessor() {
    // The latest head has no kit at all (e.g. an inter-channel credit the daemon never
    // accepted): it can never be closed, whatever L1 says. Its predecessor is.
    let latest = kitless(3, 2);
    let archived = [link(2, 1, 0xa2, false)];
    let choice = choose_close_head(&latest, archive(&archived), finalized(&[0xa2]));
    assert_eq!(
        choice,
        CloseHeadChoice::Fallback {
            head: digest(2),
            depth: 1,
            latest_kind: "a kit-pending head (no exit kit for its statement key is retained here)",
        }
    );
}

#[test]
fn a_kitless_archived_predecessor_is_skipped_not_fatal() {
    // H (debit, root a3 unfinalized) -> H-1 (archived head, kit missing) -> H-2 (finalized).
    // Skipping H-1 fabricates nothing: H-2 is closed from H-2's own retained kit.
    let latest = link(3, 2, 0xa3, true);
    let archived = [kitless(2, 1), link(1, 0, 0xa1, false)];
    let choice = choose_close_head(&latest, archive(&archived), finalized(&[0xa1]));
    assert_eq!(
        choice,
        CloseHeadChoice::Fallback {
            head: digest(1),
            depth: 2,
            latest_kind: "an inter-channel debit (H2 != 0) whose small block is not posted/finalized",
        }
    );
}

#[test]
fn a_finalized_latest_head_is_closed_as_before() {
    // The archive is irrelevant when the latest head's root is finalized (H2 = 0 reuses the
    // predecessor's root, so an in-channel send after a settled debit is still "latest").
    let latest = link(3, 2, 0xa2, false);
    let choice = choose_close_head(&latest, |_| panic!("archive untouched"), finalized(&[0xa2]));
    assert_eq!(choice, CloseHeadChoice::Latest);
}

#[test]
fn an_unposted_debit_head_falls_back_to_its_finalized_predecessor() {
    // H (debit, root a3 unfinalized) -> H-1 (root a2 finalized, kit retained).
    let latest = link(3, 2, 0xa3, true);
    let archived = [link(2, 1, 0xa2, true), link(1, 0, 0xa1, false)];
    let choice = choose_close_head(&latest, archive(&archived), finalized(&[0xa1, 0xa2]));
    assert_eq!(
        choice,
        CloseHeadChoice::Fallback {
            head: digest(2),
            depth: 1,
            latest_kind: "an inter-channel debit (H2 != 0) whose small block is not posted/finalized",
        }
    );
}

#[test]
fn the_walk_skips_unbackable_predecessors_and_names_a_credit_only_latest_head() {
    // H (credit-only, H2 = 0) -> H-1 (debit, unposted) -> H-2 (finalized).
    let latest = link(4, 3, 0xa3, false);
    let archived = [link(3, 2, 0xa3, true), link(2, 1, 0xa2, true)];
    let choice = choose_close_head(&latest, archive(&archived), finalized(&[0xa2]));
    assert_eq!(
        choice,
        CloseHeadChoice::Fallback {
            head: digest(2),
            depth: 2,
            latest_kind: "an in-channel or credit-only head (H2 = 0) whose backing block is not posted/finalized",
        }
    );
}

#[test]
fn a_missing_archive_entry_ends_the_walk_without_fabricating_a_kit() {
    let latest = link(3, 2, 0xa3, true);
    // H-1's root is finalized on L1, but its kit was never archived here: not closable.
    let choice = choose_close_head(&latest, archive(&[]), finalized(&[0xa2]));
    assert_eq!(
        choice,
        CloseHeadChoice::Unbackable {
            latest_kind: "an inter-channel debit (H2 != 0) whose small block is not posted/finalized",
            missing_archive_for: Some(digest(2)),
            examined: 0,
        }
    );
}

#[test]
fn reaching_genesis_or_the_depth_bound_is_unbackable() {
    let latest = link(2, 1, 0xa2, true);
    let archived = [link(1, 0, 0xa1, false)];
    let choice = choose_close_head(&latest, archive(&archived), finalized(&[]));
    assert_eq!(
        choice,
        CloseHeadChoice::Unbackable {
            latest_kind: "an inter-channel debit (H2 != 0) whose small block is not posted/finalized",
            missing_archive_for: None,
            examined: 1,
        }
    );

    // A pathological chain longer than the bound stops at the bound, not in a loop.
    let cyclic = link(5, 5, 0xa5, true);
    let choice = choose_close_head(&cyclic, |_| Some(link(5, 5, 0xa5, true)), finalized(&[]));
    assert_eq!(
        choice,
        CloseHeadChoice::Unbackable {
            latest_kind: "an inter-channel debit (H2 != 0) whose small block is not posted/finalized",
            missing_archive_for: None,
            examined: CLOSE_HEAD_FALLBACK_MAX_DEPTH,
        }
    );
}
