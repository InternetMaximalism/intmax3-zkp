//! Anchoring an exit kit to L1 and checking that a debit kit is funded.

use super::*;

// ─────────────────────────────────────────────────────────────────────────────────────────────
// Exit-kit anchor (hunt-2 T1-4 / T1-5 / T1-6): what ties a kit's backing root to the real chain
// at SIGNING time. Every check reads current state (the Rollup, the signer's own producer
// journal); none waits for a block post or for finality, so a co-signature stays final the
// moment the sig-cluster signs (owner rule 2026-11-25).
// ─────────────────────────────────────────────────────────────────────────────────────────────

/// How a signer tied an exit kit's backing root to the real chain when it accepted the kit.
/// Stored in the signer's receipt in place of the retired `backingRootFinalized` flag.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum ExitKitAnchor {
    /// No anchor was established: a receipt written before this rule, or a kit of foreign
    /// provenance. Never sufficient for a signature that moves assets out of the channel.
    #[default]
    Unanchored,
    /// The Rollup answered `isFinalizedStateRoot(backingRoot) == true` when the signer asked.
    /// Finalized roots are permanent, so this never goes stale.
    L1Finalized,
    /// The root is a state of a producer journal the signer replayed itself (the journal of its
    /// own balance service, or a replica it verified), and that journal extended the Rollup's
    /// finalized and posted chain and named only deposits and registrations the Rollup recorded
    /// when the signer asked.
    #[serde(rename_all = "camelCase")]
    ReplayedJournal {
        journal_tail_hash: Bytes32,
        generation: u64,
        /// The root is the journal's staged entry (a pre-sign debit kit is anchored there).
        staged: bool,
        l1_finalized_generation: u64,
        l1_posted_block_number: u64,
    },
}

impl ExitKitAnchor {
    pub fn is_anchored(&self) -> bool {
        !matches!(self, Self::Unanchored)
    }
}

/// The Rollup state a signer reads when it anchors a kit. All answers must come from ONE L1
/// block so that they describe one state; the caller chooses that block ("now").
///
/// SECURITY: an `Err` is a failed read and makes the caller refuse; it is never "not found".
pub trait ExitKitL1View {
    /// `isFinalizedStateRoot(root)`.
    fn is_finalized_state_root(&self, root: Bytes32) -> Result<bool, String>;
    /// `(latestFinalizedBlockNumber, latestFinalizedStateRoot)`.
    fn latest_finalized(&self) -> Result<(u64, Bytes32), String>;
    /// `(blockNumber, blockHashChain)`: the last posted sub-block and the chain value there.
    fn posted_head(&self) -> Result<(u64, Bytes32), String>;
    /// Whether the Rollup recorded exactly this pair of cumulative pending chains
    /// (`_pendingChainsCheckpoints`, written by every `deposit`, every `registerChannel` and the
    /// constructor). A cumulative chain value fixes the whole sequence below it, so a recorded
    /// pair means every deposit and registration folded into it exists on L1.
    fn pending_chains_recorded(
        &self,
        deposit_hash_chain: Bytes32,
        channel_reg_hash_chain: Bytes32,
    ) -> Result<bool, String>;
}

/// Decide whether `backing_root` (a kit's `finalized_extended_state_commitment`) is a state the
/// signer can itself tie to the real chain, and say how.
///
/// Accepted, in this order:
/// 1. the Rollup reports the root finalized; or
/// 2. the root is a state of `journal` (replayed by this signer), AND
///    - (a) the journal contains the Rollup's latest finalized state (same block number, same
///      commitment), so everything at or below it is the finalized history; for a root above that
///      state, additionally
///    - (b) the journal's state at the Rollup's posted block number has the Rollup's
///      `blockHashChain`, so everything at or below it is what was posted; and
///    - (c) the pair of cumulative deposit / registration chains at the root is a pair the Rollup
///      recorded, so the part the Rollup has not seen yet names no deposit and no channel
///      registration that does not exist on L1.
///
/// SECURITY (what this closes): a kit proved over a history that forks off the real chain and
/// adds a deposit, a registration or a block the Rollup does not have is refused, whoever
/// supplies the kit and whoever supplies the journal (executed: hunt-2 T1-4). Everything in an
/// accepted history is either on L1 or a sub-block the journal replay saw N-of-N signed by a
/// channel registered on L1, funded by L1 deposits.
///
/// SECURITY (what remains): the part of the journal above the Rollup's posted head is the block
/// producer's promise. The Rollup cannot confirm it without a wait, which the owner rule forbids.
/// A block producer that posts a different order, or a journal source that hides a second
/// successor signed by a colluding sig-cluster, is not detected here. A signer must therefore
/// take the journal from its own balance service or from the block producer, never from the
/// party that proposes the transition.
///
/// Native only: the producer journal does not exist in the browser build, and no browser code
/// co-signs an asset-moving head.
#[cfg(not(target_arch = "wasm32"))]
pub fn anchor_exit_kit_root(
    backing_root: Bytes32,
    journal: Option<&crate::block_producer_service::ReplayedJournal>,
    l1: &dyn ExitKitL1View,
) -> WResult<ExitKitAnchor> {
    let l1_read = |what: &str, error: String| {
        WalletError(format!(
            "EXIT KIT NOT ANCHORED: reading {what} from the Rollup failed ({error}); refusing \
             rather than assuming"
        ))
    };
    if backing_root == Bytes32::default() {
        return bail("EXIT KIT NOT ANCHORED: the kit's backing root is zero");
    }
    if l1
        .is_finalized_state_root(backing_root)
        .map_err(|e| l1_read("isFinalizedStateRoot", e))?
    {
        return Ok(ExitKitAnchor::L1Finalized);
    }
    let journal = journal.ok_or_else(|| {
        WalletError(format!(
            "EXIT KIT NOT ANCHORED: backing root {backing_root} is not a finalized Rollup state \
             and this signer has no producer journal of its own to find it in. A kit of foreign \
             provenance over an unanchored root is refused"
        ))
    })?;
    // The newest journal state with this commitment. Entries that post no block (head sync,
    // delegate join) repeat the previous commitment; any of them names the same state.
    let anchor = journal
        .anchors
        .iter()
        .rev()
        .find(|anchor| anchor.extended_state_commitment == backing_root)
        .ok_or_else(|| {
            WalletError(format!(
                "EXIT KIT NOT ANCHORED: backing root {backing_root} is neither a finalized \
                 Rollup state nor a state of the producer journal this signer replayed (tail \
                 {}): the kit was proved over another history",
                journal.tail_hash
            ))
        })?;
    let committed = || journal.anchors.iter().rev().filter(|anchor| !anchor.staged);

    // (a) the journal extends the finalized chain.
    let (finalized_block, finalized_root) = l1
        .latest_finalized()
        .map_err(|e| l1_read("the latest finalized state", e))?;
    let finalized_state = if finalized_block == 0 {
        // No block is finalized yet, so there is no finalized history to compare (the genesis
        // root of a Rollup is a deployment parameter, not a state this journal produced). The
        // posted-head and pending-chain checks below still cover everything above genesis.
        journal.anchors.first()
    } else {
        committed().find(|anchor| {
            anchor.block_number == finalized_block
                && anchor.extended_state_commitment == finalized_root
        })
    };
    let finalized = finalized_state.ok_or_else(|| {
        WalletError(format!(
            "EXIT KIT NOT ANCHORED: the producer journal this signer replayed does not contain \
             the Rollup's latest finalized state (block {finalized_block}, root \
             {finalized_root}); it is stale or it is not this Rollup's history"
        ))
    })?;
    let (posted_block, posted_chain) = l1
        .posted_head()
        .map_err(|e| l1_read("the posted block head", e))?;
    let provenance = |anchor: &crate::block_producer_service::ReplayedJournalAnchor| {
        ExitKitAnchor::ReplayedJournal {
            journal_tail_hash: journal.tail_hash,
            generation: anchor.generation,
            staged: anchor.staged,
            l1_finalized_generation: finalized.generation,
            l1_posted_block_number: posted_block,
        }
    };
    if !anchor.staged && anchor.generation <= finalized.generation {
        return Ok(provenance(anchor));
    }

    // (b) the journal extends the posted chain.
    if posted_block < finalized_block {
        return bail(
            "EXIT KIT NOT ANCHORED: the Rollup reports a posted block below its finalized block; \
             the reads are not one state",
        );
    }
    let posted = committed()
        .find(|anchor| anchor.block_number == posted_block)
        .ok_or_else(|| {
            WalletError(format!(
                "EXIT KIT NOT ANCHORED: the Rollup has posted block {posted_block} and the \
                 producer journal this signer replayed has no such block; the journal is stale"
            ))
        })?;
    if posted.block_hash_chain != posted_chain {
        return bail(format!(
            "EXIT KIT NOT ANCHORED: at posted block {posted_block} the producer journal this \
             signer replayed has block hash chain {} and the Rollup has {posted_chain}; the \
             journal is not what was posted",
            posted.block_hash_chain
        ));
    }
    if anchor.block_number < posted_block {
        return Ok(provenance(anchor));
    }

    // (c) nothing above the posted head names a deposit or registration L1 does not have.
    if l1
        .pending_chains_recorded(anchor.deposit_hash_chain, anchor.channel_reg_hash_chain)
        .map_err(|e| l1_read("the pending-chains checkpoint", e))?
    {
        Ok(provenance(anchor))
    } else {
        bail(format!(
            "EXIT KIT NOT ANCHORED: the kit's history (journal generation {}, block {}) names a \
             deposit chain {} / registration chain {} that the Rollup never recorded: it \
             contains a deposit or a channel registration that does not exist on L1",
            anchor.generation,
            anchor.block_number,
            anchor.deposit_hash_chain,
            anchor.channel_reg_hash_chain
        ))
    }
}

/// The funding rule of a debit's pre-sign kit (hunt-2 T1-6, signer side).
///
/// A debit (an inter-channel send or a burn) lands in one block of the kit's history. This
/// requires that the kit's Balance proof has processed that very send at the kit's anchor block:
/// `processed_send_block_number == anchor_block_number`. Together with what the verified kit
/// already proves, the debit is then funded where it lands:
/// * the kit's statement key is the proposed successor's, so the Balance settle chain ends with
///   this debit (`verify_channel_backing` check 3);
/// * a Balance send step exists only with a spend proof, and a spend proof exists only if every
///   transfer subtracts from the base asset tree without borrow (`spend_circuit`), so every unit
///   the debit moves was received by the Balance in a block below the debit's block;
/// * the backing circuit forces the asset tree to equal the successor's fund vector exactly.
///
/// So a kit that passes this check and [`anchor_exit_kit_root`] cannot belong to a debit whose
/// funding is later than, or absent from, the history the signer anchored. `anchor` must be the
/// result of [`anchor_exit_kit_root`] for this kit's root.
pub fn verify_debit_exit_kit_funding(
    successor: &ChannelState,
    processed_send_block_number: u64,
    anchor_block_number: u64,
    anchor: &ExitKitAnchor,
) -> WResult<()> {
    if successor.h2_tag == Bytes32::default() {
        return bail("DEBIT FUNDING: a debit successor must carry its block authorization (H2)");
    }
    if !anchor.is_anchored() {
        return bail(
            "DEBIT FUNDING: the debit's exit kit is not anchored to the real chain, so its \
             Balance proof says nothing about the pool that will pay this debit",
        );
    }
    if processed_send_block_number == 0 || processed_send_block_number != anchor_block_number {
        return bail(format!(
            "DEBIT FUNDING: the kit's Balance proof processed own sends up to block \
             {processed_send_block_number} and is anchored at block {anchor_block_number}; a \
             debit's kit must have processed the debit at its own anchor block, otherwise the \
             debit is not proved funded where it lands"
        ));
    }
    Ok(())
}
