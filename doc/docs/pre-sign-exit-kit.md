# Pre-sign exit kits (signer-independent exit for asset-moving transitions)

> Status 2026-09-04: implemented across the live balance service, the block producer journal,
> the daemon, `channel_member` and the coordinator API. It replaces the blanket refusal that
> `StateSigningPurpose::requires_prepared_exit_kit` used to impose on every asset/composition-
> moving signature.

## Why a kit must exist before the signature

A channel head `H` is signer-independently exitable only while someone holds its exit kit: the
Balance proof plus the whole-vector backing proof whose statement key is
`(channel_id, settled_tx_chain, token_funds_digest)` of `H` (see
[detail3 §2.5](../design_spec.md)). The live balance service proves that kit when it
adopts an N-of-N head. For an ordinary in-channel transition (`InChannelSend`, `InChannelBatch`,
`BalanceRefresh`) the successor keeps the statement key, so the predecessor's kit still backs it
and the CLI only has to check that a verified receipt for the predecessor is durable.

Every other transition moves the key:

| purpose | what moves | who can prove the kit before the signature |
|---|---|---|
| `TokenRegister` | `token_funds_digest` (registry, count) | the service, from the unchanged Balance proof |
| `L1DepositImport` (one head per deposit; the fund-import leg is never signed) | fund vector + settle chain | the service, from the pending post-deposit Balance proof (`awaiting_channel_binding`) |
| `BurnDebit` / `InterChannelDebit` | fund vector + settle chain, posts a block | the service, against a **staged** producer block |
| `InterChannelFundImport` / `InterChannelBundleApply` (destination) | fund vector + settle chain, posts **no** block for this channel | not needed before signing (see below) |
| `CloseFunding` | terminal | retired on-chain (`CooperativeCloseFundingDeprecated`); stays refused |

Once the final N-of-N signature exists, a coordinator can post the block that makes the
predecessor's backing stale on L1 (`lastPostedBlock` moves) while withholding the new head and
its kit — the members would then be unable to exit at either head. The rule is therefore:

**a co-signer releases a signature over an asset/composition-moving successor `H'` only after a
verified, fsynced exit kit whose statement key is `H'`'s is durable in its own state.**

## Flow

1. `channel_member <cmd> --propose-exit-kit` builds the exact successor(s) the command would sign,
   writes `exit_kit_proposal.json`, prints it, and signs nothing. Commands: `register-token`,
   `cosign-l1-deposit-import`, `cosign-burn-send`, `cosign-inter-transfer`.
2. The API relays the proposal to the daemon (`livePrepareExitKit`,
   `api/lib/exit-kit.js::cliWithPreparedExitKit`).
   - `tokenRegister` / `l1DepositImport`: `LiveBalanceService::prepare_exit_kit` clones the
     snapshot, installs the proposed successor as the head candidate, proves the kit
     with the existing `install_signed_head_exit_kit`, and validates the candidate with the same
     semantic checks as a real adoption except that the head is structurally verified
     (`wallet_core::verify_snapshot_structure`) instead of N-of-N verified. Nothing is committed.
   - `interChannelDebit`: the daemon first calls
     `BlockProducerService::prepare_inter_channel_exit_kit`, which folds the descriptor's block for
     the proposed state (identified by its digest; the proposer's own partial signatures are
     ignored) into a durable `prepared` journal entry
     (`ProductionJournalAction::StagedInterChannelExitKit`) on a non-authoritative producer clone
     (`ProductionBlockProducer::produce_inter_channel_descriptor_block_unsigned_staging`,
     `BlockWitnessGenerator::unsigned_staging`). The block hash chain, account/deposit roots and
     the `bp_sig_chain` statement `(IMSB digest, registered signer pk list)` do not depend on the
     signature bytes, so the staged head snapshot is byte-identical to the one the real N-of-N
     block will produce. The service then runs the ordinary post-send Balance advance against the
     staged producer view and proves the kit, whose anchor is the staged block. Like a prepared
     close funding, the staged entry freezes every other producer mutation until it is committed
     or abandoned; it survives restarts (`verify_and_replay`).
   - The response is a `LiveChannelBackingArtifact` whose `signedHead` is the proposal and
     whose `signedHeadExitKit` is the kit; the API wraps it into the public backing envelope
     (`prepared_exit_kit.json`).
3. The API re-runs the command with `INTMAX_PREPARED_EXIT_KIT=prepared_exit_kit.json`. At the
   signing primitive (`enforce_exit_kit_before_signature_release` →
   `require_prepared_exit_kit`) the CLI verifies the envelope with
   `public_close_prover::verify_public_backing_proposed` (every Balance VD / Balance proof /
   backing proof check of the ordinary path; the N-of-N check is replaced by equality of the
   head's signing digest with the successor it is about to sign), archives the bytes content-addressed under
   `.signer-exit-kits/`, records `prepared_exit_kit_receipt` (predecessor digest + the
   `SignerExitKitReceipt` bound to the successor digest), **saves the state**, and only then
   signs. A crash between receipt and signature loses at most the signature.
4. When the command adopts the successor as the durable head,
   `adopt_head_with_exit_kit_receipts` promotes the prepared receipt into
   `signer_exit_kit_receipt` (statement key equality plus digest/`prev_digest` linkage). The
   second state of a two-state import chain (`*BundleApply`) shares the first state's key and
   reuses its kit.
5. `postInterChannel` with the real N-of-N head promotes the staged block in place: the entry is
   rebuilt with the signed state at the staged timestamp and must reproduce the identical head
   snapshot, else it fails closed (`abandon` + re-prepare). `liveSettleInterChannel` then installs
   a kit with the same statement key.

### Destination-side credits

An inter-channel credit posts a block for the **source** channel only. The destination's
`lastPostedBlock` does not move, so its pre-credit head stays exitable with the kit it already
holds. `require_credit_only_successor_with_head_exit_kit` therefore lets
`InterChannelFundImport` / `InterChannelBundleApply` sign when the successor is a pure
single-position credit of an unchanged registry **and** the durable head has a verified receipt.
Adoption leaves the credited head kit-pending (`signer_exit_kit_receipt = None`); its kit is
installed right after the balance service received the transfer (`install-exit-kit`), and every
H2=0 signature stays refused until then.

A credit is signed on the word of another sig-cluster, so the signing primitive also requires
that the same process verified the source (`admit_credit_source`):

1. the source channel is registered on L1 with exactly the sig-cluster of the presented record
   (`IntmaxRollup.channelMemberSetCommitment(source)`, read at signing time);
2. the source's debit head is backed by its pre-sign exit kit, verified under the destination's
   own chain / rollup / Balance verifier context and anchored by the destination's signer (next
   section), and that kit satisfies the debit funding rule;
3. the source's block is **posted**: `IntmaxRollup.postedHeadDigest(n)` equals the source's debit
   head digest and `n <= IntmaxRollup.blockNumber()`, both read by the destination's signer at one
   L1 block at signing time. `n` is the block the debit landed in as the source's kit (its anchor
   block) or the block producer's receipt names it; it is a hint, the equality is the check.

Rule 3 is the owner decision of 2026-12-18 ("import after the post") and the one exception to "no
signature waits for a block post". The gate itself does not wait: while the block is not posted
the credit is refused, nothing is signed or written, and the same credit is presented again later.
Any failed L1 read is a refusal. "Posted" is not "finalized": the recorded digest is block-producer
calldata until its batch finalizes, so rules 1 and 2 and the N-of-N check of the source head stay
mandatory alongside it.

Because of rule 3 the transfer runs in two commands:

- `cosign-inter-transfer` (source directory): signs and commits the source's debit, validates the
  destination's credit in memory (nothing of the destination is signed or written), and writes a
  *pending credit* package to `ch<destination>/pending_inter_credits/<tx_hash>.json`: the signed
  debit head, the source's record, the descriptor, the debit payload and the source's pre-sign
  exit-kit envelope.
- `cosign-inter-credit <package> [--source-block=<n>]` (destination directory): treats the package
  as untrusted input, re-derives the credit from the destination's current head, applies rules
  1-3 with its own reads, signs both import states and commits them through its own journal. Exit
  status 3 means "not posted yet, or the rollup could not be read; nothing written"; a credit that
  is already in the replay ledger is a no-op.

A real source always holds its kit when it signs the debit, so it can always hand it over. A
source debit that is staged nowhere, that the source's base pool cannot pay, that another
sig-cluster signed, or whose block is not on L1 is not imported.

Between the two commands the destination is not affected at all: it has no kit-pending head and
keeps signing its own traffic. The kit-pending refusals after the import are deliberate and stay:
every successor of a credited head carries the credit in its statement key. What remains is a
block that was posted and is later removed because its batch never finalizes (a block producer
fault): the destination then closes on its pre-credit head, which it always keeps (the credit
posts no block for it, and the pre-credit kit stays archived). See "inter-channel credit and the
source block" in `doc/audit/docs/audit-status-2026-10-20.md`.

## Anchor: tying a kit to the real chain before signing

The kit's proofs are valid over whatever history the prover chose: the Balance IVC takes each new
public state as a free witness and its base case is a constant. A kit over a history with a
deposit, a channel registration or a block that the Rollup does not have verifies like any other.
L1 compares the kit's backing root with a finalized root only at close, after a burn signed on
such a kit has been paid. A signer therefore anchors the root itself before it accepts a kit
(`wallet_core::anchor_exit_kit_root`). A root is accepted when either

1. the Rollup reports it finalized (`isFinalizedStateRoot`), or
2. it is a state of a producer journal the signer replays itself
   (`INTMAX_SIGNER_PRODUCER_JOURNAL`: the journal of its own balance service, or a replica taken
   from the block producer), and
   - the journal contains the Rollup's latest finalized state (same block, same commitment);
   - for a root above that state, the journal's state at the Rollup's posted block number has
     the Rollup's `blockHashChain`;
   - the pair of cumulative deposit / registration chains at the root is a pair the Rollup
     recorded (`_pendingChainsCheckpoints`, read from storage; the slot is proved against the
     constructor's zero-pair checkpoint).

All reads are taken at one L1 block and none waits: a pre-sign debit kit is anchored on the
journal's staged block, which is not posted yet. The result is stored in the receipt as
`backingRootAnchor` (`unanchored` / `l1Finalized` / `replayedJournal{..}`), which replaces the
retired `backingRootFinalized` flag; old receipts read as `unanchored`.

Enforcement:

- every pre-sign kit (`L1DepositImport`, `TokenRegister`, `InterChannelDebit`, `BurnDebit`) is
  anchored when it is verified and again when a stored receipt is replayed in a new process; an
  unanchored kit releases no signature;
- `install-exit-kit` anchors the kit before the head receipt is written;
- a debit (H2 != 0) additionally needs `processedSendBlockNumber == anchorBlockNumber`: the kit's
  Balance processed this debit at the block where it lands, so the funding it spends was received
  below that block in the anchored history (`verify_debit_exit_kit_funding`).

What the anchor does not cover: the part of the journal above the Rollup's posted head is the
block producer's promise. A producer that posts another order, or a journal source that hides a
second successor signed by a colluding sig-cluster, is not detected. A signer must not take its
journal from the party that proposes the transition.

## State and schema changes

- `SignerExitKitReceipt`: `backingRootFinalized` (bool) is replaced by `backingRootAnchor`
  (provenance object) and `backingProcessedSendBlockNumber` is added. Both default when absent;
  the old boolean is still accepted on read and means `unanchored`. A build older than
  2026-12-18 refuses a receipt written by this one (unknown key), so there is no downgrade.

- `cli_state.json` schema 5: new required ledger key `prepared_exit_kit_receipt`
  (`migrate-state` inserts `null`).
- `ProductionJournalAction::StagedInterChannelExitKit` may only appear as the journal's
  `prepared` entry; a committed staged entry is rejected on replay.
- `verify_snapshot_semantics` takes `require_signed_head`; every existing caller passes `true`.
- `receive_deposit_unbound` now drops the previous head's kit when it enters
  `awaiting_channel_binding`, which also unblocks top-up deposits into an already bound channel.

## Daemon commands

- `livePrepareExitKit { channelId, proposal }` — `proposal.kind` ∈ `tokenRegister`
  (`successor`), `l1DepositImport` (`record`, `members`, `importState`),
  `interChannelDebit` (`requestId`, `proposedState`, `debitPayload`, `descriptor`).
- `liveAbandonPreparedExitKit { channelId, requestId }` — drop a staged debit block whose
  transition will not be signed.
- Producer: `prepareInterChannelExitKit`, `abandonPreparedInterChannelExitKit`.

## Browser / wasm

`wallet_cosign` still refuses every asset/composition-moving successor
(`verify_exit_kit_preserving_successor`): the browser holds no Balance proof and no archive, so
it cannot hold a pre-sign receipt. Those transitions are co-signed through the coordinator API
(`/api/cosign-burn`, `/register-token`, `/deposit`, `/inter-channel`), which is exactly the path
this document covers.
