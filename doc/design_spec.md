# Intmax3 design specification (official; formerly `detail3.md`)

**Describes:** `main` after the 2026-11-10 stranded-deposit / cluster-state changes (§2.11) and the
2026-11-09 close-safety fixes (§2.10), on top of branch
`claude/bold-hertz-0f2708` at commit `039e9e63` (2026-10-20; the same tree is
`861d44c5` on `claude/abstract-detail-spec-audit-738841`). Written against `7f129334` (2026-10-15:
`8acbe309` close ordered against a burn by the processed-send block, `9ef32e3c` an L1 deposit import is
one signed head, `7f129334` close falls back to the newest backable head) and brought up to date with
the 28 commits that followed (§2.9): the pass-1 circuit/contract fixes (C1–C3), the pass-3 settlement
fixes (H1, H2, M1), the 2026-10-16 cryptographic review (C01–C10, RNG separation, `eta`), the "B-series"
minimal fixes, the regenerated wire-v3 fixture cohort, the wallet-core snapshot/import gates, and the
2026-10-17 follow-up reviews of `src/common`, `src/utils`, `src/ethereum_types`.

**Supersedes:** the "current" sections of [abstract2-1.md](architecture-audit/archive/abstract2-1.md) and
[detail2.md](architecture-audit/archive/detail2.md). Where those documents and this one disagree, this one describes the code.
Their historical sections remain history. This document does not describe the Lean models or the
audit reports; see [lean-current-safety.md](audit/lean-current-safety.md) for that scope.

**What belongs here:** the design as the code implements it, and dated records of design changes.
No to-do items, open questions, work-in-progress notes, test-run logs, review status or decisions
not to change something; those belong in the issue tracker, the PR or the audit documents.

**How to read:** Chapter 1 (Overview) uses plain words and avoids type and function names. Every
Overview line has an id (`N..` network, `C..` channels, `G..` deposit/close game). Chapter 2 (Detail)
introduces the concrete names and cites the Overview lines it realises as `→ N12` etc. Source
citations are `path:line` in the tree named above; line numbers drift with later commits.

---

## 1. Overview

### 1.1 The Intmax3 base network (the rollup)

- **N01** Intmax3 is a payment rollup on Ethereum. Ethereum holds all the money; the rollup only
  records who is entitled to what.
- **N02** The users of the rollup are not people but *channels*: every account on the rollup is a
  channel, identified by a 32-bit number.
- **N03** A channel is a small group of 2 to 8 signers (the *sig-cluster*) plus up to 2^20
  (1,048,576) balance holders in total; the extra holders are *delegates* who have balances but do
  not sign.
- **N04** The rollup keeps almost no per-channel state on Ethereum. Each channel keeps its own
  balance proof and the rollup stores only a chain of block hashes and a few checkpoints.
- **N05** A *block* is a bundle of *sub-blocks*. Each sub-block belongs to one channel and carries
  that channel's single transaction commitment (a transaction tree root) for that round.
- **N06** Anyone on the rollup's block-producer allow-list may act as *block producer*; the list
  (`isBlockProducer`, set through `setBlockProducer` by the deployer or the `blockProducerAdmin`)
  starts empty, so nothing can be posted until a producer is named.
- **N07** A producer prepays a *bond* on Ethereum: a base amount plus a per-block amount for every
  block of theirs that is not yet finalized. A post is accepted only while the bond covers all of them.
- **N08** Posting a block writes the new block-hash chain head on Ethereum and publishes the
  *validity proof* data as blob data (EIP-4844). The transactions themselves are not published on
  Ethereum; channels exchange them off-chain.
- **N09** A guarded post names the exact chain state it extends; if someone else posted in between,
  the post fails instead of forking the chain.
- **N10** Deposits and channel registrations made on Ethereum are folded into two separate hash
  chains with checkpoints, so a block proof built against an older checkpoint stays valid when new
  deposits arrive later.
- **N11** A *validity proof* covers the span of blocks from the last finalized state to the new head.
  It proves that every sub-block was signed by the whole sig-cluster of its channel and that all
  state roots were updated correctly.
- **N12** Anyone can attest that the posted proof bytes match the blobs, and then call *finalize*.
  Finalize checks the proof with a pinned verifier, that the proof starts at the last finalized state,
  and that it ends exactly at the posted block head.
- **N13** Finalized state roots are remembered forever. Everything that pays money out of the rollup
  later (withdrawals, channel exits) must be anchored to a finalized root.
- **N14** A posted block that is not finalized within about 12 hours of Ethereum blocks can be
  removed by anyone without a proof; the chain is rolled back to before it.
- **N15** A proof that the pinned verifier reports as *invalid* convicts the producer: the removed
  blocks' per-block bonds and the base bond are forfeited, 90% to the reporter and 10% to the
  treasury. A timeout removal forfeits nothing. A proof that merely cannot be evaluated never convicts.
- **N16** Finalizing a block releases the bond held for that producer's earlier blocks at once. With
  no unfinalized block left, the whole bond can be withdrawn.
- **N17** The *public state* of the rollup is: block number, timestamp, the channel tree, the deposit
  tree, and the tree of all previous public states.
- **N18** Each channel's leaf in the channel tree records the last block that channel posted and the
  root of that channel's own *send tree*: one leaf per block it posted, holding the previous and the
  current block number and the transaction root.
- **N19** A channel's *balance proof* is a recursive proof the channel keeps privately. It certifies
  the channel's private state (asset tree, nullifier tree, sent-transaction tree), the public state
  it was checked against, a *receive cursor* (how far the channel has processed incoming blocks), and
  a hash chain of everything it has settled.
- **N20** The *receive window* rule: a channel may advance its receive cursor up to any finalized
  block, but if it has posted a send that the cursor has not yet covered, the cursor must stop before
  that send and the preceding send must already be covered. Sends are therefore processed in order.
- **N21** Every transfer has a *nullifier* derived from the transfer, the sender and the sender's
  nonce, not from the block that settled it. Settling the same transfer twice yields the same
  nullifier and is refused once.
- **N22** Money enters the rollup by *deposit*: ETH (exact value) or a registered ERC-20 (measured
  balance increase; fee-on-transfer tokens fail). The deposit names a 32-byte rollup recipient that
  belongs to a channel.
- **N23** Money leaves the rollup by *withdrawal*: a withdrawal proof anchored to a finalized root
  lists transfers whose recipient is an Ethereum address; each is paid once (nullifier) into a
  pull-payment ledger capped by the escrow.
- **N24** A *partial withdrawal* from a channel is simply a send to a reserved *burn channel*; its
  leaf is paid by the ordinary withdrawal proof. No separate contract step is involved.
- **N25** A channel *exit* moves a channel's whole fund vector from the rollup escrow to that
  channel's settlement contract; only one set-once contract (the *materializer*) may trigger it.
- **N26** The rollup has an append-only *token registry*: index 0 is ETH, every other index is set
  once to an ERC-20 address.
- **N27** Channel registration on Ethereum is done by the deployer and records only the 2–8 signers,
  the block-proposer slot and a commitment to the signer set; delegates are never registered on L1.
- **N28** Every value-moving contract function is pinned to the deployment's chain id; the pinned
  proof-verifier adapters must report the same chain. Local devnet (chain 31337) has explicit
  exceptions (unguarded posting, short challenge windows).
- **N29** The bond amounts are immutable deployment parameters (deploy scripts default to 0.1 ETH
  base and 0.001 ETH per block).
- **N30** Finality for the off-chain services means the RPC's *finalized* tag, bound to the rollup's
  latest finalized block number and root; "latest" is never treated as durable.
- **N31** A sub-block that names no signer is not a channel post: it cannot be refused on behalf of a
  frozen channel and it does not move that channel's last-posted block.
- **N32** The fraud verdict on a posted proof is decided by what the verifier returned, not by how much
  gas was left: a verification that completed and rejected the proof is *invalid* even if it used most
  of its budget; only a run that really ran out of gas is *starved*, and a starved run never convicts.
- **N33** A fraud proof must fit under the EIP-7825 per-transaction gas cap, and the reporter is paid
  only out of the offender's bond, never from escrow. The close-intent submission does not yet fit
  under that cap (§2.8).
- **N34** Deployment order is a contract rule: the settlement stack must be attached to the rollup
  before its first deposit and before any token is registered. A rollup that already holds escrow can
  never receive an exit materializer, and the token-registration script refuses to run on one unless
  told explicitly that the rollup will never carry channels.
- **N35** Every verifying key and every checked-in proof belong to one *cohort* (16 proof-free
  configurations, 16 full proofs, 18 companion files) that is regenerated together whenever any
  circuit changes; the close tests derive the settlement contract addresses from that cohort.

### 1.2 Channels and inter-channel payments

- **C01** A channel's balances are *encrypted*: every balance holder has one lattice (Regev)
  ciphertext per token, decryptable only with that holder's own key. Nobody else, not even the other
  signers, sees individual balances.
- **C02** A channel holds up to 10 tokens. Each balance row is a 10-wide vector of ciphertexts;
  the channel's total per token (the *fund vector*) is public to its members and to L1 at close.
- **C03** The channel's *state* is a signed document: a header committing the balance rows, the
  token registry, the version counters, a hash chain of settled transactions, the fund vector, and a
  two-part tag: H1 (the balance state) and H2 (zero for an in-channel update, the channel's own
  transaction-tree root for a payment leaving the channel).
- **C04** A state is valid only when **all** sig-cluster members sign it (N-of-N). Signatures are
  post-quantum Falcon-512 over a Poseidon hash of the state. Delegates never sign.
- **C05** Each transition names its predecessor by digest and increases an epoch and a version
  counter by one, so two different successors of the same predecessor are siblings, never a chain.
- **C06** *In-channel send:* the sender proves with a small STARK, in the browser or CLI, that it
  decrypted its own balance, that the new balance is the old minus the amount, that nothing is
  negative, and that the amount ciphertext for the recipient is well formed.
- **C07** The sender also signs the transaction with a separate lightweight key (the *sender
  authorization* signature), bound to the sender's registered slot.
- **C08** The recipient is credited by adding the amount ciphertext to its own ciphertext
  homomorphically. Each credit consumes one unit of a 64-credit noise budget per cell; a cell at 64
  refuses further credits until it is re-encrypted.
- **C09** A sender spends a cell that has received credits directly (the proof decrypts it), so
  re-encryption (*refresh*) is optional maintenance, not a precondition of sending.
- **C10** Co-signers verify everything before signing: the predecessor link, the counters, the
  STARK, the sender authorization, that H2 is zero, that the fund vector, settled chain and
  nullifier state did not move, and the recipient's credit budget.
- **C11** Co-signing is one agreement round. On a single host, one process signs every slot it
  controls. In a *cluster*, each host signs only its own slots, pools the others' signatures, verifies
  every one of them, and adopts the head only when all are present.
- **C12** A signer never signs two different successors of the same predecessor with the same key:
  a durable per-key ledger returns the earlier signature on an exact retry and refuses any sibling.
  The browser worker enforces the same rule in IndexedDB before releasing a signature.
- **C13** A cluster round that is still incomplete warns after a minute, halts the channel's
  mutating operations after five minutes, and after 24 hours automatically closes the channel at
  its last fully signed state. A proposal that a host's own check refuses is dropped at once.
- **C14** Before any signature that moves assets is released, the signer must hold a prepared *exit
  kit* for exactly that successor (see G-lines): a head without an exit kit is "kit-pending" and
  blocks further in-channel signatures until the kit is installed. No signature waits for
  Ethereum: a successor is final for the channel once the sig-cluster has signed it. The one
  exception is the destination's import of an inter-channel payment (C18), which is signed only
  once the sending channel's block is posted. The block producer posts the block of every debit,
  burn or deposit import right away, so its head's backing finalizes and a close can use it (G16).
- **C15** *Inter-channel payment:* the sending channel debits the sender's ciphertext and its fund
  vector, builds one base-layer transfer to the destination channel, and signs a state whose H2 is
  the root of the one-transaction tree. Authorizing the payment and agreeing to the debit are one
  inseparable signature.
- **C16** The same proof format as in-channel sends is used for the debit, extended with two
  "delta" ciphertexts (minus for the sender, plus for the receiver) that must both encrypt the public
  amount.
- **C17** The signed state and its transaction root are handed to the block producer as the
  channel's sub-block. The local journal commits first; the block reaches Ethereum later as part of a
  validity candidate.
- **C18** The destination channel imports the payment in two steps: *fund import* appends a tagged
  "unapplied incoming" leaf to its settled-transaction tree and raises its fund vector and an
  "unallocated incoming" counter; *bundle apply* swaps that leaf for the plain hash, credits the
  recipient's ciphertext and lowers the counter. Both steps are signed by the destination's
  sig-cluster, and only after the payment's block is posted on Ethereum: each destination signer
  reads the rollup itself and signs when the head recorded for that block (`postedHeadDigest`) is
  the sending channel's signed debit head, that head is N-of-N signed by the sig-cluster the
  rollup registered for the sending channel, and its exit kit is anchored and funded. Until then
  the payment changes nothing in the destination: no head, no ledger entry, no kit-pending state.
  The destination keeps signing its own traffic and imports the payment later on whatever head it
  then has. The payee holds the sender's N-of-N signed debit meanwhile; if the destination closes
  before importing, the late-incoming lane pays it (G-lines).
- **C19** The two channels commit separately. The sending channel writes its debit to a
  roll-forward journal before its head is replaced, together with a *pending credit* for the
  destination (the signed debit head, the sending channel's record, the transfer and the debit's
  exit kit). The destination treats that pending credit as untrusted input and re-verifies all of
  it when it imports; its own two states go through its own journal. Recovery rolls each journal
  forward and never signs a second version; a replay ledger on each side refuses a second debit
  or a second credit of the same transfer.
- **C20** A channel can hold up to 10 tokens; the registry is append-only and every base-layer token
  index maps to exactly one local slot. Amounts of different tokens are never added together.
- **C21** Delegates join at any time through a cosigner-signed state that appends a balance row;
  delegates are never removed. The sig-cluster itself never changes after settlement deployment.
- **C22** A *burn* (partial withdrawal) is an inter-channel payment to the reserved burn channel with
  an Ethereum address as recipient. The rollup pays it from the ordinary withdrawal proof.
- **C23** A burn is accepted only while the block producer can afford to post the blocks that
  settle it (bond top-up plus a gas reserve); the block producer settles it in the background without
  holding the channel.
- **C24** Every signed state carries a per-row *exit address* (20-byte Ethereum address) chosen when
  the row was created. No transition can change it; it is what a close pays to.
- **C25** A payment that was signed but whose block never reaches Ethereum cannot be settled, cannot
  be received, and cannot be closed on; the channel exits from its newest head whose backing is
  finalized (see G-lines).
- **C26** Nothing in a channel is proved with the heavy rollup proof systems on the client: browsers
  prove only the small lattice STARKs and sign; balance proofs, close proofs and their compact
  wrappers are produced natively, outside the browser.
- **C27** The exit address, the sender-authorization key and the lattice key of a row are three
  different keys; the signer identity (Falcon) is a fourth. None is a synonym for another.
- **C28** Channel operations are refused while a settlement close is pending or finished; a channel
  that has been frozen on Ethereum cannot post new sub-blocks.
- **C29** A signed channel state is small enough to be journaled, replayed and compared byte for
  byte; every recovery path compares the exact before and after digests, never "the newest file".
- **C30** The channel's own hash chain of settled transactions and the balance proof's chain must be
  identical for a head to be exit-capable; this is what ties a signed state to the rollup's view.
- **C32** Every sig-cluster holds at least one *daemon signer*: a cosigner slot whose key the
  native `channel_member` derives itself. Browser sessions sit at delegate slots and sign nothing
  but their own join; they hold no exit kit and consult no L1, so a cluster of browsers alone would
  have no backing-finality gate and no signer-independent exit. The CLI refuses to sign a genesis or
  a join, and to freeze the L1 member set, unless it controls such a slot (`require_daemon_signer`).
- **C33** The whole sig-cluster holds the channel's private Balance state. The host whose daemon
  advances it (deposit import, inter-channel send, burn) ships the sealed live snapshot, the producer
  journal and the burn/close sidecars to every cluster peer, authenticated under the cluster secret;
  a peer keeps them as a passive replica it never opens while the driver lives, and a sig-cluster
  member promotes one on failover. A deposit recipient is handed out only once a peer holds its salt, and a
  burn is reported live only once a peer holds the state its payout proof needs.
- **C31** A channel snapshot presented to a wallet or a service is trusted only after four structural
  checks, before any signature is counted: the unsigned registration record agrees with the signed
  state on the number of signers and delegates; every listed participant's identity is the one
  registered for its slot; every key is well formed before it is hashed; and the settled-transaction
  tree has the expected shape. Only then are the N-of-N signatures verified.
- **C32** Co-signers accept only the *decrypted* form of a sender's proof, in which the sender proves
  it decrypted its own cell; the older *witnessed* form, satisfiable with a degenerate key, is refused.
- **C33** The lattice parameters are fixed (dimension 2048, noise parameter 2, 256 plaintext digits);
  a parameter set naming anything else is rejected. The hiding proofs draw their leaf salts and their
  masking randomness from independent random streams, so a published salt reveals nothing about a mask.
- **C34** Numbers decoded from any wire or public-input encoding are canonical: a word that does not
  fit its field is an error, never silently reduced, so one object never has two encodings. Decoding
  peer-supplied data never panics; malformed input is an ordinary error returned before verification.
- **C35** After a close, a claim for an imported-but-unapplied payment names the receiver's lattice
  key, so the claim cannot be redirected to another participant's slot.

### 1.3 Deposit into a channel, and the close game

- **G01** *Deposit into a channel:* the wallet reserves capacity for the exact intent and the
  candidate row first (amount fits in 64 bits, the row's credit budget has room), then signs and
  durably stores the raw Ethereum transaction, then broadcasts it; a retry resends the same bytes.
- **G02** Once the deposit is finalized on Ethereum and received by the channel's balance proof, the
  sig-cluster signs **one** new state that raises the fund vector and credits the depositor's
  ciphertext in the same step. There is no intermediate signed state.
- **G03** The deposit's rollup recipient is a channel-owned 32-byte tag, distinct from the row's
  20-byte exit address; the completed reservation stays as a tombstone so a timeout never pays twice.
- **G04** *Settlement deployment:* each channel gets one settlement contract (the *Manager*) pinned to
  the rollup, the verifiers, the signer-set commitment and a snapshot of the participants, plus a
  shared set-once *materializer* that journals the channel's posts and performs the exit.
- **G05** The materializer records the last block each bound channel posted and refuses any new post
  for a channel that is frozen or has exited; the whole batch containing such a post fails.
- **G06** *Freeze:* any signer (or any participant in the deployment snapshot, delegates included)
  may request a close. This freezes the channel on Ethereum and starts a 10-minute grace period.
- **G07** *Close intent:* after the grace period anyone may submit a signed head with its close proof.
  The head must be N-of-N signed, its fund root finalized, and its fund vector must be *attested*: a
  backing proof shows the balance proof behind it holds exactly that fund vector at a finalized root.
- **G08** *Challenge:* while the challenge window is open (one day on public chains, shorter on the
  devnet, bounded by a horizon of two periods), anyone may replace the pending head with a strictly
  newer one (higher epoch, or same epoch and higher version) that passes the same checks.
- **G09** *Cancel:* a proof that a newer version was revived by the members cancels the close,
  unfreezes the channel, and lowers the freeze counter by one; the request generation and the
  "highest cancelled version" floor are never lowered.
- **G10** *Finalize:* after the deadline has strictly passed, anyone finalizes; the finalized head's
  per-token amounts become the channel's claim caps.
- **G11** *Materialize:* anyone presents the attested backing proof again; the materializer sets a
  one-shot exit latch and moves every token of the fund vector from the rollup escrow to the Manager
  in one transaction.
- **G12** *Ordering against burns:* a backing proof carries the block up to which the channel has
  processed its own sends. The materializer accepts a head only if that block is at or after the
  channel's last posted block. So a head from before a posted burn can never close, and a burn can
  never be posted after a freeze; the burned amount is paid exactly once.
- **G13** *Claims:* each balance holder proves the decrypted amount of its own ciphertext under the
  finalized head and registers a claim; claims are paid by pull to the row's exit address, capped
  per token by the finalized amount.
- **G14** A payment that was imported but not yet applied at close is claimed through its tagged leaf
  with a separate proof; a payment first received after close is claimed through a serial
  continuation of the balance proof, which also extends the cap by the new amount.
- **G15** Funds are pulled from the rollup into the Manager by exact amount (cap minus received), and
  a payout never exceeds what was pulled.
- **G16** *Which head to close on:* the close tooling uses the latest signed head whose exit kit's
  backing root (the Balance proof's anchor, `finalized_extended_state_commitment`) is finalized; if
  the latest head's block never reached Ethereum, it walks back through the archived signed heads to
  the newest predecessor with a finalized backing and a retained exit kit, and never fabricates a
  head or a kit. The signed fund root (`channel_fund.intmax_state_root`) is pinned at genesis and
  never changes, so it is not the finality signal.
- **G17** *Non-cooperative exit* needs no new signature from anyone: the last signed head and its
  retained exit kit are enough; only gas and an Ethereum transaction signer are needed to publish.
- **G18** The old cooperative close-funding path, the special-close penalty game and the late
  outgoing-debit correction are retired entry points that always revert.
- **G19** A validity candidate that contains a sub-block Ethereum would refuse now (an exited
  channel, or a frozen channel whose post window is over) is refused by the block producer before
  any Ethereum transaction, with a readable error. A sub-block of a frozen channel inside its post
  window is posted, and a close that such a post overtakes cannot finalize.
- **G20** Devnet exceptions (chain 31337) shorten the challenge period and allow unguarded posting;
  they are not available on public chains.
- **G21** When a co-signer approves a deposit import it rebuilds the whole import head from its own
  ledger, including the settled-transaction tree, and signs only that rebuild; nothing is copied from
  the proposal, so a proposer cannot smuggle in an extra "unapplied incoming" leaf that would later
  be claimable from escrow.
- **G22** The exit moves exactly the amounts the backing proof attests: the materializer recomputes
  the fund digest from the proof's own vector and refuses any other vector.
- **G23** *Late deposit* (2026-11-10): an L1 deposit to the channel's recipient that no signed state
  imported before the close is refunded, after the close, to its L1 `depositor`: the holder of the
  channel's private Balance state proves one ordinary ReceiveDeposit step from the materializer's
  confirmed late cursor (the same cursor and nullifier set as G14's post-close receive), and the
  materializer credits the depositor's pending withdrawal on the rollup directly. Amounts that do
  not fit u64 are refused on chain. A deposit that was received into the private state but never
  signed (one co-signer refused the import) is provable from the retained pre-receive generation.

### 1.4 Diagrams

#### Architecture

```mermaid
flowchart LR
  subgraph CH["Channel (2-8 signers + delegates)"]
    W["Sig-cluster and delegate wallets<br/>encrypted balances, STARKs, Falcon N-of-N"]
    K["Exit kit per signed head<br/>(balance proof + backing proof)"]
  end
  BP["Block producer + validity prover<br/>(bonded; keyless prover)"]
  subgraph L1["Ethereum"]
    R["IntmaxRollup<br/>block-hash chain, deposits, withdrawals, escrow, bond"]
    M["ChannelSettlementManager (per channel)<br/>freeze / intent / challenge / finalize / claims"]
    X["CloseFundingMaterializer (set-once)<br/>post journal, backing attestation, exit"]
  end
  W -- "signed sub-block" --> BP
  BP -- "post + blob + finalize" --> R
  W -- "deposit / withdrawal proof" --> R
  K -- "attest / materialize" --> X
  X -- "creditChannelExit" --> R
  M -- "freeze / unfreeze (generation)" --> X
  X -- "lastPostedBlock, attested backing" --> M
  W -- "requestClose / submitCloseIntent / claims" --> M
```

#### In-channel send (cluster mode) → C06–C13

```mermaid
sequenceDiagram
  participant S as Sender wallet
  participant G1 as Signer 1 (receives the proposal)
  participant GK as Each other signer
  S->>S: decrypt own balance, prove STARK, sign sender authorization
  S->>G1: unsigned proposal (successor state + proof)
  G1->>G1: verify gate (predecessor, counters, STARK, auth, H2=0, budget)
  G1->>G1: sign its own slot (ledger: one successor per predecessor)
  G1->>GK: propose + own signature
  GK->>GK: same gate, each signs its own slot with its own key (ledger)
  GK->>G1: signatures
  G1->>G1: merge: verify every pooled signature, adopt N-of-N head
  GK->>GK: merge independently, adopt head
  G1-->>S: N-of-N signed state
  Note over G1,GK: incomplete round: warn 1 min, halt 5 min, auto-close 24 h
```

#### Inter-channel payment A → B → C15–C19

```mermaid
sequenceDiagram
  participant A as Channel A (sender)
  participant J as Roll-forward journals
  participant P as Block producer
  participant L1 as Ethereum
  participant B as Channel B (receiver)
  A->>A: debit proof (deltas encrypt amount), base transfer, H2 = tx root
  A->>A: prepare exit kit for the debit head
  A->>A: N-of-N sign debit head
  A->>B: read B's head, check that B could import (nothing of B is signed or written)
  A->>J: PREPARED (A's post-state + pending credit for B, fsync)
  J->>A: replace head A
  J->>B: hand over the pending credit (untrusted)
  J->>J: COMMITTED
  A->>P: signed sub-block (tx root)
  A->>A: live settle, install exit kit
  Note over A: A is done and keeps signing
  Note over B: B keeps signing its own traffic, the credit is pending
  P->>L1: post block (postedHeadDigest[n] = A's debit head)
  B->>L1: read postedHeadDigest(n), blockNumber, A's registered sig-cluster
  B->>B: re-verify the pending credit from scratch on B's current head
  B->>B: N-of-N sign fund-import + bundle-apply (credit-only, kit-pending)
  B->>J: PREPARED (B's post-state, fsync), replace head B, COMMITTED
  B->>B: receive via balance proof, install exit kit
  P->>L1: later: validity proof, finalize
```

#### Deposit into a channel → G01–G03

```mermaid
sequenceDiagram
  participant U as Depositor wallet
  participant D as Daemon signer (sig-cluster member)
  participant P as Block producer
  participant L1 as Ethereum
  participant SC as Sig-cluster
  U->>D: deposit request (amount, token, row)
  D->>D: preflight + reserve capacity (u64 room, credit budget)
  U->>U: sign raw tx, fsync, broadcast (retry = same bytes)
  U->>L1: deposit(recipient tag, amount)
  L1-->>D: finalized receipt
  D->>P: deposit into the channel's producer block
  D->>D: live receive, prepare exit kit for the ONE import state
  D->>SC: sign import state (fund += amount, ciphertext credited)
  SC-->>D: N-of-N import head
  D->>D: install head exit kit, mark reservation completed (tombstone)
```

#### Non-cooperative close and exit → G06–G17

```mermaid
sequenceDiagram
  participant P as Participant
  participant M as Manager
  participant X as Materializer
  participant R as IntmaxRollup
  participant W as Any publisher
  P->>P: pick head: latest with finalized fund root, else newest backable predecessor
  P->>M: requestClose / requestCloseAsParticipant
  M->>X: freezeFromManager(generation)
  W->>X: attestSignedHeadBacking(backing proof)
  Note over M: grace 600 s
  W->>M: submitCloseIntent(head, close proof) -- needs attested backing, finalized fund root
  Note over M: challenge window: strictly newer head may replace; cancel proof may revive
  W->>M: finalizeCloseGuarded(digest, generation) after deadline
  W->>X: materializeSignedHead(backing proof)
  X->>X: processed-send block >= lastPostedBlock, set exit latch
  X->>R: creditChannelExit(token, amount) for each token
  W->>M: pullChannelTokenFunds(token) -- exact cap - received
  P->>M: submitWithdrawalClaim / submitPostCloseClaim (or claimLateIncoming on X)
  P->>M: claimWithdrawalCredit(nullifier) -> paid to exit address
```

#### Burn (partial withdrawal) and its ordering against a close → C22–C23, G12

```mermaid
sequenceDiagram
  participant A as Channel A
  participant P as Producer
  participant R as IntmaxRollup
  participant X as Materializer
  A->>A: burn = inter-channel send to burn channel (debit head H_b)
  A->>P: sub-block with the burn
  alt burn block posted first
    P->>R: post block B
    R->>X: recordPost(A, B) -> lastPostedBlock = B
    R->>R: withdrawNative(burn leaf proof) pays once
    Note over X: a close on a pre-burn head has processed-send block < B -> refused
  else freeze first
    A->>X: freezeFromManager
    P->>R: post block containing A's sub-block
    R->>X: recordPost(A, ...) reverts -> whole post fails
    Note over A: burn never settles; the close returns the amount in its vector
  end
```

---

## 2. Detail

### 2.1 Base network: objects and functions

**`IntmaxRollup`** (`contracts/src/IntmaxRollup.sol`) is the single rollup contract → N01. Its
accounts are channels keyed by `channel_id: u32` (`src/constants.rs:16-21`) → N02.

**`SubBlock { channelId, timestamp, txTreeRoot, keyIds }`** is one channel's fast block
(`IntmaxRollup.sol:347-352`) → N05. A *block* is an array of sub-blocks; the block hash folds the
previous hash, the sub-block fields, the deposit chain and the channel-registration chain
(`:2292-2327`). Inside a batch only the last sub-block carries the new deposit and registration chain
values (`:1153-1166`). On L1 only the chain head per batch end is stored in `blockHashChainAt`
(`:1186-1188`) → N04, N08.

**Posting.** `postBlockAndSubmitGuarded` (`:983`) requires that `blockNumber` and `blockHashChain`
have not moved since the proof was built (`:983-996`) → N09; the unguarded `postBlockAndSubmit`
(`:964-981`) works only on chain 31337 → N28. Both reach `_postBlock` (`:1056`), which, for every
sub-block, calls the materializer's `recordPost(channelId, blockNumber)` and reverts the whole post if
that call reverts (`:1120-1135`) → G05, then `_submit` (KZG `postCommitment`) and `_chargeBond`.
The submission commitment covers domain, blob hashes, blob count, state root, L1 block and
submission id (`contracts/src/BlobKZGVerifier.sol:77-95, 450-468`); the blobs carry the compact
validity proof, not transactions → N08.

**Deposit and registration chains.** `deposit` and `registerChannel` fold into pending keccak
chains and record immutable checkpoints (`_recordPendingChainsCheckpoint`, `:928-959, 998-1040`);
a batch consumes the checkpoint its proof names → N10. The deposit chain is
`keccak(prev, depositor, recipient, tokenIndex, amount, auxData)` (`:1249-1256`); the recipient is
a tag-1 value `Poseidon("UID", channel_id, salt)` (`src/circuits/balance/common/recipient.rs:19-37`)
→ N22, G03.

**Bond.** `bonds[producer] = {balance, posted, released}` in one slot (`:340-345, 1694-1699`).
A post needs `balance >= baseStake + postStake × (unfinalized posts incl. this one)` (`:1065-1074`)
→ N07. `depositBond`, `withdrawBond` (`:1704-1714`), `releaseBond` (`:1726-1738`), release on
`finalize` (`:1580`) → N16. Forfeiture on proven fraud: `postStake` per removed post plus `baseStake`,
capped, 90 % reporter / 10 % treasury as pull payments; timeout removal forfeits nothing
(`:2149-2178`) → N15. `baseStake`/`postStake` are non-zero immutable constructor parameters
(`:706-708`; defaults `contracts/script/Deploy.s.sol:60-61`) → N29.

**Validity proof and finalize.** `ExtendedPublicState` = public state + block chain + deposit chain
+ deposit count + registration chain + `bp_sig_chain`
(`src/circuits/validity/block_hash_chain/ext_public_state.rs:39-46, 95`). The validity circuit's
public inputs are keccak(initial/final block number, block chain, ext commitment, prover address),
re-exposed by the MLE/WHIR wrapper as 8 u32 limbs (`IntmaxRollup.sol:2255-2290`,
`src/circuits/validity/validity_circuit.rs:36-44, 264-286`). It verifies the block-chain proof
recursively and, when `bp_sig_chain ≠ 0`, the aggregate N-of-N signature-list proof
(`validity_circuit.rs:214-262`) → N11. `attestProofData` binds proof bytes to blobs → N12.
`finalize` requires: the submission's own root, the batch end height, attested proof bytes, initial
ext commitment = `latestFinalizedStateRoot`, chain heads = `blockHashChainAt`, no height regression
(`:1517, 1539-1550, 1996-2026`); on success it sets `latestFinalizedStateRoot`,
`isFinalizedStateRoot[root] = true`, `latestFinalizedBlockNumber` and releases the bond → N12, N13.

**Fraud and timeout.** `fraudProof` convicts only on a proof-dependent INVALID verdict from the
pinned verifier; wrong preimage, gas starvation or an unevaluable proof never convict
(`:2110-2121`) → N15. A submission unfinalized after 3600 L1 blocks is removable without proof;
removal truncates that and all later submissions and rolls the chain back (`_truncateSubmissions`,
`_rollbackBatch`, `:687, 1640-1648, 2188-2252`), calling the materializer's `rollbackPost` in
descending order → N14. Fraud proofs cannot reach at or below `latestFinalizedBlockNumber`
(`:1574-1576, 1628-1631`).

**Public state and the channel tree.** `PublicState { block_number, timestamp, channel tree root,
deposit tree root, prev public-state-tree root }` (`src/common/public_state.rs:71-77`), block tree
height 63 (`constants.rs:14`) → N17. `ChannelLeaf { send-leaf index, prev, send-tree root, member
root }`; each posted block appends `SendLeaf { prev, cur, tx_tree_root }` to that channel's own send
tree (`src/common/trees/channel_tree.rs:45-49, 95-105`;
`src/circuits/validity/block_hash_chain/update_channel_tree.rs:588-604`) → N18.

**Balance proof.** `BalancePublicInputs { channel_id, public_state, block_r, private_commitment,
settled_tx_chain }` with `block_r ≤ public_state.block_number`
(`src/circuits/balance/balance_pis.rs:52-77`); `PrivateState { asset tree root, nullifier tree root,
sent-tx tree root, prev commitment, nonce, salt }` (`src/common/private_state.rs:23-41`) → N19.
Transitions: `ReceiveTransfer`, `ReceiveDeposit`, `SendTx`, `UpdatePublicState`
(`src/circuits/balance/balance_processor.rs:94-174`). `UpdatePublicState` accepts any later public
state whose previous-root Merkle proof verifies (`common/update_public_state.rs`).

**Sender ordering in a receive (C1b, 2026-10-15).** `ReceiveTransfer` additionally requires the
sender's Balance proof to be the state right before the settled send:
`send_leaf.prev ≤ sender.block_r < tx_block_number` (the bounds `SendTx` enforces on the sender's
own chain). Together with the validity rule that the nonce-checked TxV2 sits at index `channel_id`
of the block tx tree (`update_channel_tree.rs`), a channel cannot back two receipts with one
pre-send state → N20, N21. The validity circuit verifies the N-of-N signature-list proof with the
cyclic helper, so the list cannot be seeded from a foreign predecessor (C1) → N11.

**Receive window** (`src/circuits/balance/common/receive_window.rs:1-16`, callers
`receive_transfer_circuit.rs:218-245, 440-461`, `receive_deposit_circuit.rs:305-322`): with
`prev_block_r`, `new_block_r`, the channel leaf's last outgoing block `channel_leaf.prev` and the
send leaf `(send_leaf.prev, send_leaf.cur)`: `new_block_r ≥ prev_block_r`,
`public_state.block_number ≥ new_block_r`, and when a send interval is required (feature
`authenticated-tail-receive`: iff `channel_leaf.prev > prev_block_r`; default build: iff the channel
ever sent), `prev_block_r ≥ send_leaf.prev` and `new_block_r < send_leaf.cur` → N20. The feature is
off by default (`Cargo.toml:178-179`). Note that only `block_r` is bounded by the send; the public
state may be any later finalized state. This is why the exit statement exposes `block_r` (§2.5).

**Nullifiers.** Transfer nullifier = Poseidon(transfer, from, transfer_index, sender nonce)
(`src/common/transfer.rs:38-54, 124`) → N21; deposit nullifier includes `deposit_index`
(`src/common/deposit.rs:32-40`).

**Withdrawals.** `withdrawNative` / `withdrawERC20` verify a withdrawal proof anchored on any
finalized root, re-fold the leaves into the proof's public-input hash, consume each nullifier once
(`_consumeWithdrawalGuard`, `:1856-1859`) and credit pull ledgers capped by escrow
(`:1762-1817, 1856-1917`) → N23. A burn leaf (recipient tag 2 = L1 address, destination
`BURN_CHANNEL_ID = 0xFFFFFFFF`, `constants.rs:26-34`) is paid this way with no Manager flag
(`:880-897`) → N24, C22.

**Escrow and exits.** `escrowedByToken` grows on deposit (`:1245`) and shrinks on withdrawal with
checked subtraction (`:824-832`); `creditChannelExit(manager, token, amount)` is callable only by
the set-once `_channelExitMaterializer` (`:794-822`) → N25. `registerToken` is deployer-only,
set-once, index 0 = ETH (`:590, 625-634`) → N26. `registerChannel` is deployer-only, 2–8 members,
`delegateCount == 0`, ids 0 and `0xFFFFFFFF` reserved, records the IMCM member-set commitment and the
block-proposer slot (`:1292-1366`) → N27.

**Pins.** `releaseRuntime` requires `block.chainid == deploymentChainId` (`:184-186`); both MLE
adapters and their cores must report this chain and be distinct (`:719-777`) → N28. Off-chain
finality uses the RPC `finalized` tag bound to `latestFinalizedBlockNumber` / `isFinalizedStateRoot`
(README "L1 finality boundary"; `src/validity_prover_service.rs:1-7, 651`) → N30.

**Services.** `ValidityProverService::prove_candidate` proves the span from the finalized anchor to
the producer head and exports `posting_artifact` / `finalize_artifact`; the keyless prover advances
its cursor only after an L1 acknowledgement (`acknowledge_candidate_from_l1`). The block producer's
`public_validity_publisher` signs exactly `postBlockAndSubmitGuarded`, `attestProofData`,
`finalize` (`src/public_validity_publisher.rs:1-7, 67-70`) → N06, N11, N12. Before the post, the
block producer's publish step (`api/lib/wallet-l1.js:110-133`) refuses a candidate containing a sub-block that L1
would refuse now: `VALIDITY_CANDIDATE_CONTAINS_EXITED_CHANNEL_BLOCK` for an exited bound channel, and
`VALIDITY_CANDIDATE_CONTAINS_FROZEN_CHANNEL_BLOCK` for a frozen one whose post window
(`frozenPostDeadline`) is over. A frozen channel inside its post window is posted → G19.

**Constants** (`src/constants.rs`): block number u63 (`:13`), channel id 32 bits (`:16`), token
index 32 bits (`:2`); deposit tree 63, send/nullifier/asset trees 32 (`:15-38`);
`MAX_SIG_CLUSTER = 8` with `MEMBER_TREE_HEIGHT = 3`; `MAX_CHANNEL_MEMBERS = 2^20` with wallet and
balance-slot trees of height 20 (raised from 1024 / height 10 on 2026-11-24); `MAX_CHANNEL_TOKENS = 10`
(`:189`) → N03, C02.

### 2.2 Channel state

**`ChannelRecord`** (`src/common/channel.rs`): `member_count: u8` in `2..=MAX_SIG_CLUSTER`
(`:291-296`), `delegate_count: u32`, total ≤ 2^20 (`:310-319`); slots `0..member_count` are
cosigners, `member_count..member_count+delegate_count` are delegates (`:216-232`) → N03, C21.
Its native digest **IMCR** commits `close_freeze_nonce`, `set_version`, both counts, the active
`pk_g` (exactly `member_count + delegate_count` of them; padding slots are neither stored nor
hashed) and `regev_pk_root` (`:393-436`). Every other field is fixed-width, so the preimage
length fixes the identity count. `regev_pk_root` is `keccak([IMRR, active, digest(pk_0)…])` over
the active slots' Regev keys (`src/regev/keys.rs`). Both digests are native-only (no circuit or
Solidity twin) and cost O(active), not O(2^20).

**`BalanceState`** (`src/common/balance_state.rs:238-345`): `enc_balances` (one row of 10 Regev
ciphertexts per ACTIVE slot; padding slots are not stored), `regev_pk_digests`, `recipients` (per-row
20-byte exit address, immutable under every
transition, `:296-297`) → C01, C24; `settled_tx_chain`, `settled_tx_accumulator_root`,
`state_version`, `pending_adds` (active slots × 10, `u32`), `token_registry: [u32; 10]`, `token_count` → C02,
C20. **H1** = Poseidon over the 37-element **IMB2** header (counts, registry, chain, accumulator root,
`state_version`, slot-tree root over all 2^20 slots, every unused subtree folded in as the root of an
all-padding subtree); each slot leaf (**IMS2**, 104 elements) hashes its ciphertext
digests, pk digest, `pending_adds` and recipient (`:514-573, 816-870`) → C03.
The per-slot `regev_pk_digests` entry is the key every claim circuit binds the witnessed Regev key
to, so a wallet must never adopt a state that commits someone else's key at its slot:
`verify_snapshot_structure` requires `regev_pk_digests[slot] == poseidon_digest(members[slot].regev_pk)`
for every active slot, and `verify_snapshot_own_slot` requires it to be the importing wallet's own
key digest, for cosigners and delegates alike (`src/wallet_core.rs`, 2026-10-16; before that only
the genesis-only cosigner signing path checked the own digest) → C01, C24.

**`ChannelState` signing digest (IMCH)** commits: channel id, `epoch`, `small_block_number`,
`close_freeze_nonce`, the fund vector `channel_fund.amounts: [U256; 10]` (aligned to the registry,
never summed across tokens, `channel.rs:489-499`), `intmax_state_root`, H1, the nullifier root,
`unallocated_confirmed_incoming`, `prev_digest`, `h2_tag`, `state_version` and, as its last eight
limbs, the **deployment digest** `deployment` (`ChannelState::signing_digest` / `imch_digest`,
`src/common/channel.rs`; 147 u32 limbs, 588 bytes, five keccak blocks) → C03, C05.

**Deployment digest (IMDP).** `D = keccak256("IMDP" ‖ uint256(chainId) ‖ address(rollupOrZero))`
(56 bytes), with `rollupOrZero = address(0)` on chain 31337 and the `IntmaxRollup` address on
every other chain (`deployment_digest` in `src/common/channel.rs`, `DeploymentDigest.ofRollup` in
`contracts/src/DeploymentDigest.sol`; one shared golden vector). A channel's genesis sets
`deployment = D`, every successor copies it, every transition verifier refuses a change, and every
signer refuses a state whose word is zero or is not its own deployment's (the CLI's
`ledgered_state_signature_with`, the wasm wallet's `wallet_sign_state` / `wallet_cosign`). An
N-of-N signature therefore names one deployment, and L1 compares the word with its own immutable
digest on every lane that accepts a signed head:

| lane | where the word is exposed | who compares |
| --- | --- | --- |
| validity (`update_channel_tree`) | posted-head seal `keccak("IMPH" ‖ blockHash ‖ headDigest ‖ D)` (100 bytes, one block); no public input | `IntmaxRollup._sealPostedHead` seals with its own `deploymentDigest`; `finalize` needs equal chains |
| close | close public inputs 103..111 (111 limbs) | `ChannelSettlementVerifier._expectedCloseLimbs`, word injected by the Manager |
| cancel-close | cancel public inputs 29..37 (37 limbs) | `ChannelSettlementVerifier._expectedCancelCloseLimbs`, word injected by the Manager |
| signed-head late claim | signed-head public inputs 17..25 (25 limbs), copied to late-incoming limbs 67..75 (75 limbs, statement version 3); zero in closed-head mode | `CloseFundingMaterializer._requireLateRecipientHead` |

In each circuit the exposed limbs are the same wires that end the IMCH keccak preimage, so the
exposed word is the one the members signed. On chain 31337 every deployment shares one `D`
(fixtures and forge tests do not depend on a deploy address); it is not a public network. The
inter-channel credit gate (`wallet_core::verify_inter_channel_credit_transition`) additionally
requires the source head and the destination head to name the same `D`. `h2_tag` (**H2**) is zero for an in-channel update and the channel's own 1-leaf
`tx_tree_root` for an inter-channel send (`:592-598`); a zero root is refused on that path
(`src/circuits/channel/state_update_verifier.rs:660-670`) → C03, C15. Every transition checks
`epoch = prev.epoch + 1` and `prev_digest = prev.digest` (`state_update_verifier.rs:1485-1493`)
→ C05. The **token funds digest** (IMTF) is a fixed 92-u32-word keccak preimage over the full
registry, token count and ten U256 amounts (`channel.rs:518-522`).

**Settled-transaction accumulator** (height 20): outgoing and applied entries are raw `tx_hash`
leaves; an unapplied incoming entry is `keccak(IMUI ‖ tx_hash)` (`src/wallet_core.rs:80-90`,
`balance_state.rs:55-62`) → C18, G14. The `settled_tx_chain` is the base-settlement linkage and must
equal the balance proof's `settled_tx_chain` for the head to be exit-capable (§2.5) → C30.

**Signatures.** Cosigners sign with Falcon-512 under Poseidon hash-to-point: `sign_state` →
`sign_digest(falcon_key)` (`wallet_core.rs:1122-1128`), `verify_state_sig` (`:285-294`); the
identity `pk_g` is `Poseidon(IMFK ‖ encode(h))` → C04. `pk_b` is the BabyBear sender-authorization
key, the Regev key pair holds balances, the recipient is the exit address → C27.

**Regev** (`src/regev/params.rs`): `REGEV_N = 2048` (`:29`), `REGEV_ETA = 2` (`:33`),
`REGEV_PLAIN_BITS = 8` (plaintext modulus 256, `:38`), `REGEV_Q = 2_013_265_921` (`:43`),
`MAX_HOMO_ADDS_BEFORE_REFRESH = 64` (`:60`) → C01, C08.

### 2.3 Transitions and the proofs they carry

**In-channel send.** `build_send_token_decrypted` (`wallet_core.rs:1549, 1625-1641`) decrypts the
sender's `before` cell, refuses a short balance, and freshly encrypts `enc_amount` (to the recipient)
and `after` (to the sender). The STARK (`src/regev/transfer_stark.rs:14-19, 39-50, 181-184`;
purpose `ChannelTxDecrypted`, domain **IMDS**) proves the decryption under the sender's secret key,
the ripple-carry conservation `before = after + amount` with final carry zero, and non-negativity via
committed bit vectors → C06. The sender signs the **A11** BabyBear hash-sig over the **IMPA**
transaction digest (`wallet_core.rs:309-318, 1691`) → C07. Co-signers verify A11 against the slot's
registered `(pk_g, pk_b)` (`:1856-1897`) and run `InChannelTransferUpdateWitness::verify`: H2 = 0,
chain, accumulator, fund, unallocated and nullifier unchanged, plus the STARK
(`state_update_verifier.rs:410-470`) → C10. `solo_next_state` adds `enc_amount` homomorphically to
the recipient, zeroes the sender's `pending_adds` and raises the recipient's by one
(`wallet_core.rs:1750-1761`); `require_pending_add_increment` refuses a recipient cell at ≥ 64
(`state_update_verifier.rs:1843-1866`, used at `:544` and `:1149`) → C08. `build_refresh`
(`wallet_core.rs:2189`) re-encrypts a cell; the former refresh precondition is retired
(`:1932-1934`) → C09.

**Delegate join.** Purpose `DelegateJoin` (`src/bin/channel_member.rs:350`): a cosigner-signed state
raising `delegate_count`, `epoch`, `state_version`, refused when full (`:10867, 10906, 10938-10957`)
→ C21. **Token registration**: append-only, injective, ≤ 10, bumps `state_version`
(`balance_state.rs:761-783`); a base `token_index` resolves to one local slot or is refused
(`wallet_core.rs:5556`) → C20.

**Inter-channel debit** (`build_inter_channel_send_token_at_base_nonce_decrypted`,
`wallet_core.rs:2836-2890, 3010-3036`): the E-2 statement in decrypted form (domain **IMDU**) with
`sender_delta` / `receiver_delta` both encrypting the public amount (`transfer_stark.rs:21-25`); the
base `Transfer` carries `aux_data = tx_leaf` (normal send) or the **IMD2** burn descriptor
(`:2914-2961`); the 1-tx TxV2 tree root becomes `h2_tag` (`:2967-2971`); the head bumps `epoch`,
`small_block_number`, `state_version`, debits `amounts[token_slot]`, pushes `tx_leaf` into the chain
and the raw `tx_hash` into the accumulator → C15, C16. A11 for the debit is signed over **IMI5**,
which binds the `SmallBlockRootMessage` (domain **IMSB**, `channel.rs:828-845`, `wallet_core.rs:3100`);
the `SignedSmallBlock` starts with placeholder signatures that `attach_small_block_signatures`
replaces with the N-of-N set (`:3059, 2513`) → C17.

**Receiver import and apply** (`wallet_core.rs:4720-4768, 4790-4823`;
`state_update_verifier.rs:1762-1780`): *fund import* pushes the IMUI leaf, chains `tx_leaf`, adds the
amount to `channel_fund` and `unallocated_confirmed_incoming`, bumps `epoch` and
`small_block_number`, resets H2 to 0; *bundle apply* swaps the IMUI leaf for the raw `tx_hash` at the
same index with the same siblings, credits the ciphertext, raises `pending_adds`, lowers unallocated
→ C18. The base side proves `ReceiveTransfer` from the source's pre-send balance proof
(`src/live_balance_service.rs:1897, 2107-2134`).

**Who may claim an unapplied incoming delta (H1 fix, 2026-10-16).** The receiver wing of `tx_leaf`
names the receiver twice: by hash-sig identity (`receiver_pk_g`) and by the Poseidon digest of the
Regev key the delta is encrypted to (`ReceiverBalanceDelta.receiver_regev_pk_digest`,
`balance_state.rs::tx_leaf_hash`). The sender's co-signers pin that digest to the E-2 recipient key;
the receiving channel's import refuses a tx whose digest is not the committed key of the slot that
`receiver_pk_g` names (`state_update_verifier.rs`, fund import and bundle apply;
`wallet_core.rs::verify_inter_channel_credit_transition` invariant 3b). `PostCloseClaimCircuit` and
its late-binding variant rebuild the wing from the digest field of the slot leaf they open, so the
only slot that can satisfy a residual claim or a late receipt is the one the sender addressed.
Decryption alone never gave this: a delta encrypted with randomness `r = 0` decrypts to the same
amount under every slot key, which is also why the receive-side verifiers now refuse such deltas
(`RegevCiphertext::reject_key_independent`) → C18, G13.

**Two phases.** `cosign-inter-transfer` (run by the sending channel) signs A's
`InterChannelDebit` after checking the spent ledger, validates B's credit in memory against B's
current head (`inter_credit::build_checked_inter_credit`: capacity, `verify_inter_channel_credit_transition`,
conservation, credit-safety bounds) and checks A's own registration and debit kit the way B will,
so a payment B would refuse never debits A. It commits A alone through a single-leg journal
(`.inter-transfer-journal/<tx>.debit.json`, `inter_credit::commit_source_debit`) whose roll-forward
also writes the pending credit `ch<B>/pending_inter_credits/<tx>.json`. `cosign-inter-credit` (run by
the destination, at any later time) reads that file as untrusted input, reads the rollup
(`CastExitKitL1View::credit_source_posted_read`, `registered_member_set_commitment`), verifies and
anchors A's debit kit under B's own context (`verified_source_debit_kit_receipt`), rebuilds the
credit on B's current head and signs `InterChannelFundImport` + `InterChannelBundleApply` only
through `admit_credit_source` → `wallet_core::verify_inter_channel_credit_source_evidence` +
`verify_inter_channel_credit_source_final`; it commits B through its own single-leg journal
(`<tx>.credit.json`) and is a no-op when B's replay ledger already holds the transfer. It exits
with status 3, having written nothing, while the import condition below does not hold or the
rollup cannot be read (the JSON line names the cause: `source_not_posted`, `source_not_final`,
`l1_unreadable`).

**Import condition: subjective finality.** The destination's sig-cluster imports a credit when
the source block is final for its own signer: (1) the block is posted on L1 and the rollup records
the source debit head for it (`postedHeadDigest`), and (2) the signer has verified off-chain the
posted validity proof of the submission that contains the block and of every earlier submission
that is not finalized yet; a block the rollup has already finalized needs no proof. The destination
does not wait for the on-chain execution of `finalize`. "Verified" is what `finalize` will check,
replayed in posting order from the finalized state: the proof bytes are the ones the post committed
to (the Proof-DA commitment recomputed from their blob hashes), the rollup's pinned validity
verifier accepts them (run as a read-only call, no transaction) and returns the hash of public
inputs that chain from the previous state to the submission's recorded state root, batch end and
block hash chain. Posted alone is not enough: a posted batch that is never finalized is removed at
the finalize deadline together with every batch after it, at no cost to the block producer, so an
earlier unfinalized submission without a verified proof also refuses the import. What a verified
proof leaves open is liveness only: anyone holding the bytes can attest and finalize, and a
submission within 300 L1 blocks of its deadline is treated as not final
(`wallet_core::verify_inter_channel_credit_source_final`,
`inter_credit::read_credit_source_finality`).
A two-channel journal written by a build before 2026-12-18 is still rolled forward
(`roll_forward_inter_transfer_commit`) → C18, C19. The sequence in `api/lib/inter-channel-send.js`
is: A's journal commit → `producer.postInterChannel` → live settle A → `installHeadExitKit(A)` →
publication of the block → (the send returns) → `completePendingInterCredits(B)`: `cosign-inter-credit`,
then live receive B and `installHeadExitKit(B)` through B's own recovery path → C17.
Three rules this split needs, each found by the 2026-12-18 public-chain rehearsal:
(1) operator keys are derived per (chain id, Rollup, channel id), so the in-memory validation of
B inside A's process derives B's keys from B's own record, in a scope that signs nothing
(`with_sibling_key_derivation`); (2) an import attempt that finds the block not posted starts
A's publication again when A is served from the same working tree (`ensureSourcePublication`):
the publication started at the debit can fail or die with a restart, and the credit would
otherwise wait for good; (3) the import is a block-free journal entry on top of a head that is
already finalized, so a burn payout is anchored by ROOT, not by journal generation
(`finalized_root_at` / `candidate_root_ends_at` in `src/bin/block_producer_service.rs`).

**Burn.** `build_burn_send` (`wallet_core.rs:3168-3192, 2938-2949`) is an inter-channel send to
`BURN_CHANNEL_ID` with a padding Regev key as phantom receiver and an `ADDRESS_TAG` recipient;
`burn_withdrawal_leaf` (`:4474`) rebuilds the withdrawal leaf; the rollup pays it on the withdrawal
proof plus the nullifier guard (`:4510-4520`, `IntmaxRollup.sol:886, 1856`) → C22. The block
producer runs proving → publishing → paying in the background without holding the channel
(`hosting/wallet/pw-settlement.js:4-31`); a burn is accepted only while the block producer's L1
account covers `baseStake + postStake × (unfinalized + posts)` plus 0.2 ETH, re-checked before
signing (`settlementFunding`, `hosting/wallet/`) → C23.

**L1 deposit import (one signed head).** `build_l1_deposit_import` returns one signable
`import_state` linked to the pre-deposit head (`epoch+1`, `state_version+1`,
`small_block_number+1`) with the fund vector, chain, accumulator root and the depositor ciphertext
all moved and `unallocated_confirmed_incoming` unchanged; the former fund-import state survives only
as the unsigned `fund_import_leg` verification step. `verify_l1_deposit_import_transition(prev,
record, deposit, import_state, slot, delta)` re-derives the leg from `prev`, verifies it, rebuilds
the canonical head and requires digest equality; a head chained onto the leg, the leg itself, or a
head keeping the deposit as an unallocated residue is refused. The signing purpose is
`L1DepositImport` (serde alias `l1_deposit_bundle_apply`); `L1DepositFundImport` is refused by the
signing primitive before any ledger lookup ("NOT A SIGNED HEAD"). `deposit_recovery` validates a
one-link digest chain (commit `9ef32e3c`) → G02.

**Deposit admission** (`src/bin/channel_member/deposit_capacity.rs:161-266`,
`src/channel_credit_safety.rs:255-283`, `api/lib/deposit-preflight.js:17-29, 71-109`,
`api/lib/deposit-spend.js:18-35, 52-122`): amount `u64 > 0`, slot ≤ 1023, token `u32`, candidate
slots restricted to the depositor's bound row; a closing or closed channel is refused; for every
candidate slot `pending_adds + reserved + 1 ≤ 64` and u64 headroom (`can_credit`); at most 128
pending reservations. `spendDeposit` journals the operation, reserves, signs the raw tx with
`cast mktx` through a durable outbox, broadcasts, binds the tx hash, and reuses the saved raw bytes on
failure → G01. The deposit recipient is a bytes32 tag-1 value (`deposit_capacity.rs:102-126`), the
exit recipient is `balance.recipients[slot]` (`deposit-preflight.js:58-63, 96-104`) → G03. The
pipeline (`api/lib/deposit-pipeline.js:163-239`): verified receipt → producer deposit block →
propose-only check → live receive → exit kit proved before signing → one signed head → head exit kit
installed; the reservation becomes a completed tombstone (`deposit_recovery.rs:330-345`) → G01–G03.

### 2.4 Co-signing and signature release

**Purposes.** `StateSigningPurpose` (`channel_member.rs:350-364`): `Genesis`, `DelegateJoin`,
`InChannelSend`, `InChannelBatch`, `BalanceRefresh`, `InterChannelDebit`, `InterChannelFundImport`,
`InterChannelBundleApply`, `BurnDebit`, `TokenRegister`, `L1DepositImport`, `CloseFunding`
(retired on L1, §2.6). There is no member-set-update purpose → C21.

**Ledger.** `ledgered_state_signature` keys on (channel, predecessor digest, slot); an exact retry
returns the stored bytes, a sibling successor is refused with the ANTI-EQUIVOCATION REFUSAL
(`channel_member.rs:968-978, 1388-1408`) → C12. The browser worker's
`hosting/wallet/signature-release-ledger.mjs:39-55, 131-169` holds the signature until the IndexedDB
`readwrite` transaction completes, one successor per (signer, channel, predecessor) → C12.

**Exit kit before signature.** Asset-moving purposes require a prepared exit kit for exactly that
successor (`require_prepared_exit_kit`, `channel_member.rs:684-701, 376-389`); destination credits
are the exception: they need only the predecessor head's receipt and leave the credited head
kit-pending until `install-exit-kit` (`:396-401, 632-640, 735-751`) → C14.

**Every signer signs only its own slot.** Each sig-cluster member holds its own key and signs only
its own slot, and every signing purpose goes through the cluster round (`api/lib/cluster.js`,
`/api/cluster/*`, one proposal per round): `cosign-partial` runs `cosign_gate` and signs the
member's own slot; `cosign-merge` re-verifies each pooled signature with `verify_member_signature`
and adopts the head, exit code 3 while signatures are missing (`channel_member.rs:11383-11448`) →
C11. Timers: warn 60 s (repeated), halt 300 s (mutating routes answer 503), auto-close 86 400 s at
the last fully signed head via `onAutoClose` → CLI `close` with `CLOSE_SV` (`cluster.js:13-34`); a
proposal refused by a member's own gate aborts the round immediately (`cluster.js:135-145`) → C13.

*Deviation of the current code from this rule (to be removed):* `cosign` signs every slot the
process controls, `INTMAX_CLUSTER_SIGN_SLOTS` defaults to every controlled slot
(`cluster_sign_slots`), and only `InChannelSend` goes through the cluster round — refresh,
inter-channel, burn, deposit import and token registration sign every slot on the receiving host
(`channel_member.rs:11392-11409`); the duplicate check covers only the declared slot lists
(`cluster.js:64-72`). On the testnet deployment (measured 2026-11-25, channel 7) all three
sig-cluster keys are derived from one key file on one host (`cli_members`, `keys_for`).

### 2.5 Exit kit and the backing statement

A head's **exit kit** is the backing public inputs plus the backing proof; it omits the signed-head
digest so a successor that only redistributes balances can reuse it
(`src/live_balance_service.rs:316-333`) → C14, G17. Its two proofs are the channel's recursive
**Balance proof** (§2.1) and the **CloseAssetBacking** proof
(`src/circuits/channel/close_asset_backing_circuit.rs`), which rebuilds the entire canonical asset
tree from the empty root and the one ten-token vector, so a scalar commitment or a single-token
opening is insufficient → G07.

**`CLOSE_ASSET_BACKING_PUBLIC_INPUTS_LEN = 35`** (`:67`):

| limbs | field | meaning |
|---|---|---|
| 0 | `channel_id` | the channel |
| 1..9 | `settled_tx_chain` | the Balance proof's settled chain → C30 |
| 9..17 | `token_funds_digest` | IMTF over the full registry and vector → C02 |
| 17..25 | `finalized_extended_state_commitment` | the backing root; must be finalized → N13 |
| 25 | `anchor_block_number` | `public_state.block_number` of the Balance proof (u63) |
| 26 | `processed_send_block_number` | the Balance proof's `block_r`; ≤ anchor (`:146-152`) → G12 |
| 27..35 | `balance_state_commitment` | Poseidon of the full Balance public inputs (seeds late receipts, §2.6) |

The composition key is `(channel_id, settled_tx_chain, token_funds_digest)` and the head's own
`settled_tx_chain` and IMTF must equal it (`validate_signed_head_backing_composition`,
`src/public_close_prover.rs`) → C30. Because sends are processed in order (`SendTx` requires
`tx_block_number ≥ prev.block_r ≥ send_leaf.prev`, `send_tx_circuit.rs:125-145`), `block_r ≥ B`
holds only if the send at block B was processed; that is why the statement exposes `block_r` and
not only the anchor (commit `8acbe309`) → G12.

**Attestation.** `attestSignedHeadBacking(manager, proof)` (`CloseFundingMaterializer.sol`)
decodes 35 limbs (`:577`), requires `pi[25] < 2^63` and `pi[26] ≤ pi[25]` (`:581`), and stores the
greatest processed-send block seen per statement key (`signedHeadBackingProcessedSendPlusOne`);
re-attesting the same statement with a later value raises it → G07.

**Head selection** (commit `7f129334`, backing-root source fixed 2026-11-09): `channel_member close`
uses the latest head when its exit kit's `finalized_extended_state_commitment` satisfies
`isFinalizedStateRoot`, otherwise walks `prev_digest` through the signed-head archive
(`.signed-heads/<digest>.json`, written by `save_state` at every N-of-N boundary) and resolves each
head's kit by its statement key from the content-addressed exit-kit archive, closing the newest
predecessor whose kit root is finalized; the chosen head's N-of-N and its envelope are re-verified
and the fallback is announced on stderr; `CLOSE_HEAD_FALLBACK=off` opts out; no head or kit is ever
fabricated (`resolve_close_head`, `choose_close_head`). Before the fix the selector tested
`channel_fund.intmax_state_root`, which every transition carries unchanged from genesis, so the
fallback never triggered. The delegate does the same from its vaults before
`requestCloseAsParticipant` and pins the chosen head (`node/delegate/branches/exit.js`) → G16, C25.

**No signature waits for Ethereum** (2026-11-25): `enforce_exit_kit_before_signature_release`
consults no L1. The block producer publishes the pending validity candidate after every deposit
import, inter-channel debit and burn (`wallet-l1.publishLater`) → C14. The 2026-11-09 gate that
refused every successor of a head whose block was not finalized (`HEAD BACKING NOT FINALIZED`) is
removed; see §2.12.

### 2.6 Settlement contracts: Manager and Materializer

**Deployment.** `ChannelSettlementManager` constructor: channel id, block-proposer slot and key,
delegate count, participant root, challenge period, verifier, registry (the rollup), materializer and
2..8 member bindings (`ChannelSettlementManager.sol:845-870`, line numbers at `5382bebd`). On chains
other than 31337 a challenge period under 86 400 s reverts (`:881-883`; repeated by `releaseRuntime`,
`:829-833`) → G20. The IMCM member-set commitment must equal the rollup's
`channelMemberSetCommitment` (`:944-963`) → N27. The participant root is a depth-20 tree of
`keccak(IMPR ‖ uint32 slot ‖ pkG ‖ recipient)` (unused leaves zero) (`:934-944, 966-968`); `activeDelegateCount` is a floor:
the verifier rejects close-PI limb 94 below it and sets no ceiling (`:661-672`,
`ChannelSettlementVerifier.sol:229-238`) → C21. `IntmaxRollup.registerSettlementManager` installs the
materializer once and calls `bindManager`, which requires a finalized rollup head and seeds
`lastPostedBlock` with it (`IntmaxRollup.sol:782-810`, `CloseFundingMaterializer.sol:273-295`) → G04.
`recordPost` refuses a frozen or exited channel and journals the per-channel predecessor;
`rollbackPost` restores it in descending order (`:331-349`) → G05.

**Trust boundary of the exit satellite (H2 fix, 2026-10-16).** The rollup never verifies the code of
the materializer or of a Manager: `registerSettlementManager` learns the materializer from the
registering Manager's own getter, `bindManager` accepts any contract whose getters answer, and
`creditChannelExit` honours whoever occupies the set-once slot. Two rules now confine what that trust
can reach. First, the slot can be filled only while the rollup holds no escrow (`totalEscrowed == 0`
and no ERC-20 index registered, `registeredTokenCount == 0`); a depositor reads
`channelExitMaterializer()` and audits the one contract that will ever move the escrow, and a
deployer key cannot later point a live rollup at a satellite of its choosing. Second,
`_materialize` re-hashes the Manager-reported `(registry, amounts)` into the IMTF token-funds digest
and requires it to equal the digest of the verified CloseAssetBacking statement, so a Manager that
lies about `finalizedChannelFundAmount` credits nothing: the amounts paid are exactly the fund vector
the channel's own Balance proof attests. Codehash pinning was not used because both contracts carry
immutables, which make the runtime code hash differ per deployment → N25, G07.

**Statuses** `Active → ClosePending → Closed`; materializer `frozenGeneration` (0 or g) and the
`materializedChannelExit` latch.

**Freeze.** `requestClose` requires `isMemberRecipient[msg.sender]` (`:1046-1056`);
`requestCloseAsParticipant(slot, pkG, siblings, nonce, hcv)` proves `(slot, pkG, msg.sender)` against
the participant root (`:1065-1078`); both must name the current `currentCloseFreezeNonce` and
`highestCancelledRevivedStateVersion` exactly (`:1049-1053`). `_requestClose` bumps
`closeRequestGeneration` and the freeze nonce, sets ClosePending and calls `freezeFromManager`
atomically (`:1080-1094`; `CloseFundingMaterializer.sol:298-310`) → G06.

**Intent.** `submitCloseIntent(intent, compactProof)`: ClosePending, `now ≥ requestedAt +
GRACE_BEFORE_PROCESS_SECS (600)` (`:565, 1164-1182`), current freeze nonce, horizon fixed at
`now + 2 × challengePeriod`. `CHALLENGE_PERIOD_SECS = 86 400` (floor; `:197, 580`),
`MIN_CLOSE_RESPONSE_SECS = 3 600` (`:617`). Deadline = min(now + challengePeriod, horizon), floored
at now + minResponse and capped at horizon + minResponse (`:1236-1251`). The close proof (111 limbs,
`ChannelSettlementVerifier.sol`; limbs 103..110 are the deployment digest, see §IMCH) is bound to
the member-set commitment, `member_count` (limb 93,
exact) and the delegate floor (limb 94) (`:1866-1901`); limbs 95..102 (IMTF) must have an attested
backing (`requireSignedHeadBacking`, `:1836-1841`) whose processed-send block is ≥ `lastPostedBlock`
(`CloseFundingMaterializer.sol` after `8acbe309`) → G07, G12. Metadata must be canonical:
`closeNonce == closeFreezeNonce`, `snapshotMediumBlockNumber == 0`, `burnTxHash == 0`
(`:1847-1853`); the fund state root must be finalized (`:1806-1808`). Close id =
`keccak(IMCS ‖ channelId ‖ finalChannelStateDigest ‖ closeFreezeNonce)` (`:1798-1802`).

**Challenge.** A replacement must land by the deadline and by horizon + minResponse, carry the
current freeze nonce and be strictly newer in `(epoch, stateVersion)` (`:1113-1163, 1912-1915`)
→ G08. **Cancel** needs a cancel proof (37 limbs; limbs 29..36 are the revived head's deployment
digest, which must be this deployment's) for a revived version above the pending one and
above `highestCancelledRevivedStateVersion` (`:1291-1369`); it restores Active, clears the pending
close, decrements the freeze nonce by one and unfreezes the materializer (`:1373-1451`); it never
lowers `closeRequestGeneration` or the revived-version floor (`:1373-1378`) → G09.

**Finalize.** `finalizeCloseGuarded(expectedDigest, expectedGeneration)` is permissionless; deadline
strictly passed (`:1473-1494`); it stores digests, H1, settled chain, accumulator root, adds each
slot amount to `finalizedChannelFundAmount[baseToken]`, stores IMTF and sets Closed (`:1495-1536`)
→ G10.

**Materialize.** `materializeSignedHead(manager, backingProof)` is permissionless: attested proof,
settled chain and IMTF equal to the finalized ones, frozen and matching generation, Closed, not
exited, finalized backing root, anchor ≤ finalized head, processed-send block ≥ `lastPostedBlock`
(`CloseFundingMaterializer.sol:421-438, 500-517` plus `8acbe309`); it sets the latch first, then
calls `rollup.creditChannelExit` per nonzero token (`:533-537`) and saves `lateBalanceStateCommitment`
from limbs 27..35 → G11, G12.

**Claims.** `submitWithdrawalClaim` (50-limb E-3 proof, `ChannelSettlementVerifier.sol:57`):
Closed, finalized digest, active token slot, unused nullifier, verified against
`finalizedBalanceStateH1` (`:1557-1603`); the recipient is the claimant's leaf recipient in the signed
H1, for delegates alike (`:1830-1845`) → G13, C24. `_accrueWithdrawal` enforces
`totalWithdrawn ≤ finalizedChannelFundAmount + lateIncomingFundAmount` per token and one payout per
nullifier (`:1652-1660`) → G13, G14. `pullChannelTokenFunds(token)`: Closed and materialized, pulls
exactly `cap − received`, reverts on any balance-delta mismatch, token 0 native (`:1689-1727`) → G15.
`claimWithdrawalCredit(bytes32)` pays one record to `msg.sender == payout.recipient`, capped by
`receivedChannelFunds`, deleting the record before the transfer (`:1733-1771`) → G13.
**Who builds the claim proof.** The claim circuit is a recursive circuit and is proved natively
(peak above 30 GB); a participant whose keys live in a browser or WASM wallet hands the proof to
any prover it chooses (`claim_delegation`). It gives the prover its slot's row and Merkle path in
the closed state and the slot's lattice key pair; the prover returns the public proof and the
participant checks it against the finalized close and submits it. The prover learns that slot's
amounts wherever that lattice key is used. It cannot redirect the payout: the proof opens the
signed leaf and pays its exit address (G13), and the signing key is not shared.
`submitPostCloseClaim` (58 limbs, version 2): IMCK nullifier from (closeId, incomingTx, receiverPkG),
proof against H1 and the accumulator root, same cap (`:503, 1618-1641`) → G14.
`claimLateIncoming(manager, proof)` on the materializer (75 limbs, statement version 3 at limb 66;
limbs 58..65 are the member-set commitment of the signed head the recipient binding opens and
limbs 67..74 that head's deployment digest, all zero for a closed-head claim): closeId, H1, cursor
commitment at limbs 17..25, finalized root at 33..41, anchor window, unused per-channel nullifier,
registered token, nonzero recipient and amount; it advances the cursor to limbs 25..33, credits
rollup escrow and calls `creditLateIncoming` with an **IMLC** claim key
(`keccak(0x494d4c43 ‖ channelId ‖ closeId ‖ nullifier)`), which raises `lateIncomingFundAmount`
(`CloseFundingMaterializer.sol:443-485`, Manager `:1645-1650`) → G14.

**Retired entry points** (always revert): `submitSpecialClose` (`:1287-1289`),
`submitLateOutgoingDebitCorrection` (`:1465-1467`), `authorizeCloseFunding` (`:1666-1668`),
`materializeNative` / `materializeERC20` (`CloseFundingMaterializer.sol:617-635`);
`applyMemberSetUpdate` no longer exists (`:1020-1022`) and the producer refuses member-set updates
(`src/bin/block_producer_service.rs:43, 944-954`) → G18, C21.

**Keyless publication.** `public_close_prover` builds close proofs from the public backing artifact
and uses no wallet keys (`src/bin/public_close_prover.rs:1, 24-30`); `public_close_publisher`
journals attest → submit → finalize → materialize and fsyncs each raw transaction before broadcast
(`src/public_close_publisher.rs:1-8, 208-267`); its readiness check is read-only and point-in-time
(`:8152-8161`). The delegate refuses a new participant freeze unless readiness for the exact head,
manager and freeze nonce passes (`node/delegate/participant-close.js:413-425`) → G17.

### 2.7 Invariants the design relies on (where each is enforced)

| invariant | enforced by | overview |
|---|---|---|
| one successor per predecessor per signer key | native ledger, browser fence (§2.4) | C12 |
| no in-channel signature on a kit-pending head | `require_prepared_exit_kit` (§2.4) | C14 |
| a head closes only with its exact fund vector | IMTF in IMCH + 35-limb backing (§2.5) | G07 |
| a pre-burn head cannot close after the burn posts | processed-send block ≥ `lastPostedBlock` (§2.5, §2.6) | G12 |
| a burn cannot post after a freeze | `recordPost` reverts the whole post (§2.1, §2.6) | G05, G12 |
| each nullifier pays once | rollup `_consumeWithdrawalGuard`, Manager `_accrueWithdrawal` | N21, G13 |
| an incoming delta is claimable only by the addressed slot | receiver key digest in the tx-leaf wing, rebuilt from the opened slot leaf (§2.3) | C18, G13 |
| per-token caps | `finalizedChannelFundAmount (+ lateIncomingFundAmount)` | G10, G14 |
| only the materializer moves escrow to a Manager | `creditChannelExit` caller check | N25 |
| the materializer is fixed before any escrow exists | install window in `registerSettlementManager` (§2.6) | N25 |
| a materialized fund vector is the proof-attested one | IMTF recompute in `_materialize` (§2.6) | G07 |
| no intermediate signed deposit head | single `L1DepositImport` head (§2.3) | G02 |
| the newest backable head is the one closed | `close` head fallback (§2.5) | G16 |

**Trust in the sig-cluster as a whole.** The design trusts the sig-cluster of a channel when all
of its co-signers act together: N-of-N signatures are final, and all co-signers together can sign
any state of their channel, including any cell of any slot. An attack that needs every co-signer
of the victim's own channel to collude and sign is a very low priority attack. The design does not
add mechanism against it; it defends against any proper subset of the co-signers, delegates, block
producers, depositors and anyone else, and against the whole sig-cluster of one channel acting on
users of another channel, the rollup or escrow outside that channel's own funds.

### 2.8 Open items carried from the fixes (owner decisions)

- **Stranded L1 deposit (item A) — implemented 2026-11-10 (§2.11, G23).** Decisions taken by the
  owner: payee = the L1 `depositor`; amounts above u64 are refused on chain; the prover is any holder
  of the private Balance state, which C33 makes the whole sig-cluster; the materializer gains a 4th
  constructor argument, so N34 makes this a rollup redeploy (accepted); the late-deposit config joins
  the deploy-time exports next to late-incoming (no checked-in proof fixture).
- **Browser signers hold no exit kit (item E) — rule (a) adopted 2026-11-10 (C32).** Every
  sig-cluster has a daemon signer; a browser is a delegate and never co-signs state in the shipped
  flow (`create_channel` seats the CLI cosigners at `0..cli_cosigner_count()`, `wallet_cosign`
  refuses delegate slots). The rule is now explicit and enforced in the CLI; browser signers still
  hold no kit themselves, so a G17 exit by a browser user goes through a daemon signer's kit.
- **Burn payout liveness (item B) — closed by C33 (2026-11-10).** The payout proof needs the private
  Balance state; every cluster host now holds it, and the burn is not reported live before a peer
  acknowledged the post-burn state. Whether the base withdrawal relation should drop the
  Balance-proof dependency altogether remains a possible simplification, not an open hole.
- The CloseAssetBacking VK rotates with the 35-limb statement; the checked-in
  `close_asset_backing_*` fixtures and the pinned adapter must be regenerated per
  [the regeneration runbook](tasks/regen-and-redeploy-runbook.md) before any deployment
  (`DeployCloseCli` refuses `backingPublicInputCount != 35`).
- Whether to add a second on-chain layer refusing a close whose unallocated residue is not covered
  by IMUI leaves (the Manager cannot distinguish the heads by statement key; the structural fix
  removed the head instead).
- The frozen-channel sub-block refusal in the publisher is a manual stop for the block producer, not
  an automatic rebuild of the candidate; the journal format makes rebuilding unsafe today.
- The late-incoming adapter is checked at deployment only for pinning, not for its configuration
  digests; cross-lane (residual + late) real-proof tests do not exist yet.
- Consolidated cryptographic review of 2026-10-16 (reviewed commit `0a2f5a28`): C01 was closed by
  the C1 circuit fix. Landed afterwards on this branch: C02 (the CLI co-sign gate, the batch
  verifier and the browser `wallet_cosign` run the full public verification before any recipient
  decryption, via `verify_send_transition_as_recipient` / `verify_slim_send_tx_as_recipient`);
  C04 (member keys and `enc_amount` are validated before any asserting digest in
  `verify_snapshot_structure`, `verify_send_transition`, `verify_slim_send_tx` and the producer
  registration check); C05/C06/C07 in the vendored `p3-merkle-tree` 0.5.3 (binary path length
  and cap size derived from the declared dimensions, every matrix must be injected before the
  cap, salts must have exactly `SALT_ELEMS` elements); C03 in the vendored `p3-fri` 0.5.3 (the
  proof-derived arity schedule is bounded with checked arithmetic before any sampling); C08
  (fallible BN128 hash decoding); C09/C10 (secret-derived Falcon temporaries and the Regev
  secret key / amount witness are erased on drop and redacted in `Debug`). Closed on 2026-10-17:
  the salt/mask RNG-clone correlation (`regev_plonky3` is vendored at
  `vendor/regev-plonky3-5495eda`; the hiding config derives one ChaCha20 child per purpose) and the
  ignored `eta` (`RegevParams::validate` rejects `eta != 2`; `REGEV_ETA == 2` is a compile-time
  assertion). The two pre-existing dependency repairs the review named (Regev NTT singleton,
  `p3-dft` view reconstruction) are landed. Still open, unreachable from production: the N > 2 MMCS
  schedule binding (every production MMCS is binary).
- Pass-2 "B-series" items closed with minimal changes on 2026-10-16: the U63 comparison gadgets are
  bit-wise (no modular wrap of `block_r`); an inter-channel debit or import must carry the fund's
  `channel_id` and `intmax_state_root` unchanged (nothing re-pins the root after genesis — see §2.5,
  it is not a finality signal); the
  deposit-import head builder refuses a credit into a cell already holding
  `MAX_HOMO_ADDS_BEFORE_REFRESH` credits; the rollup records a channel post only for a sub-block
  that names a signer (an all-zero `keyIds` block can neither be refused by a frozen channel nor
  move its `lastPostedBlock`); the `diagnostics` probe uses the decrypted E-1. Left as they were:
  the Verifier's missing delegate-count ceiling (owner decision of 2026-09-29, pinned by a test),
  the EIP-7825 margin, one-transaction truncation, and the late-incoming cursor stall — each a
  design change, not a line fix. The STARVED classification was fixed on 2026-10-17 (→ N32; submodule
  `7437d3d5`).
- EIP-7825 (measured 2026-10-16): `submitCloseIntent` with the real 103-limb close proof costs
  19,073,837 gas including intrinsic (`ManagerCloseGas`), under the 20M envelope but above the
  2^24 = 16,777,216 per-transaction cap of Fusaka chains; `withdrawNative` and multi-block finalize
  are in the same situation. Fraud proofs were brought under the cap (`aa03f0c0`).
- Wallet-core soundness review (2026-10-18, static, six reviewers): no Critical/High. Fixed on
  2026-10-19 (→ C31, G21): record/state participant-count agreement, per-slot `pk_g` binding of a
  presented member list (snapshot, debit gate, aggregate manifest), bounded accumulator
  deserialization, and the L1 import gate's accumulator root. Left as design items: a zero-amount
  send is a valid transition and consumes one unit of the recipient's credit budget (64 such sends
  force a refresh); a cell credited past 2^64 base units can no longer be decrypted by its owner and
  nothing caps credits at that bound (the sender must give the value away); `verify_all_signatures`
  tolerates duplicate or extra signature entries that the close prover later refuses (liveness); the
  inter-channel send witness does not pin `small_block_number + 1` (the producer refuses the head);
  the integrated `withdraw` flow registers synthetic recipients and exactly three signers.
- Follow-up reviews of `src/common`, `src/utils`, `src/ethereum_types` (2026-10-17, 13 records): all
  closed on 2026-10-20 (`861d44c5`) → C34; regressions in
  `src/common/follow_up_review_2026_10_19_tests.rs`. None was an end-to-end forgery.
- Formal-verification bookkeeping is behind the code: the Lean source manifest
  (`doc/audit/lean-current-source-manifest.json`) reports 60 of 497 files drifted (already drifted
  at the branch base for `IntmaxRollup.sol`), and the submodule's `paper/mle_whir_v1_security.md`
  addendum still presents the retired 128-bit profile as current while the schema is target 105
  (aggregate 101.53 bits at 21 variables). Neither affects the code; both need the Lean line's
  refresh.
- Deployment order is now a contract rule: the settlement stack (`registerSettlementManager`, which
  installs the exit materializer) must be registered before the first deposit and before
  `registerToken`; a rollup that already holds escrow can never receive an exit materializer and
  must be redeployed with the settlement stack. The deployer key keeps every other power listed in
  §2.1 (producer whitelist, channel and token registration).

### 2.9 Changes since `7f129334` (2026-10-15 → 2026-10-20)

Grouped by the Overview lines they realise; commit ids are on `claude/abstract-detail-spec-audit-738841`
(the same patches are on `claude/bold-hertz-0f2708`).

- **Circuits / contracts, pass 1:** `f5f14ff4` aggregated-list verifier data bound, tx index pinned to
  the channel id, sender proof ordered (C1 → N11); `aa03f0c0` fraud proofs under the EIP-7825 cap,
  reporter paid from the bond (C3 → N15, N33); `5957f094` decrypted-only E-1/E-2 (C2 → C32).
- **Settlement, pass 3:** `60df5b5e` post-close / late-incoming claim slot bound to the receiver's
  Regev key (H1 → C35, G14); `3ef40ed8` materialized amounts bound to the backing proof, exit
  materializer installable only before escrow (H2 → G22, N34); `3fc6e5e9` per-slot Regev digest must
  be the slot member's key, burns exempt from the key-independent rejection (M1 → C31).
- **Cryptographic review 2026-10-16:** `cb6cbe28` verify before decrypt, validate before digest
  (C02, C04 → C10); `bd4fa490` fallible BN128 decoding, zeroized secrets (C08–C10); `702c8c88`
  vendored `p3-merkle-tree` / `p3-fri` boundary checks (C03, C05–C07); `36ebfac0` independent hiding
  randomness and `eta == 2` (→ C33); `78f90a0a` NTT singleton and DFT view repairs.
- **B-series:** `ff6ca4b4` bit-wise U63 comparators, fund identity pinned across inter-channel
  transfers, 65th credit refused (→ N20, C08, C18); `fe3ecf8f` unsigned sub-block is not a post (→ N31).
- **Cohort and guards:** `5f1946da` regenerated wire-v3 cohort, `RegisterTokens` deploy-order rule,
  `pw_close_intent` family retired (→ N34, N35); `67ccfe26` forge guard green (C-2 pin became a
  feasibility-gated liveness floor; the dead duplicate-row probe became a distinct-rows check);
  submodule `fa7b0d5d`, `7437d3d5` (HEAD soundness review, STARVED classification → N32).
- **Wallet core:** `717abffd` snapshot counts and `pk_g` binding, bounded tree deserialization, L1
  import root bound to the co-signer's tree (→ C31, C34, G21); `2cf2c7b6` ported settlement / codec /
  U63 tests and the late-incoming connection certificate.
- **Follow-up reviews:** `861d44c5` canonical decoders, atomic block application, native Merkle index
  domain, indexed-tree sentinel, canonical Poseidon limbs, fallible hash-chain APIs, removed the
  unsound `U256 → Fq` conversion, non-truncating witness extraction (→ C34).

### 2.10 Changes of 2026-11-09 (review items A–E: fund loss at close)

A code review of `main` (`6820a636`) reported five findings; A–D were confirmed by reading the code
and D, C and B were fixed minimally (E, the browser co-signers' lack of exit kits, is unverified and
untouched). Unit tests: `cargo test --bin channel_member` 94 passed; no devnet, end-to-end or browser run
was performed for these changes.

- **D — G16 fallback never triggered (fixed).** `choose_close_head` tested
  `channel_fund.intmax_state_root`, which `setup-backing` pins once at genesis and every transition
  builder carries unchanged (`..prev.channel_fund.clone()` in the debit, fund-import, bundle-apply
  and deposit-import builders), so the root was always finalized and `close` always chose the
  latest head. The selector now tests the exit kit's `finalized_extended_state_commitment`
  (`CloseHeadLink.backing_root: Option<Bytes32>`); `save_state` archives every N-of-N head in
  `.signed-heads/<digest>.json`; the walk resolves each head's kit by statement key and re-verifies
  the chosen head's N-of-N and envelope (`resolve_close_head`, §2.5) → G16, C25.
- **C — payments on an unposted debit (fixed for daemon signers).** No signing path consulted L1, and the
  block producer published validity candidates only from the burn settle route, so a channel kept signing
  in-channel sends on top of a debit/import head whose block was not on Ethereum; had that block
  never posted, `close` would fall back and every such payment would roll back. The H2=0 reuse path
  now requires the durable head's kit root to be `isFinalizedStateRoot`
  (`require_durable_head_backing_finalized`, cached in `SignerExitKitReceipt.backing_root_finalized`
  once true), refusing with `HEAD BACKING NOT FINALIZED`; the block producer publishes the pending
  candidate after every deposit import, inter-channel debit and burn (`wallet-l1.publishLater`) and
  the signing member maps the refusal to a 409 (`backingPendingHint`) → C14, C25. Second pass (same day): the gate runs for
  EVERY purpose except genesis and delegate join whenever the durable head has an installed
  receipt, so a deposit import, debit, burn, token registration or inter-channel credit cannot be
  stacked on an unfinalized head either (a deposit stacked on an unposted debit would otherwise be
  stranded at close like item A). Consequence, for the owner: in-channel sends pause after each
  asset-moving head until its block is proved and finalized on L1 (not measured). **Removed on
  2026-11-25 by owner decision (§2.12): no signature waits for L1.** Not covered: the
  browser signer (`wallet_cosign`, `src/wasm_wallet.rs`) consults no L1 and holds no kit, so a
  sig-cluster made only of browser signers has no gate — this is item E (below). A block producer
  without `producer/wallet-l1.json` cannot publish and its channels stay refused after the first
  asset-moving head.
- **B — burn payout depends on the Balance-state holder (mitigated).** The withdrawal proof needs the channel's
  Balance proof (`SingleWithdawalWitness`), so only its holder can produce it. Once produced, the
  burner can finish alone: `GET /api/v1/channel/:ch/partial-withdrawal/payout-receipt`
  (`api/server.js` routes) and `GET /api/pw-payout-receipt?channel=N` (`hosting/wallet/`) return
  `pw_artifacts.json`, `pw_producer.json` and `burn_cosigned.json`; the wallet's withdrawal panel
  links to it from the burn on; `pw-finalize` accepts `ROLLUP` in place of `channel_backing.json`.
  Finishing still needs forge, `contracts/script/RunPartialWithdrawalPayout.s.sol` and an L1 key.
  Not covered: the EC2 co-sign-only demo host without forge (`hosting/wallet/`) and the window in
  which the Balance-state holder stops before proving; the redesign is an owner decision (§2.8).
- **A — stranded L1 deposit (not fixed).** Confirmed: `CloseFundingMaterializer` has no deposit
  lane, so a deposit that one co-signer never imports is paid by nothing after close. The proposed
  `claimLateDeposit` lane and the decisions it needs are in §2.8; it needs a new pinned adapter and
  the Materializer constructor to change, so it is not a minimal fix.
- **E — exit kits live only with the daemon (not fixed).** Browser co-signers receive no kit and
  verify none; a unilateral exit (G17) therefore depends on a daemon signer or a delegate's daemon.
  Options are listed in §2.8.
- The spec text that said an L1 deposit import re-pins `intmax_state_root` was wrong (nothing
  re-pins it) and is corrected in §2.9.

### 2.11 Changes of 2026-11-10 (items A, B, E closed: late deposit, cluster-held state, daemon signer)

Owner decisions of 2026-11-10: refund the depositor; refuse deposits above u64; the whole
sig-cluster holds the private Balance state (no single host holds it); rule (a) for item E; a rollup
redeploy is acceptable.

- **G23 late-deposit lane.** Circuit `src/circuits/channel/late_deposit_circuit.rs`
  (`LateDepositCircuit::new(balance_vd)`, 49 public inputs: channel | prev Balance commitment | next
  Balance commitment | ExtendedPublicState commitment | anchor block | deposit nullifier | depositor
  (5 limbs) | token | amount (8 U256 limbs) | version 1; embeds `ReceiveDepositTarget`, pins the
  Balance VD, no spend/binding VDs). Host `src/late_deposit.rs` (`prepare_deposit`,
  `PreparedLateDeposit { statement, compact_proof, mle_json, mle_config_json }`,
  `export_late_deposit_mle_config`) and `src/bin/export_late_deposit_config.rs`. Live service:
  `late_deposit_checkpoint` picks the Balance generation whose commitment equals the materializer's
  late cursor — the current disk, or a *retained pre-receive generation* that
  `receive_deposit_unbound` now keeps (snapshot v5, `retained_pre_receive`, at most 64, with the
  deposit request and salt) — and `prepare_late_deposit` reconciles the deposit leaf against the
  producer, checks the recipient derives from the salt, anchors at the producer head and proves.
  Daemon command `livePrepareLateDeposit`; the sig-cluster member's routes `POST /api/late-deposit/prepare` (reads the
  close id, finalized H1 and late cursor from the settlement contracts, writes
  `ch<N>/late_deposit_<nullifier>.json` 0600) and `POST /api/late-deposit/claim` (sends
  `claimLateDeposit(manager, compactProof)` from any L1 account; the credit goes to the depositor). Contract:
  `CloseFundingMaterializer.claimLateDeposit` with the 4th constructor adapter
  `lateDepositMleVerifier` (env `LATE_DEPOSIT_VERIFIER`, `LATE_DEPOSIT_MLE_CONFIG_PATH`; scripts
  `DeployLateDepositVerifier.s.sol`, `PrepareLateDeposit.s.sol`); same `lateBalanceStateCommitment` /
  `lateBalanceAnchorBlock` / `lateReceiveNullifierUsed` cursor as late-incoming; amount limbs 0..6
  must be zero; credits `rollup.creditChannelExit(depositor, token, amount)`; claim-key domain
  `IMLD`. CLI deploy plumbing (`SettlementDeploymentIntent.late_deposit_verifier`, plan digest over
  the config, 4-address constructor encoding and read-back) and the hosting scripts
  (`rebuild-public-rollup.sh`, `public-chain-rehearsal.sh`, `bootstrap-real-chain.js`) carry the
  new adapter. Not covered: a deposit still pending in `_pendingDepositHashChain` (no posted,
  finalized block after it) cannot be claimed until the producer posts one; a UI for the lane.
- **C33 cluster-held private state.** `api/lib/live-replica.js`: after every deposit import,
  inter-channel debit/credit and burn the driving host ships `producer/journal.json`,
  `producer/live/channel-<N>/balance.snapshot` and the channel sidecars to each
  `INTMAX_CLUSTER_PEERS` host (`POST /api/cluster/live-replica`, HMAC-SHA256 under
  `INTMAX_CLUSTER_SECRET`, generation-monotone, stored 0600 under `INTMAX_REPLICA_ROOT/<host>`);
  the burn waits for one acknowledgement before it is reported live, `GET /api/deposit-info` is
  withheld (503) until a peer holds the recipient's salt, `GET /api/cluster/replica-status` lists
  what a host holds, `verify_live_replica` (new binary) opens a replica with the daemon's own
  checks, and `node api/lib/live-replica.js promote <channel> <host-key>` is the failover a
  sig-cluster member runs. Without the secret nothing is shipped and the daemon says so at start and
  per channel. Known
  limits: the replica is not re-shipped by the in-channel cluster round (the private state does not
  change there); a peer's public CLI head is not advanced by the driver's deposit/burn/inter-channel
  operations (pre-existing cluster behaviour, 未確認 by run); the validity snapshot is not shipped
  (a public-chain payout after failover needs the validity prover's own state as well).
- **C32 daemon-signer rule.** `require_daemon_signer(record, controlled)` in `channel_member.rs`,
  called before genesis/join signing in `cmd_init` and before `build_live_settlement_reg_record`
  freezes the member set; unit tests `daemon_signer_rule_tests` (4).
- **Tests run in this session** (exact lines in the commit message): `daemon_signer_rule_tests` 4
  passed; `hosting/wallet/test/live-replica.test.js` 3 passed; late-deposit circuit parse +
  composition tests, `retained_pre_receive_tests`, `late_incoming::tests` 6 passed (implementer
  runs); forge suite — see §2.11 addendum once measured. Not run: any devnet, end-to-end, browser or
  public-chain flow of the new lane or of replication; `prepare_late_deposit` against a real
  producer; the export binary.

**Addendum 2026-11-11 (public-chain rehearsal of `bdf2ef4d`, anvil 31338).** Measured:
- Gas, `467f474d` → `bdf2ef4d` (forge gas report + rehearsal broadcasts): `IntmaxRollup` and
  `ChannelSettlementManager` bytecode and per-function gas unchanged; `CloseFundingMaterializer`
  runtime 11,405 → 13,149 B, deployment 2,540,330 → 2,919,408 gas (rehearsal CREATE 2,929,498),
  `materializeSignedHead` max 262,081 → 266,875, `claimLateIncoming` max 300,902 → 303,339, views
  +22..+44 gas; `claimLateDeposit` 43,720 min / 159,050 max with the mock adapter (the real
  adapter's verification cost is the late-incoming adapter's, same WHIR profile); one more
  verifier pair per rollup deploy (5,231,171 + 5,406,863 gas). On the rehearsal rollup
  `finalize` of a 3-block candidate estimates 5,075,700 gas and `attestProofData` 14,751,171.
- Proving: no `*_config.json` changed, so every pre-existing circuit is byte-identical; validity
  prover for the 3-block candidate 25.1 s (block chain 22.2 s, validity 2.9 s, peak RSS 17.5 GB);
  `export_late_deposit_config` 25 s (late-incoming's 102 s); close-family regeneration 400 s,
  20.7 GB RSS; deposit import on the rehearsal 58.8–71.4 s including the 12-confirmation wait.
- Found and fixed: the 2026-11-09 pass-2 gate was reached only in the SIGNING run of a deposit
  import, after phase 1 had consumed the deposit into the live balance, so a refused import left
  the live balance one deposit ahead of every signed head and every later bind failed ("signed
  snapshot settle chain differs from the pending live balance proof"). Now the proposal-only run
  refuses first (`refuse_proposal_on_unfinalized_head_backing`), `flushPublishedHead` does not bind
  the public head while the live balance awaits the pending import, the public-chain import route
  answers 409 (+hint) on `HEAD BACKING NOT FINALIZED`, the E2E retries it, and `publishLater` logs
  the publisher's diagnosis instead of its banner.
- Found and fixed (2): `IntmaxRollup.isFinalizedStateRoot` is set only for the root a validity
  candidate ENDS at (and genesis). With several channels interleaving blocks, the publisher's
  candidate (finalized head → producer head) ends at the latest block, so a head whose block sits
  inside the candidate never has its root marked, and the 2026-11-09 gate refused it forever
  (rehearsal: candidates 0→3 and 3→8 left channel 8's block-4 head refused for good). The gate now
  also accepts `anchor block ≤ latestFinalizedBlockNumber` (the question it asks is whether the
  head's block reached L1). Consequence that remains OPEN: `materializeSignedHead` and the Manager's
  close path still require `isFinalizedStateRoot(kit root)`, so an exit kit anchored inside a
  candidate cannot close as is — G16 falls back to the newest head whose root ends a candidate, and
  payments after it roll back. Closing this needs the live service to re-anchor the durable head's
  kit at a candidate-end state after finalization (a new CloseAssetBacking proof over the same
  Balance proof), or the publisher to end a candidate at every asset-moving head. Owner decision.
- Found and fixed (3): the deposit sequencer dropped a deposit the producer had consumed but no
  signed head carried (`pending` entries below the producer's next index were deleted, and a
  refusal after the producer consumed the leaf was recorded as a permanent error); it now retries
  consumed-but-uncredited deposits in order and treats `HEAD BACKING NOT FINALIZED` as a wait that
  kicks the publisher. A deposit import retried for the same deposit and block reuses its pre-sign
  operation whatever else changed in the arguments (the RPC endpoint).
- Measured on the rehearsal after the fixes: deposits #2 (channel 8), #4 (channel 7, to the
  first delegate slot) and #5 (channel 7) credited in order once the backing finalized; an inter-channel send
  refused for backing finality completed 74.1 s later; balances A 0.01 / B 0.011 / C 0.005 ETH as
  the E2E expects.
- Not on `main`: the EIP-7825 finalize gas-limit fix and the cap-enforcing rehearsal proxy live
  on `claude/bold-hertz-0f2708` (worktree funny-cannon); `main`'s publisher still sends
  `finalize`/`attestProofData` at twice the simulated gas (32.7M / 35.8M here), which a 2^24 cap
  refuses. Sepolia does not enforce the cap today; mainnet does.

### 2.12 Changes of 2026-11-25 (no signature waits for Ethereum; late refunds chain)

Owner decisions of 2026-11-25: a co-signed state is final for the channel when the sig-cluster
signs it, and nothing waits for the block producer's post (a deposit only raises the channel's
total; confirming it by a block post is not the channel's concern); the spec names only protocol
roles (sig-cluster signers, delegates, the block producer, depositors, anyone).

- **Signing gate removed** (`src/bin/channel_member.rs`). The 2026-11-09 gate of §2.10 item C
  (`require_durable_head_backing_finalized`, its proposal-run twin and the
  `HEAD BACKING NOT FINALIZED` marker) is gone; `SignerExitKitReceipt.backing_root_finalized` stays
  only so receipts written in between parse. The wallet no longer waits for "L1 finality" before a
  send, and the 409 `backingPending` answers, the deposit queue's wait and the burn's staged-block
  release that served the gate are removed. The block producer still publishes after every deposit
  import, debit and burn (`wallet-l1.publishLater`), so the newest head's backing finalizes and a
  close can use it (G16); a strictly newer head may replace a pending close during the challenge
  window (`ChannelSettlementManager.submitCloseIntent`, floor 86,400 s).
- **Late cursors from any fallen-back head** (`src/live_balance_service.rs`, snapshot v6). The
  materializer's late cursor is the Balance commitment of the head the channel closed on. Besides
  the current generation and the deposit-import archive (`retained_pre_receive`), the service now
  keeps the generation every send (debit, burn) and inter-channel receive replaces
  (`retained_prior`, newest 64), so a close that falls back across such a transition still finds its
  cursor (`late_cursor`, shared by the late-deposit and late-incoming lanes).
- **Late refunds chain** (G23). A claim moves the materializer's cursor to the receipt's next
  commitment. That next cursor (`Prepared*::confirmed_checkpoint`) had no consumer, so a second
  stranded deposit could not be proved. The daemon command `liveAdoptLateDeposit` adopts it once
  the claim is final (`late_continuations`, newest 8; idempotent), the prepare route reads the
  cursor at the `finalized` block and adopts the matching claimed receipt first, and a deposit
  received here can be claimed from any cursor with its retained salt (`retained_deposit_salt`).
- **Measured** (this change, release builds with `authenticated-tail-receive`):
  `late_deposits_chain_after_close_from_retained_and_continued_cursors` (real Balance and
  late-deposit proofs, `tests/live_balance_service.rs`) passed in 217 s at 16.9 GB peak RSS: the
  pre-burn cursor is found after a burn, deposit #1 (imported, never signed) is proved from its
  pre-receive generation, its continuation is adopted and survives a restart, and deposit #2 (never
  received) is proved from that continuation. `retained_pre_receive_tests` 2/2 (v5 → v6 migration,
  bounds), `live_balance_service::` lib tests 12/12, `channel_member` 103 passed / 1 ignored
  (pre-existing), `block_producer_service` 3/3, Node 804 tests: 796 pass, 0 fail, 8 skipped.
- **Not verified**: a claim of `claimLateDeposit` on a chain with a real proof (the forge test uses a
  mock verifier); the prepare route's adoption against a chain; any public-chain or browser run of
  the removed wait. A late refund still needs a finalized block after the deposit, so it depends on
  the block producer posting (unchanged by this change).

### 2.13 Changes of 2026-12-18 (a destination imports an inter-channel payment after the post)

Owner decision of 2026-12-18: the destination channel's import signatures
(`InterChannelFundImport`, `InterChannelBundleApply`) are released only once the destination's
signer reads on Ethereum that the sending channel's sub-block is posted. This is the one exception
to §2.12's "no signature waits for the block producer's post". Everything else stays immediate:
the sending channel's debit signature, in-channel sends, deposit imports, burns. No circuit, signed
digest or proof fixture changes.

- **Why.** Before, the destination signed the import while the sending channel's block existed
  only in the block producer's journal. If that block was never posted, every destination head from
  the import on could not be backed and everything signed on top of it rolled back at close, while
  the sending channel kept its funds. Now a payment whose block is not on Ethereum changes nothing
  in the destination: there is no kit-pending head, no halt and nothing to roll back.
- **Rule** (in the signing gate, `admit_credit_source` in `src/bin/channel_member.rs`; the pure
  checks are `wallet_core::verify_inter_channel_credit_source_evidence` and
  `verify_inter_channel_credit_source_posted`). A destination signer signs the import for the
  sending channel's head `a` only if, by its own reads at signing time and without waiting:
  the transition verifies (`verify_inter_channel_credit_transition`: `a` is N-of-N signed under the
  presented record, the proof and the transaction inclusion hold, the recipient is bound); the
  replay ledger does not hold the transfer; `channelMemberSetCommitment(A)` is nonzero and commits
  to the presented record; A's debit kit verifies under the destination's own chain, rollup and
  Balance verifier, is anchored by the destination's signer and processed the debit at its anchor
  block; and `postedHeadDigest(n) == a.digest` with `n <= blockNumber()`, where `n` is the block
  named for the debit (untrusted; the equality is the check). Any failed read refuses. A refusal
  leaves no trace, so the same payment is presented again later.
- **"Posted", not "finalized".** `postedHeadDigest` is block-producer calldata until its batch is
  finalized, which is why the N-of-N check under the registered sig-cluster stays mandatory. What
  remains open: a block that is posted and later removed because its batch never finalizes. That
  is a block producer fault (it forfeits the posting bond), not something a sending sig-cluster can
  cause alone; a destination that imported in that window is in the pre-2026-12-18 situation for
  that one payment and closes on its pre-import head.
- **Forged pending credit.** The single-command form guaranteed that the destination only ever saw
  a debit head its own process had just produced. The pending credit is a file anyone could write.
  It gives nothing: a head signed by keys other than the registered sig-cluster fails either the
  signature check (registered record presented) or the registration check (own record presented);
  a head the registered sig-cluster did sign is a real debit of that channel, importable once and
  only when its block is posted.
- **What it costs.** An inter-channel payment is spendable by the payee after the block is posted
  (one publication of the block producer, minutes on a public chain) instead of at once; the payer's
  debit is immediate as before. The sending channel is free as soon as its debit is committed and
  admitted; the destination is never held.
- **Not verified**: see the change's report; no run against a chain was made for this change.

### 2.14 Changes of 2026-12-16 → 2026-12-21 (Immunefi findings and four internal re-hunts)

Six commits (`de03edf9`, `7a588e2c`, `4fbaf4b2`, `5eb06321`, `d650297f`, `c04866fd`). The
sections above already describe the resulting design where it changed (§IMCH and IMDP in §2.2, the
subjective-finality import in §2.3); this section is the change record. Every circuit identity
changed at least once: Rollup, Manager and materializer are redeployed together, and no channel or
signed state made before `4fbaf4b2` is valid after it.

Owner decisions taken in this period: the deposit fee is adjustable with a default of
0.001 ether; signed states are bound to their deployment even at the cost of circuit changes; the
inter-channel import condition is **subjective finality** (posted on Ethereum and the posted
validity proof verified off-chain by the destination's members; no wait for the on-chain
`finalize`), which replaces the "posted" rule of §2.13; a wallet-held slot claims through a
delegated native prover (no Plonky2 proving in a browser).

- **Deployment digest (IMDP).** `D = keccak256("IMDP" ‖ chainId ‖ rollup)` is the last eight limbs
  of the IMCH preimage (139 → 147 limbs, still five keccak blocks). The posted-head seal carries
  `D` (68 → 100 bytes); Close 103 → 111, cancel-close 29 → 37, signed-head 17 → 25 and
  late-incoming 67 → 75 public inputs; the Manager and the materializer inject their own digest.
  Signers, the block producer and the wasm wallet refuse a state whose word is zero or foreign.
  Circuit degrees are unchanged.
- **Inter-channel payment is two commands.** `cosign-inter-transfer` signs and commits the source
  debit and leaves a pending-credit package; `cosign-inter-credit` signs the destination's import.
  The package is untrusted and re-verified against the source's registration, its N-of-N
  signatures and its anchored exit kit. The import is signed only when every finalizable chain of
  posted proofs below the source block leads to it (`verify_inter_channel_credit_source_final`); a
  finalizable side branch below the source block refuses the import.
- **Exit kit anchoring.** A signer accepts an exit kit only when its root is finalized on Ethereum
  or is in the block producer journal the signer replayed itself, and signs a debit only on a kit
  that processed exactly up to the debit's block. The gates compare the whole verifier data, not
  the circuit digest alone.
- **Close game.** `cancel-close` rebuilds the pending close from `getPendingClose()`, so a member
  cancels a close it did not submit. Posts for a frozen channel are accepted until
  `frozenPostDeadline`; a close is finalized only against a backing that has processed every
  posted block of the channel (`CloseBackingNotCurrent`); a stale pending close can be replaced;
  the block producer does not stop on a sibling channel's freeze. `submitCloseIntent` refuses an
  Active channel with no pending close before verifying the proof. One cancel per close, a minimum
  cancel delay and a thaw after a cancel (from the Immunefi fixes).
- **Posting bond.** A submission that stays first in line past the finalize deadline is removed
  without a proof and forfeits `baseStake + postStake`; a removal without a proven fraud takes the
  first submission in line only (`TimedOutNotFirstInLine`).
- **Deposits.** Zero and above-u64 amounts are refused. A deposit pays the non-refundable
  `depositFee` (storage, `setDepositFee` by the deployer, capped at `MAX_DEPOSIT_FEE` = 1 ether).
  Deposits stay closed off the dev chain until the exit satellite is installed;
  `bindManager` requires a canonical head only when the rollup already holds a deposit. The
  deposit sequencer journals every deposit of one run in a single block producer block, whichever
  channel it is for, and imports each channel leaf in deposit-index order; at most
  `DEPOSIT_MAX_UNFINALIZED_BLOCKS` (default 4) deposit blocks stay unfinalized.
- **Payout.** `withdrawToken` and the Manager's token payout also require the paying contract's own
  balance to fall by exactly the amount, so a token that surcharges the sender reverts.
- **Delegated claim.** The claim circuit does not fit a wasm32 wallet. The wallet exports a claim
  delegation (its slot view of the closed state and the slot's Regev key pair), a native prover
  returns the public artifact (`channel_member prove-claim-delegation`), and the wallet checks the
  artifact against its own statement and submits it. The prover can read that slot's amounts; the
  payout stays bound to the signed exit address. One job per slot and token, bounded queue, the key
  reaches the prover on stdin and is never written to disk.
- **Native verifiers and gates.** L1 deposit import keeps the fund's channel id and
  `intmax_state_root` and requires an active depositor slot; amount relations compare before they
  add; a ciphertext coefficient ≥ q is refused with an error; in-channel sends screen `enc_amount`
  for key independence; a delegate join never inherits the previous head's `h2_tag`.
- **Dependencies.** `vendor/plonky2_keccak-2507786` (CTL challenges absorb every looking value,
  booleanity of the bit columns), `vendor/whir-3db5dec` and the `polygon-plonky2` submodule at
  `9ce4cf34` (round constraint weights `[x, x², …]`); the unused `not-constrain-keccak` feature
  and the direct Plonky3 0.4.2 dependency are removed.

### 2.15 Changes of 2026-12-22 (native verifier bindings, append-only nullifiers)

Two Plonky2 receive circuits and the Regev AIRs changed, so the fixture cohort is regenerated and
the wallet WASM, every binary and the contracts are deployed together.

- **Nullifier insertion is append-only** (#108458, #108560, #106917;
  `src/utils/trees/indexed_merkle_tree/insertion.rs`). `IndexedInsertionProof` additionally opens
  the leaf hash at `index − 1` under the previous root and requires it non-empty; the sentinel at
  index 0 is the base case, and `index = 0` has no valid `index − 1`. Native `get_new_root` and the
  circuit agree. `ReceiveTransferCircuit` 12,804 → 12,838 gates and `ReceiveDepositCircuit`
  4,740 → 4,775 gates, both still 2^16; the distinctness chains of the close circuits use
  `conditional_get_new_root` and are unchanged. `IncrementalMerkleTree::update` returns an error
  for an index beyond the leaves instead of panicking.
- **u64 range in the decrypted AIRs** (#107738; `src/regev/transfer_stark.rs`). Two main columns (a
  row counter and a selector that may flip only on the transition 63 → 64) and `sel · m = 0` on
  every plaintext column (`m_before`, `m_after`, each delta); the refresh AIR has the same
  constraint. Trace width 75 → 77 (send) and 85 → 87 (update), constraint degree 3, proof size
  +66 and +379 bytes, prove time within run-to-run spread (native). A slot above u64 was already
  unspendable by the honest prover; `ChannelCreditBounds::opening` now bounds the initial cells too:
  every genesis cell is opened, a joined slot is the canonical zero, and a genesis is signed only
  with the empty settled-tx accumulator root.
- **The native transition verifiers check what only the co-signer gate checked**
  (`src/circuits/channel/state_update_verifier.rs`; the wallet gate calls the same functions).
  Send: the sender hash signature under the registered `pk_b` (#108195, #108005), the canonical
  binding of `tx_tree_root` for a one-leaf block or the aggregate manifest for a window (#107891,
  #108128). Fund import and receiver bundle: the source channel's N-of-N signed head, its
  deployment, the `TxV2` inclusion (`verify_source_debit`, #107892), the sender key, the post-debit
  ciphertext and, through a `SourcePreDebitOpening` (the pre-debit header that hashes to the signed
  head's `prev_digest` plus the slot's Merkle path), the pre-debit ciphertext (#108189). Send, fund
  import and L1 deposit import: an `AccumulatorAppendProof` that the new leaf is appended at the
  first empty position (#106282); the library send gate requires it. Old descriptors and debit
  payloads parse and are refused.
- **`DepositRecord` removed** (#108262): the per-deposit storage write that nothing read; one
  reserved slot keeps the layout.
- **Re-hunt of this round.** The empty-accumulator rule for a genesis lives in
  `ChannelCreditBounds::opening`, so the browser genesis signer applies it as the CLI does (a
  seeded IMUI leaf would be paid from the escrow after close).
- **#108166 (a claim publishes the decryption of the final cell).** A crafted cell reaches a
  claim only through a final state that all co-signers signed, which is the collusion case of
  §2.7 (very low priority). The wallet decrypts the cell of the finalized head it holds; no
  history of the cell is kept or proven.

### Appendix A — Code comments known to be stale at `039e9e63`

These were found while reconciling this document with the code; the code behaves as this document
says, the comments do not.

- `IntmaxRollup.sol:546-549` says `MAX_CHANNEL_MEMBERS = 8` "mirrors" Rust; the Rust value is 1024,
  8 is `MAX_SIG_CLUSTER`.
- `IntmaxRollup.sol:310-311` says the submission commitment covers the proof hash and length;
  `BlobKZGVerifier` does not include them.
- `IntmaxRollup.sol:56-59` lists non-binding public inputs as fraud; since the C-1 fix they never
  convict (`:2069-2121`).
- `IntmaxRollup.sol:1752-1753` says the withdrawal root must equal `latestFinalizedStateRoot`; any
  finalized root is accepted (`:1893-1894`).
- `IntmaxRollup.sol:2000-2004` mentions `reclaimStake`, replaced by `releaseBond`.
- `IntmaxRollup.sol:899-901` says sub-block data lives in calldata for DA; only headers do.
- `IntmaxRollup.sol:1358-1359, 1452-1453` say registration covers members + delegates; delegates are
  always 0 at registration.
- `ChannelSettlementManager.sol:1821-1824` says the delegate count is bound by strict equality and
  joins are frozen; it is a floor and joins continue.
- `ChannelSettlementManager.sol:574, 590` refer to `finalizeClose()`; the entry point is
  `finalizeCloseGuarded`. `:169, 782` mention IPW2 and terminal-child funding, both retired.
- `CloseFundingMaterializer.sol:8` titles a retired abstract contract in the same file as the live
  materializer.
- `src/common/channel.rs:213`, `balance_state.rs:240` give `member_count` as `2..=MAX_CHANNEL_MEMBERS`;
  the code enforces 2..8. Several docstrings still say "SPHINCS+"; signing is Falcon-512.
- `balance_state.rs:308-311, 921` describe fund import as chaining `tx_hash` uniformly; the code
  chains `tx_leaf` and inserts an IMUI leaf. `channel.rs:938-940` says normal sends keep `aux_data`
  zero; it is `tx_leaf`.
- `wallet_core.rs:2964, 3383, 3411` cite a `pw-submit` pre-flight removed by `909658b1`;
  `:3404-3405` cite stale line numbers.
- `small_block_message.rs:6-7` shows the IMSB preimage without `bp_pk_g`; `channel.rs:420` hashes it.
- `channel_member.rs:367-372, 438-439` describe the pre-receipt fail-closed rule and a "two-state
  import chain", both superseded.
- The burn-funding comment above `settlementFunding` (`hosting/wallet/`) says an unsettleable burn
  holds its channel; nothing holds it since `5382bebd`.
- `src/common/block.rs:36-38` calls the channel id "5-byte"; it is u32.
