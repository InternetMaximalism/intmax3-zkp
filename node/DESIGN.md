# INTMAX3 Node Programs — Design Specification

**Status:** Implemented security design (delegate/co-signer runtime and recovery paths)
**Scope:** Two long-running programs that compose the `api/` REST surface, the `channel_member`
CLI, the WASM wallet, and the L1 contracts into autonomous agents:

1. **Co-signer node** (`node/cosigner/`) — a trusted N-of-N channel member. Watches the chain,
   validates and co-signs peers' state transitions, drives deposits and the close lifecycle, and
   reacts to abnormal/adversarial on-chain events.
2. **Delegate account** (`node/delegate/`) — a send-only participant. Generates its own
   transactions + ZKPs, submits them for co-signing, verifies the co-signed results, refreshes
   when required, and exits through partial/full withdrawal when it must act alone.

Both are structured as a single **supervisory event loop with explicit branches** for three
regimes: **normal flow**, **own-transaction flow**, and **abnormal flow**.

Spec references: `doc/architecture-audit/design2.md` (design2), `doc/architecture-audit/archive/abstract2-1.md`
(abstract2-1), `api/API-DESIGN.md` (the REST surface this composes).

---

## 0. Goals / Non-goals

### Goals
- A deterministic, restartable control loop per program with a clearly enumerated branch set.
- Reuse the existing, audited machinery: do not re-implement proving, verification, or on-chain
  calls. The node programs **orchestrate** `api/`, `channel_member`, the WASM wallet, and `cast`.
- Fail-closed everywhere: when a check is ambiguous, halt the affected channel and alert; never
  co-sign or send on a check that did not pass.
- First-class abnormal-flow handling: invalid peer txs, stale/malicious closes, equivocation,
  withholding, and fund-safety exits are loop branches, not afterthoughts.

### Non-goals (v1)
- No new circuits or contracts (A15 bulk send and A45 PW-cancel remain out — see API-DESIGN).
- No multi-co-signer consensus among independent operators (current model: one operator holds the
  N member keys; abstract2-1 §3.1). The design leaves seams for future multi-operator split.
- No P2P gossip layer; peers reach the co-signer over the REST API (and the chain).

---

## 1. Background

### 1.1 Actors & trust model (abstract2-1 §3.0–3.1, design2)
- **Co-signing members** — slots `0..member_count`. Hold Goldilocks signing keys (`pk_g`, P4-2),
  BabyBear hash-sig keys (`pk_b`, A11), and Regev encryption keys. The N-of-N over the channel
  state digest (IMCH) is the channel's authority. In the current deployment one operator holds all
  N member keys (the co-signer node).
- **Delegates** — slots `member_count..member_count+delegate_count`. Send-only: they build
  `channelTxZKP` (E-1 STARK) and authorize with a BabyBear A11 hash-sig over the IMPA digest, but
  do **not** co-sign channel state. Honest members verify the hash-sig before signing (DLG-1).
- **L1** — `IntmaxRollup` (escrow + validity/withdrawal proofs) and `ChannelSettlementManager`
  (per-channel close/withdrawal game). Both are the ultimate soundness gate; the node programs can
  never mint a valid proof for a false statement.

### 1.2 Components wired by the runtime
- **REST API** (`api/`): per-channel endpoints — `init`/`join`, `snapshot`, `status`, `backing`,
  `deposit/*`, `cosign`, `cosign-refresh`, `inter-channel/send`, `burn/cosign`,
  `partial-withdrawal/{burn,submit,finalize,settle}`, `settlement/deploy`,
  `close/{request,submit-intent,challenge,cancel,finalize,claim,pull-credit,post-close-claim}`,
  `full-withdrawal/*`, `tickets`.
- **CLI** (`channel_member`): `init`, `cosign`, `cosign-refresh`, `cosign-inter-transfer`,
  `cosign-l1-deposit-import`, `cosign-burn-send`, `deploy-settlement`, `close` (with
  `CLOSE_REQUEST_ONLY` / `CLOSE_SKIP_REQUEST` phase flags), `settle`, `withdraw`, `claim`
  (with `CLAIM_PULL_ONLY`), `cancel-close`, `post-close-claim`, `pw-submit`, `pw-finalize`.
- **WASM wallet** (delegate proving): `wallet_keygen[_seeded]`, `wallet_genesis_contribution`,
  `wallet_import_channel`, `wallet_balance`, `wallet_send`, `wallet_refresh`,
  `wallet_send_inter_channel`, `wallet_burn_send`, `wallet_cosign`, `wallet_finalize`,
  `wallet_withdrawal_claim` (secret-preserving inner + MLE/WHIR close claim).
- **Contract events** (the chain-watcher's inputs):
  - `IntmaxRollup`: `Deposited`, `BlockPosted`, `ChannelRegistered`, `Submitted`, `Finalized`,
    `FraudConfirmed`, `WithdrawalCredited`, `PartialWithdrawalAuthorized`,
    `SettlementManagerRegistered`, `NativeWithdrawn`.
  - `ChannelSettlementManager`: `CloseRequested`, `CloseSubmitted`, `SpecialCloseSubmitted`,
    `CloseCancelled`, `LateOutgoingDebitAccepted`, `CloseFinalized`, `WithdrawalClaimAccepted`,
    `PostCloseClaimAccepted`, `WithdrawalClaimed`, `PartialWithdrawalSubmitted`,
    `PartialWithdrawalFinalized`, `PartialWithdrawalCancelled`, `ChannelFundsPulled`.
  - Getters for reconciliation: `getPendingClose()`, `isNativeSendAllowed(nonce)`,
    `registeredMemberSetCommitment()`, `IntmaxRollup.latestFinalizedStateRoot()`.

### 1.3 Off-chain soundness gates the co-signer already enforces (CLI)
Before any signature the co-signer re-verifies, fail-closed: `verify_send_transition`,
`verify_refresh_transition`, `verify_inter_channel_send_transition`,
`verify_inter_channel_credit_transition`, `verify_l1_deposit_import_transition`,
`verify_all_signatures`, plus the replay ledgers `applied_tx_identities` (B-side double-credit)
and `spent_tx_identities` (A-side double-debit) — keyed on the token-FREE
`InterChannelTx::replay_identity()` (TM-16 obligation 1: a token-relabel of an already-credited
debit is refused as a replay). The node loop wraps these with policy (rate limits, quotas,
alerting) but never weakens them.

---

## 2. Shared infrastructure (`node/common/`)

Both programs build on the same modules.

### 2.1 Runtime & language
- **Node.js** (matches `api/` and the existing relay). The heavy crypto stays in Rust/WASM:
  - Co-signer proving/verification → `channel_member` CLI via `execFile` (argv array; never a
    shell string — no injection).
  - Delegate proving → the sequential CommonJS WASM wallet built by
    `hosting/build-wallet-node-wasm.sh`, loaded in-process. Browser builds separately enable the
    `wasm-threads` feature because wasm-bindgen-rayon's worker helper is web-only.
- **Chain access** → `viem` (or `ethers`) read client for logs/getters; writes go through the
  existing CLI/forge paths (which already hold the deposit key safely), never by re-implementing
  signing in JS.

### 2.2 Modules
- `chain-watcher.js` — subscribes to the contract events in §1.2 and, on public chains, dispatches
  durable actions only at/below the RPC's **finalized head**. Its persisted progress is the atomic
  pair `(nextBlock, {number, hash, parentHash})`; reconnect verifies `nextBlock - 1` before any
  dispatch and backfills with `getLogs(fromBlock=nextBlock)`. A changed finalized checkpoint is a
  sticky fail-stop that disables signing/actions. A fixed confirmation depth is available only via
  the explicit chain-31337 `allowUnfinalizedDevnet` escape hatch; it is not a production reorg
  policy. The co-signer HTTP surface is opened only after one complete scan; during every later scan
  and after a transient poll failure, API signing and timer actions stay inhibited until a complete
  scan succeeds. Emits normalized `ChainEvent { kind, channelId, args, blockNumber, blockHash,
  txHash, logIndex }` and rejects a log whose block hash differs from the canonical block query.
- `api-client.js` — typed wrapper over the `api/` endpoints (co-signer side) / the delegate uses it
  to reach the co-signer. Adds retries with backoff, idempotency keys, and timeout handling.
- `cli.js` — `execFile('channel_member', argv, { cwd: chDir(ch), env })` with the same env
  conventions as the relay (`INTMAX_CHANNEL`, `CLOSE_*`, `CLAIM_*`, `PW_RECIPIENT`,
  `POST_CLOSE_SOURCE_TX`). Co-signer only.
- `wallet.js` — WASM session wrapper (`wallet_*`). Delegate only. Holds secrets in memory; never
  serializes private key material, with one exception: the withdrawal-claim circuit does not fit
  WASM, so `withdrawalClaim` exports a claim delegation (slot view + the slot's Regev key pair) to
  `claim-prover.js`, which runs `channel_member prove-claim-delegation` on this host from a 0600
  file removed when the prover exits. Only the public descriptor and MLE/WHIR proof come back.
- `store.js` — durable JSON state per channel (cursor, tickets, pending intents, seen-nonce sets,
  alert log). Crash-safe (write-tmp-then-rename). The co-signer's authoritative channel state stays
  in `cli_state.json` (owned by the CLI); `store.js` holds only loop/orchestration metadata.
- `policy.js` — configurable thresholds (rate limits, max in-flight, amount caps, grace/challenge
  timers) and the **decision functions** the branches consult.
- `log.js` / `alert.js` — structured logging + an alert sink (stderr + optional webhook) for
  abnormal-flow escalations. Security alerts are never silently swallowed.
- `token-registry.js` — multi-token DISPLAY metadata (detail2 §N-1/§N-7). Loads + validates the
  per-deployment `tokens.json` manifest, verifies every entry against the rollup's set-once
  `tokenAddressOf(uint32)` getter, and consumes observed `TokenRegistered` events. See §2.5.

### 2.5 Token display metadata (`tokens.json`, detail2 §N-1/§N-7, TM-10b)

**Security contract.** Symbol / name / decimals carry **ZERO authority**. The authoritative token
identity is the BASE `token_index` — proof-bound in the circuits (the H1-signed `token_registry`,
TM-9) and set-once on-chain in `IntmaxRollup.tokenAddressOf(uint32)` (TM-10b). Mislabelling a
worthless token "USDC" is a **user-funds attack**, so metadata is served **only** for entries whose
manifest address was read back equal from `tokenAddressOf`. Everything else is served with `null`
metadata and the UI falls back to the raw base index.

**Manifest** (`node/tokens.example.json` is the template; the live copy ships alongside
`channel_backing.json`, one per deployment):

```json
{
  "chainId": 11155111,
  "rollup": "0x…",
  "tokens": [
    { "tokenIndex": 0, "symbol": "ETH",  "name": "Ether",    "decimals": 18, "address": null, "native": true },
    { "tokenIndex": 5, "symbol": "USDC", "name": "USD Coin", "decimals": 6,  "address": "0x…" }
  ]
}
```

**Validation is fail-closed and rejects the WHOLE FILE** (never "skip the bad entry" — a
partially-accepted file is exactly how a mislabelled token slips through):

| Rule | Rejects |
| --- | --- |
| root keys ⊆ {chainId, rollup, tokens}; entry keys ⊆ {tokenIndex, symbol, name, decimals, address, native} | typo'd keys silently defaulting |
| `chainId` positive integer; `rollup` non-zero 20-byte hex | a manifest not pinned to a deployment |
| `tokens` non-empty, ≤ 64 entries | unbounded operator input |
| `tokenIndex` integer in `[0, 2^32-1]`, **unique** | two entries claiming one base index |
| at most one `native: true`, and it must be `tokenIndex 0` with `address: null` | a fake "native" asset |
| `tokenIndex 0` **must** be `native: true` | an ERC-20 label on the contract-reserved ETH index |
| non-native `address`: 20-byte hex (checksummed or lowercase), **not** the zero address, unique | a zero address spuriously "matching" an unregistered index |
| `decimals` integer in `[0, 36]` | amounts misrendered by orders of magnitude |
| `symbol` `^[A-Za-z0-9][A-Za-z0-9._+-]{0,15}$`, `name` `^[A-Za-z0-9][A-Za-z0-9 ._+()-]{0,63}$`, no leading/trailing space | control chars, whitespace-only, homoglyph/RTL and `< > & " ' \` \\` injection into the wallet UI |
| duplicate `symbol` (case-insensitive) | two entries both claiming to be "USDC" |

**Verification policy** (`verifyAgainstChain(rpcUrl, rollupAddress)` — a CONTRADICTION is fatal, a
mere ABSENCE of information is not):

| Observation | Outcome |
| --- | --- |
| manifest `rollup` ≠ the rollup this node talks to | **throw** — refuse to start |
| manifest `chainId` ≠ `eth_chainId` | **throw** — refuse to start |
| `tokenAddressOf(idx)` == manifest address | `verified: true` — metadata served |
| `tokenAddressOf(idx)` ≠ manifest address (both non-zero) | **throw** — refuse to start (the mislabelling hazard itself) |
| `tokenAddressOf(idx)` == 0 (not registered yet) | `verified: false` + `TOKEN_UNREGISTERED` warn |
| read failure (RPC down / malformed) | `verified: false` + `TOKEN_VERIFY_READ_FAILED` warn |
| `tokenIndex 0` (native) | `verified: true` with no read — index 0 is native ETH by contract construction (`registerToken` reverts `TokenIndexZeroReservedForEth`) |

**Observed `TokenRegistered`** (co-signer `CHAIN_OBSERVE`, delegate pre-branch hook) is
**observational only** — no write path, no new entries, never throws (a throw would wedge the
watcher cursor). Event from a different rollup → ignored; matches an unverified entry → promoted to
verified; contradicts an entry → `TOKEN_REGISTRY_CONTRADICTION` at **error** level and that entry's
metadata is withdrawn (a contradiction means a set-once violation on-chain or the wrong rollup).

**Config:** `tokensManifest` (path, relative to `node/`) or an inline `tokens` object;
`TOKENS_MANIFEST` in the env overrides both. Nothing configured is a valid state — the node then
holds no metadata and everything is served as raw base indices.

### 2.3 Persistence & idempotency
- Every externally-visible action (cosign, on-chain submit) is keyed by a **deterministic action
  id** (e.g. `tx_hash`, `close_intent_digest`, `(channel, state_version)`), recorded before and
  after execution, so a crash-restart never double-acts. This complements the CLI replay ledgers.
- The loop is **resumable**: on boot it (a) loads cursors/tickets, (b) backfills chain events, (c)
  reconciles against contract getters, (d) resumes any in-flight ticket from its last step.

### 2.4 Configuration (`node/config.example.json`)
`{ rpcUrl, chainId, channels:[{id, rollup, manager, verifier, workDir}], account,
confirmations, allowUnfinalizedDevnet, role:"cosigner"|"delegate", coordinatorApiBaseUrl,
cosignerApiBaseUrl, pollIntervalMs, tokensManifest,
cosignerHost, cosignerPort, cosignerMaxBodyBytes, policy:{...},
keys:{seedSource} }` (`tokensManifest` → §2.5).
Secrets (deposit key, delegate seed, and the `account.recipient` EVM key used only for
`requestCloseAsParticipant`) come from env / gitignored files, never from this file — consistent
with the repo's key-handling rules. The last is `INTMAX_DELEGATE_L1_PRIVATE_KEY`; startup rejects a
configured key whose address differs from the signed recipient.

The signing HTTP service binds `127.0.0.1` by default and caps request bodies at 1 MiB. Every POST
must be `Content-Type: application/json` (415 otherwise), so a browser on the signer's host cannot
reach a signing route with a preflight-free cross-origin POST. Binding
`cosignerHost` to any non-loopback address is fail-closed unless
`INTMAX_COSIGNER_BEARER_TOKEN` is at least 32 characters; delegates use the same environment
variable. A remote deployment must additionally protect that bearer in transit with TLS, a VPN,
or a trusted local TLS reverse proxy. The co-signer's coordinator hop uses the distinct
`INTMAX_API_TOKEN`; it is never replaced with the peer bearer. Request artifacts are action-id
scoped, so two requests or processes cannot overwrite one another's CLI inputs.

---

## 3. Co-signer node (`node/cosigner/`)

### 3.1 Responsibilities
- Serve `cosign` / `cosign-refresh` / `inter-channel` / `burn` / deposit-import requests, each
  gated by the CLI's fail-closed verification **plus** loop policy.
- Watch the chain and keep each channel's lifecycle state reconciled (Active / ClosePending /
  Closed / PartialWithdrawalPending).
- Drive co-signer-owned on-chain actions: deposit import, settlement deploy, and the close-game
  steps it is responsible for.
- Detect and respond to abnormal/adversarial situations: invalid peer txs, stale or unauthorized
  closes, equivocation attempts, replay, and quota abuse.

### 3.2 Main loop (single-threaded supervisor, per tick)
```
boot: load config → load cursors/tickets → backfill chain events → reconcile getters → resume tickets
loop forever:
  ev = await next( chainEvents ∪ apiRequests ∪ timers )      // unified, ordered queue
  ch = ev.channelId
  with channelLock(ch):                                       // serialize per channel (matches relay)
    switch classify(ev):
      ── NORMAL ────────────────────────────────────────────
      case PEER_TX_REQUEST:        handleCosign(ev)           // 3.3
      case PEER_REFRESH_REQUEST:   handleCosignRefresh(ev)
      case PEER_INTER_REQUEST:     handleInterChannel(ev)
      case PEER_BURN_REQUEST:      handleCosignBurn(ev)
      case CHAIN_DEPOSITED:        handleDepositImport(ev)    // 3.4
      case CHAIN_BLOCK_FINALIZED:  refreshAnchors(ev)
      case SNAPSHOT_POLL:          publishSnapshot(ev)
      ── OWN ACTIONS ───────────────────────────────────────
      case TIMER_SETTLE_DUE:       driveCloseStep(ev)         // 3.5
      case TIMER_PW_FINALIZE_DUE:  drivePwFinalize(ev)
      ── ABNORMAL ──────────────────────────────────────────
      case INVALID_REQUEST:        rejectAndScore(ev)         // 3.6
      case CHAIN_CLOSE_REQUESTED:  onCloseObserved(ev)        // 3.7 (may → challenge/cancel)
      case CHAIN_CLOSE_SUBMITTED:  onCloseIntentObserved(ev)
      case CHAIN_PW_SUBMITTED:     onPartialWithdrawalObserved(ev)
      case ATTACK_SUSPECTED:       enterDefensiveMode(ev)     // 3.8
  persist(cursor, tickets, scores)
```
`classify` is a pure function of the event and the channel's reconciled state. Unknown/ambiguous
events route to `ATTACK_SUSPECTED` (fail-closed), never silently dropped.

### 3.3 NORMAL — checking peers' txs & co-signing
For each `cosign`-family request (intra send, refresh, inter-channel, burn):
1. **Pre-policy** (`policy.js`): per-sender rate limit, max in-flight per channel, amount sanity,
   and "is this channel Active?" (refuse if ClosePending/Closed). Reject → `INVALID_REQUEST`.
2. **Head-extension check**: the payload's `prev_digest` must equal the current committed head
   (the CLI also enforces this); a mismatch means a stale/racing client → ask it to re-import the
   snapshot (one retry), else reject.
3. **Delegate authorization (DLG-1)**: for delegate-sourced sends, the CLI verifies the BabyBear
   A11 hash-sig over the IMPA digest inside `cosign`; the loop additionally checks the sender slot
   is a registered delegate.
4. **Delegate to CLI** (the real gate): `channel_member cosign|cosign-refresh|cosign-inter-transfer
   |cosign-burn-send`. The CLI re-verifies the E-1/E-2 STARK, the transition, the replay ledgers,
   and produces the N-of-N signed next state. **The loop never signs anything itself.**
5. **Post-checks**: confirm the returned state advances `state_version` by exactly 1, conserves the
   channel fund, and that `verify_all_signatures` passed (CLI guarantees; loop asserts on the
   returned snapshot). On any inconsistency → do not publish, raise `ATTACK_SUSPECTED`.
6. **Publish** the new snapshot (so peers re-import) and update tickets. Idempotent on the payload's
   `tx_hash`/digest.

Inter-channel specifics (two phases since 2026-12-18): `cosign-inter-transfer` signs and commits
the SOURCE debit and only validates the destination's credit; the destination imports later with
`cosign-inter-credit`, which its signer allows only after it reads on L1 that the source block is
posted. No path trusts a request-body signed state (CRITICAL-1): the pending-credit package the
first command writes is re-verified from scratch against L1 by the destination's signer. The
co-signer daemon drives both: the request handler runs the first command, and the timer tick
(`cosigner/inter-credit.js`) presents every package in its channel's `pending_inter_credits/` to
`cosign-inter-credit` again (exit 3 = not posted yet, kept; a refusal is logged and kept; back-off
`INTMAX_INTER_CREDIT_RETRY_MS`, default 30 s). The package reaches the destination's directory
only when both channels are served from one working tree (`../ch<destination>/`); delivering it
to a destination served elsewhere is not built.

### 3.4 NORMAL — deposit import (A20 / W7)
On a finalized `Deposited(recipient, amount, …)` for a backed channel, this handler forwards ONLY
the observed transaction hash — never an amount, depositor or token index. The CLI does the
verification (doc/tasks/deposit-import-threat-model.md):
1. `channel_member cosign-l1-deposit-import <slot|auto> <tx_hash> <rpc_url>` reads the `Deposited`
   log from that transaction and requires it to come from the channel's own rollup, for the
   channel's own `deposit_recipient`, with enough confirmations, and unambiguously (0 or >1
   matching logs are refused).
2. The credited slot is bound to the on-chain depositor's B-1b exit address; `auto` resolves it.
3. The CLI's consumed-deposit ledger refuses a replay of the same L1 deposit.
4. → 2-step fund-import + bundle-apply, N-of-N verified. Advance the ticket `l1_done → import_done`.
4. Publish the updated snapshot. If import fails, leave the ticket at `l1_done` for retry (the
   channel is still joinable with prior balance).

### 3.5 OWN ACTIONS — close-lifecycle automation the co-signer drives
Driven by timers + tickets (W10/W8), each step idempotent and gated on contract getters:
- `settlement/deploy` (once per channel, idempotent).
- Deposit/partial-withdrawal: `pw-submit` → after grace `pw-finalize` (timer
  `TIMER_PW_FINALIZE_DUE` fires when `block.timestamp ≥ deadline`).
- Cooperative close: `close --CLOSE_REQUEST_ONLY` → wait grace → `close --CLOSE_SKIP_REQUEST`
  (submit intent) → wait challenge window → `settle`
  (`finalizeCloseGuarded(bytes32,uint64)`) → per-member `claim`. Request/finalize calldata is
  pinned to a hash-authenticated durable close era before signing.
- All timers are derived from on-chain values (`getPendingClose().challengeDeadline`,
  `closeRequestedAt + grace`) re-read each tick — never from local clocks alone.

### 3.6 ABNORMAL — invalid requests & scoring
A request that fails any pre-policy or verification step is:
1. Rejected with a precise error (4xx) — never partially applied.
2. Scored against the sender (`policy.scoreInvalid`). Crossing a threshold → temporary refusal
   (back-pressure) for that sender + an alert. This is anti-griefing, not a soundness control
   (soundness is the CLI/contract gate); it is documented as such.
3. Logged with the offending payload digest for forensics.

### 3.7 ABNORMAL — close observed on-chain (defensive close game)
The co-signer continuously reconciles `getPendingClose()` against its own latest co-signed head.
On `CloseRequested` / `CloseSubmitted` / `SpecialCloseSubmitted`:
- **Legitimate cooperative close** (it matches a close this operator initiated): advance the
  ticket; continue the W10 timeline.
- **Stale close** (the pending close froze an *older* `(epoch, state_version)` than the operator's
  latest N-of-N head): the operator holds a strictly-newer signed state ⇒ two lawful responses.
  `policy.staleCloseResponse` (`replace`, the default, or `cancel`) names the one tried first; the
  other is the fallback, and a failed response never stops the chain watcher (the timer retries
  with a 60 s .. 15 min backoff until the close is no longer pending):
  - **Replace (A29, formerly "challenge")** — `close` with `CLOSE_SKIP_REQUEST=1` and
    `CLOSE_REQUIRE_LATEST_HEAD=1` re-submits the intent for the newest head; the manager enforces
    monotonic `(epoch, version)` via on-chain `_isNewer`. Possible only when that head is backable
    on L1. When it is not, the CLI prints `close-head-refusal: {"code":"LatestHeadNotBackable"}`
    before proving and the daemon cancels instead.
  - **Cancel (A30)** — `cancel-close` proves the members kept operating at a higher version and
    returns the channel to Active, opening the thaw in which the withheld block can post. The CLI
    reads the pending close from `getPendingClose()`, so the close need not be one this host
    submitted. `CancelTooEarly` defers it to the L1 time the Manager names;
    `CloseAlreadyCancelledOnce` leaves only a replacement by the newest backable head.
- **Unrecognized / unauthorized close** (digest matches no head the operator can reconstruct, or
  member-set mismatch): the on-chain verifier already binds `registeredMemberSetCommitment()`, so a
  forged member set cannot pass; the loop nonetheless raises `ATTACK_SUSPECTED`, alerts, and (if a
  newer head exists) challenges/cancels. If no newer head exists and the close is genuine, it is a
  legitimate exit — the operator proceeds to settle/claim.

### 3.8 ABNORMAL — partial-withdrawal & attack detection
- On `PartialWithdrawalSubmitted` not initiated by this operator while it holds a newer head:
  v1 cannot cancel a PW (A45 era-fence is unsatisfiable — see API-DESIGN); the loop **alerts and
  records** and, if the PW is itself invalid, relies on the manager's gates. (Seam left for A45
  once the PW-cancel era model exists.)
- `FraudConfirmed` (rollup) → enter defensive mode: freeze new co-signing for the affected channel,
  alert, and require operator acknowledgement before resuming.
- Attack heuristics → `ATTACK_SUSPECTED`: repeated head-mismatch storms, replay attempts
  (tx_hash already in `spent/applied` ledgers), signature-count anomalies, member-set-commitment
  drift vs `registeredMemberSetCommitment()`, and unexpected status transitions. Defensive mode =
  stop co-signing that channel, keep watching, alert; only an operator (or a clear getter-based
  all-clear) resumes.

### 3.9 Co-signer state machine (per channel)
```
ACTIVE ──CloseRequested(self)──▶ CLOSE_PENDING ──submit-intent──▶ CLOSE_SUBMITTED
   │                                                                  │
   │◀──cancel-close (A30, newer head)─────────────────────────────────┤
   │                                            challenge (A29) ▲      │
   │                                                                  ▼
   │                                                       CHALLENGE_WINDOW
   │                                                                  │ guarded finalize
   ▼                                                                  ▼
DEFENSIVE (attack)                                                 CLOSED ──claim/pull──▶ SETTLED
```
PartialWithdrawal is an orthogonal sub-state on ACTIVE
(`PW_PENDING → settle_pending → settle_done`). Any state can transition to `DEFENSIVE` on
`ATTACK_SUSPECTED`.

---

## 4. Delegate account (`node/delegate/`)

### 4.1 Responsibilities
- Maintain a synced view of its channel (snapshot import, balance decryption).
- Build and submit its own transactions (intra send, inter-channel send, burn) with real ZKPs,
  then **verify** the co-signed result before treating funds as moved.
- Refresh its ciphertext when required (`canSend == false`).
- Freeze unilaterally and, from the public backing archived before head acceptance, produce/publish
  the close proof without exposing any secret. After terminal funding has been validity-finalized
  and atomically materialized for the Manager, produce/submit its finalized withdrawal claim with
  the local Regev secret and pull the exact nullifier-scoped credit.
- Detect co-signer misbehavior (withholding, equivocation, serving a non-extending head) and
  escalate to an on-chain exit.

### 4.2 Main loop
```
boot: load config + seed → wallet_keygen[_seeded] → import latest snapshot → reconcile chain
loop forever:
  ev = await next( chainEvents ∪ userIntents ∪ timers )
  with accountLock:
    switch classify(ev):
      ── NORMAL ────────────────────────────────────────────
      case SNAPSHOT_UPDATED:    importAndVerify(ev)          // 4.3
      case CHAIN_DEPOSITED:     awaitImportThenSync(ev)
      case BALANCE_POLL:        decryptAndReport(ev)
      ── OWN TX ────────────────────────────────────────────
      case INTENT_SEND:         doSend(ev)                   // 4.4
      case INTENT_INTER_SEND:   doInterChannelSend(ev)
      case INTENT_BURN:         doBurn(ev)                   // 4.5
      case NEED_REFRESH:        doRefresh(ev)                // 4.4 (pre-send)
      ── ABNORMAL ──────────────────────────────────────────
      case COSIGN_INVALID:      onCosignInvalid(ev)          // 4.6
      case COSIGNER_WITHHOLDING:onWithholding(ev)            // 4.6
      case CHAIN_CLOSE_SEEN:    onCloseSeen(ev)              // 4.7
      case CHAIN_FINALIZED:     onChannelFinalized(ev)       // 4.7 (claim / post-close)
      case EQUIVOCATION:        enterExitMode(ev)            // 4.8
  persist(localState)
```

### 4.3 NORMAL — sync & verify the head
- `GET snapshot` (or react to a `SNAPSHOT_UPDATED` notification) → `wallet_import_channel` →
  verify all N member signatures and structural integrity (the WASM importer fails closed on a bad
  signature). Decrypt own balance (`wallet_balance`) and compute `canSend` (false if pending
  homomorphic adds require a refresh).
- **Monotonicity check**: the imported head must not regress `(epoch, state_version)` vs the last
  one the delegate accepted. A regression ⇒ `EQUIVOCATION` (4.8).

### 4.4 OWN TX — intra send & refresh
```
ensureSendable:
  if !canSend: doRefresh()                                   // mandatory before send
doSend:
  payload = wallet_send(recipient_slot, amount)              // E-1 STARK + A11 hash-sig (local proving)
  resp    = POST cosign(payload)                             // co-signer N-of-N
  verifyCosigned(resp):                                      // 4.6 gate — BEFORE trusting it
    - all N member sigs valid (wallet_cosign/local verify)
    - extends the exact head we sent against (prev_digest match)
    - amount/recipient/nonce equal what we built
    - state_version == prev+1, fund conserved
  wallet_finalize(resp)                                      // commit locally only after verify
doRefresh:
  rp   = wallet_refresh()                                    // RefreshAir proof
  resp = POST cosign-refresh(rp)
  verifyCosigned(resp); wallet_finalize(resp)
```
On a "does not extend the current head" rejection: re-import snapshot and retry once (W3 branch);
a second failure ⇒ `COSIGNER_WITHHOLDING` or a genuine race — escalate per policy.

### 4.5 OWN TX — inter-channel send & burn (partial withdrawal)
- **Inter-channel (W4):** refresh (always required) → `wallet_send_inter_channel(to_channel,
  to_slot, amount, dest_recipient)` → `POST inter-channel/send { debitPayload, transferDescriptor }`
  → verify `sourceHead` → finalize (the response's `credit.status` is `pending`: the destination
  imports after the source block is posted on L1). Bulk (W5/A15) is out of scope.
- **Burn / partial withdrawal (W8):** refresh if needed → `wallet_burn_send(amount, l1_address)` →
  `POST partial-withdrawal/burn` → verify cosigned burn + ticket → finalize. Settle phase
  (`partial-withdrawal/submit` then `finalize`, or combined `settle`) is co-signer-driven; the
  delegate polls the ticket and the `PartialWithdrawalFinalized` / `NativeWithdrawn` events, then
  confirms its L1 receipt.

### 4.6 ABNORMAL — co-signer result rejection / withholding
- **`COSIGN_INVALID`** (the cosigned result fails any check in `verifyCosigned`): treat as a
  protocol violation. Do **not** finalize. Snapshot the evidence (the bad response + the payload),
  alert, and switch to **exit mode** (4.8) — the delegate must assume the co-signer is faulty and
  recover funds on-chain rather than continue.
- **`COSIGNER_WITHHOLDING`** (no response / repeated non-extending heads / timeout): retry with
  backoff up to `policy.maxCosignRetries`; on exhaustion, escalate to exit mode. Withholding is a
  liveness attack; the exit path (partial/full withdrawal) is the censorship-resistant recourse.

### 4.7 ABNORMAL — close seen / channel finalized (exit-liveness)
- **`CHAIN_CLOSE_SEEN`** (someone submitted a close): the delegate verifies the pending close's
  `(epoch, state_version)` against its own latest accepted head.
  - If the close froze a **stale** state and the delegate holds (or can obtain from the co-signer)
    a newer N-of-N head, it asks the co-signer to challenge/cancel; if the co-signer is the
    suspected adversary, the delegate falls back to its own exit (it cannot challenge with a member
    signature it does not hold, so it proceeds to claim against whatever close finalizes, using its
    own decryption ZKP — exit-liveness, detail2 H-2 §3.5.4).
  - If the close is **legitimate**, the delegate prepares to claim after finalization.
- **`CHAIN_FINALIZED`** (`CloseFinalized`): the delegate claims its slot balance independently of
  any other member. The node loads the archived WASM-authenticated snapshot whose digest the
  manager finalized, re-imports it through WASM, and invokes `wallet_withdrawal_claim` once per
  positive token slot. WASM rechecks the finalized state digest, H1, and canonical close state-id,
  derives the amount by Regev decryption, self-verifies the inner and MLE/WHIR proofs, and returns
  no secret material. JavaScript re-decodes all 50 public inputs before submitting the exact ABI.
  The production terminal-funding path creates the Manager's proof-bound Rollup credit from an
  already N-of-N signed terminal child. Its publisher atomically materializes a complete native or
  ERC-20 lane, then permissionlessly calls `pullChannelFunds` / `pullChannelTokenFunds` for exactly
  the finalized channel cap before pulling the recipient's own nullifier-scoped credit.
  Transaction hashes and per-token progress are persisted before
  receipt waits; dropped/reverted transactions become retryable, while pending/mined hashes are
  not blindly resent. Exit completion accepts only this manager's finalized `WithdrawalClaimed`,
  matching the saved payout transaction hash, accepted claim, token, recipient, and exact amount;
  channel-less rollup credit/withdrawal events cannot complete an exit. The old `close/claim` REST
  route is compatibility-only. Post-close claims are
  disabled on-chain: a closeable state has already applied the incoming transfer to the ordinary
  slot balance, so a second post-close credit would be a double claim.

### 4.8 ABNORMAL — equivocation & exit mode
- **`EQUIVOCATION`**: the delegate observed two conflicting heads at the same `(epoch,
  state_version)` signed by the members, or a head regression, or a cosigned result contradicting a
  prior finalized one. This is unambiguous member misbehavior. Action: stop sending, persist the
  conflicting evidence (both signed states — a publishable fraud proof), alert loudly, and enter
  **exit mode**.
- **Exit mode**: the delegate stops all sends and immediately derives the depth-10 participant path
  from its WASM-verified snapshot. With `INTMAX_DELEGATE_L1_PRIVATE_KEY` it verifies the manager's
  immutable root/count and submits guarded `requestCloseAsParticipant` calldata from the exact
  leaf-bound recipient. The exact freeze nonce, monotone cancel floor and durable checkpoint are
  journaled before the outbox signs. Guarded finalization additionally pins the manager-lifetime
  `closeRequestGeneration`, preventing a cancelled raw transaction from targeting a later era.
  Exit mode is sticky until every positive finalized token balance is paid on L1. Close-intent and
  withdrawal-claim proving/submission are delegate-owned from the archives committed before head
  acceptance. Publication and exact fund-pull legs are permissionless once the terminal child and
  its proof artifacts exist. Section 6.3 records the remaining pre-authorized terminal-child and
  producer-witness availability requirement; fresh N-of-N cooperation after failure is not called
  unilateral exit.

### 4.9 Delegate state machine
```
SYNCED ──intent──▶ PROVING ──cosign──▶ AWAIT_COSIGN ──verify ok──▶ FINALIZED ─▶ SYNCED
   │                                        │ verify fail / withhold
   │                                        ▼
   │                                    EXITING ──burn/claim──▶ EXITED
   ▼
NEEDS_REFRESH ─(refresh+cosign)─▶ SYNCED
Any state ──equivocation/close-against-us──▶ EXITING
```

---

## 5. Cross-cutting concerns

### 5.1 Security model (per CLAUDE.md)
- **The node programs are orchestrators, not crypto.** Every soundness property is enforced by the
  CLI verification, the WASM importer/verifier, and the on-chain manager/verifier. The loops add
  policy and liveness, and must never weaken a check to "make progress."
- **Fail-closed default**: ambiguous classification → abnormal branch; failed verification → no
  publish/finalize; unknown event → `ATTACK_SUSPECTED` / evidence capture.
- **Key handling**: co-signer member keys are derived in the CLI process; the delegate seed lives in
  the WASM session. Neither leaves its process, enters logs, or is sent over the wire. On-chain
  signing uses the deposit key via `cast`/forge exactly as today (env-expanded by the shell, never
  echoed). No secret in config files.
- **Adversarial review obligation**: before implementation, an attacker subagent enumerates
  malformed inputs, transcript/Fiat-Shamir manipulation, evaluation-point reuse, batch-opening
  forgery, missing domain separation, and replay — separate from the implementer (CLAUDE.md §2).

### 5.2 Failure, idempotency, restart
- Each branch is a pure function of (event, reconciled on-chain state, persisted tickets); replaying
  an event is safe. Action ids dedupe externally-visible effects.
- On boot: load cursor → backfill+reconcile → resume tickets from last step → only then accept new
  requests/intents.
- Heavy operations (close/claim/withdraw proving, minutes; GB memory) run under the per-channel
  lock and surface progress via tickets so a restart resumes rather than restarts.

### 5.3 Observability
- Structured JSON logs with `{channel, branch, actionId, result}`; an alert sink for every abnormal
  branch (security alerts are mandatory, never suppressed to reduce noise — CLAUDE.md).
- A read-only status endpoint/CLI per program: current per-channel state-machine node, ticket
  states, last processed block, score table, and any active defensive/exit mode.

### 5.4 Testing plan (falsifiable)
- **Unit**: `classify` truth table (every event×state → expected branch), policy thresholds,
  cursor/backfill, idempotency (replay an action id ⇒ no second effect).
- **Integration (anvil)**: drive the full happy path (join → deposit → send → inter-send → partial
  withdrawal → cooperative close → claim) end to end through both programs.
- **Adversarial**:
  - Co-signer: feed invalid/tampered payloads, replayed tx_hashes, non-extending heads, a stale
    close on-chain (expect challenge/cancel), a forged member set (expect on-chain reject + alert).
  - Delegate: co-signer returns a tampered cosigned state (expect `COSIGN_INVALID` → exit), withholds
    (expect retry→exit), equivocates (expect fraud evidence + exit), closes against a stale state
    (expect independent claim).
- **Restart/chaos**: kill each program mid-ticket and at each branch boundary; assert no
  double-cosign, no double-spend, no missed event, correct resume.
- Each test documents *what security property it proves*, not just the mechanical assertion.

---

## 6. File layout & milestones

### 6.1 Proposed layout
```
node/
  DESIGN.md                 # this document
  config.example.json
  common/  chain-watcher.js  api-client.js  cli.js  wallet.js  store.js  policy.js  log.js  alert.js
  cosigner/  index.js  loop.js  branches/{cosign,deposit,close,abnormal}.js  state-machine.js
  delegate/  index.js  loop.js  branches/{sync,send,inter,burn,exit,claim}.js  state-machine.js
  test/  classify.test.js  integration.anvil.test.js  adversarial.test.js  restart.test.js
```

### 6.2 Milestones
1. **M0 — common infra**: chain-watcher (events + cursor + backfill), api-client, cli/wallet
   wrappers, store, config. Tests: cursor/backfill/idempotency.
2. **M1 — co-signer normal flow**: cosign/refresh/inter/burn branches + deposit import + snapshot
   publish + the per-channel state machine. Integration happy path.
3. **M2 — delegate normal + own-tx**: sync/verify, send/refresh/inter/burn with `verifyCosigned`.
   End-to-end happy path through both programs on anvil.
4. **M3 — abnormal flows**: invalid-request scoring, defensive close game (challenge/cancel),
   delegate exit mode (withholding/equivocation/independent per-token claim). Adversarial +
   restart suites. Attacker-subagent review before merge.
5. **M4 — hardening**: input validation, rate limits, observability/status surface, ops docs.

### 6.2.1 M4 adversarial review — findings & resolutions (implemented)
An independent subagent (not the implementer) audited the orchestration layer. All
CRITICAL/HIGH and the actioned MED findings were fixed; re-audit confirmed:
- **C1/C2/M3** (close game compared our *own* persisted intent; event args never decoded — the
  hand-written event signatures were wrong so topic0 never matched): `common/chain-watcher.js`
  rebuilt on an `ethers.Interface` from the EXACT contract event fragments (decodes args by name);
  `cosigner/branches/close.js` now reads the authoritative on-chain `getPendingClose()` and decides
  "ours" by `close_intent_digest`, so a stale *foreign* close triggers challenge/cancel.
- **H4/H5** (delegate `verifyCosigned` recipient bypass + missing amount/nonce; inter/burn finalize
  skipped crypto re-verify): `delegate/verify.js` makes the tx echo mandatory and checks
  recipient+amount+nonce; `delegate/branches/owntx.js` calls `wallet.cosignVerify` before every
  `finalize`.
- **H2/H1** (actionId `.length` collisions; non-atomic dedup): content-addressed sha256 action ids
  that refuse a missing binding; gate on `claimAction` (atomic), `releaseAction` on failure so a
  failed cosign is retryable while a success stays deduped.
- **H3** (per-batch cursor → silent event loss): per-BLOCK cursor advance; dispatch rethrows
  chain/timer errors so the cursor never passes an unprocessed block.
- **M5/M6** (delegate marked EXITED on a co-signer API 200; one-shot recovery): EXITED now requires
  this manager's finalized `WithdrawalClaimed`, matching the accepted claim, saved payout tx,
  recipient, token, and amount; recovery is retryable.
- **M2** (unknown chain event froze the channel): unmapped chain kind → `CHAIN_OBSERVE`.
- **L1** (flag injection): deposit args shape-validated before becoming CLI argv.
A re-audit then flagged residuals, all fixed in a second round:
- **MED-1 (highest value)**: the `getPendingClose()` getter ABI was a wrong 6-field tuple (would
  decode positionally → garbage, silently degrading C1). Replaced with the EXACT 17-field
  `PendingClose` struct, verified by a decode test (`finalEpoch`/`finalStateVersion` land at the
  right positions).
- **N1**: amount/nonce echo is now mandatory (not skippable by sub-field omission), matching the
  recipient check.
- **MED-2**: `getPendingClose`/event-args parsing returns `null` on non-finite values (no
  `compareVersion` throw).
- **MED-3**: a wedged watcher cursor now escalates to an ALERT after repeated consecutive failures
  (not just a warn).
- **MED-4**: `onCreditConfirmed` requires the credit to name OUR recipient (an absent/foreign
  recipient never clears the sticky exit).
These paths are covered by the Node regression suite, including `test/adversarial.test.js`.

### 6.3 Remaining availability and release-acceptance seams
- Transport for delegate→co-signer beyond REST (WebSocket push for `SNAPSHOT_UPDATED`?).
- Where the delegate obtains a *newer N-of-N head* to request a challenge when it suspects the
  co-signer (today only the co-signer can produce member signatures — documents the single-operator
  trust boundary; revisit under multi-operator).
- A45 PW-cancel remains blocked on the era-fence model; the co-signer's PW-defense branch is
  alert-only until then.
- Public close-proof withholding after an accepted head is closed in the local protocol: head
  acceptance is conditional on a content-addressed, native-verified and fsynced public-backing
  archive, and `public_close_prover` plus `public_close_publisher` recover from it without a
  coordinator. A release still needs a real public-chain restart/reorg acceptance run; mock and
  chain-31337 evidence are not that run.
- The production terminal withdrawal path now stages one complete N-of-N signed terminal child,
  validity-finalizes it before authoritative live settlement, builds the existing withdrawal/MLE
  artifacts, atomically materializes each complete asset lane through the immutable
  `CloseFundingMaterializer`, and pulls exactly the proof-bound per-channel cap. It does not enlarge
  or replace any proof. The signed terminal child must nevertheless already be obtainable under the
  channel's availability model: asking a newly hostile/offline co-signer for a fresh signature only
  after exit begins is not a unilateral-exit guarantee. This pre-authorization/exit-kit condition
  remains a protocol acceptance item until the signer workflow and recovery tests establish it.
- Browser/public claiming now pins Manager/Rollup/verifier/materializer identity, uses exact
  nullifier-scoped payouts, and semantically adopts permissionless wrapper/front-run transactions
  only from stable finalized receipts plus receipt-block getters. The fault-injection suite is
  local; production key custody and a real public-chain native/ERC-20 E2E with restart and reorg
  exercises remain mandatory release evidence.
