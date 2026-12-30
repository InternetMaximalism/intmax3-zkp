# Deploy runbook — INTMAX3 channel wallet demo (Sepolia + AWS EC2)

> **RELEASE STATUS (2026-09-03): NO-GO FOR PUBLIC VALUE.** MLE/WHIR V2 is integrated, but the
> independent cryptographic review and the other blockers in
> `doc/audit/audit30-08-2026-final-security-closure.md` are not closed. The Rollup's
> `releaseRuntime` guard is pinned to the deployment chain (the chain the MLE adapters were pinned
> to with `MLE_VERIFIER_CHAIN_ID`); local acceptance stays on 31337. Do not open deposits, post/finalize, withdraw,
> close, claim, or fund a channel on Sepolia/mainnet. Public-chain configuration may be used only
> in a non-broadcast simulation to inspect constructor/runtime identity. A local demo,
> test pass, or explicit `MLE_VERIFIER_CHAIN_ID` does not lift this containment.
>
> **Clean V2 cutover:** retire or resolve every V1 pending submission, bond, close, claim,
> deployment manifest and publisher journal under its original contracts. Never attach a V2
> adapter to old pending state or decode old tuple proof bytes as V2 compact bytes.

How to build and locally rehearse the two-channel payment-channel demo, plus historical
infrastructure notes. Live identifiers (EC2 IP, instance id, domain/URL, old on-chain addresses,
key paths) are in the **gitignored** `.claude/deploy-record.md`. Those records are not V2 release
authority and must not be copied into a new manifest.

## Architecture (historical EC2 topology; public funding blocked)
- ONE small EC2 (t4g.medium, arm64, eu-north-1) serves BOTH the static frontend AND the `/api`
  co-signing from a single origin over **HTTPS**, with **COEP/COOP** headers so the multi-threaded
  wasm proving works (SharedArrayBuffer needs a secure context + cross-origin isolation).
  → `wallet-relay-ec2.js`, run by systemd unit `intmax-relay` (User=root for :443 + cert read).
- TLS: a **nip.io** domain + **Let's Encrypt** (trusted cert, no warning). No CloudFront (the IAM user
  has S3+EC2 only; S3 alone cannot set COEP/COOP, and the wasm is a shared-memory build → S3 hosting
  is impossible. That's why everything is served from EC2.)
- The historical channels (**7 & 8**) each used a distinct Sepolia Rollup/deposit. They predate the
  V2 clean cutover and are not candidates for attachment or renewed funding.
- The heavy `setup-backing` (deposit + ~4GB balance proof) runs LOCALLY; only the cached backing
  artifacts ship to EC2, which only co-signs (light: a real init co-sign ≈ 2-8s, ~210MB).
- The `channel_member` signer binary is built locally for **linux/arm64 via Docker** (native on Apple
  silicon) — the EC2 box never compiles Rust.

## Prerequisites (paths; NEVER read the secret contents)
- AWS creds: `.claude/.apikey` (gitignored, `KEY=value` lines). Load: `set -a; . ./.claude/.apikey; set +a`.
  Scope: S3 + EC2 only, region **eu-north-1**. No CloudFront / SSM / other-region EC2.
- EC2 SSH key: `.claude/aws/intmax-signer.pem` (gitignored, chmod 600).
- Sepolia signer: import it once into Foundry's encrypted keystore with
  `cast wallet import intmax-testnet-operator --interactive`. Set
  `INTMAX_L1_ACCOUNT=intmax-testnet-operator`; never export a raw private key. For the
  non-interactive CLI/API, set `ETH_PASSWORD=/absolute/path/to/a/0600/password-file` (Foundry's env
  alias for `--password-file`); do not put the password text in an environment variable.
- Tools: docker + buildx, foundry (forge/cast), node 20, wasm-bindgen, rust nightly (rust-toolchain.toml).

## Build
```bash
# 1) signer binary for EC2 (linux/arm64) — native on Apple silicon, no emulation:
#    (build context stays the repo root `.`; the Dockerfile now lives under hosting/)
docker buildx build --platform linux/arm64 -f hosting/Dockerfile.signer --target bin \
  --output type=local,dest=./signer-bin .            # → signer-bin/channel_member (aarch64 ELF)

# 2) browser wasm — MUST use this script, NOT `wasm-pack` directly (Cargo.toml keeps crate-type rlib;
#    the script appends --crate-type cdylib at invocation). Output → pkg/ (run from repo root)
bash hosting/build-wallet-wasm.sh

# 3) local CLI (for the local relay) — the relay exec's it fresh each call, no relay restart needed:
cargo build --release --bins
```
`.dockerignore` excludes `.claude` (secrets!), target/, .git/, worktrees/ — keep it that way.

## Deploy to EC2
```bash
set -a; . ./.claude/.apikey; set +a            # only needed for aws CLI, not for ssh/scp
PEM=.claude/aws/intmax-signer.pem
H=ubuntu@<EC2_IP>                               # <EC2_IP> from .claude/deploy-record.md
O="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"
# ship whatever changed:
scp -i $PEM ${=O} signer-bin/channel_member       ${H}:relay/bin/channel_member   # if Rust changed
scp -i $PEM ${=O} pkg/intmax3_zkp.js pkg/intmax3_zkp_bg.wasm ${H}:relay/public/pkg/ # if wasm changed
scp -i $PEM ${=O} hosting/wallet/wallet-live.html ${H}:relay/public/index.html     # if frontend changed
scp -i $PEM ${=O} hosting/wallet/wallet-worker.js hosting/wallet/signature-release-ledger.mjs \
  hosting/wallet/wallet-outbox.js hosting/wallet/wallet-transactions.js ${H}:relay/public/  # index.html loads the last two
scp -i $PEM ${=O} hosting/wallet/wallet-relay-ec2.js hosting/wallet/pkg-assets.js hosting/wallet/security-headers.js ${H}:relay/
scp -i $PEM ${=O} node/common/token-registry.js   ${H}:relay/token-registry.js  # token metadata (§N)
ssh -i $PEM ${=O} $H 'chmod +x ~/relay/bin/channel_member; sudo systemctl restart intmax-relay'
```
Notes:
- Ship `wallet-worker.js` and `signature-release-ledger.mjs` together; the worker imports the
  module before initialization. A missing module prevents all wallet actions. For this release,
  rebuild and deploy the matching WASM package too: old proposal builders containing channel-state
  signatures are explicitly refused by the worker, not treated as unsigned delegate proposals.
- Browser member signatures are released only after a strict IndexedDB transaction stores the
  signer/channel/predecessor decision. Same-state retries reuse the exact saved signature. Keep
  this origin's browser data when restarting a member signer; clearing it, using another browser
  profile/origin, or restoring only its key does not carry the ledger across. Browser member use
  requires strict durable IndexedDB; ordinary unsigned delegate proposals do not use this ledger.
  This is a worker release boundary, not a restriction on consumers importing raw WASM directly.
- **zsh gotcha**: brace host paths as `${H}:relay/...` (bare `$H:relay` triggers the `:r` modifier);
  word-split option strings with `${=O}`.
- **Membership is durable across restarts** (the cosigner is the member registry). A restart does NOT
  wipe registered delegates/slots. To deliberately start fresh: `RESET_CHANNELS=1` in the unit/env.
- The frontend is served `no-store`. The wasm package is served content-addressed
  (`hosting/wallet/pkg-assets.js`): `/pkg/intmax3_zkp.js` is a `no-store` redirect to
  `/pkg/<hash>/intmax3_zkp.js`, and everything under `/pkg/<hash>/` is `immutable`. The prover
  thread pool re-fetches the package once per thread, so this keeps start-up to one alias request on a
  repeat visit instead of a round trip per thread (18 threads: ~21 s → ~0.04 s). A redeploy of `pkg/`
  changes the hash, so a normal reload picks it up and no stale wasm can run; no relay restart is
  needed for a `pkg/` change. A new binary is picked up on the next `/api` call (exec'd fresh).
- CLI-only change → just ship the binary + restart (no wasm/frontend rebuild).
- Update the Node public-close adapter and `public_close_publisher` binary together. The current
  adapter consumes native schema-3 completion (attestation/materialization included), and new
  delegate freezes require the binary's read-only `--check-readiness` mode. It prepares and reuses
  one exact-head proof bundle before freezing; a readiness error must not be bypassed by manually
  requesting close. Preserve the immutable snapshot/backing vaults, prepared bundles, signer
  outbox and destination inter-transfer recovery sidecars across restarts.

### Verify after deploy
```bash
D=https://<DOMAIN>                               # nip.io domain from .claude/deploy-record.md
curl -s $D/api/health                            # {"ok":true,"channels":[7,8]}
curl -s "$D/api/snapshot?channel=7" | python3 -c 'import sys,json;s=json.load(sys.stdin);print(s["record"]["delegateCount"])'
curl -s -o /dev/null -w "%{http_code}\n" -X POST -H 'content-type: application/json' -d '{}' "$D/api/inter/send?channel=7"  # 500 = route OK
```

## Local relay (fast iteration, no AWS)
```bash
node hosting/wallet/wallet-relay.js   # https://localhost:8000/wallet-live.html  (channels 7,8)
```
- First launch only: starts anvil (Prague) + `forge script script/Deploy.s.sol` (2 rollups) +
  `channel_member setup-backing` per channel (~90s). Cached backing in `wallet-live-work/ch{7,8}/`
  makes later launches instant.
- Durable membership across restarts (RESET_CHANNELS=1 to wipe). Serves the SAME `wallet-live.html`
  + `pkg/` from the repo dir, so editing them + a browser reload is the dev loop.
- **The local relay is a long-lived node process** — it does NOT hot-reload `wallet-relay.js`; restart
  it after editing the relay or adding an `/api` route (a stale process is the classic "Cannot POST
  /api/inter/send" 404 even though the on-disk file has the route).

## Co-signer key provenance (MANDATORY — do this BEFORE any channel is created)

`channel_member` **fails closed**: it refuses to run unless exactly one of
`INTMAX_COSIGNER_KEYFILE` (production) or `INTMAX_INSECURE_DETERMINISTIC_KEYS=1` (tests only) is
set. There is no default and no fallback. Setting **both** is a hard error, so a provisioned
production host cannot be silently downgraded to test keys.

**Why:** the co-signer keys used to be derived from a constant in this public repo, i.e. every
co-signer private key of every CLI/API channel was computable by anyone. Full analysis and the
required operational response for already-created channels: `doc/tasks/cosigner-key-provenance.md`.

```bash
# ONE TIME per deployment host. 0600, gitignored path, never echoed.
umask 077
openssl rand -hex 32 > .claude/cosigner.key       # .claude/ is gitignored (.gitignore:76)
chmod 600 .claude/cosigner.key                    # the CLI REFUSES any group/world-readable file
```
- **Back this file up to your secret store before creating any channel.** Keys are *derived* from
  it, so losing it makes every channel derived from it permanently unclosable (funds locked).
- Provision it on the EC2 relay too, and point the systemd unit at it:
  `Environment=INTMAX_COSIGNER_KEYFILE=/home/ec2-user/relay/.secrets/cosigner.key` (mode 600).
  `api/lib/cli.js` spreads `process.env` into the CLI child, so the service environment is enough.
- **NEVER** `cat`, echo, log, or commit this file, and never pass its *contents* on a command line.
- `INTMAX_INSECURE_DETERMINISTIC_KEYS` must **never** appear in a service unit, Dockerfile `ENV`,
  or `.env` on a deployed host — `api/lib/cli.js` would propagate it to every channel it creates.
- **Local anvil dev loop** (`hosting/wallet/wallet-relay.js`, `hosting/wallet/wallet-e2e.js`, the
  `node/` co-signer): export `INTMAX_INSECURE_DETERMINISTIC_KEYS=1` in *that shell only*. These
  spawners deliberately do not set it themselves, so a copy of the dev command pasted onto a real
  host fails loudly instead of silently creating a worthless channel.

## MLE/WHIR V2 deployment order (chain 31337 acceptance only)

The deployment boundary is configuration-first. Generate the proof-free V2 artifacts before any
Manager-dependent witness:

```bash
cargo run --release --locked --bin generate_e2e_fixture -- --mle-config-only
cargo run --release --locked --bin generate_withdrawal_fixture -- --mle-config-only
WD_OUT_PREFIX=close_ cargo run --release --locked --bin generate_withdrawal_fixture -- --mle-config-only
cargo run --release --locked --features close-fixture-bin \
  --bin generate_close_fixture -- --mle-config-only
cargo run --release --locked --features withdrawal-claim-fixture-bin \
  --bin generate_withdrawal_claim_fixture -- --mle-config-only
cargo run --release --locked --features post-close-claim-fixture-bin \
  --bin generate_post_close_claim_fixture -- --mle-config-only
cargo run --release --locked --features cancel-close-fixture-bin \
  --bin generate_cancel_close_fixture -- --mle-config-only
```

Deploy/predict six distinct circuit pairs—validity, withdrawal, close, withdrawal claim,
post-close claim and cancel close—where each pair is one `MleVerifierV2` core plus one immutable
`PinnedMleVerifierV2` adapter. `IntmaxRollup` constructor-pins the first two;
`ChannelSettlementVerifier` constructor-pins the ordered remaining four. There are no
`initialize*Vk` calls or initialized-latch read-backs. The production existing-Rollup attach reads
only the six config files plus authenticated `cli_reg_record.json`; it must not depend on
`close_lifecycle.json` or another proof fixture.

After obtaining the exact Manager address from the validated transaction plan/finalized read-back,
regenerate every full proof fixture in one batch with
`WD_RECIPIENT=<manager> WD_OUT_PREFIX=close_`. The only proof calldata and proof-DA representation
is the exact strict `.compactProof.bytes` stream (`MLEWHIR3`); no caller may encode the redundant
Solidity proof tuple. Full commands and acceptance gates are in
`doc/tasks/regen-and-redeploy-runbook.md`.

For an existing-Rollup settlement attach, the accepted post-library core sequence is exactly 13
transactions: materializer; four ordered `(core, adapter)` pairs; settlement verifier;
`registerChannel`; Manager; `registerSettlementManager`. The driver validates sender, chain,
contiguous nonce/order, raw constructor suffixes, all distinct addresses, finalized code hashes,
adapter/core chain pins and every config/circuit/WHIR/protocol/session digest before publishing
`settlement.json`.

`releaseRuntime` is confined to the chain the Rollup was deployed on (`deploymentChainId`, which
the constructor requires to equal both adapters' `allowedChainId()`); a public deployment needs the
explicit `MLE_VERIFIER_CHAIN_ID` opt-in at deploy time. That containment is not a release approval:
no production operator may open value on a public chain before the independent cryptographic
review, the full Rust/Solidity/DA/gas/size matrix, real public-chain acceptance, and closure of all
other final-audit NO-GO items.

### EIP-7825 per-transaction gas cap (measured 2026-10-15)

Fusaka's EIP-7825 caps every transaction at **2^24 = 16,777,216 gas** (live on Sepolia/Holesky;
scheduled for mainnet with Fusaka — confirm the deployment chain's status before deploying). The
20M envelope this repository was tuned for is above that cap. Execution gas measured in forge
(`evm_version = prague`, cold harness, checked-in wire-v3 fixtures; the tests print these as
`log_named_uint` under `forge test -vv`):

| transaction | execution gas | proof bytes | calldata intrinsic (+21k base) | execution + intrinsic | vs 2^24 | test |
|---|---:|---:|---:|---:|---|---|
| `IntmaxRollup.finalize` (1-block validity) | 14,741,933 | 129,996 | 2,029,740 | 16,771,673 | fits by ~5.5k | `MleFinalizeE2E` `test_gasEnvelope_eip7825_recordValidityEntryPoints` |
| `IntmaxRollup.finalize` (3-block lifecycle validity) | 14,799,659 | ~130 KB | ~2.03M | ~16.83M | **over by ~50k** | `WithdrawNativeE2E` (`finalize gas (lifecycle validity proof)`) |
| `IntmaxRollup.withdrawNative` (real withdrawal proof) | 14,841,064 | 129,748 | ~2.03M | ~16.87M | **over by ~90k** | `WithdrawNativeE2E` `test_withdrawNative_fullLifecycle` |
| `IntmaxRollup.fraudProof`, INVALID verdict (mutated proof) | 6,141,189 | 129,996 | 2,032,888 | ~8.17M | fits | `MleFinalizeE2E` `..._convictsWithinEip7825Budget` |
| `IntmaxRollup.fraudProof`, VALID verdict (no conviction) | 14,721,479 | 129,996 | 2,032,888 | ~16.75M | fits by ~23k | `MleFinalizeE2E` `..._validCanonicalRawDoesNotConvict` |
| `ChannelSettlementManager.submitCloseIntent` (real 103-PI close proof) | 17,057,210 | 131,716 | 2,057,964 | 19,115,174 | **over by ~2.3M** | `ManagerCloseGas` |
| adapter `verifyCompactPublicInputs` / `verifyCompact` alone | 14,446,270 / 14,420,008 | 129,996 | — | — | — | `MleFinalizeE2E` |

Consequences, as measured:
- `submitCloseIntent` cannot be sent on an EIP-7825 chain at all; `withdrawNative` and a
  multi-block `finalize` exceed the cap by tens of thousands of gas; a 1-block `finalize` and a
  non-convicting `fraudProof` fit with a margin of a few thousand gas that any calldata/storage
  variation can erase. A conviction (INVALID verdict, ~6.1M) fits comfortably.
- `MIN_MLE_VERIFY_GAS` was lowered from 25M to 8M (`IntmaxRollup.sol`) so that a fraud proof the
  classifier can evaluate is no longer refused as `FraudProofGasStarved` under the cap; starvation is
  still classified by the two-layer OOG detection, never as fraud (`RollupFraudHardening`,
  `RedTeamRound3Fraud` re-pinned at 8M).
- The fraud reward is now 90% of the OFFENDER's own forfeiture; stakes forfeited by other producers
  whose posts were truncated with the fraud go to the treasury, so an offender reporting its own
  fraud (from any address) always nets a loss (`PostingBond` `test_bond_selfReportNever...`).
- **Owner decision required before any public deployment on a capped chain:** reduce the verifier's
  cost below ~14.5M with margin (smaller WHIR profile / fewer queries), split verification across
  transactions (commit the proof, verify in a second call with a stored checkpoint), or accept that
  close submission is impossible there. None of these is implemented. The Sepolia record of
  2026-06-14 (`sepolia-smoke-runbook.md`) predates the current profile and the cap.

<details>
<summary>Historical pre-V2 Sepolia procedure (reference only; do not execute)</summary>

Everything in this collapsed section describes the retired mutable-VK/tuple-proof deployment. It
is preserved only as incident and infrastructure history.

## Public-testnet bring-up with the maintained relay (`wallet-relay.js`)

The public testnet runs the maintained relay (`hosting/wallet/wallet-relay.js`, the same pipeline
as the local devnet: exit kits, live registration, deposit import), not `wallet-relay-ec2.js`.
A public chain cannot deploy a channel's settlement stack inside a browser request, so the
operator bootstraps each channel once, before the relay serves it.

**Toolchain on the host (aarch64 Ubuntu 22.04):**
- Foundry **v1.5.1** exactly (`foundryup --install v1.5.1`), as CI pins it. Newer `cast` wraps
  `--json` output in an envelope the CLI does not read.
- `FOUNDRY_SOLC=0.8.28`: svm's aarch64 solc 0.8.29 needs glibc 2.38 (the host has 2.35). The
  rollup, late-incoming verifier and settlement stacks of this deployment are all compiled with
  0.8.28; keep one compiler per deployment. (`FOUNDRY_SOLC_VERSION` is misparsed by Foundry.)
- `MLE_VERIFIER_CHAIN_ID=<chain id>`: the explicit operator opt-in for pinning MLE verifiers to a
  public chain (`FixtureLib.mleVerifierChainId`).
- Build `channel_member` and `block_producer_service` with `--features authenticated-tail-receive`.
  The late-incoming and late-deposit verifiers, which a real-chain settlement requires, only exist
  for that balance circuit, so the rollup, `setup-backing` and all config fixtures must come from
  the same build.

**The rollup must finalize the producer's blocks.** Every exit (partial-withdrawal payout, close
funding, late incoming claim) needs a validity proof the rollup has FINALIZED, the rollup verifies
validity proofs only against the circuit configuration pinned in its immutable validity verifier,
and it has no refund path. A rollup pinned to anything but the producer's own configuration
therefore locks every deposit for good. The first Sepolia rollup (`0x3c9D21…`) was deployed with
`Deploy.s.sol`'s default, the arity-[2] test fixture (circuitConfigDigest `0xc80d78f4…`), while the
producer proves arities 2,4,8,16 (`0x43533afd…`): it can never finalize a block. `Deploy.s.sol` now
refuses to deploy off the devnet without `WALLET_VALIDITY_CONFIG`, the producer's export, pinned by
`WALLET_VALIDITY_CONFIG_SHA256`. Export it with the binaries that will run
(`node -e 'console.log(require("./api/lib/validity-deployment").exportedConfig())'` with the relay's
`CHANNEL_MEMBER_BIN` / `BLOCK_PRODUCER_ARITIES`; minutes and ~15 GB the first time per build) and
copy it under `proof-da-output/` next to the contracts directory, which Foundry may read.

**Order** (one writer per channel directory: the relay is stopped while this runs):
1. Feature-build config fixtures → the producer's validity configuration → `Deploy.s.sol` (rollup,
   with `WALLET_VALIDITY_CONFIG` + `WALLET_VALIDITY_CONFIG_SHA256`) → `setup-backing` per channel →
   `export_late_incoming_config` + `DeployLateIncomingVerifier.s.sol` →
   `export_late_deposit_config` + `DeployLateDepositVerifier.s.sol` (the materializer's 4th
   constructor argument: the post-close refund lane of a deposit no signed state imported).
2. `BOOTSTRAP_STOP_AFTER=envelope node hosting/wallet/bootstrap-real-chain.js <ch>...` with the
   relay's CLI/L1 environment plus `BOOTSTRAP_DELEGATE_RECIPIENT_<ch>` (the operator delegate's exit
   address), `LATE_INCOMING_VERIFIER`, `LATE_MLE_CONFIG_PATH`, `LATE_DEPOSIT_VERIFIER`,
   `LATE_DEPOSIT_MLE_CONFIG_PATH`, `CONTRACTS_DIR`. It first verifies
   that the rollup's validity verifier pins the producer's configuration and stops if it does not
   (`hosting/wallet/verify-validity-deployment.js`, which writes
   `wallet-live-work/producer/validity-deployment.json`). Then it writes the
   genesis (with an operator delegate), the live balance, and `installed_exit_kit.json` (the head's
   public backing envelope; it is installed only after settlement is ACTIVE).
3. Prove the close-backing bundle wherever there is memory (about 16 GB peak, ~1 min per channel):
   `public_close_prover --input installed_exit_kit.json --output-dir <ch dir>/public_close_bundle
   --expected-channel-id <ch> --expected-chain-id <id> --expected-rollup <rollup>
   --expected-balance-vd-sha256 <sha256 of balance_vd.bin>`.
4. Run the bootstrap again without `BOOTSTRAP_STOP_AFTER`. Per channel it runs `deploy-settlement`
   (waiting out L1 finality, ~15 min on Sepolia; its attach checks the rollup's validity verifier
   against `WALLET_VALIDITY_CONFIG`, required off the devnet, which the bootstrap sets to the
   producer's export), verifies the `ChannelRegistered` log, registers
   the channel in the producer, and installs the head exit kit. The first channel on a rollup
   creates the rollup's single close-funding materializer; later channels reuse it through
   `EXISTING_SETTLEMENT_MANAGER`, which the bootstrap fills from a sibling's `settlement.json`.
5. Start the relay: systemd unit `intmax-wallet-relay` (`Conflicts=intmax-relay`), ExecStart
   `node hosting/wallet/wallet-relay.js`, `EnvironmentFile=` holding `INTMAX_CHANNELS`, `RPC`, the
   binaries, `CONTRACTS_DIR`, `INTMAX_COSIGNER_KEYFILE`, `CLI_RECIPIENT_SLOT_*`,
   `INTMAX_L1_ACCOUNT` / `ETH_KEYSTORE_ACCOUNT` / `ETH_PASSWORD` (a path), `RELAY_PORT=443`,
   `RELAY_HTTP_PORT=0`, `RELAY_HTTP_REDIRECT_PORT=80`, `RELAY_PUBLIC_DIR`, `RELAY_PKG_DIR`,
   `TLS_CERT`, `TLS_KEY`. Verify `/api/health` reports the chain id and channels.
   Optional: `PUBLIC_RPC` (the RPC URL offered to a wallet that does not know the chain; the
   relay's own `RPC` is never published off the devnet), `INTMAX_INTER_MAX_UNPUBLISHED_BLOCKS`
   (default 16: new inter-channel sends are refused with 429 above that many unfinalized producer
   blocks), `INTMAX_LATE_RESEND_MS` (default 15 min: a late claim / start attestation that was sent
   is not sent again sooner), `INTMAX_JOIN_PROOF` (default on off the devnet: a join needs the exit
   address's `personal_sign`). A cluster (`INTMAX_CLUSTER_*`) requires `INTMAX_CLUSTER_SECRET` on
   every host: peer requests and standby bundles are HMAC-authenticated with it and refused without it.
   The relay sends a `Content-Security-Policy` naming the served pages' inline scripts by hash
   (hosting/wallet/security-headers.js): serve only the shipped HTML files from `RELAY_PUBLIC_DIR`.
   `wallet-relay-ec2.js` answers 501 on close / settle / withdraw / deploy-settlement / pw-finalize
   unless its RPC is chain 31337.

A failed `deploy-settlement` is safe to re-run: while the broadcaster's nonce has not moved since
the PREPARED write it restarts at the same nonce; once anything was sent it resumes only the
validated broadcast artifact.

publicnode load-balances over backends that lag the head, so forge's first state read (its fork, at
the head) can come back `block not found` before anything is sent: on the 2026-11-25 Sepolia rebuild
7 of 9 forge runs failed that way. `rebuild-public-rollup.sh` (`forge_broadcast`, up to
`FORGE_BROADCAST_ATTEMPTS`, default 12) and the bootstrap's `deploy-settlement` loop (up to 12) retry
it after 30 s: afresh while the run has sent nothing, with `--resume` once it has. The same loops
resume a broadcast whose gas estimate hit a node that had not imported the previous transaction.

**Rehearse first, every time.** `hosting/wallet/test/public-chain-rehearsal.sh` runs this whole
procedure on a local anvil with a non-devnet chain id (`REHEARSAL_CHAIN_ID`, default 31338: every
chain-id-gated branch takes its production path, and a wallet on the same machine never mistakes
the anvil for Sepolia), behind `rpc-limits-proxy.js` (publicnode's eth_getLogs range cap, finality
that advances an epoch at a time, and backends that answer a state read at one of the newest blocks
with `block not found`, `RPC_LAGGING_BLOCK_RATE`, 0.5 in the rehearsal). Its first step builds the binaries exactly as the deploy
does: a rehearsal of a stale local build rehearses something that will not be deployed.
`hosting/wallet/test/wallet-public-chain-e2e.js` then drives the production topology through
`wallet-relay.js`: the relay offering deposits only on its verified rollup, users joining
operator-bootstrapped channels, deposits (including abandoned, foreign-recipient and non-member
ones), intra- and inter-channel sends, receive-after-send, a relay restart, and Withdraw refused
before signing. Do not deploy what has not passed it.

**Deploy.** `DEPLOY_HOST=ubuntu@<ip> DEPLOY_KEY=<pem> hosting/wallet/deploy-relay-host.sh` ships
`git archive HEAD` and the pinned tree of every submodule (the host has no `.git`, so a submodule
bump reaches it only this way), verifies every tracked file and every submodule file on the host
against the commit's sha256 manifests, replaces the host's submodule checkouts with the verified
trees, installs the declared Node dependencies (`hosting/wallet/package.json`,
`node/package.json`), builds the binaries with the protocol feature, refreshes the public files,
installs the browser wasm package (built locally from the same clean tree by
`hosting/build-wallet-wasm.sh`, verified on the host against its sha256 manifest) into
`RELAY_PKG_DIR`, restarts `intmax-wallet-relay` and waits for `/api/health`. The host records the commit in
`DEPLOYED_REVISION`. Never scp single files onto the host.

**A release whose circuits changed needs a new rollup.** The rollup's validity and withdrawal
verifiers, and the late-incoming, late-deposit and close verifiers, pin circuit configurations and have no
setter, so a plonky2 update or a circuit change cannot finalize anything on the deployed rollup
(the deploy's re-verification refuses it). Deploy such a release with `DEPLOY_NEW_ROLLUP=1`
(tree, binaries and wasm package installed, no re-verification, relay left stopped), then on the
host run `REBUILD_ARCHIVE=<name> nohup hosting/wallet/rebuild-public-rollup.sh`. The script records
the build that started a state directory (`~/relay/rebuild-<name>/build.revision`, `build.sha256`:
the installed revision and the sha256 of the config generators and relay binaries) and stops when
it is re-run by another build: after a hotfix use a new `<name>` (and so a new rollup). It archives the
old rollup's relay state (including the old `contracts-tail/test/data`), refreshes that directory
from this release and generates the feature-built `*_config.json` set with this build into it, deploys the rollup (validity verifier pinned to the producer's export;
`BASE_STAKE_WEI` / `POST_STAKE_WEI` override the 0.1 + 0.001 ETH bond), runs `setup-backing`,
exports the late-incoming and late-deposit configs and deploys their verifiers (recorded in `~/relay/bootstrap.env`),
bootstraps the channels and starts the relay: the same order the rehearsal runs. Rehearse the
script itself first: `public-chain-rehearsal.sh build`, `chain`, then `rebuild` runs it against the
rehearsal chain, followed by the E2E. Balances on the replaced rollup stay there; users Clear and
rejoin.

**Deposits are offered only into a verified rollup.** At startup the relay re-checks
`validity-deployment.json` against the chain, the served rollup, the producer's arities, the exact
`channel_member` / `block_producer_service` binaries and the deployed verifier's digests
(`api/lib/validity-deployment.js`). Unless all match, `/api/health` reports
`capabilities.deposit: false` with the reason in `unavailable.deposit`, `/api/deposit-info` answers
501, and the wallet shows the reason instead of a Deposit form. Saved records, sends and claims use
`/api/deployment` (chain and rollup only), which is always served. Because the record is bound to the
binaries, `deploy-relay-host.sh` re-verifies a new build before it stops the old relay and aborts the
deploy on a mismatch; that export needs ~15 GB beside the running relay (a 32 GB host). A deployment
with no record (the first Sepolia rollup) keeps deposits off.

**Partial withdrawals on a public chain** are settled by the relay in the background
(`hosting/wallet/pw-settlement.js`), starting right after the burn; the wallet follows the ticket.
A burn is an inter-channel send to the reserved burn channel, and the rollup pays it on its base
withdrawal proof alone (`withdrawNative`/`withdrawERC20`; the validity circuit already binds every
member's signature to the block that carries it). There is no settlement-manager submission,
challenge period or cancellation, and the channel is never held: it keeps sending and receiving
while its burn settles. A close cannot double-draw a burn: a close needs backing anchored at or
after the channel's last posted block (`CloseFundingMaterializer`), so once the burn block is posted
no pre-burn state can close, and once a close freezes the channel the burn block can no longer be
posted (that burn is then never paid and the close returns the amount). Phases
(`steps.settle.phase` of the `partial_withdrawal` ticket): `proving` — the daemon builds the payout
proof anchored at the head a validity candidate ends at, proving that candidate in the same command
when none is pending (an older pending candidate is published first; block production waits while
the daemon proves, as for any validity proof); `publishing` — that candidate is posted with
`postBlockAndSubmitGuarded`, one blob post per producer block, each waiting for L1 finality, then
finalized (`publish-wallet-validity`), until the payout anchor's root is finalized on the rollup;
`paying` — `pw-finalize` pays the withdrawal proof on the rollup; then the ticket is
`claim_pending` until the recipient pulls it with its own wallet. A failed step is recorded on the
ticket and retried every five minutes; a relay restart resumes at the recorded phase. Every blob post is
backed by the operator's prepaid posting bond in the rollup (`bonds(operator)`): a post is accepted
only while the bond covers `baseStake` plus `postStake` for each unfinalized post of the operator,
this one included, and each post tops the bond up with its `msg.value` as needed. The finalization
releases every post up to the finalized one; the bond stays in the rollup for the next posts and is
withdrawable with `withdrawBond` whenever no post is unfinalized. A proven fraud forfeits the
offender's base and `postStake` per truncated post (capped at the bond left); a timeout removal
of the FIRST-IN-LINE unfinalized submission (not finalized within 3,600 L1 blocks) forfeits its
producer's base stake plus one post stake (0.101 ETH at the defaults), once; a submission removed
behind it forfeits nothing. Both values are set at deployment (`Deploy.s.sol` reads `BASE_STAKE_WEI`, default
0.1 ETH, and `POST_STAKE_WEI`, default 0.001 ETH; both non-zero) and are immutable. The relay offers
a withdrawal only while the operator can top the bond up for every producer block not yet on L1
plus the burn's own, and holds a 0.2 ETH gas reserve (`SETTLEMENT_GAS_RESERVE_WEI`).

**Deposit fee.** Every `deposit` pays the rollup's `depositFee()` in the native currency
on top of its amount: `msg.value` is exactly `amount + depositFee()` for ETH and exactly
`depositFee()` for an ERC-20. The fee is not refundable and is not part of the deposited amount; it
is credited to the fraud treasury's pull ledger (`pendingWithdrawals(fraudTreasury)`). It prices the
one recursive deposit-chain proving step (measured 2.67 s) that each deposit puts in front of every
later one: the deploy scripts read `DEPOSIT_FEE_WEI`, default 0.001 ETH on a public chain (about
32.4 ETH per 24 h of queued proving, plus gas) and 0 on chain 31337. The wallet page, the CLI
(`setup-backing`) and the deposit outbox read `depositFee()` from the chain and add it themselves.
The deployer can change the fee after deployment with `setDepositFee(uint256)`, up to
`MAX_DEPOSIT_FEE` (1 ETH); zero disables it. A deposit built against the previous fee reverts whole
and is re-sent; nothing is charged.

**Deposits on a public chain** are consumed by the relay's deposit sequencer
(`api/lib/deposit-sequencer.js`), not by the depositor's browser. The block producer accepts the
rollup's deposits only in index order, for all channels at once, and a channel's live balance only
accepts a deposit before its next transition; so every reorg-safe deposit is taken in order as soon
as it appears, whoever is online. A deposit to a channel credits the slot whose bound exit address
is the depositor. A deposit from an address that joined no slot is credited to the channel's
operator delegate slot (the bootstrap delegate) and logged as `held in the operator delegate slot
... for a refund`: refund it by hand. A deposit to any other recipient is only journaled. The
sequencer's state and every outcome are in `wallet-live-work/producer/deposit-sequencer.json`.

## Historical Sepolia procedure

**Which script, for what — read this before running anything.**

| goal | script | what you get |
|---|---|---|
| rollup only: post, finalize, `withdrawNative`/`withdrawERC20`; a deposit only on chain 31337 | `Deploy.s.sol` | validity VK + **withdrawal VK** + KZG satellite + block producer. **No** channel settlement stack. Off chain 31337 `deposit` reverts `DepositsNotOpen()` until the first `registerSettlementManager` has installed the exit materializer: the order is Rollup → first settlement Manager registered → deposits. |
| rollup **and** the channel close/claim lifecycle | `DeployCloseCli.s.sol` | everything above **plus** `ChannelSettlementVerifier`, `CloseFundingMaterializer`, and `ChannelSettlementManager`, with the four live settlement VKs (close, withdrawalClaim, postCloseClaim, cancelClose), plus `registerChannel` **and `registerSettlementManager`**. Direct member-set updates are retired: there is no MSU VK or verifier initializer. The production `channel_member deploy-settlement <rpc>` command stages `contracts/test/data/cli_reg_record.json`, pins the complete deployment intent before broadcast, runs this script, and validates its broadcast artifact and finalized read-back. |
| public-testnet rollup with posting restricted to a named admin | `DeployTestnetBlockProducer.s.sol` | as `Deploy.s.sol`, plus `setBlockProducerAdmin`. |
| devnet demo / predict the close-manager address for a dry run | `DeployClose.s.sol` | **LOCAL DEVNET ONLY, and enforced as of 2026-08-13** — `run()` opens with `require(block.chainid == SETTLEMENT_LOCAL_DEVNET_CHAIN_ID, ...)`, so pointing it at Sepolia or mainnet now aborts before a single transaction. Previously this row was the only thing standing between an operator and a broken deployment. It deploys a settlement stack and initializes **none** of the settlement VKs (channel freezable by `requestClose()`, then `CloseVkNotSet()` / `CancelCloseVkNotSet()` forever), and its `sepolia_*` fixtures are one circuit generation stale — so keying the VKs would not have made it real-network-capable either. The address it predicts is its OWN manager's, at its own nonce offset; `DeployCloseCli.s.sol` sends a different number of transactions before its manager CREATE, so the prediction does not transfer. |

**RETIRED 2026-08-31 — direct member-set update is not a deployable feature.** The active
`ChannelSettlementVerifier` contains no MSU VK, initializer, or verification function. The Manager
contains no `applyMemberSetUpdate` selector, and the production CLI/producer/service reject the
retired wire action before any state mutation. Legacy calldata therefore reaches no fallback and
reverts without entering an ABI decoder. Do not copy an MSU VK or initializer from an older
deployment. Member-set update concerns the **sig-cluster (co-signers) only**: changing the
co-signer set requires closing the old channel by unanimous consent and migrating all assets and
commitments to a separately registered channel; the design and acceptance work are tracked in
`doc/tasks/channel-change-msu.md`. **Delegates are a different set and are not affected**: they join
at any time, including after settlement deployment (see `doc/docs/sig-cluster-vs-delegates.md`).

Read back only the four live latches:

```bash
for f in closeVkInitialized cancelCloseVkInitialized withdrawalClaimVkInitialized postCloseClaimVkInitialized; do
  cast call <settlementVerifier> "$f()(bool)" --rpc-url "$SEPOLIA_RPC_URL"
done
```

**Settlement stack on a real network — read before promising users a close/claim exit.** The
runbook's Sepolia procedure below deploys the **rollup only**. That is enough for
deposit → post → finalize → `withdrawNative`/`withdrawERC20`, and nothing else. Attach the channel
stack with `channel_member deploy-settlement <rpc>` from the channel work directory. Chain 31337
selects the explicitly local mock script; every other chain selects `DeployCloseCli.s.sol` and
refuses deterministic test cosigner keys. Before Forge broadcasts, the CLI fsyncs a PREPARED record
that pins the chain, broadcaster, starting nonce/block, script/fixture/source digest, rollup, and
signed participant identity. Recovery accepts only the same Foundry artifact: optional canonical
CREATE2 libraries followed by exactly ten core transactions, including the
`CloseFundingMaterializer` CREATE, Manager CREATE, and final Manager registration. It re-encodes
every CALL, verifies both constructor ABI suffixes from raw init-code, and rejects any sender,
nonce, value, target, argument, or ordering substitution.

The binding becomes ACTIVE only after the registration receipt is canonical and finalized and all
historical reads at that block agree: VK latches, runtime bytecode hashes for rollup/verifier/
manager/materializer, Manager→verifier/rollup/materializer links, materializer→rollup link,
channel/member/delegate identity, and Manager registration. `settlement.json` then includes
`close_funding_materializer`, the finalized activation checkpoint, and the four runtime-code
hashes. Every later close or fund-moving command revalidates the durable checkpoint, all four code
hashes, and both materializer links; a legacy binding without the helper fails closed.

**FIXED 2026-08-13 — every rollup deployed before this date by `Deploy.s.sol` or
`DeployTestnetBlockProducer.s.sol` cannot pay out.** Neither script called
`initializeWithdrawalVk`, and `IntmaxRollup._verifyWithdrawalSet` opens with
`if (!withdrawalVkInitialized) revert WithdrawalVkNotSet();`, gating **both** `withdrawNative` and
`withdrawERC20` — while `deposit()` has no such gate. Money in, no money out; the contract has no
rescue, sweep or upgrade path. Both scripts now install the VK from
`contracts/test/data/withdrawal_mle.json` and `require()` the latch afterwards, so a deploy that
would be unable to pay out aborts instead of printing an address. `initializeWithdrawalVk` is
deployer-only and set-once, so **an already-deployed rollup is repaired only by a manual call from
the surviving deployer key** with a withdrawal VK matching the circuits as of that rollup's deploy
commit — verify a live rollup with the `cast call` below before funding it.

**Challenge period.** `ChannelSettlementManager`'s constructor now REJECTS a challenge period
below `CHALLENGE_PERIOD_SECS` (86,400 s = 1 day) on any chain other than 31337, and the deploy
scripts source the value from `script/DeployConfig.sol`. Every script previously hardcoded 1
second, which made guarded finalization reachable one block after a close intent was submitted and the
`cancelClose` / newer-intent remedies (both of which need minutes of MLE proving) unreachable. A
**real-network close therefore now takes a full day to finalize** — that is the intended cost.

```bash
export SEPOLIA_RPC_URL=https://ethereum-sepolia-rpc.publicnode.com    # or your own
export INTMAX_L1_ACCOUNT=intmax-testnet-operator                       # encrypted Foundry keystore
export ETH_PASSWORD=/absolute/path/to/0600/foundry-password-file       # path, not password text
export INTMAX_COSIGNER_KEYFILE="$PWD/.claude/cosigner.key"            # see section above; required
export FRAUD_TREASURY=0x<treasury>                                    # REQUIRED off-anvil (hard revert otherwise)
cd contracts && forge script script/Deploy.s.sol --rpc-url "$SEPOLIA_RPC_URL" \
  --account "$INTMAX_L1_ACCOUNT" --broadcast --slow                  # prints IntmaxRollup addr; run TWICE (ch7, ch8)
# MANDATORY read-back before any deposit — `false` means that rollup can never pay out:
cast call <rollup7> "withdrawalVkInitialized()(bool)" --rpc-url "$SEPOLIA_RPC_URL"   # must print true
cast call <rollup8> "withdrawalVkInitialized()(bool)" --rpc-url "$SEPOLIA_RPC_URL"   # must print true
cd .. && mkdir -p deploy-staging/ch7 deploy-staging/ch8
# ORDER (enforced on L1 off chain 31337): Rollup -> first registerSettlementManager -> deposits.
# `deposit` reverts DepositsNotOpen() until the first settlement Manager is registered, so the
# backing is set up with an EMPTY genesis (no deposit), exactly as rebuild-public-rollup.sh does;
# the channel is funded by ordinary deposits AFTER the settlement attach below. (The old order,
# a depositing setup-backing right after Deploy.s.sol, no longer works on a public chain.)
( cd deploy-staging/ch7 && INTMAX_CHANNEL=7 INTMAX_L1_ACCOUNT="$INTMAX_L1_ACCOUNT" SETUP_BACKING_EMPTY_GENESIS=1 \
    ../../target/release/channel_member setup-backing "$SEPOLIA_RPC_URL" <rollup7> )   # empty genesis + balance proof, no deposit
( cd deploy-staging/ch8 && INTMAX_CHANNEL=8 INTMAX_L1_ACCOUNT="$INTMAX_L1_ACCOUNT" SETUP_BACKING_EMPTY_GENESIS=1 \
    ../../target/release/channel_member setup-backing "$SEPOLIA_RPC_URL" <rollup8> )
# ship deploy-staging/ch{7,8}/{channel_backing.json,channel_attestation.bin,balance_vd.bin,tokens.json} → EC2 ~/relay/wallet-live-work/ch{7,8}/
```
- `INTMAX_CHANNEL` selects the channel; `INTMAX_L1_ACCOUNT` names the funded Foundry keystore. EIP-170 is
  NOT a blocker: IntmaxRollup runtime ≈ 24,446 B (fits the 24,576 cap).
- **Raw-key argv exposure is closed:** on every chain except 31337 the CLI/API reject
  `INTMAX_DEPOSIT_KEY` and require `INTMAX_L1_ACCOUNT`, passed to Foundry as `--account`. Foundry
  obtains the keystore password non-interactively from the password file named by `ETH_PASSWORD`;
  neither the path nor password material is added to child argv. Raw `--private-key` remains
  local-Anvil-only.

### ERC-20 token registration (multi-token §N-7) — AFTER the settlement attach, BEFORE any ERC-20 deposit
The base `tokenIndex → ERC-20` registry is **set-once per index** (TM-10b) and `deposit()` reverts
for an unregistered nonzero index, so this runs between the `Deploy.s.sol` above and the first
ERC-20 deposit. Standalone — no existing deploy script runs it.

**Ordering rule (pass-3 H2, 2026-10-16).** `registerToken` and the first native `deposit` both
close the rollup's exit-materializer install window: `IntmaxRollup.registerSettlementManager`
installs the set-once `CloseFundingMaterializer` only while `totalEscrowed == 0` and
`registeredTokenCount == 0`, and reverts `InvalidChannelExitManager` afterwards. Run the settlement
attach (`deploy-settlement` / `DeployCloseCli.s.sol`, whose last transaction is
`registerSettlementManager`) for the FIRST channel before this step and before opening deposits. A
rollup that already holds escrow or a token registry can never receive an exit materializer; it has
to be redeployed together with its settlement stack. Later channels reuse the installed materializer
and are not affected. Verify with `cast call <rollup> "channelExitMaterializer()(address)"` before
announcing the deposit address.
```bash
$EDITOR deploy-staging/ch7/tokens.json            # template: node/tokens.example.json
                                                  # `rollup` = the address just deployed, `chainId` = 11155111
cd contracts && TOKENS_MANIFEST=../deploy-staging/ch7/tokens.json \
  forge script script/RegisterTokens.s.sol --rpc-url "$SEPOLIA_RPC_URL" \
  --account "$INTMAX_L1_ACCOUNT" --broadcast --slow
cast call <rollup7> "tokenAddressOf(uint32)(address)" 5 --rpc-url "$SEPOLIA_RPC_URL"
```
- Idempotent: a re-run with the same manifest is a no-op. A manifest disagreeing with an
  already-set index **reverts** — set-once is never an "update" (a remappable index would turn
  token-A escrow into token-B withdrawals).
- **`tokens.json` ships alongside `channel_backing.json`** (see the scp line above) and the relay
  serves it at `GET /api/tokens?channel=N`.
- SECURITY: symbol/name/decimals carry **zero** authority — the base `token_index` does. The relay
  verifies every manifest entry against on-chain `tokenAddressOf` at startup and serves metadata
  ONLY for verified entries (otherwise `null`, and the wallet shows the raw index). A manifest that
  contradicts the chain makes the relay **refuse to start** — fix the file, never bypass the check.
  Full policy table: `node/DESIGN.md` §2.5.

### Testnet $ITX faucet (OPTIONAL) — AFTER the token registration above, AFTER `init`
New browser accounts join with balance 0. The faucet gives them an in-channel balance of a test
ERC-20 (`$ITX`) so they can immediately try a transfer. A designated CLI **faucet member** holds
the supply and the relay sends an ordinary in-channel transfer at the ITX token position — no new
protocol path. The supply is ONE real L1 deposit imported once, so the faucet **cannot mint**: it
can only run dry, and every dripped balance stays backed by `channel_fund` and stays claimable.

Full step-by-step (deploy → register → channel `register-token` → approve+deposit → import →
enable): **`doc/tasks/regen-and-redeploy-runbook.md` Step 3c**. Summary of what this box needs:

```bash
# systemd Environment= for the relay unit. ALL of these are required; anything missing or
# incoherent leaves the faucet OFF and POST /api/faucet answering 404.
FAUCET_ENABLED=1
FAUCET_SLOT=2                      # a CLI CO-SIGNING member slot (not 0, the BP/builder slot)
ITX_TOKEN_INDEX=1                  # the registered base index of $ITX — MUST be nonzero
FAUCET_DRIP=100000000              # 100 ITX per account (base units; $ITX has 6 decimals)
FAUCET_CHANNEL_CAP=100000000000    # 100,000 ITX total per channel
FAUCET_COOLDOWN_MS=5000
```
- `curl -s https://<host>/api/faucet` → `{"enabled":true,…}` / `{"enabled":false}`. The wallet
  hides the faucet notice + button entirely when it is off (no console noise, no broken UI).
- **In-channel balances are u64 base units** — a position tops out at `u64::MAX / 10**decimals`
  whole tokens. `$ITX` uses **6 decimals** so that ceiling is ~18.4 trillion (it would be ~18.44 at
  18). The relay refuses a drip or cap above the u64 ceiling at startup. The contract's `decimals`
  and the manifest's must agree: both relays and the node now read `decimals()` BACK from the token
  and **refuse to start on a mismatch** (an unreadable `decimals()` degrades to raw base units in
  the UI, never a guessed 18).
- SECURITY: the endpoint is public and hands out real escrowed value. It is off by default; one
  drip per balance slot **for ever** (recorded BEFORE the transfer, in
  `wallet-live-work/ch<N>/faucet_state.json`), plus a per-channel cap and a cooldown; the request
  body supplies ONLY the recipient slot, which is checked against the channel's own signed
  membership — but there is **no ownership proof** on it, so an anonymous caller can consume the
  channel allowance on behalf of other accounts (value still lands with the legitimate owners;
  residual risk R-1). **Deleting `faucet_state.json` re-opens the faucet to every account that
  already drank** — it is state, not cache. A corrupt ledger (including one that parses to `null`)
  fails closed (500) rather than resetting; writes are temp-file + atomic rename.
- **DEPLOYMENT INVARIANT: exactly ONE relay process per channel directory.** The per-channel mutex
  is in-process JS state, not a file lock — two processes sharing one work dir could double-drip.
  No clustering exists today; if that changes, the ledger needs a file lock first.
- $ITX lives at `contracts/test/tokens/IntmaxTestTokenITX.sol` — deliberately under `test/`,
  TESTNET-ONLY, 6 decimals, fixed supply, **no mint entry point at all** (asserted over the
  compiled ABI). Never reference it from `contracts/src/`.

</details>

## AWS infra (how it was provisioned — eu-north-1, account in deploy-record)
```bash
set -a; . ./.claude/.apikey; set +a
# AMI: aws ec2 describe-images --owners 099720109477 --filters Name=name,Values='ubuntu/images/hvm-ssd/ubuntu-jammy-22.04-arm64-server-*' ...
# keypair → .claude/aws/intmax-signer.pem ; SG opens 22(your IP) + 80/443(world) ; t4g.medium + 20GB gp3
# certbot --standalone -d <DOMAIN> (port 80) ; systemd unit intmax-relay (User=root, TLS_CERT/TLS_KEY env)
```
(SSM is denied; the AMI is found via describe-images. Tokyo/ap-northeast-1 is denied — the key is
eu-north-1-locked, so the Japan↔Stockholm latency is inherent.)

## Operational notes / invariants (do NOT regress)
- **Exit materializer before escrow** (pass-3 H2): the settlement attach must run before the first
  deposit and before `registerToken`; the rollup refuses to install an exit materializer once it
  holds escrow or a token registry. The materializer re-hashes every Manager-reported fund vector
  into the proof-attested IMTF digest before crediting (`ChannelExitTokenFundsDigestMismatch`), so
  Manager getters never decide amounts. Do not add a deployer path that bypasses either rule.
- **§F-1 backing is anchored at GENESIS only** (`create_channel` uses `sign_state_if_backed`). Ongoing
  co-signs (`cmd_cosign`, `cmd_cosign_refresh`, `join_delegate`, `cosign-inter-transfer`) use plain
  N-of-N `sign_state`, because an inter-channel send legitimately ADVANCES `settled_tx_chain` (detail2
  §C-6) and a per-state exact-backing check would reject everything after the first inter-channel send.
  Reconciliation against the deposit is the close/settlement step. Do not re-add a per-state backing gate.
- **h2_tag must be 0 for §C-2 transitions** (intra send / refresh / join): `build_send`/`build_refresh`
  explicitly set `h2_tag = Bytes32::default()` (never inherit prev's, which an inter-channel send set to
  tx_tree_root). `build_inter_channel_send` sets `h2_tag = tx_tree_root`.
- **Inter-channel transfer is TWO commands since 2026-12-18.** `cosign-inter-transfer` (source
  directory) debits A by extending A's COMMITTED on-disk head (+ records the tx identity in A's
  spent ledger), validates B's credit in memory and writes a pending-credit package into B's
  directory; it signs nothing of B. `cosign-inter-credit` (destination directory) imports the credit
  once B's signer reads on L1 that A's block is posted (`postedHeadDigest`); exit status 3 means
  "not yet, nothing written". B never trusts a request-body signed state (the CRITICAL-1
  value-creation hole stays closed): the package is re-verified against A's L1 registration, A's
  N-of-N signatures, A's anchored exit kit and the posted head. The send endpoint `/api/inter/send`
  returns after the first command and the block's admission; the host's sweep (and the block's
  publication hook) runs the second. Do not add an endpoint that accepts a signed source state.
- **Witness vs decryption**: decryption needs only the secret key; PROVING a spend needs the
  encryption-randomness *witness* for the CURRENT ciphertext. A receive (homomorphic add) or a reload
  invalidates the witness → "refresh to send". The browser auto-refreshes before any send so the E-1/E-2
  proof matches the stored ciphertext. Losing the witness ≠ losing funds (refresh regenerates it from
  the secret key); only losing the secret key loses funds.

## Security boundaries (mandatory)
- NEVER read/print the Sepolia key (`.claude/priv` sibling) or AWS creds (`.claude/.apikey`). Hand them
  to local processes via `$(cat …)` / `set -a; . …` only. Derived addresses/account-ids are public.
- Any change to the inter-channel / co-sign / backing logic is security-critical: threat-model first,
  and run an INDEPENDENT (separate-from-implementer) adversarial review before deploy (that's how
  CRITICAL-1 was caught pre-deploy). See `doc/tasks/inter-channel-live.md` for the threat model + invariants.

## Live identifiers
→ `.claude/deploy-record.md` (gitignored): EC2 IP / instance id / SG / domain / live URL / Sepolia
rollup + deposit addresses / deployer address / key paths.
