//! Building the full artifact set of a channel withdrawal.

use super::*;

// ─────────────────────────────────────────────────────────────────────────────────────────────
// A-3 P4: full channel withdrawal pipeline (rollup withdrawal subsystem, recipient = manager).
//
// This is a library port of `src/bin/generate_withdrawal_fixture.rs` (the REFERENCE
// implementation — keep the two in sync; `generate_withdrawal_fixture` now delegates here so the
// checked-in fixtures and this builder share ONE source of truth). It deterministically replays a
// self-contained 3-block chain — registration → deposit → withdrawal-tx — generates the withdrawal
// proof and the validity proof, wraps + MLE-commits both, and assembles the 4 on-chain artifacts
// the live pipeline consumes:
//   - lifecycle.json               (registration / deposit / blocks / vpis) — drives
//     registerChannel
//                                   + deposit + postBlock×3 + finalize
//   - lifecycle_validity_mle.json  (validity MLE proof + VK)                — `finalize`
//   - withdrawal_mle.json          (withdrawal MLE proof + VK)             — `withdrawNative`
//   - withdrawal_payout.json       (committed Withdrawal[] + prover)        — `withdrawNative`
//
// SECURITY: every exported value is pulled programmatically from the proved objects (Block,
// ValidityPublicInputs, the single-withdrawal proof's public inputs, the withdrawal-chain proof's
// committed hash). Nothing the caller supplies bypasses soundness: the on-chain block-hash
// recomputation, the channel-reg keccak chain, and the withdrawal keccak chain are what actually
// validate these artifacts, and `withdrawNative` re-folds the withdrawal set + gates on
// `finalizedStateRoots[ext_commitment]`. A Rust-side re-fold sanity check proves the on-chain fold
// will match BEFORE any on-chain spend. The artifacts are self-consistent: the SAME registration /
// deposit emitted in `lifecycle.json` are what the caller submits on-chain, so the on-chain block
// hash chain reproduces the proved `finalBlockChain`.
// ─────────────────────────────────────────────────────────────────────────────────────────────

/// Parameters for [`build_channel_withdrawal`]. `depositor` / `withdrawal_recipient` are `Option`:
/// `Some(addr)` pins the exact L1 address (the live caller passes `depositor = <sending EOA>` so
/// the on-chain `deposit()` msg.sender matches the proved chain, and `withdrawal_recipient =
/// <manager>` so the payout credits the settlement manager); `None` derives a deterministic address
/// from the fixed RNG (byte-for-byte parity with the legacy fixture binary).
#[derive(Debug, Clone)]
pub struct ChannelWithdrawalParams {
    /// Channel id the registration / withdrawal bind to (legacy fixture = 1).
    pub channel_id: u32,
    /// Deposited native amount (legacy fixture = 10). The withdrawal must not exceed it.
    pub deposit_amount: u64,
    /// Withdrawn native amount paid to `withdrawal_recipient` (legacy fixture = 3).
    pub withdrawal_amount: u64,
    /// L1 depositor. `Some` = pinned (must equal the on-chain `deposit()` sender); `None` = RNG.
    pub depositor: Option<Address>,
    /// L1 withdrawal recipient (the settlement manager for the close lifecycle). `None` = RNG.
    pub withdrawal_recipient: Option<Address>,
    /// P5-B: the channel's REAL deposit salt (recorded by `setup-backing`). `Some` reproduces the
    /// exact deposit recipient `calculate_recipient_from_user_id(channel_id, deposit_salt)` so the
    /// withdraw deposit block matches the on-chain `deposit()` already made by `setup-backing`.
    /// `None` = draw from the fixed RNG (byte-parity with the legacy fixture).
    pub deposit_salt: Option<crate::common::salt::Salt>,
    /// Multitoken Phase 5b: optional SECOND settlement lane in a registered ERC-20 base token.
    /// `Some` adds a second deposit (token `token_index`, its own recipient salt) to the deposit
    /// block and a second transfer to the withdrawal tx, and produces a SECOND, independent
    /// single-leaf withdrawal chain + wrapped MLE proof over the SAME finalized state root — the
    /// artifact `IntmaxRollup.withdrawERC20` consumes (a chain must be single-asset-class: ETH
    /// leaves pay via `withdrawNative`, ERC-20 leaves via `withdrawERC20`, so the two lanes are
    /// two separate chains by construction). `None` = the legacy single-lane (ETH) behavior,
    /// byte-identical output (no extra RNG draws).
    pub erc20_lane: Option<Erc20LaneParams>,
    /// Partial-withdrawal (burn) mode. `Some(desc)` stamps the primary native withdrawal
    /// transfer's `aux_data` with the burn descriptor `desc` (a nonzero IMD2-shaped value), so
    /// the proved, on-chain-payable leaf is a BURN leaf (`aux_data != 0`).  This is the
    /// artifact the partial-withdrawal PAYOUT path needs and the repo previously lacked: every
    /// committed payout fixture was a normal (`aux_data == 0`) withdrawal, so
    /// `PartialWithdrawalPayout.t.sol` could only assert the burn branch fails on proof
    /// binding, never pay a real proved burn leaf
    /// (doc/tasks/partial-withdrawal-payout-design.md P3 HEAVY note / P4-3).
    ///
    /// SCOPE: this exercises the payout side only — `withdrawNative` over a REAL proof-committed
    /// `aux != 0` leaf, which L1 now pays from the proof alone (the IPW2 gate was removed on
    /// 2026-10-09).  The IMD2 descriptor's binding to a co-signed inter-channel burn is the
    /// validity of the N-of-N signed update that carries the burn; `withdrawNative` never
    /// re-derives it, so any fixed nonzero `aux_data` faithfully drives the payout-side checks.
    /// `None` = a normal withdrawal (legacy behavior, unchanged).
    pub burn_aux_data: Option<Bytes32>,
    /// hunt-2 T1-7: the deployment digest of the Rollup this lifecycle is posted to
    /// (`common::channel::deployment_digest(chain id, rollup)`). The withdrawal block applies a
    /// member signature, so the validity proof seals its chain with this word and
    /// `IntmaxRollup` seals with its own: any other value yields a proof that Rollup never
    /// finalizes. The fixture generators use the local devnet digest (the default).
    pub deployment: Bytes32,
}

/// Parameters of the optional ERC-20 settlement lane (multitoken Phase 5b, §N-7).
#[derive(Debug, Clone, Copy)]
pub struct Erc20LaneParams {
    /// The L1-registered base token index (MUST be != 0; index 0 is ETH).
    pub token_index: u32,
    /// Deposited ERC-20 amount (the on-chain `deposit()` ERC-20 branch escrows this).
    pub deposit_amount: u64,
    /// Withdrawn ERC-20 amount paid to `withdrawal_recipient` (<= deposit_amount).
    pub withdrawal_amount: u64,
    /// `Some` reproduces the exact on-chain ERC-20 deposit recipient (live path); `None` = RNG.
    pub deposit_salt: Option<crate::common::salt::Salt>,
}

impl Default for ChannelWithdrawalParams {
    fn default() -> Self {
        // Legacy `generate_withdrawal_fixture` defaults (preserve byte-identical output).
        Self {
            channel_id: 1,
            deposit_amount: 10,
            withdrawal_amount: 3,
            depositor: None,
            withdrawal_recipient: None,
            deposit_salt: None,
            erc20_lane: None,
            burn_aux_data: None,
            deployment: crate::common::channel::devnet_deployment(),
        }
    }
}

/// The 4 JSON artifacts produced by [`build_channel_withdrawal`]. Strings (not files) so the caller
/// decides where/how to persist them (the fixture binary writes them under a prefix; the CLI stages
/// them for the forge/cast steps).
pub struct ChannelWithdrawalArtifacts {
    pub lifecycle_json: String,
    /// Proof-free deployment artifact for `validity_mle_json`.
    pub validity_mle_config_json: String,
    pub validity_mle_json: String,
    /// Proof-free deployment artifact for `withdrawal_mle_json` (and the optional ERC-20 proof,
    /// which uses the same circuit and VK).
    pub withdrawal_mle_config_json: String,
    pub withdrawal_mle_json: String,
    pub payout_json: String,
    /// Multitoken Phase 5b: the ERC-20 lane's wrapped withdrawal MLE proof (its OWN single-leaf
    /// chain over the same finalized root) — `Some` iff `params.erc20_lane` was set.
    pub erc20_withdrawal_mle_json: Option<String>,
    /// Multitoken Phase 5b: the ERC-20 lane's committed payout descriptor (`withdrawERC20` input).
    pub erc20_payout_json: Option<String>,
    /// Signer-independent exit co-generation: the channel's FULL private state after the whole
    /// registration → deposit → withdrawal-tx chain (the opening of the final balance proof's
    /// `private_commitment`). The close-fixture co-generator feeds it to
    /// `CloseAssetBackingWitness::from_full_private_state_and_channel_state` so the backing proof
    /// witnesses the SAME asset tree the lifecycle's balance proof committed to.
    pub full_private_state: crate::common::private_state::FullPrivateState,
    /// The final (post-withdrawal-send) balance proof of the lifecycle, verifiable against
    /// [`Self::balance_vd`]. Its `settled_tx_chain` / `private_commitment` / `public_state` are
    /// what the close AND backing circuits bind.
    pub final_balance_proof: ProofWithPublicInputs<F, C, D>,
    /// The chain's FINAL `ExtendedPublicState` (`commitment()` == the lifecycle's
    /// `final_state_root`; `inner.block_number` == the last block, the backing anchor).
    pub final_ext_public_state:
        crate::circuits::validity::block_hash_chain::ext_public_state::ExtendedPublicState,
    /// The balance verifier data the lifecycle proved under (the `BalanceProcessor`'s
    /// `balance_vd()`), so a consumer can assert its own close/backing circuits were built over
    /// the identical balance VK before spending minutes proving.
    pub balance_vd: VerifierCircuitData<F, C, D>,
}

/// Deterministic wire-v3 deployment artifacts produced by the MLE V2 implementation for the two
/// wrapped circuits used by a channel withdrawal. Construction performs circuit setup only: it does
/// not build a witness or produce any Plonky2/MLE proof, so a verifier can be deployed before its
/// address is selected as the withdrawal recipient.
pub struct ChannelWithdrawalMleV2Configs {
    pub validity_mle_config_json: String,
    pub withdrawal_mle_config_json: String,
}

/// Build current wire-v3 channel-withdrawal configurations without a witness or proof.
#[cfg(not(target_arch = "wasm32"))]
pub fn build_channel_withdrawal_mle_v2_configs() -> anyhow::Result<ChannelWithdrawalMleV2Configs> {
    use crate::{
        circuits::{
            balance::{balance_processor::BalanceProcessor, spend_circuit::SpendCircuit},
            validity::block_hash_chain::{
                block_hash_chain_processor::BlockHashChainProcessor,
                validity_circuit::ValidityCircuit,
            },
            withdraw::{
                single_withdrawal_circuit::SingleWithdawalCircuit,
                withdrawal_processor::WithdrawalProcessor,
            },
        },
        falcon_sig::{agg::FalconAggCircuit, agg_list::AggListCircuit},
        utils::{mle_prover::export_mle_v2_config_json, wrapper::WrapperCircuit},
    };

    let supported_user_counts = vec![2u32];
    let block_hash_chain_processor =
        BlockHashChainProcessor::<F, C, D>::new(&supported_user_counts);
    let block_chain_vd = block_hash_chain_processor.block_chain_vd();

    let spend_circuit = SpendCircuit::<F, C, D>::new();
    let balance_processor = BalanceProcessor::<F, C, D>::new(&spend_circuit.data.verifier_data());
    let single_withdrawal_circuit =
        SingleWithdawalCircuit::<F, C, D>::new(&balance_processor.balance_vd());
    let withdrawal_processor =
        WithdrawalProcessor::<F, C, D>::new(&single_withdrawal_circuit.data.verifier_data());
    let withdrawal_wrapper =
        WrapperCircuit::<F, C, C, D>::new(&withdrawal_processor.withdrawal_vd());
    let withdrawal_mle_config_json = export_mle_v2_config_json(&withdrawal_wrapper.data)?;

    let agg_circuit = FalconAggCircuit::<F, C, D>::new();
    let agg_list_circuit = AggListCircuit::<F, C, D>::new(&agg_circuit.verifier_data());
    let validity_circuit =
        ValidityCircuit::<F, C, D>::new(&block_chain_vd, &agg_list_circuit.verifier_data());
    let validity_wrapper =
        WrapperCircuit::<F, C, C, D>::new(&validity_circuit.data.verifier_data());
    let validity_mle_config_json = export_mle_v2_config_json(&validity_wrapper.data)?;

    Ok(ChannelWithdrawalMleV2Configs {
        validity_mle_config_json,
        withdrawal_mle_config_json,
    })
}

// ── Output JSON schemas (moved verbatim from generate_withdrawal_fixture.rs) ──────────────────

#[derive(Serialize)]
pub(super) struct MemberFixture {
    pub(super) channel_id: u32,
    pub(super) bp_member_slot: u8,
    pub(super) member_pk_gs: Vec<String>,
    pub(super) member_pk_bs: Vec<String>,
    pub(super) regev_pk_digests: Vec<String>,
    pub(super) recipients: Vec<String>,
}

#[derive(Serialize)]
pub(super) struct DepositFixture {
    pub(super) depositor: String,
    pub(super) recipient: String,
    pub(super) token_index: u32,
    pub(super) amount: String,
    pub(super) aux_data: String,
}

#[derive(Serialize)]
pub(super) struct BlockFixture {
    pub(super) channel_id: u32,
    pub(super) timestamp: u64,
    pub(super) tx_tree_root: String,
    pub(super) key_ids: Vec<u32>,
    pub(super) block_number: u64,
    /// The `headDigests[i]` argument of `IntmaxRollup.postBlockAndSubmitWithHeads` for this
    /// block: the IMCH digest of the head its members N-of-N signed, zero for a block that
    /// applies no member signature.
    ///
    /// SECURITY (Immunefi #104962): the validity proof sealed the block hash chain of every
    /// signing block with exactly this digest, so `finalize` accepts the batch only when the
    /// post hands L1 the same value. Pulled from the generator that built the proof's witness.
    pub(super) head_digest: String,
}

#[derive(Serialize)]
pub(super) struct VPIFixture {
    pub(super) initial_block_number: u64,
    pub(super) initial_block_chain: String,
    pub(super) initial_ext_commitment: String,
    pub(super) final_block_number: u64,
    pub(super) final_block_chain: String,
    pub(super) final_ext_commitment: String,
    pub(super) prover: String,
}

#[derive(Serialize)]
pub(super) struct LifecycleFixture {
    pub(super) genesis_state_root: String,
    pub(super) final_state_root: String,
    pub(super) registration: MemberFixture,
    pub(super) deposit: DepositFixture,
    /// Multitoken Phase 5b: the ERC-20 lane's deposit (folds into the SAME deposit block,
    /// immediately AFTER `deposit` — the on-chain `deposit()` calls must run in that order so the
    /// deposit hash chain reproduces). Omitted for the legacy single-lane fixture.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) deposit_erc20: Option<DepositFixture>,
    pub(super) blocks: Vec<BlockFixture>,
    pub(super) vpis: VPIFixture,
    pub(super) proof_hash: String,
    pub(super) proof_length: u32,
}

#[derive(Serialize)]
pub(super) struct WithdrawalEntryFixture {
    pub(super) recipient: String,
    pub(super) token_index: u32,
    pub(super) amount: String,
    pub(super) nullifier: String,
    pub(super) aux_data: String,
}

#[derive(Serialize)]
pub(super) struct WithdrawalPayoutFixture {
    pub(super) withdrawals: Vec<WithdrawalEntryFixture>,
    pub(super) withdrawal_prover: String,
    pub(super) block_number: u64,
    pub(super) ext_commitment: String,
}

/// Build the full channel-withdrawal artifact set. See the module banner for the security argument.
///
/// `member_keys`: `Some(cli_members)` binds the registration to the channel's REAL co-signing
/// members (P5-B) so the SAME on-chain `registerChannel` serves both the close path and this
/// withdraw path; the registration block hash and the close member-set commitment then both
/// reproduce these members. `None` self-generates the deterministic fixture registration
/// (byte-parity with the legacy fixture binary). When `Some`, pass exactly `TEST_ACTIVE_MEMBERS`
/// members.
#[cfg(not(target_arch = "wasm32"))]
pub fn build_channel_withdrawal(
    params: &ChannelWithdrawalParams,
    cli_member_keys: Option<&[MemberKeys]>,
) -> anyhow::Result<ChannelWithdrawalArtifacts> {
    use plonky2::iop::witness::{PartialWitness, WitnessWrite};
    use rand::{SeedableRng, rngs::StdRng};

    use crate::{
        circuits::{
            balance::{
                balance_processor::BalanceProcessor,
                common::recipient::{
                    calculate_recipient_from_address, calculate_recipient_from_user_id,
                },
                spend_circuit::SpendCircuit,
            },
            validity::block_hash_chain::{
                block_chain_pis::BlockChainPublicInputs,
                block_hash_chain_processor::BlockHashChainProcessor,
                validity_circuit::{ValidityCircuit, ValidityPublicInputs},
            },
            withdraw::{
                single_withdrawal_circuit::{
                    SINGLE_WITHDRAWAL_PUBLIC_INPUTS_LEN, SingleWithdawalCircuit,
                    SingleWithdawalPublicInputs,
                },
                withdrawal_processor::WithdrawalProcessor,
                withdrawal_step::WithdrawalStepWitness,
            },
            witness::{
                balance_witness_generator::{
                    BalanceWitnessGenerator, ReceiveDepositData, SendTxData, SingleWithdrawalData,
                },
                block_witness_generator::{
                    BlockTxV2Witness, BlockWitnessGenerator, BlockWitnessGeneratorHandle,
                    ChannelMemberKeys, TEST_ACTIVE_MEMBERS,
                },
            },
        },
        common::{
            salt::Salt,
            transfer::Transfer,
            trees::{transfer_tree::TransferTree, tx_tree::TxTree, tx_v2_tree::TxV2Tree},
            tx::{Tx, TxClass, TxV2},
            u63::BlockNumber,
            withdrawal::Withdrawal,
        },
        ethereum_types::{address::Address, u256::U256},
        falcon_sig::{agg::FalconAggCircuit, agg_list::AggListCircuit},
        utils::{
            conversion::ToU64,
            mle_prover::{
                export_mle_v2_config_json, export_mle_v2_json, mle_v2_compact_submission_metadata,
                prove_with_mle_v2, setup_mle_vk_v2, validate_mle_v2_full_against_config_json,
                verify_mle_proof_v2,
            },
            poseidon_hash_out::PoseidonHashOut,
            wrapper::WrapperCircuit,
        },
    };

    let supported_user_counts = vec![2u32];

    // ── Step 0: circuit setup ───────────────────────────────────────────────────────────────
    let block_hash_chain_processor =
        BlockHashChainProcessor::<F, C, D>::new(&supported_user_counts);
    let block_chain_vd = block_hash_chain_processor.block_chain_vd();

    let spend_circuit = SpendCircuit::<F, C, D>::new();
    let balance_processor = BalanceProcessor::<F, C, D>::new(&spend_circuit.data.verifier_data());
    let balance_vd = balance_processor.balance_vd();

    // hunt-2 T1-7: every signing block of this lifecycle is sealed for the Rollup it is posted
    // to. A zero word is refused: it names no deployment.
    anyhow::ensure!(
        params.deployment != Bytes32::default(),
        "channel withdrawal needs the deployment digest of its Rollup"
    );
    let mut generator = BlockWitnessGenerator::new(&supported_user_counts);
    generator.unsigned_projection_deployment = params.deployment;
    let block_witness_generator = BlockWitnessGeneratorHandle::new(generator);

    // FIXED rng seed for deterministic / reproducible output.
    let mut rng = StdRng::seed_from_u64(1);
    let user_id = ChannelId::new(params.channel_id as u64).expect("channel id");
    let salt = Salt::rand(&mut rng);

    let mut balance_witness_generator = BalanceWitnessGenerator::new(
        user_id,
        salt,
        block_witness_generator.clone(),
        &balance_processor,
    )
    .expect("balance witness generator");

    let initial_ext_state = block_witness_generator
        .borrow()
        .current_extended_public_state();

    // ── Phase 1: channel registration → block 1 ─────────────────────────────────────────────
    // P5-B: with `cli_member_keys`, register the channel's REAL co-signing members (so this
    // registration block — and the on-chain `registerChannel` built from the same record below —
    // reproduce the SAME member set the close path signs against). Without them, self-generate the
    // deterministic fixture registration (legacy parity).
    //
    // SECURITY (Option B, tasks/reg-chain-1024-threat-model.md): L1 registration is
    // COSIGNERS-ONLY. `cli_member_keys` may carry the channel's full ACTIVE set (the
    // `TEST_ACTIVE_MEMBERS` co-signing members FIRST, then any delegates); only the leading
    // cosigner slice enters the registration record/block (`delegate_count = 0`). Delegates are
    // authenticated by the cosigner-signed H1 balance-slot tree, never by prior L1 registration
    // (their claim-recipient binding is B-1c).
    let active_count = TEST_ACTIVE_MEMBERS;
    let member_keys = {
        let mut generator = block_witness_generator.borrow_mut();
        let keys = match cli_member_keys {
            Some(mk) => {
                anyhow::ensure!(
                    mk.len() >= TEST_ACTIVE_MEMBERS,
                    "build_channel_withdrawal: expected at least {TEST_ACTIVE_MEMBERS} active keys, got {}",
                    mk.len()
                );
                // SECURITY (Phase-3 review finding 7, CLOSED here in Phase 4): the FALCON
                // identities registered here MUST be the ones the channel's other paths sign
                // with — the close proof's member-set commitment and the CLI's
                // `export-reg-record` both bind them. They used to be RE-DERIVED here from a
                // seed formula of this function's own, which silently diverged from the CLI's,
                // so `export-reg-record` registered one key set on L1 while this path proved
                // against another (fail-closed, but the channel became unclosable). There is now
                // exactly ONE source: the caller's `MemberKeys`, whose `pk_g()` IS the Falcon
                // identity. No second derivation exists to diverge from.
                generator.add_channel_registration_keys(
                    user_id.channel_id(),
                    ChannelMemberKeys::from_member_keys(&mk[..TEST_ACTIVE_MEMBERS]),
                )
            }
            None => generator.add_channel_registration(user_id.channel_id()),
        };
        generator
            .add_registration_block(0)
            .expect("apply channel registration block");
        keys
    };

    // Mirror `ChannelMemberKeys::to_reg_record` inline: each active slot's pk_g / pk_b /
    // regev_pk_digest is the canonical Bytes32 of the SAME Poseidon identity in `member_tree`; the
    // recipient is the deterministic per-(channel, slot) test L1 address. These EXACT values feed
    // the on-chain `registerChannel`, so the channel_reg keccak chain reproduces on-chain.
    // Option B: `active_count = TEST_ACTIVE_MEMBERS` — the emitted arrays carry the COSIGNERS
    // only (registration never carries delegates).
    let channel_id_u32 = user_id.channel_id();
    let bp_member_slot: u8 = 0;
    let mut member_pk_gs = Vec::with_capacity(active_count);
    let mut member_pk_bs = Vec::with_capacity(active_count);
    let mut regev_pk_digests = Vec::with_capacity(active_count);
    let mut recipients = Vec::with_capacity(active_count);
    for i in 0..active_count {
        let leaf = member_keys.member_tree.get_leaf(i as u64);
        let pk_g = Bytes32::from(leaf.pk_g);
        let pk_b = Bytes32::from(leaf.pk_b);
        let regev_digest = Bytes32::from(leaf.regev_pk_digest);
        let recipient = crate::circuits::witness::block_witness_generator::test_recipient_for(
            channel_id_u32,
            i,
        );
        member_pk_gs.push(pk_g.to_string());
        member_pk_bs.push(pk_b.to_string());
        regev_pk_digests.push(regev_digest.to_string());
        recipients.push(recipient.to_string());
    }

    // ── Phase 2: deposit → block 2 ──────────────────────────────────────────────────────────
    // P5-B: `Some(deposit_salt)` reproduces `setup-backing`'s exact deposit recipient so this
    // deposit block matches the on-chain `deposit()` already queued for the channel; `None`
    // draws from the fixed RNG (legacy parity — drawn at the SAME point as before so the
    // fixture output is stable).
    let deposit_salt = params.deposit_salt.unwrap_or_else(|| Salt::rand(&mut rng));
    let deposit_recipient = calculate_recipient_from_user_id(user_id, deposit_salt);
    // The depositor is folded into the on-chain deposit hash (= block 2's hash). The live caller
    // pins it to the EOA that sends `deposit()`; the fixture path uses a deterministic RNG address.
    let depositor = match params.depositor {
        Some(a) => a,
        None => Address::rand(&mut rng),
    };
    // Multitoken Phase 5b: the optional ERC-20 lane's deposit — its OWN recipient salt (a deposit
    // is located per recipient), queued into the SAME deposit block immediately AFTER the ETH
    // deposit (the on-chain `deposit()` calls must run in this order to reproduce the fold).
    let erc20_deposit = params.erc20_lane.map(|lane| {
        assert_ne!(
            lane.token_index, 0,
            "erc20_lane.token_index must be a non-ETH base token"
        );
        assert!(
            lane.withdrawal_amount <= lane.deposit_amount,
            "erc20 withdrawal amount exceeds its deposit amount"
        );
        let salt2 = lane.deposit_salt.unwrap_or_else(|| Salt::rand(&mut rng));
        let recipient2 = calculate_recipient_from_user_id(user_id, salt2);
        (lane, salt2, recipient2)
    });
    {
        let mut generator = block_witness_generator.borrow_mut();
        generator
            .add_deposit(
                depositor,
                deposit_recipient,
                0,
                U256::from(params.deposit_amount),
                Bytes32::default(),
            )
            .expect("queue deposit");
        if let Some((lane, _, recipient2)) = &erc20_deposit {
            generator
                .add_deposit(
                    depositor,
                    *recipient2,
                    lane.token_index,
                    U256::from(lane.deposit_amount),
                    Bytes32::default(),
                )
                .expect("queue erc20 deposit");
        }
        generator
            .add_block(0, &[], 0, Bytes32::default())
            .expect("apply deposit block");
    }

    let deposit_data = ReceiveDepositData {
        receiver: deposit_recipient,
        deposit_salt,
    };
    let deposit_witness = balance_witness_generator
        .receive_deposit_witness(&deposit_data)
        .expect("receive deposit witness");
    let deposit_balance_proof = balance_processor
        .prove_receive_deposit(&deposit_witness)
        .expect("deposit proof");
    balance_witness_generator
        .commit_receive_deposit(&deposit_balance_proof, &deposit_witness)
        .expect("commit deposit");

    // Receive the ERC-20 lane's deposit into the SAME balance history (second receive-deposit
    // transition; the asset tree tracks per-token leaves, so both balances coexist).
    if let Some((_, salt2, recipient2)) = &erc20_deposit {
        let deposit_data2 = ReceiveDepositData {
            receiver: *recipient2,
            deposit_salt: *salt2,
        };
        let deposit_witness2 = balance_witness_generator
            .receive_deposit_witness(&deposit_data2)
            .expect("receive erc20 deposit witness");
        let deposit_balance_proof2 = balance_processor
            .prove_receive_deposit(&deposit_witness2)
            .expect("erc20 deposit proof");
        balance_witness_generator
            .commit_receive_deposit(&deposit_balance_proof2, &deposit_witness2)
            .expect("commit erc20 deposit");
    }

    // ── Phase 3: withdrawal tx → block 3 ────────────────────────────────────────────────────
    // The withdrawal recipient (an L1 address). For the close lifecycle it MUST equal the
    // ChannelSettlementManager so the channel's aggregate withdrawal is paid to the manager.
    let withdrawal_address = match params.withdrawal_recipient {
        Some(a) => a,
        None => Address::rand(&mut rng),
    };
    // Partial-withdrawal (burn) mode stamps the leaf's `aux_data` with a nonzero burn descriptor so
    // the proved leaf is a burn leaf (paid from the proof alone); a normal withdrawal keeps
    // `aux_data == 0`. See `ChannelWithdrawalParams::burn_aux_data`.
    let withdrawal_transfer = Transfer {
        recipient: calculate_recipient_from_address(withdrawal_address),
        token_index: 0,
        amount: U256::from(params.withdrawal_amount),
        aux_data: params.burn_aux_data.unwrap_or_default(),
    };
    // Multitoken Phase 5b: the ERC-20 lane's transfer rides in the SAME withdrawal tx (transfer
    // index 1) — ONE spend debits both token leaves; the two L1 payout chains are built
    // separately below (single-asset-class chains, §N-7).
    let erc20_transfer = erc20_deposit.as_ref().map(|(lane, _, _)| Transfer {
        recipient: calculate_recipient_from_address(withdrawal_address),
        token_index: lane.token_index,
        amount: U256::from(lane.withdrawal_amount),
        aux_data: Bytes32::default(),
    });
    let spend_transfers: Vec<Transfer> = match &erc20_transfer {
        Some(t1) => vec![withdrawal_transfer.clone(), t1.clone()],
        None => vec![withdrawal_transfer.clone()],
    };
    let withdrawal_spend_witness = balance_witness_generator
        .spend_witness(&spend_transfers)
        .expect("withdrawal spend witness");
    let withdrawal_spend_proof = spend_circuit
        .prove(&withdrawal_spend_witness)
        .expect("withdrawal spend proof");

    let mut withdrawal_transfer_tree = TransferTree::init();
    for t in &spend_transfers {
        withdrawal_transfer_tree.push(t.clone());
    }
    let withdrawal_transfer_index = 0u32;
    let withdrawal_transfer_merkle_proof =
        withdrawal_transfer_tree.prove(withdrawal_transfer_index as u64);
    let erc20_transfer_merkle_proof = erc20_transfer
        .as_ref()
        .map(|_| withdrawal_transfer_tree.prove(1));
    let withdrawal_transfer_tree_root = withdrawal_transfer_tree.get_root();

    let withdrawal_tx = Tx {
        transfer_tree_root: withdrawal_transfer_tree_root,
        nonce: balance_witness_generator.full_private_state.nonce,
    };

    let mut withdrawal_tx_tree = TxTree::init();
    withdrawal_tx_tree.update(user_id.as_u64(), withdrawal_tx.clone());
    let withdrawal_tx_merkle_proof = withdrawal_tx_tree.prove(user_id.as_u64());

    let withdrawal_tx_v2 = TxV2 {
        tx_class: TxClass::UserTransfer,
        transfer_tree_root: withdrawal_transfer_tree_root,
        nonce: withdrawal_tx.nonce,
        channel_action_root: PoseidonHashOut::default(),
    };
    let mut withdrawal_tx_v2_tree = TxV2Tree::init();
    withdrawal_tx_v2_tree.update(user_id.as_u64(), withdrawal_tx_v2);
    let withdrawal_tx_tree_root_bytes: Bytes32 = withdrawal_tx_v2_tree.get_root().into();
    let withdrawal_tx_v2_merkle_proof = withdrawal_tx_v2_tree.prove(user_id.as_u64());

    let withdrawal_tx_v2_witness = BlockTxV2Witness {
        tx_v2_indices: vec![user_id.as_u64(), 0],
        tx_v2s: vec![withdrawal_tx_v2, TxV2::default()],
        tx_v2_merkle_proofs: vec![
            withdrawal_tx_v2_merkle_proof.clone(),
            withdrawal_tx_v2_merkle_proof.clone(),
        ],
        new_member_leaves: None,
        // §Q-2: UserTransfer-only slot — no channel action to open.
        channel_action_indices: None,
        channel_actions: None,
        channel_action_merkle_proofs: None,
    };

    {
        let mut generator = block_witness_generator.borrow_mut();
        generator
            .add_block_with_tx_v2(
                user_id.channel_id(),
                &[1],
                2,
                withdrawal_tx_tree_root_bytes,
                Some(withdrawal_tx_v2_witness),
            )
            .expect("apply withdrawal tx block");
    }

    let withdrawal_send_tx_data = SendTxData {
        spend_proof: withdrawal_spend_proof.clone(),
        tx_tree_root: withdrawal_tx_tree_root_bytes,
        tx: withdrawal_tx.clone(),
        tx_merkle_proof: withdrawal_tx_merkle_proof.clone(),
        tx_v2: Some(withdrawal_tx_v2),
        tx_v2_merkle_proof: Some(withdrawal_tx_v2_merkle_proof.clone()),
        transfer: withdrawal_transfer.clone(),
        transfer_merkle_proof: withdrawal_transfer_merkle_proof.clone(),
    };
    let withdrawal_send_tx_witness = balance_witness_generator
        .send_tx_witness(&withdrawal_send_tx_data)
        .expect("withdrawal send tx witness");
    let withdrawal_balance_proof = balance_processor
        .prove_send_tx(&withdrawal_send_tx_witness)
        .expect("withdrawal send tx proof");
    balance_witness_generator
        .commit_send_tx(
            &withdrawal_balance_proof,
            &withdrawal_send_tx_witness,
            &withdrawal_spend_witness,
        )
        .expect("commit send tx");

    // ── Single withdrawal proof ─────────────────────────────────────────────────────────────
    let single_withdrawal_data = SingleWithdrawalData {
        tx_tree_root: withdrawal_tx_tree_root_bytes,
        tx: withdrawal_tx.clone(),
        tx_merkle_proof: withdrawal_tx_merkle_proof.clone(),
        transfer: withdrawal_transfer.clone(),
        transfer_index: withdrawal_transfer_index,
        transfer_merkle_proof: withdrawal_transfer_merkle_proof.clone(),
        tx_v2: Some(withdrawal_tx_v2),
        tx_v2_merkle_proof: Some(withdrawal_tx_v2_merkle_proof.clone()),
    };
    let single_withdrawal_witness = balance_witness_generator
        .single_withdrawal_witness(&single_withdrawal_data)
        .expect("single withdrawal witness");
    let single_withdrawal_circuit = SingleWithdawalCircuit::<F, C, D>::new(&balance_vd);
    let single_withdrawal_vd = single_withdrawal_circuit.data.verifier_data();
    let single_withdrawal_proof = single_withdrawal_circuit
        .prove(&single_withdrawal_witness)
        .expect("single withdrawal proof");
    single_withdrawal_circuit
        .data
        .verify(single_withdrawal_proof.clone())
        .expect("verify single withdrawal proof");

    // Multitoken Phase 5b: the ERC-20 lane's single-withdrawal proof (transfer index 1 of the
    // SAME withdrawal tx).
    let erc20_single = erc20_transfer.as_ref().map(|t1| {
        let data = SingleWithdrawalData {
            tx_tree_root: withdrawal_tx_tree_root_bytes,
            tx: withdrawal_tx,
            tx_merkle_proof: withdrawal_tx_merkle_proof.clone(),
            transfer: t1.clone(),
            transfer_index: 1,
            transfer_merkle_proof: erc20_transfer_merkle_proof.clone().expect("erc20 merkle"),
            tx_v2: Some(withdrawal_tx_v2),
            tx_v2_merkle_proof: Some(withdrawal_tx_v2_merkle_proof.clone()),
        };
        let witness = balance_witness_generator
            .single_withdrawal_witness(&data)
            .expect("erc20 single withdrawal witness");
        let proof = single_withdrawal_circuit
            .prove(&witness)
            .expect("erc20 single withdrawal proof");
        single_withdrawal_circuit
            .data
            .verify(proof.clone())
            .expect("verify erc20 single withdrawal proof");
        (witness, proof)
    });

    // ── Withdrawal chain + final proofs ─────────────────────────────────────────────────────
    let withdrawal_processor = WithdrawalProcessor::<F, C, D>::new(&single_withdrawal_vd);
    let withdrawal_chain_vd = withdrawal_processor.withdrawal_chain_vd();
    let step_witness = WithdrawalStepWitness::<F, C, D> {
        prev_withdrawal_chain_proof: None,
        single_withdrawal_proof: single_withdrawal_proof.clone(),
        update_public_state: single_withdrawal_witness.update_public_state.clone(),
    };
    let withdrawal_chain_proof = withdrawal_processor
        .prove_step(&step_witness)
        .expect("withdrawal chain proof");
    withdrawal_chain_vd
        .verify(withdrawal_chain_proof.clone())
        .expect("verify withdrawal chain proof");

    // Multitoken Phase 5b: the ERC-20 lane gets its OWN single-leaf chain (chains are
    // single-asset-class on L1: `withdrawNative` pays ETH leaves, `withdrawERC20` ERC-20 leaves).
    let erc20_chain_proof = erc20_single.as_ref().map(|(witness, proof)| {
        let step = WithdrawalStepWitness::<F, C, D> {
            prev_withdrawal_chain_proof: None,
            single_withdrawal_proof: proof.clone(),
            update_public_state: witness.update_public_state.clone(),
        };
        let chain = withdrawal_processor
            .prove_step(&step)
            .expect("erc20 withdrawal chain proof");
        withdrawal_chain_vd
            .verify(chain.clone())
            .expect("verify erc20 withdrawal chain proof");
        chain
    });

    let ext_public_state = block_witness_generator
        .borrow()
        .current_extended_public_state();
    // FIXED seed so the withdrawal prover address is deterministic.
    let mut prover_rng = StdRng::seed_from_u64(777);
    let withdrawal_prover = Address::rand(&mut prover_rng);
    let withdrawal_proof = withdrawal_processor
        .prove_final(
            &withdrawal_chain_proof,
            withdrawal_prover,
            &ext_public_state,
        )
        .expect("withdrawal proof");
    withdrawal_processor
        .withdrawal_vd()
        .verify(withdrawal_proof.clone())
        .expect("verify withdrawal proof");

    let erc20_withdrawal_proof = erc20_chain_proof.as_ref().map(|chain| {
        let proof = withdrawal_processor
            .prove_final(chain, withdrawal_prover, &ext_public_state)
            .expect("erc20 withdrawal proof");
        withdrawal_processor
            .withdrawal_vd()
            .verify(proof.clone())
            .expect("verify erc20 withdrawal proof");
        proof
    });

    // ── Phase 4: block hash chain + validity proof ──────────────────────────────────────────
    let mut prev_block_proof = None;
    let mut last_block_proof = None;
    {
        let guard = block_witness_generator.borrow();
        let total_blocks = guard.block_number.as_u64();
        for block_idx in 1..=total_blocks {
            let block_number = BlockNumber::new(block_idx).expect("block number");
            let witness = guard
                .block_chain_witness
                .get(&block_number)
                .cloned()
                .expect("block witness");
            let initial_state = if prev_block_proof.is_none() {
                Some(initial_ext_state.clone())
            } else {
                None
            };
            let proof = block_hash_chain_processor
                .prove_block(initial_state, prev_block_proof.clone(), &witness)
                .expect("block hash chain proof");
            prev_block_proof = Some(proof.clone());
            last_block_proof = Some(proof);
        }
    }

    let final_block_chain_proof = last_block_proof.expect("final block hash chain proof");
    // small-block N-of-N Phase 4: one recursively verified `FalconAggCircuit` aggregate per signing
    // block (ALL that block's members over the channel's IMCH digest), folded by the agg list.
    let agg_circuit = FalconAggCircuit::<F, C, D>::new();
    let agg_list_circuit = AggListCircuit::<F, C, D>::new(&agg_circuit.verifier_data());
    let list_proof = block_witness_generator
        .borrow()
        .build_agg_sig_list_proof(&agg_circuit, &agg_list_circuit)
        .expect("build bp sig list proof");
    let validity_circuit =
        ValidityCircuit::<F, C, D>::new(&block_chain_vd, &agg_list_circuit.verifier_data());
    let validity_prover = Address::default();
    let validity_proof = validity_circuit
        .prove(
            &final_block_chain_proof,
            list_proof.as_ref(),
            validity_prover,
        )
        .expect("validity proof");
    validity_circuit
        .verify(&validity_proof)
        .expect("verify validity proof");

    let block_chain_inputs = BlockChainPublicInputs::<F, C, D>::from_u64_slice(
        &final_block_chain_proof.public_inputs.to_u64_vec(),
        &block_chain_vd.common.config,
    )?;
    let vpis = ValidityPublicInputs::from_states(
        &block_chain_inputs.initial_ext_public_state,
        &block_chain_inputs.ext_public_state,
        validity_prover,
    );

    // ── Wrap + MLE for BOTH the withdrawal proof and the validity proof ─────────────────────
    let withdrawal_wrapper =
        WrapperCircuit::<F, C, C, D>::new(&withdrawal_processor.withdrawal_vd());
    let withdrawal_mle_config_json = export_mle_v2_config_json(&withdrawal_wrapper.data)?;
    let withdrawal_wrapped = withdrawal_wrapper.prove(&withdrawal_proof)?;
    withdrawal_wrapper.data.verify(withdrawal_wrapped.clone())?;
    let withdrawal_vk = setup_mle_vk_v2::<F, C, D>(&withdrawal_wrapper.data);
    let mut wd_pw = PartialWitness::new();
    wd_pw.set_proof_with_pis_target(&withdrawal_wrapper.wrap_proof, &withdrawal_proof)?;
    let withdrawal_mle = prove_with_mle_v2::<F, C, D>(&withdrawal_wrapper.data, wd_pw)?;
    verify_mle_proof_v2(
        &withdrawal_wrapper.data,
        &withdrawal_vk,
        &withdrawal_mle.proof,
    )?;
    let withdrawal_mle_json = export_mle_v2_json(
        &withdrawal_mle.proof,
        &withdrawal_vk,
        &withdrawal_wrapper.data,
    )?;
    validate_mle_v2_full_against_config_json(&withdrawal_mle_json, &withdrawal_mle_config_json)?;

    // Multitoken Phase 5b: wrap + MLE the ERC-20 lane's withdrawal proof (same wrapper circuit —
    // both lanes are WithdrawalCircuit proofs, so the ONE withdrawal VK verifies both on-chain).
    let erc20_withdrawal_mle_json = erc20_withdrawal_proof
        .as_ref()
        .map(|proof| -> anyhow::Result<String> {
            let wrapped = withdrawal_wrapper.prove(proof)?;
            withdrawal_wrapper.data.verify(wrapped.clone())?;
            let mut pw = PartialWitness::new();
            pw.set_proof_with_pis_target(&withdrawal_wrapper.wrap_proof, proof)?;
            let mle = prove_with_mle_v2::<F, C, D>(&withdrawal_wrapper.data, pw)?;
            verify_mle_proof_v2(&withdrawal_wrapper.data, &withdrawal_vk, &mle.proof)?;
            let json = export_mle_v2_json(&mle.proof, &withdrawal_vk, &withdrawal_wrapper.data)?;
            validate_mle_v2_full_against_config_json(&json, &withdrawal_mle_config_json)?;
            Ok(json)
        })
        .transpose()?;

    let validity_wrapper =
        WrapperCircuit::<F, C, C, D>::new(&validity_circuit.data.verifier_data());
    let validity_mle_config_json = export_mle_v2_config_json(&validity_wrapper.data)?;
    let validity_wrapped = validity_wrapper.prove(&validity_proof)?;
    validity_wrapper.data.verify(validity_wrapped.clone())?;
    let validity_vk = setup_mle_vk_v2::<F, C, D>(&validity_wrapper.data);
    let mut val_pw = PartialWitness::new();
    val_pw.set_proof_with_pis_target(&validity_wrapper.wrap_proof, &validity_proof)?;
    let validity_mle = prove_with_mle_v2::<F, C, D>(&validity_wrapper.data, val_pw)?;
    verify_mle_proof_v2(&validity_wrapper.data, &validity_vk, &validity_mle.proof)?;
    let validity_mle_json =
        export_mle_v2_json(&validity_mle.proof, &validity_vk, &validity_wrapper.data)?;
    validate_mle_v2_full_against_config_json(&validity_mle_json, &validity_mle_config_json)?;

    // ── Extract the EXACT committed Withdrawal from the single-withdrawal proof PIs ─────────
    let single_withdrawal_inputs = SingleWithdawalPublicInputs::from_u64_slice(
        &single_withdrawal_proof.public_inputs[..SINGLE_WITHDRAWAL_PUBLIC_INPUTS_LEN].to_u64_vec(),
    )?;
    let committed_withdrawal: Withdrawal = single_withdrawal_inputs.withdrawal.clone();

    // SANITY: re-fold the withdrawal keccak chain the way the contract will (seed = 0, fold each
    // withdrawal via `hash_with_prev_hash`) and assert it equals the proof-committed hash. Proves
    // the on-chain fold matches BEFORE any on-chain spend.
    let proof_withdrawal_hash = {
        let pis = withdrawal_chain_proof.public_inputs.to_u64_vec();
        Bytes32::from_u64_slice(&pis[0..8]).expect("withdrawal_hash_chain limbs")
    };
    let refolded = committed_withdrawal.hash_with_prev_hash(Bytes32::default());
    anyhow::ensure!(
        refolded == proof_withdrawal_hash,
        "withdrawal keccak chain re-fold mismatch: refolded = {refolded:?}, proof-committed = {proof_withdrawal_hash:?}"
    );

    // Multitoken Phase 5b: the ERC-20 lane's committed Withdrawal + the same re-fold sanity.
    let erc20_committed: Option<Withdrawal> = erc20_single
        .as_ref()
        .map(|(_, proof)| -> anyhow::Result<Withdrawal> {
            let inputs = SingleWithdawalPublicInputs::from_u64_slice(
                &proof.public_inputs[..SINGLE_WITHDRAWAL_PUBLIC_INPUTS_LEN].to_u64_vec(),
            )?;
            let committed = inputs.withdrawal.clone();
            let chain = erc20_chain_proof.as_ref().expect("erc20 chain");
            let proof_hash = {
                let pis = chain.public_inputs.to_u64_vec();
                Bytes32::from_u64_slice(&pis[0..8]).expect("erc20 withdrawal_hash_chain limbs")
            };
            let refolded2 = committed.hash_with_prev_hash(Bytes32::default());
            anyhow::ensure!(
                refolded2 == proof_hash,
                "erc20 withdrawal keccak chain re-fold mismatch"
            );
            anyhow::ensure!(
                committed.token_index != 0,
                "erc20 lane committed withdrawal must carry a non-ETH token index"
            );
            Ok(committed)
        })
        .transpose()?;

    // SANITY: the withdrawal proof's ext_commitment must equal the validity final state root.
    anyhow::ensure!(
        ext_public_state.commitment() == vpis.final_ext_commitment,
        "withdrawal ext_commitment != validity final_ext_commitment"
    );

    // ── Assemble the artifact JSON ──────────────────────────────────────────────────────────
    let blocks_fixture: Vec<BlockFixture> = {
        let guard = block_witness_generator.borrow();
        let total_blocks = guard.block_number.as_u64();
        let mut v = Vec::with_capacity(total_blocks as usize);
        for block_idx in 1..=total_blocks {
            let block_number = BlockNumber::new(block_idx).expect("block number");
            let witness = guard
                .block_chain_witness
                .get(&block_number)
                .expect("block witness");
            let block = &witness.block;
            v.push(BlockFixture {
                channel_id: block.channel_id,
                timestamp: block.timestamp,
                tx_tree_root: block.tx_tree_root.to_string(),
                key_ids: block.key_ids.clone(),
                block_number: block_idx,
                head_digest: guard
                    .posted_head_digest(block_number)
                    .unwrap_or_default()
                    .to_string(),
            });
        }
        v
    };

    // Bind every post/fraud/Proof-DA consumer to the exact canonical compact-v2 stream. The full
    // JSON is only a container and must never become an alternative proof commitment.
    let (proof_hash, proof_length) =
        mle_v2_compact_submission_metadata(&validity_mle_json, &validity_mle_config_json)?;

    let lifecycle = LifecycleFixture {
        genesis_state_root: vpis.initial_ext_commitment.to_string(),
        final_state_root: vpis.final_ext_commitment.to_string(),
        registration: MemberFixture {
            channel_id: channel_id_u32,
            bp_member_slot,
            member_pk_gs,
            member_pk_bs,
            regev_pk_digests,
            recipients,
        },
        deposit: DepositFixture {
            depositor: depositor.to_string(),
            recipient: deposit_recipient.to_string(),
            token_index: 0,
            amount: U256::from(params.deposit_amount).to_string(),
            aux_data: Bytes32::default().to_string(),
        },
        deposit_erc20: erc20_deposit
            .as_ref()
            .map(|(lane, _, recipient2)| DepositFixture {
                depositor: depositor.to_string(),
                recipient: recipient2.to_string(),
                token_index: lane.token_index,
                amount: U256::from(lane.deposit_amount).to_string(),
                aux_data: Bytes32::default().to_string(),
            }),
        blocks: blocks_fixture,
        vpis: VPIFixture {
            initial_block_number: vpis.initial_block_number.as_u64(),
            initial_block_chain: vpis.initial_block_chain.to_string(),
            initial_ext_commitment: vpis.initial_ext_commitment.to_string(),
            final_block_number: vpis.final_block_number.as_u64(),
            final_block_chain: vpis.final_block_chain.to_string(),
            final_ext_commitment: vpis.final_ext_commitment.to_string(),
            prover: vpis.prover.to_string(),
        },
        proof_hash,
        proof_length,
    };
    let lifecycle_json = serde_json::to_string_pretty(&lifecycle)?;

    let payout = WithdrawalPayoutFixture {
        withdrawals: vec![WithdrawalEntryFixture {
            recipient: committed_withdrawal.recipient.to_string(),
            token_index: committed_withdrawal.token_index,
            amount: committed_withdrawal.amount.to_string(),
            nullifier: committed_withdrawal.nullifier.to_string(),
            aux_data: committed_withdrawal.aux_data.to_string(),
        }],
        withdrawal_prover: withdrawal_prover.to_string(),
        block_number: ext_public_state.inner.block_number.as_u64(),
        ext_commitment: ext_public_state.commitment().to_string(),
    };
    let payout_json = serde_json::to_string_pretty(&payout)?;

    let erc20_payout_json = erc20_committed
        .as_ref()
        .map(|w| -> anyhow::Result<String> {
            let p = WithdrawalPayoutFixture {
                withdrawals: vec![WithdrawalEntryFixture {
                    recipient: w.recipient.to_string(),
                    token_index: w.token_index,
                    amount: w.amount.to_string(),
                    nullifier: w.nullifier.to_string(),
                    aux_data: w.aux_data.to_string(),
                }],
                withdrawal_prover: withdrawal_prover.to_string(),
                block_number: ext_public_state.inner.block_number.as_u64(),
                ext_commitment: ext_public_state.commitment().to_string(),
            };
            Ok(serde_json::to_string_pretty(&p)?)
        })
        .transpose()?;

    Ok(ChannelWithdrawalArtifacts {
        lifecycle_json,
        validity_mle_config_json,
        validity_mle_json,
        withdrawal_mle_config_json,
        withdrawal_mle_json,
        payout_json,
        erc20_withdrawal_mle_json,
        erc20_payout_json,
        full_private_state: balance_witness_generator.full_private_state.clone(),
        final_balance_proof: withdrawal_balance_proof,
        final_ext_public_state: ext_public_state,
        balance_vd,
    })
}
