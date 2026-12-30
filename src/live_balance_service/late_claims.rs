//! Late claims against a closed channel: which stored generation a claim starts from, and preparing
//! late deposit and late incoming claims.

use super::*;

impl LiveBalanceService {
    /// The process-wide late-deposit circuit over this build's Balance VD (built on first use).
    pub fn late_deposit_circuit(
        &self,
    ) -> &crate::circuits::channel::late_deposit_circuit::LateDepositCircuit<F, C, D> {
        self.circuits.late_deposit()
    }

    /// The process-wide late-incoming circuit over this build's verifier keys (built on first
    /// use; see `LiveCircuits::late_incoming`).
    pub fn late_incoming_circuit(
        &self,
    ) -> anyhow::Result<
        &crate::circuits::channel::late_incoming_circuit::LateIncomingCircuit<F, C, D>,
    > {
        Ok(&self.circuits.late_incoming()?.circuit)
    }

    /// Export the private late-claim start for a post-close receipt (see `late_claim_start`).
    /// The ordinary live signed-head snapshot remains unchanged.
    pub fn late_incoming_checkpoint(
        &self,
        circuit: &crate::circuits::channel::late_incoming_circuit::LateIncomingCircuit<F, C, D>,
        close_intent_digest: Bytes32,
        final_balance_state_h1: Bytes32,
        finalized_settled_tx_chain: Bytes32,
        start_commitment: Bytes32,
    ) -> anyhow::Result<crate::late_incoming::LateIncomingCheckpoint> {
        let start = self.late_claim_start(
            |proof| circuit.balance_commitment(proof),
            close_intent_digest,
            final_balance_state_h1,
            finalized_settled_tx_chain,
            start_commitment,
        )?;
        Ok(start.checkpoint)
    }

    /// Every Balance generation this service stores, the current one first, then the retained
    /// ones newest first. A post-close continuation is never among them (Immunefi #104912,
    /// #104915): the state after a late claim is not an attested backing of the closed head.
    pub(super) fn stored_generations(&self) -> impl Iterator<Item = StoredGeneration<'_>> + '_ {
        std::iter::once(StoredGeneration {
            source: LateClaimStartSource::Current,
            balance_generation: self.disk.balance_generation,
            balance_proof: &self.disk.balance_proof,
            full_private_state: &self.disk.full_private_state,
            retained_deposit: None,
        })
        .chain(
            self.disk
                .retained_pre_receive
                .iter()
                .rev()
                .map(|retained| StoredGeneration {
                    source: LateClaimStartSource::RetainedPreReceive,
                    balance_generation: retained.balance_generation,
                    balance_proof: &retained.balance_proof,
                    full_private_state: &retained.full_private_state,
                    retained_deposit: Some(retained),
                }),
        )
        .chain(
            self.disk
                .retained_prior
                .iter()
                .rev()
                .map(|prior| StoredGeneration {
                    source: LateClaimStartSource::RetainedPrior,
                    balance_generation: prior.balance_generation,
                    balance_proof: &prior.balance_proof,
                    full_private_state: &prior.full_private_state,
                    retained_deposit: None,
                }),
        )
    }

    /// Decode one stored generation's Balance proof when it is a generation of the closed head,
    /// i.e. its settled-tx chain is the chain the Manager finalized. Every Balance step that
    /// changes the private state pushes one chain entry, so this singles out the generation(s)
    /// that consumed exactly the receipts the closed head accounted for.
    pub(super) fn closed_head_balance_proof(
        &self,
        generation: &StoredGeneration<'_>,
        finalized_settled_tx_chain: Bytes32,
    ) -> anyhow::Result<
        Option<(
            ProofWithPublicInputs<F, C, D>,
            crate::circuits::balance::balance_pis::BalancePublicInputs,
        )>,
    > {
        let balance_vd = self.circuits.balance.balance_vd();
        let proof = ProofWithPublicInputs::from_bytes(
            generation.balance_proof.to_vec(),
            &balance_vd.common,
        )?;
        let pis = BalanceFullPublicInputs::<F, C, D>::from_u64_slice(
            &proof.public_inputs.to_u64_vec(),
            &balance_vd.common.config,
        )?
        .pis;
        Ok((pis.channel_id == self.disk.channel_id
            && pis.settled_tx_chain == finalized_settled_tx_chain)
            .then_some((proof, pis)))
    }

    /// The candidate starts of every late claim of one close: the Balance commitment of each
    /// generation this service holds whose settled-tx chain is `finalized_settled_tx_chain`
    /// (`ChannelSettlementManager.finalizedSettledTxChain()` at a finalized L1 block). Read-only
    /// and public: the caller asks L1 `isLateClaimStart(channel, commitment)` for each, uses one
    /// that is admitted, and otherwise attests `late_claim_start_backing` first.
    ///
    /// SECURITY (Immunefi #104912, #104915): there is no "current late state". The answer depends
    /// only on the closed head, never on which late claims were prepared, submitted or finalized,
    /// so any number of claims start from the same generation in any order or concurrently.
    pub fn late_claim_start_candidates(
        &self,
        finalized_settled_tx_chain: Bytes32,
    ) -> anyhow::Result<Vec<LateClaimStartCandidate>> {
        let balance_vd = self.circuits.balance.balance_vd();
        let mut candidates = Vec::new();
        for generation in self.stored_generations() {
            let Some((proof, _)) =
                self.closed_head_balance_proof(&generation, finalized_settled_tx_chain)?
            else {
                continue;
            };
            candidates.push(LateClaimStartCandidate {
                commitment: crate::late_incoming::balance_commitment_with_vd(&balance_vd, &proof)?,
                balance_generation: generation.balance_generation,
                source: generation.source,
                names_retained_deposit: generation.retained_deposit.is_some(),
            });
        }
        Ok(candidates)
    }

    /// The private late-claim start whose Balance commitment is `start_commitment`: a generation
    /// of the closed head (its settled-tx chain is `finalized_settled_tx_chain`) that L1 admits
    /// (`isLateClaimStart(channel, start_commitment)` at a finalized block, checked by the
    /// caller). It is the current generation, or a generation an earlier transition replaced
    /// because the close fell back across it: a deposit import (`retained_pre_receive`, which
    /// also names the deposit it was about to import), a send or an inter-channel receive
    /// (`retained_prior`). It is never the state after an earlier late claim, and selecting it
    /// changes nothing: every late claim of the close reads the same start.
    pub(super) fn late_claim_start(
        &self,
        commitment_of: impl Fn(&ProofWithPublicInputs<F, C, D>) -> anyhow::Result<Bytes32>,
        close_intent_digest: Bytes32,
        final_balance_state_h1: Bytes32,
        finalized_settled_tx_chain: Bytes32,
        start_commitment: Bytes32,
    ) -> anyhow::Result<LateClaimStart> {
        let balance_vd = self.circuits.balance.balance_vd();
        let mut closed_head_generations = 0usize;
        for generation in self.stored_generations() {
            let Some((proof, _)) =
                self.closed_head_balance_proof(&generation, finalized_settled_tx_chain)?
            else {
                continue;
            };
            closed_head_generations += 1;
            if commitment_of(&proof)? != start_commitment {
                continue;
            }
            return Ok(LateClaimStart {
                checkpoint: crate::late_incoming::LateIncomingCheckpoint::with_balance_vd(
                    &balance_vd,
                    &proof,
                    generation.full_private_state.clone(),
                    close_intent_digest,
                    final_balance_state_h1,
                    start_commitment,
                )?,
                source: generation.source,
                retained_deposit: generation.retained_deposit.map(|retained| {
                    RetainedDepositImport {
                        request: retained.request.clone(),
                        deposit_salt: retained.deposit_salt,
                    }
                }),
            });
        }
        anyhow::bail!(
            "late-claim start {start_commitment} is none of the {closed_head_generations} Balance \
             generation(s) of the closed head (settled-tx chain {finalized_settled_tx_chain}) this \
             service holds (current generation {}, {} retained pre-receive, {} retained prior); \
             the state after an earlier late claim is never a start",
            self.disk.balance_generation,
            self.disk.retained_pre_receive.len(),
            self.disk.retained_prior.len()
        )
    }

    /// Build the proof that makes one of this service's closed-head generations a late-claim
    /// start: a CloseAssetBacking proof of that generation for the finalized composition, wrapped
    /// to the exact `attestSignedHeadBacking(manager, compactProof)` calldata bytes. Needed only
    /// when `isLateClaimStart` is false for every `late_claim_start_candidates` entry, i.e. the
    /// close was materialized with someone else's backing of the same composition and this
    /// holder's own was never attested (Immunefi #104915: exactly the case that used to freeze
    /// every late claim). Attesting is permissionless and idempotent.
    ///
    /// `finalized_settled_tx_chain` / `finalized_token_funds_digest` are the Manager's
    /// `finalizedSettledTxChain()` / `finalizedTokenFundsDigest()`. `closed_head` is the channel
    /// state the close finalized; `None` uses this service's signed head, which is that state
    /// unless the close fell back to an older head. Only its public token registry and fund
    /// vector enter the proof, and both are bound: the circuit ties them to the private Balance
    /// state and L1 ties their digest to the finalized composition, so no signature check is
    /// needed here. The archived exit kit is reused when it is exactly this statement.
    ///
    /// L1 additionally requires the proof's anchor (the public state the generation's Balance
    /// proof ends at) to be a finalized rollup root; a generation anchored at a state that never
    /// finalized cannot be attested as is.
    pub fn late_claim_start_backing(
        &self,
        producer: &BlockProducerService,
        finalized_settled_tx_chain: Bytes32,
        finalized_token_funds_digest: Bytes32,
        start_commitment: Option<Bytes32>,
        closed_head: Option<&ChannelState>,
    ) -> anyhow::Result<LateClaimStartBacking> {
        let head = match closed_head {
            Some(head) => head,
            None => self.disk.signed_head.as_ref().ok_or_else(|| {
                anyhow::anyhow!("this service holds no signed head; pass the closed head")
            })?,
        };
        anyhow::ensure!(
            head.channel_id == self.disk.channel_id,
            "closed head belongs to another channel"
        );
        anyhow::ensure!(
            head.balance_state.settled_tx_chain == finalized_settled_tx_chain
                && token_funds_digest(
                    &head.balance_state.token_registry,
                    head.balance_state.token_count,
                    &head.channel_fund.amounts,
                ) == finalized_token_funds_digest,
            "channel state v{} is not the finalized close composition (settled-tx chain \
             {finalized_settled_tx_chain}, token-funds digest {finalized_token_funds_digest}): \
             the close fell back to an older head, pass that head's channel state",
            head.balance_state.state_version
        );
        let balance_vd = self.circuits.balance.balance_vd();
        let mut selected = None;
        for generation in self.stored_generations() {
            let Some((proof, pis)) =
                self.closed_head_balance_proof(&generation, finalized_settled_tx_chain)?
            else {
                continue;
            };
            let commitment = crate::late_incoming::balance_commitment_with_vd(&balance_vd, &proof)?;
            if start_commitment.is_none_or(|wanted| wanted == commitment) {
                selected = Some((generation, proof, pis, commitment));
                break;
            }
        }
        let (generation, balance_proof, balance_pis, commitment) = selected.ok_or_else(|| {
            anyhow::anyhow!(
                "this service holds no Balance generation of the closed head (settled-tx chain \
                 {finalized_settled_tx_chain}){}",
                start_commitment
                    .map(|wanted| format!(" with commitment {wanted}"))
                    .unwrap_or_default()
            )
        })?;
        let circuit = self.close_asset_backing_circuit();
        let composes = |inputs: &CloseAssetBackingPublicInputs| {
            inputs.channel_id == self.disk.channel_id
                && inputs.settled_tx_chain == finalized_settled_tx_chain
                && inputs.token_funds_digest == finalized_token_funds_digest
                && inputs.balance_state_commitment == commitment
        };
        let backing_proof = match &self.disk.signed_head_exit_kit {
            Some(kit)
                if kit.schema_version == SIGNED_HEAD_EXIT_KIT_SCHEMA_VERSION
                    && composes(&kit.backing_public_inputs) =>
            {
                ProofWithPublicInputs::from_bytes(kit.backing_proof.clone(), &circuit.data.common)?
            }
            _ => {
                let extended_public_state =
                    producer.extended_public_state_matching(&balance_pis.public_state)?;
                let witness = CloseAssetBackingWitness::from_full_private_state_and_channel_state(
                    generation.full_private_state,
                    head,
                    balance_proof,
                    extended_public_state,
                    &balance_vd,
                )
                .map_err(|error| anyhow::anyhow!("closed-head backing witness: {error}"))?;
                circuit
                    .prove(&witness)
                    .map_err(|error| anyhow::anyhow!("prove closed-head backing: {error}"))?
            }
        };
        circuit
            .data
            .verify(backing_proof.clone())
            .map_err(|error| anyhow::anyhow!("self-verify closed-head backing: {error:?}"))?;
        let backing_public_inputs =
            CloseAssetBackingPublicInputs::from_pis(&backing_proof.public_inputs)
                .map_err(|error| anyhow::anyhow!("decode closed-head backing: {error}"))?;
        anyhow::ensure!(
            composes(&backing_public_inputs),
            "self-verified backing does not attest the selected closed-head generation"
        );
        let exported =
            crate::public_close_prover::wrap_and_export_circuit_mle(&circuit.data, &backing_proof)?;
        Ok(LateClaimStartBacking {
            commitment,
            source: generation.source,
            backing_public_inputs,
            compact_proof: exported.compact_proof,
        })
    }

    /// The salt of a deposit this service received (its pre-receive generation is retained), so a
    /// late claim for it needs no salt from the caller whichever generation the close ended on.
    pub fn retained_deposit_salt(&self, request: &ProductionDepositRequest) -> Option<Salt> {
        self.disk
            .retained_pre_receive
            .iter()
            .rev()
            .find(|retained| &retained.request == request)
            .map(|retained| retained.deposit_salt)
    }

    /// Prepare a post-close C2C receipt from the wallet's recipient-binding artifact
    /// (`wallet_core::LateRecipientBindingProver`), with the process-wide late-incoming circuit.
    ///
    /// SECURITY (Immunefi #105082): which head the claim uses is read from the binding proof
    /// itself, never from a flag (`LateSignedHead::for_binding`): the closed head when the
    /// binding opens `checkpoint.final_balance_state_h1()`, otherwise the signed head whose
    /// proof the artifact carries, whose member set must be `registered_member_set`
    /// (`rollup.channelMemberSetCommitment(channelId)`, read from L1 by the caller).
    pub fn prepare_late_inter_channel_with_binding(
        &self,
        checkpoint: &crate::late_incoming::LateIncomingCheckpoint,
        producer: &BlockProducerService,
        descriptor: &InterChannelTransferDescriptor,
        source: &LiveInterChannelSendArtifact,
        binding: &crate::wallet_core::LateRecipientBindingArtifact,
        registered_member_set: Option<Bytes32>,
    ) -> anyhow::Result<crate::late_incoming::PreparedLateIncoming> {
        let circuits = self.circuits.late_incoming()?;
        anyhow::ensure!(
            binding.channel_id == self.disk.channel_id
                && binding.close_intent_digest == checkpoint.close_intent_digest()
                && binding.incoming_tx_hash == descriptor.inter_channel_tx.tx_hash,
            "recipient binding is for another channel, close or transfer (channel {}, close {}, \
             tx {})",
            binding.channel_id.as_u64(),
            binding.close_intent_digest,
            binding.incoming_tx_hash
        );
        let opened = binding
            .open(&circuits.binding_vd, circuits.circuit.signed_head_vd())
            .map_err(|error| anyhow::anyhow!("recipient binding: {error}"))?;
        let signed_head = crate::late_incoming::LateSignedHead::for_binding(
            binding,
            &opened,
            checkpoint.final_balance_state_h1(),
            registered_member_set,
        )?;
        self.prepare_late_inter_channel(
            checkpoint,
            &circuits.circuit,
            producer,
            descriptor,
            source,
            &opened.recipient_binding,
            signed_head,
        )
    }

    /// Prepare a post-close C2C receipt using the same source descriptor/artifact as normal
    /// receives. Persist the result in a private pending artifact before broadcasting. This
    /// deliberately does not update or re-sign the final channel snapshot, and it takes `&self`:
    /// no late claim changes the state another late claim starts from.
    ///
    /// `signed_head` is `None` when `recipient_binding` opens the closed head, and the proof of
    /// the N-of-N signed head it opens otherwise (Immunefi #105082; see
    /// `LateIncomingCheckpoint::prepare_from_witness`).
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_late_inter_channel(
        &self,
        checkpoint: &crate::late_incoming::LateIncomingCheckpoint,
        circuit: &crate::circuits::channel::late_incoming_circuit::LateIncomingCircuit<F, C, D>,
        producer: &BlockProducerService,
        descriptor: &InterChannelTransferDescriptor,
        source: &LiveInterChannelSendArtifact,
        recipient_binding: &ProofWithPublicInputs<F, C, D>,
        signed_head: Option<crate::late_incoming::LateSignedHead<'_>>,
    ) -> anyhow::Result<crate::late_incoming::PreparedLateIncoming> {
        let transfer =
            canonical_inter_channel_base_transfer(&descriptor.inter_channel_tx, descriptor.amount)?;
        let (tx_v2, tx_v2_tree) = inter_channel_tx_v2(
            descriptor.source_channel_id,
            &transfer,
            descriptor.inter_channel_tx.base_nonce,
        );
        anyhow::ensure!(
            tx_v2 == descriptor.tx_v2
                && Bytes32::from(tx_v2_tree.get_root()) == descriptor.tx_tree_root,
            "noncanonical late incoming descriptor"
        );
        let sender_proof = ProofWithPublicInputs::from_bytes(
            source
                .source_backing
                .balance_attestation
                .balance_proof
                .clone(),
            &self.circuits.balance.balance_vd().common,
        )?;
        let spend_proof = ProofWithPublicInputs::from_bytes(
            source.spend_proof.clone(),
            &self.circuits.spend.data.common,
        )?;
        self.circuits
            .balance
            .balance_vd()
            .verify(sender_proof.clone())?;
        self.circuits.spend.data.verify(spend_proof.clone())?;
        let sender_pis = BalancePublicInputs::from_u64(
            &sender_proof.public_inputs.to_u64_vec()[..BALANCE_PUBLIC_INPUTS_LEN],
        )?;
        anyhow::ensure!(
            sender_pis.channel_id == descriptor.source_channel_id,
            "late source channel mismatch"
        );
        let mut transfers = TransferTree::init();
        transfers.push(transfer.clone());
        let tx = Tx {
            transfer_tree_root: transfers.get_root(),
            nonce: descriptor.inter_channel_tx.base_nonce,
        };
        let mut legacy = TxTree::init();
        legacy.update(descriptor.source_channel_id.as_u64(), tx);
        let incoming = ReceiveTransferData {
            to: self.disk.channel_id,
            transfer,
            sender_proof,
            spend_proof,
            tx_tree_root: descriptor.tx_tree_root,
            tx,
            tx_merkle_proof: legacy.prove(descriptor.source_channel_id.as_u64()),
            tx_v2: Some(descriptor.tx_v2),
            tx_v2_merkle_proof: Some(descriptor.tx_v2_merkle_proof.clone()),
            transfer_index: 0,
            transfer_merkle_proof: transfers.prove(0),
            transfer_salt: descriptor.destination_base_transfer_salt,
        };
        let blocks = producer.producer()?.witness_handle()?;
        let inner = blocks.borrow().current_extended_public_state().inner;
        let extended = producer.extended_public_state_matching(&inner)?;
        checkpoint.prepare(
            &self.circuits.balance,
            circuit,
            blocks,
            &incoming,
            recipient_binding,
            signed_head,
            &extended,
        )
    }

    /// Select the private late-claim start for a post-close deposit claim (see
    /// `late_claim_start`). `retained_deposit` names the deposit when the start is the
    /// pre-receive generation that this deposit's import replaced. The same start serves every
    /// other stranded deposit and every late incoming transfer of the close.
    pub fn late_deposit_checkpoint(
        &self,
        circuit: &crate::circuits::channel::late_deposit_circuit::LateDepositCircuit<F, C, D>,
        close_intent_digest: Bytes32,
        final_balance_state_h1: Bytes32,
        finalized_settled_tx_chain: Bytes32,
        start_commitment: Bytes32,
    ) -> anyhow::Result<LateClaimStart> {
        self.late_claim_start(
            |proof| circuit.balance_commitment(proof),
            close_intent_digest,
            final_balance_state_h1,
            finalized_settled_tx_chain,
            start_commitment,
        )
    }

    /// Prepare a post-close deposit receipt for one exact L1 `Deposited` leaf. The leaf is
    /// reconciled against the producer's journaled deposit tree exactly as
    /// `receive_deposit_unbound` does. Persist the result in a private pending artifact before
    /// broadcasting. This deliberately does not update or re-sign the final channel snapshot.
    pub fn prepare_late_deposit(
        &self,
        checkpoint: &crate::late_incoming::LateIncomingCheckpoint,
        circuit: &crate::circuits::channel::late_deposit_circuit::LateDepositCircuit<F, C, D>,
        producer: &BlockProducerService,
        request: &ProductionDepositRequest,
        deposit_salt: Salt,
    ) -> anyhow::Result<crate::late_deposit::PreparedLateDeposit> {
        anyhow::ensure!(
            checkpoint.channel_id() == self.disk.channel_id,
            "checkpoint belongs to another channel"
        );
        let expected_receiver =
            calculate_recipient_from_user_id(checkpoint.channel_id(), deposit_salt);
        anyhow::ensure!(
            request.recipient == expected_receiver,
            "L1 deposit recipient {} is not channel {} with the supplied deposit salt",
            request.recipient,
            checkpoint.channel_id().as_u64()
        );
        let blocks = producer.producer()?.witness_handle()?;
        let (deposit, _) = blocks
            .borrow()
            .get_deposit_merkle_proof_at_index(request.deposit_index, expected_receiver)?;
        anyhow::ensure!(
            deposit.deposit_index.as_u64() == request.deposit_index
                && deposit.depositor == request.depositor
                && deposit.recipient == request.recipient
                && deposit.token_index == request.token_index
                && deposit.amount == request.amount
                && deposit.aux_data == request.aux_data,
            "deposit witness leaf differs from the exact journaled L1 request"
        );
        let generator = BalanceWitnessGenerator {
            channel_id: checkpoint.channel_id(),
            salt: checkpoint.private_state().salt,
            balance_proof: ProofWithPublicInputs::from_bytes(
                checkpoint.balance_proof_bytes().to_vec(),
                &self.circuits.balance.balance_vd().common,
            )?,
            full_private_state: checkpoint.private_state().clone(),
            block_witness_generator: blocks.clone(),
        };
        ensure_receive_window_open(&generator, checkpoint.channel_id(), "late deposit")?;
        drop(generator);
        let inner = blocks.borrow().current_extended_public_state().inner;
        let extended = producer.extended_public_state_matching(&inner)?;
        crate::late_deposit::prepare_deposit(
            checkpoint,
            &self.circuits.balance,
            circuit,
            blocks,
            &ReceiveDepositData {
                receiver: expected_receiver,
                deposit_salt,
            },
            request.deposit_index,
            &extended,
        )
    }
}
