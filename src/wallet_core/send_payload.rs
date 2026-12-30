//! Wire payloads of an in-channel send, including the slim binary form.

use super::*;

/// A send payload: the `ChannelTx` (with its E-1 proof + sender signature) plus the proposed next
/// state carrying only the sender's signature so far. Co-signers verify, then add their signatures.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendPayload {
    /// BALANCE-SLOT indices (member OR delegate, `0..1024`) — u32, see `MemberInfo::slot`.
    pub sender_index: u32,
    pub recipient_index: u32,
    pub channel_tx: ChannelTx,
    pub proposed_next_state: ChannelState,
    pub members: Vec<MemberInfo>,
    pub record: ChannelRecord,
}

impl SendPayload {
    /// Project the fat solo payload down to the slim batch wire shape (detail2 §M-1): everything
    /// dropped (`proposed_next_state`, `members`, `record`) is data the verifier already holds
    /// and re-derives. The sender's fresh `after` ciphertext is extracted from the solo proposal
    /// (the slot its own E-1 proof pinned against the anchor).
    pub fn to_slim(&self) -> SlimSendPayload {
        SlimSendPayload {
            anchor_digest: self.proposed_next_state.prev_digest,
            sender_index: self.sender_index,
            recipient_index: self.recipient_index,
            channel_tx: self.channel_tx.clone(),
            // Multi-token: the slim wire carries the single transferred ciphertext — the
            // sender row's position at the tx's SIGNED token_slot (TM-2 leg 4: the verifier
            // re-selects the same position from its own state when rebuilding the E-1
            // statement).
            after_ct: self.proposed_next_state.balance_state.enc_balances
                [self.sender_index as usize][self.channel_tx.token_slot as usize]
                .clone(),
        }
    }
}

/// One sender's contribution to a batched co-sign round — abstract2-1 §2.2b `SignedChannelTx`
/// plus the E-1 `after` ciphertext the fold installs (detail2 §M-1). This is the ENTIRE wire
/// object: no state, no member list, no record. `anchor_digest` is the FIRST field so a transport
/// can extract it from the head of the byte stream without a full JSON parse.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlimSendPayload {
    /// Digest of the anchor state `S` this tx extends (== the digest the sender's A11 tx
    /// signature binds — detail2 §M-3 exact-anchor rule).
    pub anchor_digest: Bytes32,
    /// BALANCE-SLOT indices (member OR delegate, `0..1024`) — u32, see `MemberInfo::slot`.
    pub sender_index: u32,
    pub recipient_index: u32,
    /// `enc_amount`, `nonce`, the mandatory E-1 proof, and the sender's pk_g/pk_b + A11 hash-sig.
    pub channel_tx: ChannelTx,
    /// The sender's fresh post-debit ciphertext (the E-1 statement's `after`).
    pub after_ct: RegevCiphertext,
}

/// Binary transport envelope for [`SlimSendPayload`] ("IMSW", version 1).
///
/// The fixed header deliberately carries the anchor as raw bytes before the bincode body.  A
/// streaming relay can therefore reject stale work after reading only 40 bytes, without parsing or
/// buffering the proof-bearing payload.  JSON remains accepted by the CLI for rolling upgrades;
/// new browser uploads use this encoding.
pub const SLIM_WIRE_MAGIC: [u8; 4] = *b"IMSW";
pub const SLIM_WIRE_VERSION: u8 = 1;
pub const SLIM_WIRE_HEADER_LEN: usize = 4 + 1 + 3 + 32;
pub(super) const MAX_SLIM_WIRE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
pub(super) struct SlimSendPayloadBody {
    pub(super) sender_index: u32,
    pub(super) recipient_index: u32,
    pub(super) channel_tx: ChannelTx,
    pub(super) after_ct: RegevCiphertext,
}

impl SlimSendPayload {
    /// Encode the proof and Regev coefficient vectors as binary instead of decimal JSON arrays.
    /// Integers are fixed-width little-endian; the anchor in the header is canonical big-endian
    /// bytes so it has the same visual order as its `0x...` representation.
    pub fn to_wire_bytes(&self) -> WResult<Vec<u8>> {
        self.channel_tx
            .enc_amount
            .validate()
            .map_err(|e| WalletError(format!("slim binary wire: invalid enc_amount: {e}")))?;
        self.after_ct
            .validate()
            .map_err(|e| WalletError(format!("slim binary wire: invalid after_ct: {e}")))?;
        let body = SlimSendPayloadBody {
            sender_index: self.sender_index,
            recipient_index: self.recipient_index,
            channel_tx: self.channel_tx.clone(),
            after_ct: self.after_ct.clone(),
        };
        let encoded = bincode::serde::encode_to_vec(
            body,
            bincode::config::standard()
                .with_fixed_int_encoding()
                .with_little_endian(),
        )
        .map_err(|e| WalletError(format!("slim binary wire encode failed: {e}")))?;
        if SLIM_WIRE_HEADER_LEN + encoded.len() > MAX_SLIM_WIRE_BYTES {
            return bail("slim binary wire exceeds the 64 MiB transport limit");
        }
        let mut out = Vec::with_capacity(SLIM_WIRE_HEADER_LEN + encoded.len());
        out.extend_from_slice(&SLIM_WIRE_MAGIC);
        out.push(SLIM_WIRE_VERSION);
        out.extend_from_slice(&[0u8; 3]); // reserved; must stay zero until a version bump
        out.extend_from_slice(&self.anchor_digest.to_bytes_be());
        out.extend_from_slice(&encoded);
        Ok(out)
    }

    /// Decode versioned binary wire bytes.  The decoder is size-limited, rejects trailing bytes
    /// and reserved-bit smuggling, and validates both ciphertexts before returning them across the
    /// trust boundary.
    pub fn from_wire_bytes(bytes: &[u8]) -> WResult<Self> {
        if bytes.len() < SLIM_WIRE_HEADER_LEN {
            return bail("slim binary wire is shorter than its 40-byte header");
        }
        if bytes.len() > MAX_SLIM_WIRE_BYTES {
            return bail("slim binary wire exceeds the 64 MiB transport limit");
        }
        if bytes[..4] != SLIM_WIRE_MAGIC {
            return bail("slim binary wire magic mismatch");
        }
        if bytes[4] != SLIM_WIRE_VERSION {
            return bail(format!(
                "unsupported slim binary wire version {} (expected {SLIM_WIRE_VERSION})",
                bytes[4]
            ));
        }
        if bytes[5..8] != [0u8; 3] {
            return bail("slim binary wire reserved header bytes must be zero");
        }
        let anchor_digest = Bytes32::from_bytes_be(&bytes[8..SLIM_WIRE_HEADER_LEN])
            .map_err(|e| WalletError(format!("slim binary wire anchor: {e}")))?;
        let body_bytes = &bytes[SLIM_WIRE_HEADER_LEN..];
        let (body, consumed) = bincode::serde::decode_from_slice::<SlimSendPayloadBody, _>(
            body_bytes,
            bincode::config::standard()
                .with_fixed_int_encoding()
                .with_little_endian()
                .with_limit::<MAX_SLIM_WIRE_BYTES>(),
        )
        .map_err(|e| WalletError(format!("slim binary wire decode failed: {e}")))?;
        if consumed != body_bytes.len() {
            return bail(format!(
                "slim binary wire has {} trailing bytes",
                body_bytes.len() - consumed
            ));
        }
        body.channel_tx
            .enc_amount
            .validate()
            .map_err(|e| WalletError(format!("slim binary wire: invalid enc_amount: {e}")))?;
        body.after_ct
            .validate()
            .map_err(|e| WalletError(format!("slim binary wire: invalid after_ct: {e}")))?;
        Ok(Self {
            anchor_digest,
            sender_index: body.sender_index,
            recipient_index: body.recipient_index,
            channel_tx: body.channel_tx,
            after_ct: body.after_ct,
        })
    }

    /// Rolling-upgrade decoder used by the CLI spool reader: versioned binary first, compact JSON
    /// otherwise.  A body beginning with `IMSW` is never allowed to fall back to JSON after a
    /// binary decoding error.
    pub fn from_wire_or_json(bytes: &[u8]) -> WResult<Self> {
        if bytes.starts_with(&SLIM_WIRE_MAGIC) {
            Self::from_wire_bytes(bytes)
        } else {
            serde_json::from_slice(bytes)
                .map_err(|e| WalletError(format!("slim JSON decode failed: {e}")))
        }
    }
}

/// The retained residue of a VERIFIED slim tx — exactly what the canonical fold needs (mirrors
/// the Lean model's `BatchTx`). The streaming batch verifier keeps one of these (~8 KB) per tx
/// and DROPS the proofs, so batch memory is K-independent of proof size (detail2 §M-4).
#[derive(Clone, Debug)]
pub struct BatchTxApply {
    pub sender_index: u32,
    pub recipient_index: u32,
    /// LOCAL token slot this tx moves (TM-14): copied from the SIGNED
    /// `channel_tx.token_slot` of the verified slim payload — the fold debits/credits at
    /// exactly this position of each involved row.
    pub token_slot: u8,
    pub enc_amount: RegevCiphertext,
    pub after_ct: RegevCiphertext,
}

impl From<&SlimSendPayload> for BatchTxApply {
    fn from(s: &SlimSendPayload) -> Self {
        BatchTxApply {
            sender_index: s.sender_index,
            recipient_index: s.recipient_index,
            token_slot: s.channel_tx.token_slot,
            enc_amount: s.channel_tx.enc_amount.clone(),
            after_ct: s.after_ct.clone(),
        }
    }
}
