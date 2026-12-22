//! A local JSON-RPC endpoint that answers the READ-ONLY Rollup calls `channel_member` makes
//! through `cast` when it ties an exit kit to the chain and when it checks the source of an
//! inter-channel credit (`CastExitKitL1View` in `src/bin/channel_member.rs`).
//!
//! It is not a chain: it holds one [`RollupView`], the Rollup state a test declares, and answers
//! from it. A test changes the view between two runs of the binary to model what a real chain
//! would hold by then (a posted block, a finalized root).
//!
//! SECURITY (why the stub is strict): every read here is one a signer refuses on when it fails.
//! An answer invented for a call the view does not model would turn such a refusal into a silent
//! acceptance, so an unknown selector, an unknown method and a call to any address other than the
//! view's Rollup are JSON-RPC errors, never a zero word. Every served request is logged so a test
//! can assert that the binary really asked.
#![allow(dead_code)]

use std::{
    collections::{HashMap, HashSet},
    io::{Read, Write},
    net::TcpListener,
    sync::{Arc, Mutex},
    time::Duration,
};

pub type Word = [u8; 32];

/// Storage slot of `IntmaxRollup._pendingChainsCheckpoints`. The binary does not trust this
/// number: it proves the slot on the deployment by reading the checkpoint the constructor writes
/// for the zero pair, which [`RollupView::record_pending_chains`] models.
pub const PENDING_CHAINS_CHECKPOINTS_SLOT: u64 = 14;

/// The Rollup state the stub answers from.
#[derive(Clone, Default)]
pub struct RollupView {
    pub chain_id: u64,
    /// The L1 block height (`eth_blockNumber`), unrelated to INTMAX block numbers.
    pub l1_block_number: u64,
    /// Lower-case `0x` address of the Rollup; calls to any other address are refused.
    pub rollup: String,
    /// `(latestFinalizedBlockNumber, latestFinalizedStateRoot)`.
    pub latest_finalized: (u64, Word),
    /// Roots for which `isFinalizedStateRoot` answers true.
    pub finalized_roots: HashSet<Word>,
    /// `(blockNumber, blockHashChain)`: the last posted sub-block.
    pub posted: (u64, Word),
    /// `postedHeadDigest(blockNumber)`; zero when absent.
    pub posted_head_digests: HashMap<u64, Word>,
    /// `channelMemberSetCommitment(channelId)`; zero when absent (unregistered).
    pub member_set_commitments: HashMap<u64, Word>,
    /// Raw storage, written only by [`Self::record_pending_chains`].
    pub storage: HashMap<Word, Word>,
    /// `blockHashChainAt(blockNumber)`: written once per posted batch, at its last block; zero
    /// when absent.
    pub block_hash_chain_at: HashMap<u64, Word>,
    /// `getSubmission(id)` by id; `nextSubmissionId()` is the length.
    pub submissions: Vec<SubmissionView>,
    /// `validityMleVerifier()`, a lower-case `0x` address. A call TO that address is not served:
    /// this stub does not run a verifier, so it never vouches for a proof.
    pub validity_verifier: String,
}

/// `IntmaxRollup.SubmissionView`.
#[derive(Clone, Default)]
pub struct SubmissionView {
    pub commitment: Word,
    /// Lower-case `0x` address of the block producer that posted it.
    pub submitter: String,
    pub finalized: bool,
    pub submitted_at_block: u64,
    pub state_root: Word,
}

fn keccak(bytes: &[u8]) -> Word {
    keccak_hash::keccak(bytes).0
}

fn word_of(value: u64) -> Word {
    let mut word = [0u8; 32];
    word[24..].copy_from_slice(&value.to_be_bytes());
    word
}

fn slot_add(base: Word, offset: u8) -> Word {
    let mut slot = base;
    let mut carry = u16::from(offset);
    for byte in slot.iter_mut().rev() {
        let sum = u16::from(*byte) + carry;
        *byte = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    slot
}

impl RollupView {
    /// The hash of the L1 head block. The binary names the block of every read by this hash; a
    /// read at a block number, or at another hash, is refused (two answers "at block N" from a
    /// load-balanced RPC may describe two forks).
    pub fn l1_block_hash(&self) -> Word {
        keccak(&word_of(self.l1_block_number))
    }

    /// Record the checkpoint the Rollup writes for a pair of cumulative pending chains (every
    /// `deposit`, every `registerChannel` and the constructor write one): the mapping value at
    /// `keccak256(keccak256(depositChain ‖ regChain) ‖ uint256(slot))` holds the pair and a
    /// non-zero packed word. The binary reads the pair back and the presence of the third word.
    pub fn record_pending_chains(
        &mut self,
        deposit_hash_chain: Word,
        channel_reg_hash_chain: Word,
    ) {
        let pin = keccak(&[deposit_hash_chain, channel_reg_hash_chain].concat());
        let base = keccak(&[pin, word_of(PENDING_CHAINS_CHECKPOINTS_SLOT)].concat());
        self.storage.insert(base, deposit_hash_chain);
        self.storage
            .insert(slot_add(base, 1), channel_reg_hash_chain);
        self.storage.insert(slot_add(base, 2), word_of(1));
    }
}

/// A running stub. The serving thread lives until the test process exits.
pub struct RollupRpcStub {
    pub url: String,
    view: Arc<Mutex<RollupView>>,
    served: Arc<Mutex<Vec<String>>>,
}

fn selector(signature: &str) -> String {
    hex::encode(&keccak(signature.as_bytes())[..4])
}

fn hex_word(word: &Word) -> String {
    format!("0x{}", hex::encode(word))
}

/// Left-pad a hex quantity to one 32-byte word (`cast` sends storage slots without leading zeros).
fn parse_word(raw: &str) -> Option<Word> {
    let digits = raw.trim_start_matches("0x");
    if digits.len() > 64 {
        return None;
    }
    let bytes = hex::decode(format!("{digits:0>64}")).ok()?;
    bytes.try_into().ok()
}

fn u64_of(word: &Word) -> Option<u64> {
    word[..24]
        .iter()
        .all(|byte| *byte == 0)
        .then(|| u64::from_be_bytes(word[24..].try_into().expect("eight bytes")))
}

/// One `eth_call`: `Ok(return data)` or `Err(reason)`.
fn eth_call(
    view: &RollupView,
    to: &str,
    data: &str,
    served: &mut Vec<String>,
) -> Result<String, String> {
    if !to.eq_ignore_ascii_case(&view.rollup) {
        return Err(format!("no contract at {to}"));
    }
    let data = data.trim_start_matches("0x");
    if data.len() < 8 {
        return Err("call data carries no selector".into());
    }
    let (called, arguments) = data.split_at(8);
    let argument = || parse_word(arguments).ok_or_else(|| "malformed call argument".to_string());
    let answer = |name: &str, word: Word, served: &mut Vec<String>| {
        served.push(name.to_string());
        Ok(hex_word(&word))
    };
    if called == selector("isFinalizedStateRoot(bytes32)") {
        let root = argument()?;
        let finalized = view.finalized_roots.contains(&root);
        return answer(
            "isFinalizedStateRoot",
            word_of(u64::from(finalized)),
            served,
        );
    }
    if called == selector("latestFinalizedBlockNumber()") {
        return answer(
            "latestFinalizedBlockNumber",
            word_of(view.latest_finalized.0),
            served,
        );
    }
    if called == selector("latestFinalizedStateRoot()") {
        return answer("latestFinalizedStateRoot", view.latest_finalized.1, served);
    }
    if called == selector("blockNumber()") {
        return answer("blockNumber", word_of(view.posted.0), served);
    }
    if called == selector("blockHashChain()") {
        return answer("blockHashChain", view.posted.1, served);
    }
    if called == selector("channelMemberSetCommitment(uint32)") {
        let channel = u64_of(&argument()?).ok_or("channel id out of range")?;
        let commitment = view
            .member_set_commitments
            .get(&channel)
            .copied()
            .unwrap_or_default();
        return answer(
            &format!("channelMemberSetCommitment({channel})"),
            commitment,
            served,
        );
    }
    if called == selector("postedHeadDigest(uint64)") {
        let block = u64_of(&argument()?).ok_or("block number out of range")?;
        let digest = view
            .posted_head_digests
            .get(&block)
            .copied()
            .unwrap_or_default();
        return answer(&format!("postedHeadDigest({block})"), digest, served);
    }
    if called == selector("blockHashChainAt(uint64)") {
        let block = u64_of(&argument()?).ok_or("block number out of range")?;
        let chain = view
            .block_hash_chain_at
            .get(&block)
            .copied()
            .unwrap_or_default();
        return answer(&format!("blockHashChainAt({block})"), chain, served);
    }
    if called == selector("nextSubmissionId()") {
        return answer(
            "nextSubmissionId",
            word_of(view.submissions.len() as u64),
            served,
        );
    }
    if called == selector("validityMleVerifier()") {
        let verifier = parse_word(&view.validity_verifier).ok_or("no validity verifier is set")?;
        return answer("validityMleVerifier", verifier, served);
    }
    if called == selector("getSubmission(uint256)") {
        let id = u64_of(&argument()?).ok_or("submission id out of range")?;
        // The contract answers a zero struct for an unknown id; the tests never ask for one, so
        // an unknown id is an error here rather than a submission nobody posted.
        let submission = view
            .submissions
            .get(id as usize)
            .ok_or_else(|| format!("no submission {id}"))?;
        let submitter = parse_word(&submission.submitter).ok_or("malformed submitter")?;
        served.push(format!("getSubmission({id})"));
        return Ok(format!(
            "0x{}{}{}{}{}",
            hex::encode(submission.commitment),
            hex::encode(submitter),
            hex::encode(word_of(u64::from(submission.finalized))),
            hex::encode(word_of(submission.submitted_at_block)),
            hex::encode(submission.state_root),
        ));
    }
    Err(format!("execution reverted: unknown selector 0x{called}"))
}

fn answer_one(
    request: &serde_json::Value,
    view: &RollupView,
    served: &mut Vec<String>,
) -> serde_json::Value {
    let id = request
        .get("id")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    let method = request
        .get("method")
        .and_then(|method| method.as_str())
        .unwrap_or_default();
    let param = |index: usize| request.get("params").and_then(|params| params.get(index));
    let text = |index: usize| {
        param(index)
            .and_then(|value| value.as_str())
            .unwrap_or_default()
    };
    if method == "eth_getBlockByNumber" && text(0) == "latest" {
        return serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": {
            "number": format!("0x{:x}", view.l1_block_number),
            "hash": hex_word(&view.l1_block_hash()),
        } });
    }
    let pinned = |index: usize| {
        let named = param(index)
            .and_then(|block| block.get("blockHash"))
            .and_then(|hash| hash.as_str());
        if named == Some(hex_word(&view.l1_block_hash()).as_str()) {
            Ok(())
        } else {
            Err("the read does not name the head block by its hash".to_string())
        }
    };
    let result: Result<String, String> = match method {
        "eth_chainId" => Ok(format!("0x{:x}", view.chain_id)),
        "eth_blockNumber" => Ok(format!("0x{:x}", view.l1_block_number)),
        // `cast call` asks for the nonce of its default sender (the zero address) while it
        // builds the call object. It is the tool's own bookkeeping, not a read of the Rollup,
        // and the binary never sees the answer.
        "eth_getTransactionCount" => Ok("0x0".to_string()),
        "eth_call" => {
            let call = param(0).cloned().unwrap_or_default();
            let field = |name: &str| call.get(name).and_then(|value| value.as_str());
            let to = field("to").unwrap_or_default();
            let data = field("input").or_else(|| field("data")).unwrap_or_default();
            pinned(1).and_then(|()| eth_call(view, to, data, served))
        }
        "eth_getStorageAt" => {
            if !text(0).eq_ignore_ascii_case(&view.rollup) {
                Err(format!("no contract at {}", text(0)))
            } else if let Err(error) = pinned(2) {
                Err(error)
            } else {
                parse_word(text(1))
                    .map(|slot| {
                        served.push("eth_getStorageAt".into());
                        hex_word(&view.storage.get(&slot).copied().unwrap_or_default())
                    })
                    .ok_or_else(|| "malformed storage slot".to_string())
            }
        }
        other => Err(format!("the Rollup RPC stub does not serve {other}")),
    };
    match result {
        Ok(result) => serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": result }),
        Err(message) => {
            served.push(format!("REFUSED {method}: {message}"));
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32000, "message": message },
            })
        }
    }
}

impl RollupRpcStub {
    pub fn spawn(view: RollupView) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the Rollup RPC stub");
        let url = format!("http://{}", listener.local_addr().expect("stub address"));
        let view = Arc::new(Mutex::new(view));
        let served = Arc::new(Mutex::new(Vec::new()));
        let (thread_view, thread_served) = (Arc::clone(&view), Arc::clone(&served));
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut raw = Vec::new();
                let mut buffer = [0u8; 8192];
                let body = loop {
                    let read = stream.read(&mut buffer).unwrap_or(0);
                    if read == 0 {
                        break None;
                    }
                    raw.extend_from_slice(&buffer[..read]);
                    let Some(head_end) = raw.windows(4).position(|window| window == b"\r\n\r\n")
                    else {
                        continue;
                    };
                    let head = String::from_utf8_lossy(&raw[..head_end]).to_ascii_lowercase();
                    let length = head
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length:"))
                        .and_then(|value| value.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    if raw.len() >= head_end + 4 + length {
                        break Some(raw[head_end + 4..head_end + 4 + length].to_vec());
                    }
                };
                let Some(body) = body else { continue };
                let response = {
                    let view = thread_view.lock().expect("stub view");
                    let mut served = thread_served.lock().expect("stub log");
                    match serde_json::from_slice::<serde_json::Value>(&body) {
                        Ok(serde_json::Value::Array(batch)) => serde_json::Value::Array(
                            batch
                                .iter()
                                .map(|request| answer_one(request, &view, &mut served))
                                .collect(),
                        ),
                        Ok(request) => answer_one(&request, &view, &mut served),
                        Err(error) => serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": null,
                            "error": { "code": -32700, "message": error.to_string() },
                        }),
                    }
                }
                .to_string();
                let _ = stream.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: \
                         {}\r\nConnection: close\r\n\r\n{response}",
                        response.len()
                    )
                    .as_bytes(),
                );
                let _ = stream.flush();
            }
        });
        Self { url, view, served }
    }

    /// Change what the Rollup holds, between two runs of the binary.
    pub fn update(&self, change: impl FnOnce(&mut RollupView)) {
        change(&mut self.view.lock().expect("stub view"));
    }

    /// Take the log of everything served (and refused) since the last call.
    pub fn take_served(&self) -> Vec<String> {
        std::mem::take(&mut self.served.lock().expect("stub log"))
    }
}
