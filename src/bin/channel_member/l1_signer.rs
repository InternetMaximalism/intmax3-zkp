//! The L1 transaction signer and the `cast` wrappers that use it.

use super::*;

// anvil dev account[0] private key — a PUBLIC throwaway (safe on the CLI; NEVER a real key).
pub(crate) const ANVIL_DEV_KEY: &str =
    "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

/// Foundry signer used for L1 writes.
///
/// A raw key is supported only on chain 31337, where the default is Anvil's public throwaway key.
/// Every other chain must use an encrypted Foundry keystore selected by `INTMAX_L1_ACCOUNT`.
/// Consequently a real private key is never present in this process' child argv. Foundry may read
/// the keystore password from its standard `ETH_PASSWORD` environment or prompt on a TTY; callers
/// may also configure Foundry's own password-file mechanism outside this process.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum L1Signer {
    LocalDevPrivateKey(String),
    FoundryAccount(String),
}

impl L1Signer {
    pub(crate) fn for_chain_id(chain_id: u64) -> Self {
        let legacy_key = std::env::var("INTMAX_DEPOSIT_KEY")
            .unwrap_or_default()
            .trim()
            .to_string();
        let account = std::env::var("INTMAX_L1_ACCOUNT")
            .unwrap_or_default()
            .trim()
            .to_string();

        if chain_id == DEVNET_CHAIN_ID {
            if !account.is_empty() {
                return Self::validated_account(account);
            }
            return Self::LocalDevPrivateKey(if legacy_key.is_empty() {
                ANVIL_DEV_KEY.to_string()
            } else {
                legacy_key
            });
        }

        if !legacy_key.is_empty() {
            die(format!(
                "INTMAX_DEPOSIT_KEY is set on non-dev chain id {chain_id}, but raw private keys are \
                 forbidden for real-network L1 writes because `--private-key <secret>` is visible \
                 in process argv. Import the key into Foundry's encrypted keystore (`cast wallet \
                 import <name> --interactive`), unset INTMAX_DEPOSIT_KEY, and set \
                 INTMAX_L1_ACCOUNT=<name>. Foundry reads the password through its standard \
                 ETH_PASSWORD/password-file mechanism."
            ));
        }
        if account.is_empty() {
            die(format!(
                "INTMAX_L1_ACCOUNT is not set for non-dev chain id {chain_id}. Refusing to place a \
                 real private key in child-process argv. Import the funded signer with `cast wallet \
                 import <name> --interactive`, then set INTMAX_L1_ACCOUNT=<name> (and configure \
                 Foundry's ETH_PASSWORD/password-file mechanism)."
            ));
        }
        Self::validated_account(account)
    }

    pub(crate) fn validated_account(account: String) -> Self {
        let valid = account.len() <= 128
            && account
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric())
            && account
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
        if !valid {
            die(
                "INTMAX_L1_ACCOUNT must be a Foundry keystore filename (1..128 ASCII \
                 alphanumeric/._- characters, beginning with an alphanumeric character)",
            );
        }
        Self::FoundryAccount(account)
    }

    pub(crate) fn for_rpc(rpc: &str) -> Self {
        Self::for_chain_id(rpc_chain_id(rpc))
    }
}

/// A [`L1Signer`] whose chain-id probe is deferred to first use.
///
/// SECURITY: this changes WHEN the chain id is read, never WHETHER. `for_rpc` still reads it from
/// THE CHAIN via `rpc_chain_id`, still dies on an unreadable id, and still runs before any signer
/// material reaches a child process — the guarantees documented on `rpc_chain_id` /
/// `settlement_deploy_plan` are untouched. What it removes is a network round-trip standing in
/// front of the CHEAP OFFLINE gates (contracts-checkout resolution, the co-signer identity gate)
/// that every exit command runs first. Constructing eagerly made an unreachable RPC mask those
/// refusals: `tests/exit_path_cwd.rs` asserts precisely that they land before the CLI touches the
/// network, and four of its five cases could no longer reach them. It also defeated the F4 intent
/// stated in `cmd_cancel_close` / `cmd_post_close_claim` — validate the checkout BEFORE the heavy
/// proof — by probing even earlier than the validation it was meant to precede.
pub(crate) struct LazyL1Signer<'a> {
    pub(crate) rpc: &'a str,
    pub(crate) cell: std::cell::OnceCell<L1Signer>,
}

impl<'a> LazyL1Signer<'a> {
    pub(crate) fn new(rpc: &'a str) -> Self {
        Self {
            rpc,
            cell: std::cell::OnceCell::new(),
        }
    }

    /// Read the chain id (once) and resolve the signer. Call at the LAST moment before signer
    /// material is needed, so every offline refusal has already had its chance to fire.
    pub(crate) fn get(&self) -> &L1Signer {
        self.cell.get_or_init(|| L1Signer::for_rpc(self.rpc))
    }
}

impl L1Signer {
    /// Add only Foundry wallet-selection flags. Password material is deliberately never added.
    pub(crate) fn append_args(&self, argv: &mut Vec<String>) {
        match self {
            Self::LocalDevPrivateKey(key) => {
                argv.push("--private-key".to_string());
                argv.push(key.clone());
            }
            Self::FoundryAccount(account) => {
                argv.push("--account".to_string());
                argv.push(account.clone());
            }
        }
    }

    pub(crate) fn append_to_command(&self, command: &mut Command) {
        match self {
            Self::LocalDevPrivateKey(key) => {
                command.arg("--private-key").arg(key);
            }
            Self::FoundryAccount(account) => {
                command.arg("--account").arg(account);
            }
        }
    }

    pub(crate) fn address(&self) -> String {
        let mut argv = vec!["wallet".to_string(), "address".to_string()];
        self.append_args(&mut argv);
        cast_owned(&argv).trim().to_string()
    }
}

/// Run `cast <args>` and return stdout (dies on failure; foundry `cast` must be on PATH).
/// `IntmaxRollup.depositFee()` in wei: the non-refundable native fee every deposit carries on top
/// of its amount. A rollup deployed before the fee existed has no such getter and charges nothing,
/// so a failed read is zero; a wrong zero cannot underpay silently, because the rollup refuses any
/// `msg.value` other than exactly `amount + depositFee`.
pub(crate) fn rollup_deposit_fee_wei(rpc: &str, rollup: &str) -> u128 {
    Command::new("cast")
        .args(["call", rollup, "depositFee()(uint256)", "--rpc-url", rpc])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| {
            String::from_utf8_lossy(&out.stdout)
                .split_whitespace()
                .next()
                .and_then(|word| word.parse::<u128>().ok())
        })
        .unwrap_or(0)
}

pub(crate) fn cast(args: &[&str]) -> String {
    for attempt in 0..3 {
        let out = Command::new("cast")
            .args(args)
            .output()
            .unwrap_or_else(|e| die(format!("cast failed to start ({e}); is foundry installed?")));
        if out.status.success() {
            return String::from_utf8_lossy(&out.stdout).to_string();
        }
        let error = String::from_utf8_lossy(&out.stderr);
        // Anvil can return this on the first historical eth_call after evm_mine + anvil_mine;
        // its next read of the SAME checkpoint succeeds. Retry only that read-only operation,
        // never a transaction or a different block tag, and retain all checkpoint validation.
        if attempt < 2
            && std::env::var("INTMAX_WALLET_ANVIL_MINE").as_deref() == Ok("1")
            && args.first() == Some(&"call")
            && args.contains(&"--block")
            && error.contains("BlockOutOfRangeError")
        {
            std::thread::sleep(std::time::Duration::from_millis(200));
            continue;
        }
        die(format!("cast {args:?} failed: {error}"));
    }
    unreachable!()
}

/// Owned-argument variant used for signed calls, where the wallet selector is chosen at runtime.
pub(crate) fn cast_owned(args: &[String]) -> String {
    let out = Command::new("cast")
        .args(args)
        .output()
        .unwrap_or_else(|e| die(format!("cast failed to start ({e}); is foundry installed?")));
    if !out.status.success() {
        // Do not format wallet argv into the error: even a local developer may have selected a
        // non-default Anvil fixture key, and diagnostics must not turn that into a log disclosure.
        die(format!(
            "signed cast command failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    String::from_utf8_lossy(&out.stdout).to_string()
}

/// Run a signed `cast` command. The RPC is resolved before signer selection so a raw key can only
/// reach argv after the endpoint has proved it is chain 31337.
pub(crate) fn cast_signed(rpc: &str, signer: &L1Signer, args: &[&str]) -> String {
    let mut argv: Vec<String> = args.iter().map(|arg| (*arg).to_string()).collect();
    signer.append_args(&mut argv);
    argv.extend(["--rpc-url".to_string(), rpc.to_string()]);
    cast_owned(&argv)
}

/// The `transactionHash` of a `cast send --json` receipt. FAIL-CLOSED: a receipt we cannot read a
/// hash out of is a hard error, never an empty string — an empty hash is exactly what disarmed the
/// backing-deposit guard (deposit-import-threat-model.md §10.2).
pub(crate) fn parse_cast_tx_hash(send_out: &str, what: &str) -> String {
    send_out
        .split("\"transactionHash\":\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .filter(|h| !strip0x(h).is_empty())
        .unwrap_or_else(|| die(format!("{what}: tx hash not found in cast --json output")))
        .to_string()
}

/// The 32-byte ABI word at index `i` of a hex data blob (no `0x` prefix).
pub(crate) fn abi_word(data: &str, i: usize) -> &str {
    &data[i * 64..(i + 1) * 64]
}
