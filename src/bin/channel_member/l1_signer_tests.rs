use super::*;

#[test]
fn foundry_account_child_argv_contains_no_private_or_password_material() {
    let signer = L1Signer::FoundryAccount("sepolia-operator".to_string());
    let mut command = Command::new("forge");
    command.args(["script", "script/Deploy.s.sol"]);
    signer.append_to_command(&mut command);
    let argv: Vec<String> = command
        .get_args()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();

    assert_eq!(
        argv,
        [
            "script",
            "script/Deploy.s.sol",
            "--account",
            "sepolia-operator"
        ]
    );
    assert!(!argv.iter().any(|arg| arg.contains("private-key")));
    assert!(!argv.iter().any(|arg| arg.contains("password")));
}
