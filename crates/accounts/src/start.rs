//! How to start an agent as its account, and what to configure it with: the
//! texts that every client shows.

use serde_json::{Value, json};

use crate::plan::Os;

/// The `oxytalon` that an agent's account runs on this machine: setup's
/// copy, else the name alone. Not the caller's own path, which the account
/// may not reach.
pub fn agent_program() -> String {
    let copy = crate::run::copy_path();
    if copy.exists() {
        copy.display().to_string()
    } else {
        "oxytalon".into()
    }
}

/// The MCP configuration for an agent whose entrance is `address`.
pub fn mcp_config(program: &str, address: &str) -> Value {
    json!({ "mcpServers": { "oxytalon": {
        "command": program,
        "args": ["agent-connect", address],
    } } })
}

/// The command that starts PROGRAM as `account`, with the hosts it may reach.
pub fn start_command(os: Os, account: &str, program: &str, address: &str) -> String {
    if os == Os::Windows {
        format!("runas /user:{account} \"\\\"{program}\\\" agent-run {address} -- PROGRAM\"")
    } else {
        format!("sudo -H -u {account} -- {program} agent-run {address} -- PROGRAM")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_agent_starts_as_its_account_and_never_as_the_owner() {
        let c = start_command(Os::Linux, "ai", "/opt/oxytalon", "/tmp/a.sock");
        assert_eq!(
            c,
            "sudo -H -u ai -- /opt/oxytalon agent-run /tmp/a.sock -- PROGRAM"
        );
        let c = start_command(Os::Windows, "ai", r"C:\Program Files\o.exe", r"\\.\pipe\a");
        assert_eq!(
            c,
            r#"runas /user:ai "\"C:\Program Files\o.exe\" agent-run \\.\pipe\a -- PROGRAM""#
        );
        let v = mcp_config("/opt/oxytalon", "/tmp/a.sock");
        assert_eq!(v["mcpServers"]["oxytalon"]["args"][1], "/tmp/a.sock");
    }
}
