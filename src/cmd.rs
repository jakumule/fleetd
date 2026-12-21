//! Running external tools.

use std::process::Stdio;

use anyhow::bail;
use tokio::process::Command;

/// Runs `cmd` and returns its trimmed stdout, or an error ending with its stderr.
pub async fn run(cmd: &mut Command) -> anyhow::Result<String> {
    let program = cmd.as_std().get_program().to_string_lossy().into_owned();
    let out = cmd.stdin(Stdio::null()).output().await?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        tracing::warn!("{program}: {}\n{stderr}", out.status);
        bail!("{program}: {}: {}", out.status, tail(&stderr));
    }
    Ok(String::from_utf8(out.stdout)?.trim().to_owned())
}

/// Last lines of `log`, enough to tell why a command failed.
fn tail(log: &str) -> String {
    let lines: Vec<_> = log.lines().filter(|l| !l.trim().is_empty()).collect();
    lines[lines.len().saturating_sub(3)..].join("\n")
}
