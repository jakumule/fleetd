//! Store paths as a binary cache describes them.
//!
//! Infos carry the signatures the store has for a path: its host's, made
//! with a key only root reads, for the paths built there, and those of the
//! caches it substituted the others from. Agents never sign: Nix checks the
//! signatures, or the address of a content-addressed path, and the NAR
//! hashes, so the hosts relaying an info need not be trusted.

use std::fmt::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::str::FromStr;
use std::time::Duration;

use anyhow::{Context, anyhow, ensure};
use data_encoding::BASE64;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::process::Command;

use crate::cmd;

pub const STORE_DIR: &str = "/nix/store";

/// Alphabet of Nix's base32, without e, o, t and u.
const NIX32: &[u8; 32] = b"0123456789abcdfghijklmnpqrsvwxyz";

/// The hash part of a store path: its 32 base32 characters after `/nix/store/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct HashPart(String);

impl FromStr for HashPart {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> anyhow::Result<Self> {
        let valid = s.len() == 32 && s.bytes().all(|b| NIX32.contains(&b));
        valid
            .then(|| Self(s.to_owned()))
            .ok_or_else(|| anyhow!("{s:?} is not the hash part of a store path"))
    }
}

impl TryFrom<String> for HashPart {
    type Error = anyhow::Error;

    fn try_from(s: String) -> anyhow::Result<Self> {
        s.parse()
    }
}

impl From<HashPart> for String {
    fn from(hash: HashPart) -> Self {
        hash.0
    }
}

impl std::fmt::Display for HashPart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A valid store path, as `nix path-info --json` describes it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NarInfo {
    pub path: String,
    /// SRI sha256 hash.
    pub nar_hash: String,
    pub nar_size: u64,
    /// Full store paths.
    #[serde(default)]
    pub references: Vec<String>,
    pub deriver: Option<String>,
    pub ca: Option<String>,
    #[serde(default)]
    pub signatures: Vec<String>,
}

/// The valid store path with hash part `hash`, if any.
pub async fn find(hash: &HashPart) -> Option<PathBuf> {
    // Fails for a missing path, the usual case: not worth a warning.
    let out = Command::new("nix")
        .args(["store", "path-from-hash-part", &hash.0])
        .stdin(Stdio::null())
        .output()
        .await
        .ok()?;
    let path = String::from_utf8(out.stdout).ok()?;
    out.status.success().then(|| path.trim().into())
}

/// Info on the valid store path `path`.
pub async fn query(path: &Path) -> anyhow::Result<NarInfo> {
    let out = cmd::run(
        Command::new("nix")
            .args(["path-info", "--json", "--sigs"])
            .arg(path),
    )
    .await?;
    parse(&out).context("no path in nix path-info")
}

/// Writes the NAR of the store path `path` to `w`, failing once `w` takes
/// nothing for `stall`.
pub async fn dump(
    path: &Path,
    w: &mut (impl AsyncWrite + Unpin),
    stall: Duration,
) -> anyhow::Result<()> {
    let mut child = Command::new("nix")
        .args(["nar", "dump-path"])
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut nar = child.stdout.take().context("nix stdout")?;
    let mut buf = vec![0; 256 * 1024];
    loop {
        let n = nar.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        tokio::time::timeout(stall, w.write_all(&buf[..n]))
            .await
            .map_err(|_| anyhow!("receiver stalled"))??;
    }
    w.flush().await?;
    let status = child.wait().await?;
    ensure!(status.success(), "nix nar dump-path: {status}");
    Ok(())
}

/// The info in `nix path-info --json` output: a list for Lix, a map by path
/// for `CppNix`.
fn parse(json: &str) -> Option<NarInfo> {
    let info = match serde_json::from_str(json).ok()? {
        serde_json::Value::Array(infos) => infos.into_iter().next()?,
        serde_json::Value::Object(infos) => {
            let (path, mut info) = infos.into_iter().next()?;
            info["path"] = path.into();
            info
        }
        _ => return None,
    };
    serde_json::from_value(info).ok()
}

impl NarInfo {
    /// Whether this is an info on the store path with hash part `hash`, safe
    /// to render: a field with whitespace could add lines to a `.narinfo`.
    fn describes(&self, hash: &HashPart) -> bool {
        let paths_valid = self
            .references
            .iter()
            .chain(&self.deriver)
            .all(|p| name(p).is_some());
        let mut fields = [&self.path, &self.nar_hash]
            .into_iter()
            .chain(&self.references)
            .chain(&self.deriver)
            .chain(&self.ca)
            .chain(&self.signatures);
        name(&self.path).is_some_and(|n| n.starts_with(&format!("{hash}-")))
            && paths_valid
            && fields.all(|f| !f.is_empty() && !f.contains(char::is_whitespace))
    }

    /// The `.narinfo` file of the store path `hash`, for a cache serving its
    /// uncompressed NAR at `url`; an error if this is not an info on it.
    pub fn render(&self, hash: &HashPart, url: &str) -> anyhow::Result<String> {
        ensure!(self.describes(hash), "not a valid info on {hash}");
        let name = |path| name(path).unwrap_or(path);
        let references: Vec<_> = self.references.iter().map(|r| name(r)).collect();
        let mut text = format!(
            "StorePath: {}\nURL: {url}\nCompression: none\nNarHash: {}\nNarSize: {}\nReferences: {}\n",
            self.path,
            nix32_hash(&self.nar_hash)?,
            self.nar_size,
            references.join(" "),
        );
        if let Some(deriver) = &self.deriver {
            writeln!(text, "Deriver: {}", name(deriver))?;
        }
        if let Some(ca) = &self.ca {
            writeln!(text, "CA: {ca}")?;
        }
        for signature in &self.signatures {
            writeln!(text, "Sig: {signature}")?;
        }
        Ok(text)
    }
}

/// Name of the store path `path`, after `/nix/store/`.
fn name(path: &str) -> Option<&str> {
    path.strip_prefix(STORE_DIR)?.strip_prefix('/')
}

/// `sha256:<nix32>` form of the SRI sha256 hash `hash`, as in `.narinfo` files.
fn nix32_hash(hash: &str) -> anyhow::Result<String> {
    let digest = hash
        .strip_prefix("sha256-")
        .and_then(|d| BASE64.decode(d.as_bytes()).ok())
        .filter(|d| d.len() == 32)
        .ok_or_else(|| anyhow!("{hash} is not an SRI sha256 hash"))?;
    Ok(format!("sha256:{}", nix32(&digest)))
}

/// Nix's base32: little-endian bits, last character first.
fn nix32(bytes: &[u8]) -> String {
    let len = (bytes.len() * 8).div_ceil(5);
    (0..len)
        .rev()
        .map(|n| {
            let (i, j) = (n * 5 / 8, n * 5 % 8);
            let high = bytes.get(i + 1).map_or(0, |b| u16::from(*b) << (8 - j));
            let c = ((u16::from(bytes[i]) >> j) | high) & 0x1f;
            char::from(NIX32[usize::from(c)])
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASH: &str = "/nix/store/wjs5vnkw1kxr0c76ncrmsr5sjsgz1iwi-bash-interactive-5.3p20";

    fn info() -> NarInfo {
        NarInfo {
            path: BASH.into(),
            nar_hash: "sha256-QYjWwBWrTxBUMZDGZzYiaEPtxuymr2x5IaOGNS97VFI=".into(),
            nar_size: 7_444_592,
            references: vec![
                "/nix/store/bqjm20hrkjmrpi41mlf3iw5rqxasmivf-ncurses-6.6".into(),
                BASH.into(),
            ],
            deriver: Some("/nix/store/29a8kwz0j07i7wrgykz5qgjfqndn00g0-bash.drv".into()),
            ca: None,
            signatures: vec![],
        }
    }

    #[test]
    fn path_info_of_lix_and_cppnix() {
        let lix = r#"[{"path":"/nix/store/a-x","narHash":"sha256-X","narSize":1,"valid":true}]"#;
        let cppnix = r#"{"/nix/store/a-x":{"narHash":"sha256-X","narSize":1}}"#;
        for json in [lix, cppnix] {
            let info = parse(json).unwrap();
            assert_eq!(
                (info.path.as_str(), info.nar_hash.as_str()),
                ("/nix/store/a-x", "sha256-X")
            );
        }
        assert!(parse("[]").is_none());
    }

    #[test]
    fn hash_parts() {
        assert!(
            "wjs5vnkw1kxr0c76ncrmsr5sjsgz1iwi"
                .parse::<HashPart>()
                .is_ok()
        );
        assert!(
            "wjs5vnkw1kxr0c76ncrmsr5sjsgz1iwe"
                .parse::<HashPart>()
                .is_err()
        );
        assert!("--help".parse::<HashPart>().is_err());
    }

    #[test]
    fn nix32_matches_nix() {
        // `nix hash to-base32`
        assert_eq!(
            nix32_hash("sha256-QYjWwBWrTxBUMZDGZzYiaEPtxuymr2x5IaOGNS97VFI=").unwrap(),
            "sha256:0ljlgcpkb1m345wnrbx6xk3fshv848v6gilh65a10kxb2p0dd221"
        );
    }

    #[test]
    fn describes_only_its_path() {
        let hash = "wjs5vnkw1kxr0c76ncrmsr5sjsgz1iwi".parse().unwrap();
        assert!(info().describes(&hash));
        assert!(!info().describes(&"bqjm20hrkjmrpi41mlf3iw5rqxasmivf".parse().unwrap()));
        let mut injected = info();
        injected.signatures.push("a:b\nURL: elsewhere".into());
        assert!(!injected.describes(&hash));
    }

    #[test]
    fn renders_signed_info() {
        let mut info = info();
        info.signatures = vec!["a-1:c2ln".into(), "b-1:c2ln".into()];
        let hash = "wjs5vnkw1kxr0c76ncrmsr5sjsgz1iwi".parse().unwrap();
        let text = info.render(&hash, "nar/lilith/x.nar").unwrap();
        assert!(text.starts_with(&format!("StorePath: {BASH}\nURL: nar/lilith/x.nar\n")));
        assert!(text.contains(
            "\nReferences: bqjm20hrkjmrpi41mlf3iw5rqxasmivf-ncurses-6.6 wjs5vnkw1kxr0c76ncrmsr5sjsgz1iwi-bash-interactive-5.3p20\n"
        ));
        assert!(text.contains("\nDeriver: 29a8kwz0j07i7wrgykz5qgjfqndn00g0-bash.drv\n"));
        assert!(
            text.contains(
                "\nNarHash: sha256:0ljlgcpkb1m345wnrbx6xk3fshv848v6gilh65a10kxb2p0dd221\n"
            )
        );
        assert!(text.ends_with("\nSig: a-1:c2ln\nSig: b-1:c2ln\n"));
    }
}
