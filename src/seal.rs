//! The one-off commands that put credentials under the YubiKey:
//!
//!   yubikey-keys   which PIV keys macOS sees, and the key_id for [yubikey]
//!   seal <name>    ask for one provider's API key and store it sealed
//!   seal-all       seal, in place, every item of this config still plaintext
//!
//! Nothing is written until the sealed value has been opened again on the
//! YubiKey and matched, so a sealing that went wrong cannot replace a working
//! key with one nobody can open.

use std::collections::BTreeSet;
use std::io::{BufRead, IsTerminal, Write};

use anyhow::{bail, Context, Result};

use crate::config::{Config, YubiKeyGate};
use crate::keychain;
use crate::secret::Secret;
use crate::yubikey;

pub fn list_keys() -> Result<()> {
    let keys = yubikey::list()?;
    if keys.is_empty() {
        println!(
            "No smart card keys found. Plug the YubiKey in; if it already is, unplug it and \
             plug it back in, since macOS only looks for PIV keys when a card arrives. A slot \
             also needs a certificate before macOS offers its key."
        );
        return Ok(());
    }
    for k in &keys {
        let note = if k.usable { "" } else { "   (not an EC key, cannot be used)" };
        println!("key_id = \"{}\"   # {}{note}", k.key_id, k.token);
    }
    println!("\nPut the line for your key under [yubikey] in the config, then ./start.sh --rebuild.");
    Ok(())
}

fn gate(config: &Config) -> Result<&YubiKeyGate> {
    config.yubikey.as_ref().context(
        "this config has no [yubikey] section: add one with the key_id from \
         `yubikey-keys`, then ./start.sh --rebuild",
    )
}

/// Seals every item, opens each again on the YubiKey (one touch, with the
/// cached touch policy) and checks it matches, all before anything is written.
async fn seal_verified(key_id: &[u8], items: Vec<(String, Secret)>) -> Result<Vec<(String, String)>> {
    let key_id = key_id.to_vec();
    eprintln!("Sealing, then opening again to check: enter the YubiKey PIN if asked, then touch it.");
    tokio::task::spawn_blocking(move || -> Result<_> {
        let key = yubikey::find_key(&key_id)?;
        items
            .into_iter()
            .map(|(account, secret)| {
                let sealed = yubikey::seal(&key, &account, secret.expose())
                    .with_context(|| format!("sealing keychain account {account:?}"))?;
                let opened = yubikey::unseal(&key, &account, &sealed)
                    .with_context(|| format!("checking the sealed value for {account:?}"))?;
                if opened.expose() != secret.expose() {
                    bail!("the sealed value for {account:?} did not open to the original; nothing written");
                }
                Ok((account, sealed))
            })
            .collect()
    })
    .await
    .context("YubiKey task failed")?
}

pub async fn seal_one(config: &Config, provider: &str) -> Result<()> {
    let gate = gate(config)?;
    let p = config
        .providers
        .get(provider)
        .with_context(|| format!("no provider {provider:?} in this config"))?;
    let account = &p.keychain_account;

    let secret = read_secret(&format!("API key for {provider} (input hidden): "))?;
    if secret.expose().is_empty() {
        bail!("no key entered; nothing written");
    }
    if yubikey::is_sealed(secret.expose()) {
        bail!("that is already a sealed value; enter the API key itself");
    }

    let sealed = seal_verified(&gate.key_id, vec![(account.clone(), secret)]).await?;
    for (account, value) in &sealed {
        keychain::write(&config.keychain_service, account, value)?;
    }
    println!(
        "Sealed {provider} (keychain account {account:?}). A running proxy picks it up on \
         kill -HUP or a restart."
    );
    Ok(())
}

pub async fn seal_all(config: &Config) -> Result<()> {
    let gate = gate(config)?;
    let service = &config.keychain_service;

    // Two providers may share one keychain item; it is sealed once.
    let mut seen = BTreeSet::new();
    let mut todo = Vec::new();
    let mut missing = Vec::new();
    for p in config.providers.values() {
        let account = &p.keychain_account;
        if !seen.insert(account.clone()) {
            continue;
        }
        match keychain::read(service, account).await {
            Ok(value) if yubikey::is_sealed(value.expose()) => {
                println!("  {account}: already sealed");
            }
            Ok(value) => todo.push((account.clone(), value)),
            Err(e) => {
                println!("  {account}: cannot read it ({e:#})");
                missing.push(p.name.clone());
            }
        }
    }

    if !todo.is_empty() {
        let count = todo.len();
        let sealed = seal_verified(&gate.key_id, todo).await?;
        for (account, value) in &sealed {
            keychain::write(service, account, value)?;
            println!("  {account}: sealed");
        }
        println!("Sealed {count} item(s). Restart the proxy, or kill -HUP it, to load them.");
    } else {
        println!("Nothing left to seal.");
    }
    for name in &missing {
        println!("Add the missing key with: ./start.sh seal {name}");
    }
    Ok(())
}

/// Reads one line from the terminal with echo off, so the key never shows on
/// screen, in scrollback, or in shell history. Piped input is read as is.
fn read_secret(prompt: &str) -> Result<Secret> {
    let stdin = std::io::stdin();
    let mut line = String::new();
    if !stdin.is_terminal() {
        stdin.lock().read_line(&mut line).context("reading the key from stdin")?;
        return Ok(into_secret(line));
    }

    eprint!("{prompt}");
    std::io::stderr().flush().ok();
    let fd = libc::STDIN_FILENO;
    let mut saved: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(fd, &mut saved) } != 0 {
        bail!("cannot read the terminal settings to hide input");
    }
    let mut hidden = saved;
    hidden.c_lflag &= !libc::ECHO;
    hidden.c_lflag |= libc::ECHONL;
    if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &hidden) } != 0 {
        bail!("cannot turn off echo to hide input");
    }
    let read = stdin.lock().read_line(&mut line);
    unsafe { libc::tcsetattr(fd, libc::TCSANOW, &saved) };
    read.context("reading the key")?;
    Ok(into_secret(line))
}

/// Trimmed, with the untrimmed buffer wiped on the way out.
fn into_secret(line: String) -> Secret {
    let secret = Secret::new(line.trim().to_string());
    drop(Secret::new(line));
    secret
}
