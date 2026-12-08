//! The optional YubiKey gate: credentials sealed to a PIV key, and a lock that
//! follows the YubiKey in and out of the USB port.
//!
//! A sealed keychain item holds `acp-sealed:v1:<hex>`, an ECIES ciphertext
//! (P-256, X9.63 SHA-256 KDF, AES-GCM) made with the public half of a PIV key
//! on the YubiKey. Sealing needs only that public half. Opening one needs the
//! YubiKey itself, its PIN and a touch, so a keychain read approved by mistake
//! yields nothing usable. Everything goes through macOS's own PIV support
//! (`com.apple.pivtoken`), so there is no smart card code in this binary.
//!
//! The lock: while the YubiKey is plugged in and the credentials have been
//! opened, the proxy forwards. Pull it out and the opened credentials are
//! dropped (and wiped, see `Secret`) within one watch interval, and nothing is
//! forwarded until it is back and has been touched again.

use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use security_framework::item::{
    ItemClass, ItemSearchOptions, KeyClass, Limit, Reference, SearchResult,
};
use security_framework::key::{Algorithm, SecKey};

use crate::secret::{wipe, Secret};

/// What a sealed keychain item starts with, so it can never be mistaken for a
/// plaintext API key and injected as one.
pub const SEALED_PREFIX: &str = "acp-sealed:v1:";

/// Inside the ciphertext, ahead of the keychain account it was sealed for.
/// Binding the account means a sealed value copied into another provider's
/// item is refused instead of sent to that provider's upstream.
const ENVELOPE_MAGIC: &[u8] = b"acp-sealed-v1";

/// How often the watcher looks for the YubiKey. A lookup is a local query
/// that takes about a millisecond and does not talk to the card's PIV applet.
pub const WATCH_INTERVAL: Duration = Duration::from_secs(5);

const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;

fn algorithm() -> Algorithm {
    Algorithm::ECIESEncryptionCofactorVariableIVX963SHA256AESGCM
}

pub fn is_sealed(value: &str) -> bool {
    value.starts_with(SEALED_PREFIX)
}

/// Private keys on any smart card macOS has loaded, optionally only the one
/// whose public key hash is `key_id`.
fn token_keys(key_id: Option<&[u8]>) -> Result<Vec<SecKey>> {
    let mut q = ItemSearchOptions::new();
    q.class(ItemClass::key())
        .key_class(KeyClass::private())
        .access_group_token()
        .load_refs(true)
        .limit(Limit::All);
    if let Some(id) = key_id {
        q.application_label(id);
    }
    match q.search() {
        Ok(found) => Ok(found
            .into_iter()
            .filter_map(|r| match r {
                SearchResult::Ref(Reference::Key(k)) => Some(k),
                _ => None,
            })
            .collect()),
        Err(e) if e.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(Vec::new()),
        Err(e) => Err(anyhow!("searching for smart card keys: {e}")),
    }
}

/// The configured YubiKey key, or an error saying it is not there.
pub fn find_key(key_id: &[u8]) -> Result<SecKey> {
    token_keys(Some(key_id))?.into_iter().next().ok_or_else(|| {
        anyhow!(
            "the YubiKey with key_id {} is not plugged in, or macOS has not \
             loaded it yet (unplug it and plug it back in)",
            hex(key_id)
        )
    })
}

/// Whether the configured key is there. A failed lookup counts as absent: a
/// gate that cannot see the YubiKey must not stay open.
pub fn is_present(key_id: &[u8]) -> bool {
    match token_keys(Some(key_id)) {
        Ok(keys) => !keys.is_empty(),
        Err(e) => {
            tracing::warn!(error = format!("{e:#}"), "YubiKey lookup failed; treating it as absent");
            false
        }
    }
}

pub struct TokenKeyInfo {
    pub key_id: String,
    pub token: String,
    pub usable: bool,
}

/// Every smart card private key macOS can see, for `yubikey-keys`.
pub fn list() -> Result<Vec<TokenKeyInfo>> {
    Ok(token_keys(None)?
        .iter()
        .map(|k| {
            let attrs = SearchResult::Dict(k.attributes())
                .simplify_dict()
                .unwrap_or_default();
            TokenKeyInfo {
                key_id: k.application_label().map(|l| hex(&l)).unwrap_or_default(),
                token: attrs.get("tkid").cloned().unwrap_or_default(),
                // 73 is kSecAttrKeyTypeECSECPrimeRandom; RSA keys cannot do ECIES.
                usable: attrs.get("type").is_some_and(|t| t == "73"),
            }
        })
        .collect())
}

/// Encrypts `secret` to the public half of `key`. No PIN, no touch.
pub fn seal(key: &SecKey, account: &str, secret: &str) -> Result<String> {
    let public = key
        .public_key()
        .context("the YubiKey key does not expose a public key")?;
    let mut plain = envelope(account, secret);
    let sealed = public.encrypt_data(algorithm(), &plain);
    wipe(&mut plain);
    let sealed = sealed.map_err(|e| anyhow!("encrypting to the YubiKey key: {e}"))?;
    Ok(format!("{SEALED_PREFIX}{}", hex(&sealed)))
}

/// Decrypts on the YubiKey: macOS asks for the PIN if this session has not
/// given it yet, and the YubiKey blinks until it is touched.
pub fn unseal(key: &SecKey, account: &str, sealed: &str) -> Result<Secret> {
    let body = sealed
        .strip_prefix(SEALED_PREFIX)
        .context("this keychain item is not sealed")?;
    let ciphertext = unhex(body).context("the sealed value is not valid hex")?;
    let mut plain = key
        .decrypt_data(algorithm(), &ciphertext)
        .map_err(|e| decrypt_error(&e.to_string()))?;
    let opened = open_envelope(&plain, account);
    wipe(&mut plain);
    opened
}

/// The YubiKey answers 6982, "security status not satisfied", when nobody
/// touched it within its 15 seconds or the PIN was not given.
fn decrypt_error(message: &str) -> anyhow::Error {
    if message.contains("6982") {
        anyhow!("the YubiKey was not touched in time, or its PIN was not entered ({message})")
    } else {
        anyhow!("decrypting on the YubiKey failed: {message}")
    }
}

fn envelope(account: &str, secret: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(ENVELOPE_MAGIC.len() + account.len() + secret.len() + 2);
    out.extend_from_slice(ENVELOPE_MAGIC);
    out.push(0);
    out.extend_from_slice(account.as_bytes());
    out.push(0);
    out.extend_from_slice(secret.as_bytes());
    out
}

fn open_envelope(plain: &[u8], account: &str) -> Result<Secret> {
    let mut parts = plain.splitn(3, |b| *b == 0);
    let (Some(magic), Some(sealed_for), Some(secret)) = (parts.next(), parts.next(), parts.next())
    else {
        bail!("the sealed value does not have the expected layout");
    };
    if magic != ENVELOPE_MAGIC {
        bail!("the sealed value does not have the expected layout");
    }
    if sealed_for != account.as_bytes() {
        bail!(
            "this value was sealed for keychain account {:?}, not {account:?}",
            String::from_utf8_lossy(sealed_for)
        );
    }
    let secret = std::str::from_utf8(secret).context("the sealed credential is not valid UTF-8")?;
    Ok(Secret::new(secret.to_string()))
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockState {
    Locked,
    Unlocking,
    Unlocked,
}

impl LockState {
    fn as_str(self) -> &'static str {
        match self {
            LockState::Locked => "locked",
            LockState::Unlocking => "unlocking",
            LockState::Unlocked => "unlocked",
        }
    }
}

/// What the watcher should do after a look at the USB port.
#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    None,
    /// The YubiKey went away: drop the opened credentials.
    Lock,
    /// The YubiKey came back: open the credentials again, once.
    Unlock,
}

pub struct Lock {
    pub key_id: Vec<u8>,
    inner: Mutex<Inner>,
}

struct Inner {
    state: LockState,
    present: bool,
    detail: String,
    since_unix: u64,
    /// Set once a plug-in has been answered with an unlock attempt, so a
    /// missed touch is not followed by a blinking YubiKey and a PIN dialog
    /// every few seconds. Cleared when it is pulled out again.
    auto_unlock_spent: bool,
}

impl Lock {
    pub fn new(key_id: Vec<u8>) -> Self {
        Lock {
            key_id,
            inner: Mutex::new(Inner {
                state: LockState::Locked,
                present: false,
                detail: "not unlocked yet".to_string(),
                since_unix: now_unix(),
                auto_unlock_spent: false,
            }),
        }
    }

    fn inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn state(&self) -> LockState {
        self.inner().state
    }

    pub fn is_unlocked(&self) -> bool {
        self.state() == LockState::Unlocked
    }

    fn set(inner: &mut Inner, state: LockState, detail: String) {
        if inner.state != state {
            inner.since_unix = now_unix();
        }
        inner.state = state;
        inner.detail = detail;
    }

    /// From locked only. A reload while unlocked stays unlocked throughout,
    /// so traffic keeps flowing on the credentials already open meanwhile.
    pub fn begin_unlock(&self) {
        let mut inner = self.inner();
        if inner.state == LockState::Locked {
            Self::set(&mut inner, LockState::Unlocking, "touch the YubiKey".to_string());
        }
    }

    pub fn unlocked(&self) {
        let mut inner = self.inner();
        inner.present = true;
        Self::set(&mut inner, LockState::Unlocked, String::new());
    }

    /// A failed reload while unlocked keeps the credentials already open, the
    /// same as a failed reload without a YubiKey. A failed unlock goes back to
    /// locked, saying why. A lock that happened meanwhile keeps its reason.
    pub fn unlock_failed(&self, error: &anyhow::Error) {
        let mut inner = self.inner();
        if inner.state == LockState::Unlocking {
            Self::set(&mut inner, LockState::Locked, format!("{error:#}"));
        }
    }

    pub fn locked(&self, reason: &str) {
        let mut inner = self.inner();
        Self::set(&mut inner, LockState::Locked, reason.to_string());
    }

    /// Feeds one look at the USB port into the lock.
    pub fn observe(&self, present: bool) -> Action {
        let mut inner = self.inner();
        inner.present = present;
        if !present {
            inner.auto_unlock_spent = false;
            return match inner.state {
                LockState::Unlocked => Action::Lock,
                _ => Action::None,
            };
        }
        if inner.state == LockState::Locked && !inner.auto_unlock_spent {
            inner.auto_unlock_spent = true;
            return Action::Unlock;
        }
        Action::None
    }

    pub fn status(&self) -> serde_json::Value {
        let inner = self.inner();
        serde_json::json!({
            "state": inner.state.as_str(),
            "present": inner.present,
            "detail": inner.detail,
            "since_unix": inner.since_unix,
        })
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trips_and_rejects_junk() {
        let bytes = [0x00, 0x9d, 0xff, 0x10];
        assert_eq!(hex(&bytes), "009dff10");
        assert_eq!(unhex("009dff10").unwrap(), bytes);
        assert_eq!(unhex("009DFF10").unwrap(), bytes);
        assert!(unhex("009").is_none());
        assert!(unhex("zz").is_none());
        assert!(unhex("é0").is_none());
    }

    #[test]
    fn the_envelope_is_bound_to_its_account() {
        let plain = envelope("elevenlabs", "sk-123");
        assert_eq!(open_envelope(&plain, "elevenlabs").unwrap().expose(), "sk-123");
        let err = open_envelope(&plain, "openai").unwrap_err().to_string();
        assert!(err.contains("elevenlabs"), "{err}");
        assert!(!err.contains("sk-123"), "the error must not carry the secret");
    }

    #[test]
    fn the_envelope_refuses_other_layouts() {
        assert!(open_envelope(b"sk-123", "a").is_err());
        assert!(open_envelope(b"other-magic\0a\0sk", "a").is_err());
    }

    #[test]
    fn a_missed_touch_is_named() {
        let e = decrypt_error("SmartCard returned error 6982").to_string();
        assert!(e.contains("not touched in time"), "{e}");
    }

    #[test]
    fn pulling_the_yubikey_locks_and_plugging_it_in_unlocks_once() {
        let lock = Lock::new(vec![1; 20]);
        lock.unlocked();
        assert_eq!(lock.observe(true), Action::None);

        assert_eq!(lock.observe(false), Action::Lock);
        lock.locked("YubiKey removed");
        assert_eq!(lock.observe(false), Action::None);

        // Plugged back in: one attempt, which the user then misses.
        assert_eq!(lock.observe(true), Action::Unlock);
        lock.begin_unlock();
        assert_eq!(lock.state(), LockState::Unlocking);
        lock.unlock_failed(&anyhow!("not touched"));
        assert_eq!(lock.state(), LockState::Locked);
        assert_eq!(lock.status()["detail"], "not touched");
        assert_eq!(lock.observe(true), Action::None, "no retry loop");

        // Out and in again earns a fresh attempt.
        assert_eq!(lock.observe(false), Action::None);
        assert_eq!(lock.observe(true), Action::Unlock);
        lock.begin_unlock();
        lock.unlocked();
        assert!(lock.is_unlocked());
    }

    #[test]
    fn a_reload_while_unlocked_never_stops_traffic() {
        let lock = Lock::new(vec![1; 20]);
        lock.unlocked();
        lock.begin_unlock();
        assert!(lock.is_unlocked(), "still forwarding while the reload waits on a touch");
        lock.unlock_failed(&anyhow!("not touched"));
        assert!(lock.is_unlocked());
    }

    #[test]
    fn a_removal_during_a_reload_is_not_overruled_by_its_failure() {
        let lock = Lock::new(vec![1; 20]);
        lock.unlocked();
        lock.begin_unlock();
        assert_eq!(lock.observe(false), Action::Lock);
        lock.locked("YubiKey removed");
        lock.unlock_failed(&anyhow!("card went away"));
        assert_eq!(lock.state(), LockState::Locked);
        assert_eq!(lock.status()["detail"], "YubiKey removed");
    }

    #[test]
    fn status_reports_state_presence_and_detail() {
        let lock = Lock::new(vec![1; 20]);
        lock.observe(false);
        lock.locked("YubiKey removed");
        let s = lock.status();
        assert_eq!(s["state"], "locked");
        assert_eq!(s["present"], false);
        assert_eq!(s["detail"], "YubiKey removed");
    }

    /// Needs the YubiKey from the config's [yubikey] section, or any EC PIV key
    /// macOS can see, plugged in -- and a touch. Never runs by default:
    ///   cargo test -- --ignored seal_round_trip_on_the_yubikey --nocapture
    #[test]
    #[ignore]
    fn seal_round_trip_on_the_yubikey() {
        let info = list().unwrap();
        let usable = info.iter().find(|k| k.usable).expect("no EC PIV key plugged in");
        let key = find_key(&unhex(&usable.key_id).unwrap()).unwrap();
        let sealed = seal(&key, "acp-test", "not-a-real-key").unwrap();
        assert!(is_sealed(&sealed));
        eprintln!("touch the YubiKey ...");
        assert_eq!(unseal(&key, "acp-test", &sealed).unwrap().expose(), "not-a-real-key");
        assert!(unseal(&key, "someone-else", &sealed).is_err());
    }
}
