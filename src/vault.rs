//! Vault storage: ~/.ocw/vault.json, secret dienkripsi Argon2id + XChaCha20-Poly1305.
use crate::crypto;
use crate::models::{Chain, Entry, Kind, Vault};
use std::io::Write;
use std::path::PathBuf;

const AAD_V1: &[u8] = b"ocw-vault-v1";

#[derive(serde::Serialize, serde::Deserialize)]
struct KdfParams {
    m: u32,
    t: u32,
    p: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        // OWASP: Argon2id 64 MiB, 3 iterasi, 1 lane
        KdfParams { m: 64 * 1024, t: 3, p: 1 }
    }
}

#[derive(serde::Serialize, serde::Deserialize, Default)]
struct VaultFile {
    version: u32,
    salt: String,
    #[serde(default)]
    kdf: KdfParams,
    entries: Vec<EntryFile>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct EntryFile {
    kind: String,
    name: String,
    chain: String,
    address: String,
    note: String,
    nonce: String,
    sealed: String,
}

fn kind_str(k: Kind) -> String {
    match k {
        Kind::Wallet => "wallet",
        Kind::Watch => "watch",
        Kind::Vanity => "vanity",
    }
    .to_string()
}

fn kind_of(s: &str) -> Kind {
    match s {
        "watch" => Kind::Watch,
        "vanity" => Kind::Vanity,
        _ => Kind::Wallet,
    }
}

fn chain_of(s: &str) -> Option<Chain> {
    crate::models::all_chains()
        .iter()
        .find(|c| c.key == s)
        .map(|c| c.id)
}

pub fn vault_path() -> PathBuf {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".ocw").join("vault.json")
}

fn read_file_at(path: &std::path::Path) -> Result<Option<VaultFile>, String> {
    if !path.exists() {
        return Ok(None);
    }
    let txt = std::fs::read_to_string(path).map_err(|e| format!("vault tidak bisa dibaca: {}", e))?;
    let vf: VaultFile = serde_json::from_str(&txt).map_err(|e| format!("vault korup: {}", e))?;
    Ok(Some(vf))
}

fn parse_salt(s: &str) -> Result<[u8; 16], String> {
    let b = crypto::from_hex(s).ok_or("salt rusak")?;
    if b.len() != 16 {
        return Err("salt rusak".into());
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&b);
    Ok(out)
}

fn existing_salt_at(path: &std::path::Path) -> Result<Option<[u8; 16]>, String> {
    match read_file_at(path)? {
        Some(vf) => Ok(Some(parse_salt(&vf.salt)?)),
        None => Ok(None),
    }
}

fn random_salt() -> [u8; 16] {
    let mut s = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut s);
    s
}

fn derive_key(pass: &str, salt: &[u8; 16], kdf: &KdfParams) -> Result<[u8; 32], String> {
    use argon2::{Algorithm, Argon2, Params, Version};
    let params = Params::new(kdf.m, kdf.t, kdf.p, Some(32)).map_err(|e| e.to_string())?;
    let a = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; 32];
    a.hash_password_into(pass.as_bytes(), salt, &mut key)
        .map_err(|e| e.to_string())?;
    Ok(key)
}

fn encrypt_with(key: &[u8; 32], aad: &[u8], plain: &str) -> Option<(String, String)> {
    use chacha20poly1305::aead::{Aead, Payload};
    use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut nonce = [0u8; 24];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut nonce);
    let sealed = cipher
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: plain.as_bytes(), aad })
        .ok()?;
    Some((crypto::to_hex(&nonce), crypto::to_hex(&sealed)))
}

fn decrypt_with(key: &[u8; 32], aad: &[u8], nonce_hex: &str, sealed_hex: &str) -> Option<String> {
    use chacha20poly1305::aead::{Aead, Payload};
    use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
    let nonce = crypto::from_hex(nonce_hex)?;
    let sealed = crypto::from_hex(sealed_hex)?;
    if nonce.len() != 24 {
        return None;
    }
    let cipher = XChaCha20Poly1305::new(key.into());
    let plain = cipher
        .decrypt(XNonce::from_slice(&nonce), Payload { msg: &sealed, aad })
        .ok()?;
    String::from_utf8(plain).ok()
}

fn entry_aad(salt_hex: &str, idx: usize, name: &str, chain: &str, address: &str) -> Vec<u8> {
    format!("ocw-vault-v2|{}|{}|{}|{}|{}", salt_hex, idx, name, chain, address).into_bytes()
}

#[allow(dead_code)]
pub fn encrypt(pass: &str, salt: &[u8; 16], plain: &str) -> Option<(String, String)> {
    let key = derive_key(pass, salt, &KdfParams::default()).ok()?;
    encrypt_with(&key, AAD_V1, plain)
}

#[allow(dead_code)]
pub fn decrypt(pass: &str, salt: &[u8; 16], nonce_hex: &str, sealed_hex: &str) -> Option<String> {
    let key = derive_key(pass, salt, &KdfParams::default()).ok()?;
    decrypt_with(&key, AAD_V1, nonce_hex, sealed_hex)
}

pub fn save(vault: &Vault, pass: &str) -> Result<(), String> {
    save_at(&vault_path(), vault, pass)
}

pub fn save_at(path: &std::path::Path, vault: &Vault, pass: &str) -> Result<(), String> {
    if pass.is_empty() {
        return Err("password kosong: menolak menulis vault".into());
    }
    // Verifikasi password lama: typo tidak boleh menimpa vault yang ada.
    if let Some(vf) = read_file_at(path)? {
        if let Some(first) = vf.entries.first() {
            let old_salt = parse_salt(&vf.salt)?;
            let old_key = zeroize::Zeroizing::new(derive_key(pass, &old_salt, &vf.kdf)?);
            let aad = if vf.version == 1 {
                AAD_V1.to_vec()
            } else {
                entry_aad(&crypto::to_hex(&old_salt), 0, &first.name, &first.chain, &first.address)
            };
            if decrypt_with(&old_key, &aad, &first.nonce, &first.sealed).is_none() {
                return Err("password tidak cocok dengan vault yang ada; penyimpanan dibatalkan".into());
            }
        }
    }
    let salt = existing_salt_at(path)?.unwrap_or_else(random_salt);
    let salt_hex = crypto::to_hex(&salt);
    let kdf = read_file_at(path)?
        .map(|vf| vf.kdf)
        .unwrap_or_default();
    let key = zeroize::Zeroizing::new(derive_key(pass, &salt, &kdf)?);
    let mut vf = VaultFile { version: 2, salt: salt_hex.clone(), kdf, entries: Vec::new() };
    for (i, e) in vault.entries.iter().enumerate() {
        let secret = e.secret.clone().unwrap_or_default();
        let chain = crate::models::chain_spec(e.chain).key;
        let aad = entry_aad(&salt_hex, i, &e.name, chain, &e.address);
        let (nonce, sealed) = encrypt_with(&key, &aad, &secret).ok_or("enkripsi gagal")?;
        vf.entries.push(EntryFile {
            kind: kind_str(e.kind),
            name: e.name.clone(),
            chain: chain.to_string(),
            address: e.address.clone(),
            note: e.note.clone(),
            nonce,
            sealed,
        });
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
    }
    let txt = serde_json::to_string_pretty(&vf).map_err(|e| e.to_string())?;
    let tmp = path.with_extension("json.tmp");
    {
        let mut f = std::fs::File::create(&tmp).map_err(|e| e.to_string())?;
        f.write_all(txt.as_bytes()).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    if path.exists() {
        let _ = std::fs::copy(path, path.with_extension("json.bak"));
    }
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
    Ok(())
}

pub fn load(pass: &str) -> Result<Vault, String> {
    load_at(&vault_path(), pass)
}

pub fn load_at(path: &std::path::Path, pass: &str) -> Result<Vault, String> {
    match load_file_at(path, pass) {
        Ok(v) => Ok(v),
        Err(e) => {
            // fallback ke backup otomatis
            let bak = path.with_extension("json.bak");
            if bak.exists() {
                load_file_at(&bak, pass).map_err(|_| format!("{} (backup .bak juga gagal dibuka)", e))
            } else {
                Err(e)
            }
        }
    }
}

/// Pindahkan vault lama (dan .bak) ke samping supaya bisa mulai vault baru
/// tanpa menghapus data lama. Vault lama tetap tidak bisa dibuka tanpa password-nya.
pub fn set_aside(path: &std::path::Path) -> Result<std::path::PathBuf, String> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let dest = path.with_file_name(format!("vault.json.old-{}", stamp));
    std::fs::rename(path, &dest).map_err(|e| e.to_string())?;
    let bak = path.with_extension("json.bak");
    if bak.exists() {
        let _ = std::fs::rename(&bak, format!("{}.bak", dest.display()));
    }
    Ok(dest)
}

fn load_file_at(path: &std::path::Path, pass: &str) -> Result<Vault, String> {
    let vf = read_file_at(path)?.ok_or("vault belum ada")?;
    if vf.version > 2 {
        return Err(format!("vault versi {} belum didukung", vf.version));
    }
    let salt = parse_salt(&vf.salt)?;
    let key = zeroize::Zeroizing::new(derive_key(pass, &salt, &vf.kdf)?);
    let salt_hex = crypto::to_hex(&salt);
    let mut vault = Vault::default();
    for (i, ef) in vf.entries.iter().enumerate() {
        let aad = if vf.version == 1 {
            AAD_V1.to_vec()
        } else {
            entry_aad(&salt_hex, i, &ef.name, &ef.chain, &ef.address)
        };
        let secret = decrypt_with(&key, &aad, &ef.nonce, &ef.sealed)
            .ok_or_else(|| format!("gagal dekripsi entry #{} (password salah atau data korup)", i + 1))?;
        vault.entries.push(Entry {
            kind: kind_of(&ef.kind),
            name: ef.name.clone(),
            chain: chain_of(&ef.chain).ok_or_else(|| format!("chain tidak dikenal: {}", ef.chain))?,
            address: ef.address.clone(),
            secret: if secret.is_empty() { None } else { Some(secret) },
            note: ef.note.clone(),
        });
    }
    Ok(vault)
}

pub fn exists() -> bool {
    vault_path().exists()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_roundtrip() {
        let salt = [7u8; 16];
        let (n, s) = encrypt("pass123", &salt, "secret-value").unwrap();
        assert_eq!(decrypt("pass123", &salt, &n, &s).unwrap(), "secret-value");
        assert!(decrypt("wrong-pass", &salt, &n, &s).is_none());
    }

    fn tmp_path(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("ocw-test-{}-{}", std::process::id(), name));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("vault.json")
    }

    #[test]
    fn save_load_roundtrip_and_salt_stability() {
        let path = tmp_path("roundtrip");
        let mut v = Vault::default();
        v.entries.push(Entry {
            kind: Kind::Wallet,
            name: "btc main".into(),
            chain: Chain::BtcB32,
            address: "bc1qexample".into(),
            secret: Some("deadbeef".into()),
            note: String::new(),
        });
        save_at(&path, &v, "password-123").unwrap();
        let salt1 = existing_salt_at(&path).unwrap().unwrap();
        let loaded = load_at(&path, "password-123").unwrap();
        assert_eq!(loaded.entries.len(), 1);
        assert_eq!(loaded.entries[0].secret.as_deref(), Some("deadbeef"));
        // save kedua harus memakai salt yang sama
        save_at(&path, &loaded, "password-123").unwrap();
        let salt2 = existing_salt_at(&path).unwrap().unwrap();
        assert_eq!(salt1, salt2);
        // password salah
        assert!(load_at(&path, "salah-password").is_err());
        // vault korup: save harus menolak, bukan menimpa
        std::fs::write(&path, b"{not json").unwrap();
        assert!(save_at(&path, &v, "password-123").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"{not json");
        // password kosong ditolak
        let path2 = tmp_path("empty");
        assert!(save_at(&path2, &Vault::default(), "").is_err());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
        let _ = std::fs::remove_dir_all(path2.parent().unwrap());
    }

    #[test]
    fn wrong_password_never_overwrites_and_aad_tamper() {
        let path = tmp_path("tamper");
        let mut v = Vault::default();
        v.entries.push(Entry {
            kind: Kind::Wallet,
            name: "a".into(),
            chain: Chain::BtcB32,
            address: "bc1qaaa".into(),
            secret: Some("s3cret".into()),
            note: String::new(),
        });
        save_at(&path, &v, "password-123").unwrap();
        let before = std::fs::read(&path).unwrap();
        assert!(save_at(&path, &v, "password-salah").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before, "file tidak boleh berubah");
        // tamper metadata entry (nama) -> AAD tidak cocok -> dekripsi gagal
        let txt = String::from_utf8(before).unwrap();
        std::fs::write(&path, txt.replace("\"a\"", "\"hacker\"")).unwrap();
        assert!(load_at(&path, "password-123").is_err());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn bak_fallback_and_set_aside() {
        let path = tmp_path("bak");
        let mut v = Vault::default();
        v.entries.push(Entry {
            kind: Kind::Wallet,
            name: "versi1".into(),
            chain: Chain::BtcB32,
            address: "bc1qexample".into(),
            secret: Some("deadbeef".into()),
            note: String::new(),
        });
        save_at(&path, &v, "password-123").unwrap();
        v.entries[0].name = "versi2".into();
        save_at(&path, &v, "password-123").unwrap();
        assert!(path.with_extension("json.bak").exists());
        // file utama korup -> fallback ke .bak
        std::fs::write(&path, b"{rusak").unwrap();
        let loaded = load_at(&path, "password-123").unwrap();
        assert_eq!(loaded.entries[0].name, "versi1");
        // set aside: vault lama dipindah, file utama hilang
        let moved = set_aside(&path).unwrap();
        assert!(moved.exists());
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}
