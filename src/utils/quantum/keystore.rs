use std::{
    fs,
    path::{Path, PathBuf},
};

use ckb_signer::{Crypto, Key, KeyStore, KEYSTORE_ORIGIN, KEYSTORE_VERSION};
use ckb_types::H256;
use pkcs8::der::SecretDocument;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{parameter_by_name, QuantumKey};
use crate::utils::other::read_password;

#[derive(Serialize, Deserialize)]
pub struct QuantumAccount {
    origin: String,
    version: u32,
    id: String,
    pub lock_arg: H256,
    pub parameter_set: String,
    crypto: serde_json::Value,
}

impl QuantumAccount {
    pub fn generate(store: &KeyStore, name: &str, password: &[u8]) -> Result<Self, String> {
        let parameter = parameter_by_name(name)?;
        let der = (parameter.generate)().map_err(|e| e.to_string())?;
        Self::import(store, &der, password)
    }

    pub fn import(store: &KeyStore, der: &SecretDocument, password: &[u8]) -> Result<Self, String> {
        let key = QuantumKey::from_der(der)?;
        let lock_arg = H256::from_slice(&key.args()).map_err(|e| e.to_string())?;
        if Self::paths(store.keys_dir())?
            .iter()
            .any(|(arg, _)| arg == &lock_arg)
        {
            return Err(format!("Key already exists: {lock_arg:#x}"));
        }
        let path = store.keys_dir().join(Key::filename_for(&lock_arg));
        let mut account = Self {
            origin: KEYSTORE_ORIGIN.into(),
            version: KEYSTORE_VERSION,
            id: Uuid::new_v4().to_string(),
            lock_arg,
            parameter_set: key.parameter.name.into(),
            crypto: serde_json::Value::Null,
        };
        account.save(store, &path, der, password, false)?;
        Ok(account)
    }

    fn save(
        &mut self,
        store: &KeyStore,
        path: &Path,
        der: &SecretDocument,
        password: &[u8],
        replace: bool,
    ) -> Result<(), String> {
        if password.is_empty() {
            return Err("A non-empty password is required".into());
        }
        self.crypto =
            Crypto::encrypt_key_scrypt(der.as_bytes(), password, store.scrypt_type()).to_json();
        let mut file = NamedTempFile::new_in(store.keys_dir()).map_err(|e| e.to_string())?;
        serde_json::to_writer(&mut file, self).map_err(|e| e.to_string())?;
        file.as_file().sync_all().map_err(|e| e.to_string())?;
        if replace {
            file.persist(path)
        } else {
            file.persist_noclobber(path)
        }
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn paths(dir: &Path) -> Result<Vec<(H256, PathBuf)>, String> {
        let mut paths = Vec::new();
        for entry in fs::read_dir(dir).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let name = entry.file_name();
            let Some((_, suffix)) = name.to_str().and_then(|n| n.rsplit_once("--")) else {
                continue;
            };
            if let Ok(arg) = suffix.parse::<H256>() {
                if entry.file_type().map_err(|e| e.to_string())?.is_file() {
                    paths.push((arg, entry.path()));
                }
            }
        }
        paths.sort_by(|a, b| a.1.cmp(&b.1));
        Ok(paths)
    }

    pub fn path(dir: &Path, arg: &H256) -> Result<PathBuf, String> {
        Self::paths(dir)?
            .into_iter()
            .find(|(id, _)| id == arg)
            .map(|(_, path)| path)
            .ok_or_else(|| format!("Quantum account not found: {arg:#x}"))
    }

    pub fn read(path: &Path, arg: &H256) -> Result<Self, String> {
        let file = fs::File::open(path).map_err(|e| e.to_string())?;
        let account: Self = serde_json::from_reader(file).map_err(|e| e.to_string())?;
        if account.version != KEYSTORE_VERSION || &account.lock_arg != arg {
            return Err(format!("Invalid quantum keystore for {arg:#x}"));
        }
        parameter_by_name(&account.parameter_set)?;
        Crypto::from_json(&account.crypto).map_err(|e| e.to_string())?;
        Ok(account)
    }

    pub fn decrypt(&self, password: &[u8]) -> Result<(SecretDocument, QuantumKey), String> {
        if self.version != KEYSTORE_VERSION {
            return Err("Unsupported quantum keystore version".into());
        }
        let raw = Zeroizing::new(
            Crypto::from_json(&self.crypto)
                .and_then(|crypto| crypto.decrypt(password))
                .map_err(|e| e.to_string())?,
        );
        let der = SecretDocument::try_from(raw.as_slice()).map_err(|e| e.to_string())?;
        let key = QuantumKey::from_der(&der)?;
        if key.args().as_ref() != self.lock_arg.as_bytes()
            || key.parameter.name != self.parameter_set
        {
            return Err("Quantum key does not match account".into());
        }
        Ok((der, key))
    }

    pub fn unlock(dir: &Path, arg: &H256) -> Result<QuantumKey, String> {
        let account = Self::read(&Self::path(dir, arg)?, arg)?;
        let password = Zeroizing::new(read_password(false, None)?);
        account.decrypt(password.as_bytes()).map(|(_, key)| key)
    }

    pub fn update(store: &KeyStore, arg: &H256, old: &[u8], new: &[u8]) -> Result<(), String> {
        let path = Self::path(store.keys_dir(), arg)?;
        let mut account = Self::read(&path, arg)?;
        let (der, _) = account.decrypt(old)?;
        account.save(store, &path, &der, new, true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ckb_signer::ScryptType;

    #[test]
    fn encrypted_quantum_account_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let mut store =
            KeyStore::from_dir(dir.path().into(), ScryptType::Custom { log_n: 4, p: 1 }).unwrap();
        let standard = store.new_account(b"standard").unwrap();
        let account = QuantumAccount::generate(&store, "SLH-DSA-SHA2-128f", b"first").unwrap();
        let arg = &account.lock_arg;
        let path = QuantumAccount::path(store.keys_dir(), arg).unwrap();
        assert!(path
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .ends_with(&format!("--{arg:x}")));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert_eq!(store.get_accounts().len(), 1);
        assert!(store.has_account(&standard, false));
        assert_eq!(QuantumAccount::paths(store.keys_dir()).unwrap().len(), 1);
        let original = fs::read(&path).unwrap();
        let data: serde_json::Value = serde_json::from_slice(&original).unwrap();
        assert_eq!(data["crypto"]["kdf"], "scrypt");
        assert_eq!(data["crypto"]["cipher"], "aes-128-ctr");
        assert_eq!(data["version"], KEYSTORE_VERSION);
        let loaded = QuantumAccount::read(&path, arg).unwrap();
        let (der, key) = loaded.decrypt(b"first").unwrap();
        assert_eq!(key.args().as_ref(), arg.as_bytes());
        assert!(!original
            .windows(der.as_bytes().len())
            .any(|w| w == der.as_bytes()));
        assert!(QuantumAccount::import(&store, &der, b"duplicate").is_err());
        assert!(QuantumAccount::update(&store, arg, b"wrong", b"next").is_err());
        assert!(QuantumAccount::update(&store, arg, b"first", b"").is_err());
        assert_eq!(fs::read(&path).unwrap(), original);
        QuantumAccount::update(&store, arg, b"first", b"next").unwrap();
        let mut updated = QuantumAccount::read(&path, arg).unwrap();
        assert_eq!(loaded.id, updated.id);
        assert!(updated.decrypt(b"first").is_err());
        assert_eq!(updated.decrypt(b"next").unwrap().1.args(), key.args());
        updated.lock_arg = H256::default();
        assert!(updated.decrypt(b"next").is_err());
    }
}
