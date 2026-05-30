use anyhow::{Result, bail};
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use crate::store::{CredentialAttributes, Store, serialize_records};

pub struct AppConfig {
    pub data_dir: PathBuf,
    pub recipients_path: PathBuf,
    pub identities_path: PathBuf,
}

pub struct App<R, W> {
    reader: R,
    writer: W,
    store: Store,
}

impl<R: BufRead, W: Write> App<R, W> {
    pub fn new(reader: R, writer: W, config: AppConfig) -> Self {
        let store = Store::new(config.data_dir, config.recipients_path, config.identities_path);
        Self { reader, writer, store }
    }

    pub fn run(&mut self, action: &str) -> Result<()> {
        let attributes = self.parse_input()?;
        let identities = self.store.load_identities()?;
        if identities.is_empty() {
            bail!(
                "No decryption identities configured. Please add them to {}",
                self.store.keys_path().display()
            );
        }

        match action {
            "get" => self.get_creds(&attributes, &identities),
            "store" => self.store_creds(&attributes, &identities),
            "erase" => self.erase_creds(&attributes, &identities),
            _ => bail!("Unknown action: {}", action),
        }
    }

    fn parse_input(&mut self) -> Result<CredentialAttributes> {
        let mut map = HashMap::new();
        let mut line = String::new();
        while self.reader.read_line(&mut line)? > 0 {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                break;
            }
            if let Some((key, value)) = trimmed.split_once('=') {
                map.insert(key.to_string(), value.to_string());
            }
            line.clear();
        }
        Ok(map)
    }

    fn get_creds(&mut self, attrs: &CredentialAttributes, identities: &[Box<dyn age::Identity>]) -> Result<()> {
        let file_path = self.store.path_for(attrs)?;
        if !file_path.exists() {
            return Ok(());
        }

        let records = match self.store.read(&file_path, identities) {
            Ok(records) => records,
            Err(e) => {
                eprintln!("Warning: failed to decrypt stored credential: {}", e);
                return Ok(());
            }
        };

        let chosen = match attrs.get("username") {
            Some(user) => records.iter().find(|r| r.get("username") == Some(user)),
            None => records.first(),
        };

        if let Some(record) = chosen {
            serialize_records(&mut self.writer, std::slice::from_ref(record))?;
            self.writer.flush()?;
        }

        Ok(())
    }

    fn store_creds(&mut self, attrs: &CredentialAttributes, identities: &[Box<dyn age::Identity>]) -> Result<()> {
        let file_path = self.store.path_for(attrs)?;

        let mut records = self.load_existing_records(&file_path, identities);
        let new_user = attrs.get("username").cloned();
        records.retain(|r| r.get("username").cloned() != new_user);
        records.push(attrs.clone());

        self.store.write(&file_path, &records)
    }

    fn erase_creds(&mut self, attrs: &CredentialAttributes, identities: &[Box<dyn age::Identity>]) -> Result<()> {
        let file_path = self.store.path_for(attrs)?;
        if !file_path.exists() {
            return Ok(());
        }

        if attrs.get("username").is_none() {
            fs::remove_file(&file_path)?;
            return Ok(());
        }

        let mut records = match self.store.read(&file_path, identities) {
            Ok(records) => records,
            Err(_) => {
                fs::remove_file(&file_path)?;
                return Ok(());
            }
        };

        let target = attrs.get("username");
        records.retain(|r| r.get("username") != target);

        if records.is_empty() {
            fs::remove_file(&file_path)?;
        } else {
            self.store.write(&file_path, &records)?;
        }

        Ok(())
    }

    fn load_existing_records(
        &self,
        file_path: &Path,
        identities: &[Box<dyn age::Identity>],
    ) -> Vec<CredentialAttributes> {
        if !file_path.exists() {
            return Vec::new();
        }
        self.store.read(file_path, identities).unwrap_or_else(|e| {
            eprintln!(
                "Warning: could not read existing credentials, they may be overwritten: {}",
                e
            );
            Vec::new()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Store;
    use secrecy::ExposeSecret;
    use std::io::Cursor;

    /// Dummy config for tests that never touch the key files (paths are not read).
    fn dummy_config() -> AppConfig {
        AppConfig {
            data_dir: PathBuf::from("/tmp/data"),
            recipients_path: PathBuf::from("/tmp/recipients.txt"),
            identities_path: PathBuf::from("/tmp/keys.txt"),
        }
    }

    /// Writes `recipients.txt` and `keys.txt` under `dir`, returning their paths.
    fn write_key_files(
        dir: &Path,
        recipients: &[&age::x25519::Recipient],
        identities: &[&age::x25519::Identity],
    ) -> (PathBuf, PathBuf) {
        fs::create_dir_all(dir).unwrap();
        let recipients_path = dir.join("recipients.txt");
        let keys_path = dir.join("keys.txt");

        let rec_contents: String = recipients.iter().map(|r| format!("{}\n", r)).collect();
        fs::write(&recipients_path, rec_contents).unwrap();

        let key_contents: String = identities
            .iter()
            .map(|i| format!("{}\n", i.to_string().expose_secret()))
            .collect();
        fs::write(&keys_path, key_contents).unwrap();

        (recipients_path, keys_path)
    }

    #[test]
    fn test_parse_input() {
        let input = "protocol=https\nhost=github.com\nusername=testuser\npassword=secretpass\n\n";
        let reader = Cursor::new(input.as_bytes());
        let writer = Vec::new();

        let mut app = App::new(reader, writer, dummy_config());
        let attrs = app.parse_input().unwrap();

        assert_eq!(attrs.get("protocol").unwrap(), "https");
        assert_eq!(attrs.get("host").unwrap(), "github.com");
        assert_eq!(attrs.get("username").unwrap(), "testuser");
        assert_eq!(attrs.get("password").unwrap(), "secretpass");
    }

    #[test]
    fn test_derive_filepath() {
        let mut attrs = HashMap::new();
        attrs.insert("protocol".to_string(), "https".to_string());
        attrs.insert("host".to_string(), "github.com:8443".to_string());

        let store = Store::new(
            PathBuf::from("/tmp/data"),
            PathBuf::from("/tmp/recipients.txt"),
            PathBuf::from("/tmp/keys.txt"),
        );
        let filepath = store.path_for(&attrs).unwrap();

        assert_eq!(
            filepath.file_name().unwrap().to_str().unwrap(),
            "https_github.com_8443.age"
        );
    }

    #[test]
    fn test_store_get_erase_lifecycle() {
        let temp_dir = tempfile::tempdir().unwrap();
        let data_dir = temp_dir.path().join("data");

        let secret_key = age::x25519::Identity::generate();
        let public_key = secret_key.to_public();

        let config_dir = temp_dir.path().join("config");
        let (recipients_path, keys_path) = write_key_files(&config_dir, &[&public_key], &[&secret_key]);

        let make_config = || AppConfig {
            data_dir: data_dir.clone(),
            recipients_path: recipients_path.clone(),
            identities_path: keys_path.clone(),
        };

        // --- PHASE 1: STORE ---
        let store_input = "protocol=https\nhost=github.com\nusername=testuser\npassword=token123\n\n";
        let mut app_store = App::new(Cursor::new(store_input.as_bytes()), Vec::new(), make_config());
        app_store.run("store").unwrap();

        let target_file = data_dir.join("https_github.com.age");
        assert!(target_file.exists());

        // --- PHASE 2: GET (Verify failure with mismatched key) ---
        let get_input = "protocol=https\nhost=github.com\n\n";
        let wrong_dir = temp_dir.path().join("config_wrong");
        let wrong_id = age::x25519::Identity::generate();
        let (_, wrong_keys_path) = write_key_files(&wrong_dir, &[], &[&wrong_id]);
        let mut output_buf = Vec::new();
        let config_get_wrong = AppConfig {
            data_dir: data_dir.clone(),
            recipients_path: PathBuf::from("/nonexistent"),
            identities_path: wrong_keys_path,
        };
        let mut app_get_wrong = App::new(Cursor::new(get_input.as_bytes()), &mut output_buf, config_get_wrong);
        app_get_wrong.run("get").unwrap();
        assert!(output_buf.is_empty());

        // --- PHASE 3: GET (Verify success with correct key) ---
        let mut output_buf_correct = Vec::new();
        let mut app_get_correct = App::new(
            Cursor::new(get_input.as_bytes()),
            &mut output_buf_correct,
            make_config(),
        );
        app_get_correct.run("get").unwrap();

        let decrypted_str = String::from_utf8(output_buf_correct).unwrap();
        assert!(decrypted_str.contains("username=testuser"));
        assert!(decrypted_str.contains("password=token123"));

        // --- PHASE 4: ERASE ---
        let erase_input = "protocol=https\nhost=github.com\n\n";
        let mut app_erase = App::new(Cursor::new(erase_input.as_bytes()), Vec::new(), make_config());
        app_erase.run("erase").unwrap();

        assert!(!target_file.exists());
    }

    #[test]
    fn test_multi_account_store_get_erase() {
        let temp_dir = tempfile::tempdir().unwrap();
        let data_dir = temp_dir.path().join("data");

        let secret_key = age::x25519::Identity::generate();
        let public_key = secret_key.to_public();

        let config_dir = temp_dir.path().join("config");
        let (recipients_path, keys_path) = write_key_files(&config_dir, &[&public_key], &[&secret_key]);

        let make_config = || AppConfig {
            data_dir: data_dir.clone(),
            recipients_path: recipients_path.clone(),
            identities_path: keys_path.clone(),
        };

        let store_alice = "protocol=https\nhost=github.com\nusername=alice\npassword=token-a\n\n";
        let mut app = App::new(Cursor::new(store_alice.as_bytes()), Vec::new(), make_config());
        app.run("store").unwrap();

        let store_bob = "protocol=https\nhost=github.com\nusername=bob\npassword=token-b\n\n";
        let mut app = App::new(Cursor::new(store_bob.as_bytes()), Vec::new(), make_config());
        app.run("store").unwrap();

        let get_bob = "protocol=https\nhost=github.com\nusername=bob\n\n";
        let mut out = Vec::new();
        let mut app = App::new(Cursor::new(get_bob.as_bytes()), &mut out, make_config());
        app.run("get").unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains("username=bob"));
        assert!(out.contains("password=token-b"));
        assert!(!out.contains("token-a"));

        let erase_bob = "protocol=https\nhost=github.com\nusername=bob\n\n";
        let mut app = App::new(Cursor::new(erase_bob.as_bytes()), Vec::new(), make_config());
        app.run("erase").unwrap();

        let target_file = data_dir.join("https_github.com.age");
        assert!(target_file.exists());

        let get_alice = "protocol=https\nhost=github.com\nusername=alice\n\n";
        let mut out = Vec::new();
        let mut app = App::new(Cursor::new(get_alice.as_bytes()), &mut out, make_config());
        app.run("get").unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains("username=alice"));
        assert!(out.contains("password=token-a"));

        let get_bob_again = "protocol=https\nhost=github.com\nusername=bob\n\n";
        let mut out = Vec::new();
        let mut app = App::new(Cursor::new(get_bob_again.as_bytes()), &mut out, make_config());
        app.run("get").unwrap();
        assert!(out.is_empty());
    }
}
