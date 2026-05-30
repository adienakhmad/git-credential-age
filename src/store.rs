use age::armor::{ArmoredReader, ArmoredWriter, Format};
use age::{Decryptor, Encryptor};
use anyhow::{Context, Result, bail};
use secrecy::ExposeSecret;
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;

pub type CredentialAttributes = HashMap<String, String>;

/// Persistence layer for age-encrypted credential files.
pub struct Store {
    data_dir: PathBuf,
    recipients_path: PathBuf,
    keys_path: PathBuf,
}

impl Store {
    pub fn new(data_dir: PathBuf, recipients_path: PathBuf, keys_path: PathBuf) -> Self {
        Self {
            data_dir,
            recipients_path,
            keys_path,
        }
    }

    pub fn keys_path(&self) -> &Path {
        &self.keys_path
    }

    pub fn recipients_path(&self) -> &Path {
        &self.recipients_path
    }

    pub fn init(&self) -> Result<bool> {
        let is_empty = |path: &Path| -> Result<bool> {
            match fs::read_to_string(path) {
                Ok(contents) => Ok(contents.trim().is_empty()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
                Err(e) => Err(e.into()),
            }
        };

        if !is_empty(&self.keys_path)? || !is_empty(&self.recipients_path)? {
            return Ok(false);
        }

        let identity = age::x25519::Identity::generate();
        let recipient = identity.to_public();

        if let Some(parent) = self.keys_path.parent() {
            fs::create_dir_all(parent)?;
        }
        if let Some(parent) = self.recipients_path.parent() {
            fs::create_dir_all(parent)?;
        }

        fs::write(&self.keys_path, format!("{}\n", identity.to_string().expose_secret()))?;
        fs::write(&self.recipients_path, format!("{}\n", recipient))?;

        Ok(true)
    }

    pub fn load_identities(&self) -> Result<Vec<Box<dyn age::Identity>>> {
        if !self.keys_path.exists() {
            return Ok(Vec::new());
        }
        let file = fs::File::open(&self.keys_path)?;
        let reader = std::io::BufReader::new(file);
        let identity_file = age::IdentityFile::from_buffer(reader)?;
        identity_file.into_identities().context("Failed to load identities")
    }

    /// Maps credential attributes to their on-disk `.age` file path.
    pub fn path_for(&self, attrs: &CredentialAttributes) -> Result<PathBuf> {
        let protocol = attrs
            .get("protocol")
            .context("Missing Git credential attribute: protocol")?;
        let host = attrs.get("host").context("Missing Git credential attribute: host")?;

        let sanitize = |s: &str| -> String {
            s.chars()
                .map(|c| {
                    let c = c.to_ascii_lowercase();
                    if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect()
        };

        let filename = format!("{}_{}.age", sanitize(protocol), sanitize(host));
        Ok(self.data_dir.join(filename))
    }

    pub fn read(&self, path: &Path, identities: &[Box<dyn age::Identity>]) -> Result<Vec<CredentialAttributes>> {
        let file = fs::File::open(path)?;
        Ok(parse_records(&decrypt(file, identities)?))
    }

    /// Encrypts `records` to the configured recipients and atomically writes them to `path`.
    pub fn write(&self, path: &Path, records: &[CredentialAttributes]) -> Result<()> {
        let parent_dir = path
            .parent()
            .context("Failed to derive a valid filename from attributes")?;
        fs::create_dir_all(parent_dir)?;

        let recipients = load_recipients(&self.recipients_path)?;

        let mut plaintext = Vec::new();
        serialize_records(&mut plaintext, records)?;

        let mut temp = tempfile::NamedTempFile::new_in(parent_dir)?;
        encrypt(&mut temp, &recipients, &plaintext)?;
        temp.persist(path)?;
        Ok(())
    }
}

fn load_recipients(path: &Path) -> Result<Vec<Box<dyn age::Recipient>>> {
    let mut recipients: Vec<Box<dyn age::Recipient>> = Vec::new();
    if !path.exists() {
        return Ok(recipients);
    }
    let file = fs::File::open(path)?;
    let reader = std::io::BufReader::new(file);
    for (idx, line) in reader.lines().enumerate() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        match parse_recipient(trimmed) {
            Ok(rec) => recipients.push(rec),
            Err(e) => eprintln!("Warning: skipping recipient at line {}: {}", idx + 1, e),
        }
    }
    Ok(recipients)
}

fn parse_recipient(s: &str) -> Result<Box<dyn age::Recipient>, String> {
    if s.starts_with("age1") {
        return match age::x25519::Recipient::from_str(s) {
            Ok(rec) => Ok(Box::new(rec)),
            Err(err) => Err(format!("Failed to parse standard age recipient: {}", err)),
        };
    }
    Err(format!("Unsupported or invalid recipient format: {}", s))
}

fn parse_records(data: &[u8]) -> Vec<CredentialAttributes> {
    let text = std::str::from_utf8(data).expect("stored credentials are always written as UTF-8");
    let mut records = Vec::new();
    let mut current = HashMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if !current.is_empty() {
                records.push(std::mem::take(&mut current));
            }
            continue;
        }
        if let Some((key, value)) = trimmed.split_once('=') {
            current.insert(key.to_string(), value.to_string());
        }
    }
    records
}

pub fn serialize_records(out: &mut dyn Write, records: &[CredentialAttributes]) -> std::io::Result<()> {
    for record in records {
        for (key, value) in record {
            if !value.is_empty() {
                writeln!(out, "{}={}", key, value)?;
            }
        }
        out.write_all(b"\n")?;
    }
    Ok(())
}

fn decrypt<R: Read>(reader: R, identities: &[Box<dyn age::Identity>]) -> Result<Vec<u8>> {
    let decryptor = Decryptor::new(ArmoredReader::new(reader))?;
    if decryptor.is_scrypt() {
        bail!("Passphrase decryption is not supported");
    }

    let mut decrypted_reader = decryptor.decrypt(identities.iter().map(|id| id.as_ref()))?;
    let mut buffer = Vec::new();
    decrypted_reader.read_to_end(&mut buffer)?;
    Ok(buffer)
}

fn encrypt<W: Write>(writer: W, recipients: &[Box<dyn age::Recipient>], plaintext: &[u8]) -> Result<()> {
    if recipients.is_empty() {
        bail!("No recipients configured for encryption. Please add them to recipients.txt");
    }

    let encryptor = Encryptor::with_recipients(recipients.iter().map(|r| r.as_ref()))
        .context("Failed to initialize encryptor with recipients")?;

    let mut armored_writer = ArmoredWriter::wrap_output(writer, Format::AsciiArmor)?;
    let mut encrypting_writer = encryptor.wrap_output(&mut armored_writer)?;
    encrypting_writer.write_all(plaintext)?;
    encrypting_writer.finish()?;
    armored_writer.finish()?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store_in(dir: &Path) -> Store {
        Store::new(dir.join("data"), dir.join("recipients.txt"), dir.join("keys.txt"))
    }

    #[test]
    fn test_init_generates_usable_keys_when_empty() {
        let temp = tempfile::tempdir().unwrap();
        let store = store_in(temp.path());

        assert!(store.init().unwrap());

        let keys = fs::read_to_string(store.keys_path()).unwrap();
        let recipients = fs::read_to_string(store.recipients_path()).unwrap();
        assert!(keys.contains("AGE-SECRET-KEY-"));
        assert!(recipients.trim().starts_with("age1"));

        // The generated identity round-trips through the store's own crypto.
        let path = store.path_for(&recipient_attrs()).unwrap();
        let mut record = HashMap::new();
        record.insert("password".to_string(), "secret".to_string());
        store.write(&path, std::slice::from_ref(&record)).unwrap();

        let identities = store.load_identities().unwrap();
        let read_back = store.read(&path, &identities).unwrap();
        assert_eq!(read_back, vec![record]);
    }

    #[test]
    fn test_init_does_not_overwrite_existing_keys() {
        let temp = tempfile::tempdir().unwrap();
        let store = store_in(temp.path());

        assert!(store.init().unwrap());
        let original = fs::read_to_string(store.keys_path()).unwrap();

        // A second init is a no-op and preserves the existing identity.
        assert!(!store.init().unwrap());
        assert_eq!(fs::read_to_string(store.keys_path()).unwrap(), original);
    }

    fn recipient_attrs() -> CredentialAttributes {
        let mut attrs = HashMap::new();
        attrs.insert("protocol".to_string(), "https".to_string());
        attrs.insert("host".to_string(), "github.com".to_string());
        attrs
    }
}
