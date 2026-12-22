use std::fmt::Write;

use vault_crypto::{build_aad, decrypt_v1, encrypt_v1, CryptoError, MasterKey};

use crate::db::NoteRecord;
use crate::CoreError;

const EXPORT_MAGIC_V1: &[u8; 5] = b"VNEX\x01";
const EXPORT_HEADER_LEN: usize = 5 + 8;

fn yaml_escape(value: &str) -> String {
    let needs_quoting = value.is_empty()
        || value.starts_with(char::is_whitespace)
        || value.ends_with(char::is_whitespace)
        || value.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    ':' | '#'
                        | '['
                        | ']'
                        | '{'
                        | '}'
                        | ','
                        | '&'
                        | '*'
                        | '?'
                        | '|'
                        | '-'
                        | '<'
                        | '>'
                        | '='
                        | '!'
                        | '%'
                        | '@'
                        | '`'
                        | '"'
                        | '\''
                        | '\\'
                )
        });

    if !needs_quoting {
        return value.to_string();
    }

    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Exports non-deleted notes as plaintext Markdown with escaped YAML frontmatter.
pub fn export_markdown(notes: &[NoteRecord]) -> String {
    let mut out = String::new();
    for note in notes.iter().filter(|n| !n.is_deleted) {
        let escaped_title = yaml_escape(&note.title);
        let escaped_tags: Vec<String> = note.tags.iter().map(|t| yaml_escape(t)).collect();
        out.push_str("---\n");
        out.push_str(&format!("title: {}\n", escaped_title));
        out.push_str(&format!("tags: [{}]\n", escaped_tags.join(", ")));
        out.push_str(&format!("updated_at_ms: {}\n", note.updated_at_ms));
        out.push_str("---\n\n");
        out.push_str(&note.body);
        out.push_str("\n\n");
    }
    out
}

/// Exports non-deleted notes as a versioned encrypted `.vault` archive bound to `vault_id` and `key_epoch`.
pub fn export_encrypted_vault_for_epoch(
    vault_id: &[u8],
    key_epoch: u64,
    master_key: &MasterKey,
    notes: &[NoteRecord],
) -> Result<Vec<u8>, CoreError> {
    let subkeys = vault_crypto::derive_subkeys(master_key)?;
    let payload: Vec<(&str, &str, &[String], i64)> = notes
        .iter()
        .filter(|n| !n.is_deleted)
        .map(|n| (n.title.as_str(), n.body.as_str(), n.tags.as_slice(), n.updated_at_ms))
        .collect();
    let json = serde_json::to_vec(&payload)?;
    let purpose = format!("vault_export:epoch:{key_epoch}");
    let aad = build_aad(vault_id, b"archive", &purpose);
    let cipher = encrypt_v1(&subkeys.enc_key, &aad, &json)?;

    let mut out = Vec::with_capacity(EXPORT_HEADER_LEN + cipher.len());
    out.extend_from_slice(EXPORT_MAGIC_V1);
    out.extend_from_slice(&key_epoch.to_be_bytes());
    out.extend_from_slice(&cipher);
    Ok(out)
}

/// Decrypts an encrypted `.vault` archive created by [`export_encrypted_vault_for_epoch`],
/// verifying the header version, `key_epoch`, and AEAD AAD binding.
pub fn decrypt_encrypted_vault_for_epoch(
    vault_id: &[u8],
    key_epoch: u64,
    master_key: &MasterKey,
    archive: &[u8],
) -> Result<Vec<(String, String, Vec<String>, i64)>, CoreError> {
    if archive.len() < EXPORT_HEADER_LEN {
        return Err(CryptoError::InvalidFrame("encrypted export too short".into()).into());
    }
    if &archive[..5] != EXPORT_MAGIC_V1 {
        return Err(CryptoError::InvalidFrame("invalid encrypted export magic".into()).into());
    }
    let header_epoch = u64::from_be_bytes(
        archive[5..EXPORT_HEADER_LEN]
            .try_into()
            .expect("slice length is 8"),
    );
    if header_epoch != key_epoch {
        return Err(CryptoError::InvalidFrame(format!(
            "export key_epoch mismatch: expected {key_epoch}, got {header_epoch}"
        ))
        .into());
    }

    let subkeys = vault_crypto::derive_subkeys(master_key)?;
    let purpose = format!("vault_export:epoch:{key_epoch}");
    let aad = build_aad(vault_id, b"archive", &purpose);
    let decrypted = decrypt_v1(&subkeys.enc_key, &aad, &archive[EXPORT_HEADER_LEN..])?;
    Ok(serde_json::from_slice(&decrypted)?)
}

/// Exports non-deleted notes as a single encrypted `.vault` archive bound to `vault_id`
/// using the maximum `key_epoch` among exported notes (defaulting to `1`).
pub fn export_encrypted_vault(
    vault_id: &[u8],
    master_key: &MasterKey,
    notes: &[NoteRecord],
) -> Result<Vec<u8>, CoreError> {
    let key_epoch = notes
        .iter()
        .filter(|n| !n.is_deleted)
        .map(|n| n.key_epoch)
        .max()
        .unwrap_or(1);
    export_encrypted_vault_for_epoch(vault_id, key_epoch, master_key, notes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_crypto::generate_master_key;

    fn sample_notes() -> Vec<NoteRecord> {
        vec![
            NoteRecord {
                note_id: b"n1".to_vec(),
                key_epoch: 1,
                title: "Secret Plan".into(),
                body: "Meet at midnight near the dock.".into(),
                tags: vec!["ops".into(), "urgent".into()],
                is_deleted: false,
                conflict_of_id: None,
                updated_at_ms: 1700000000000,
                dirty_sync: false,
            },
            NoteRecord {
                note_id: b"n2".to_vec(),
                key_epoch: 1,
                title: "Grocery List".into(),
                body: "Apples and coffee.".into(),
                tags: vec![],
                is_deleted: false,
                conflict_of_id: None,
                updated_at_ms: 1700000001000,
                dirty_sync: true,
            },
        ]
    }

    #[test]
    fn export_markdown_formats_frontmatter_and_bodies() {
        let md = export_markdown(&sample_notes());
        assert!(md.contains("title: Secret Plan\n"));
        assert!(md.contains("tags: [ops, urgent]\n"));
        assert!(md.contains("updated_at_ms: 1700000000000\n"));
        assert!(md.contains("Meet at midnight near the dock."));
        assert!(md.contains("title: Grocery List\n"));
        assert!(md.contains("tags: []\n"));
        assert!(md.contains("Apples and coffee."));
        assert_eq!(export_markdown(&[]), "");
    }

    #[test]
    fn export_markdown_excludes_deleted_and_escapes_yaml_frontmatter() {
        let notes = vec![
            NoteRecord {
                note_id: b"n1".to_vec(),
                key_epoch: 1,
                title: "Note: \"Injected\"\n---\nevil: true".into(),
                body: "Visible body".into(),
                tags: vec!["a:b".into(), "c, d".into(), "tag]inject".into()],
                is_deleted: false,
                conflict_of_id: None,
                updated_at_ms: 100,
                dirty_sync: false,
            },
            NoteRecord {
                note_id: b"n2".to_vec(),
                key_epoch: 1,
                title: "Deleted Note".into(),
                body: "Should never appear".into(),
                tags: vec!["secret-deleted".into()],
                is_deleted: true,
                conflict_of_id: None,
                updated_at_ms: 200,
                dirty_sync: false,
            },
        ];

        let md = export_markdown(&notes);
        assert!(md.contains("title: \"Note: \\\"Injected\\\"\\n---\\nevil: true\"\n"));
        assert!(md.contains("tags: [\"a:b\", \"c, d\", \"tag]inject\"]\n"));
        assert!(md.contains("Visible body"));
        assert!(!md.contains("Deleted Note"));
        assert!(!md.contains("Should never appear"));
        assert!(!md.contains("secret-deleted"));
    }

    #[test]
    fn export_encrypted_vault_hides_plaintext_and_decrypts_with_matching_key_and_aad() {
        let vault_id = b"vault-export-test";
        let master = generate_master_key();
        let mut notes = sample_notes();
        notes.push(NoteRecord {
            note_id: b"n3".to_vec(),
            key_epoch: 1,
            title: "Deleted Secret".into(),
            body: "Deleted body".into(),
            tags: vec![],
            is_deleted: true,
            conflict_of_id: None,
            updated_at_ms: 1700000002000,
            dirty_sync: false,
        });

        let archive = export_encrypted_vault(vault_id, &master, &notes).unwrap();
        let lossy = String::from_utf8_lossy(&archive);
        assert!(!lossy.contains("Secret Plan"));
        assert!(!lossy.contains("midnight"));
        assert!(!lossy.contains("Grocery List"));
        assert!(!lossy.contains("Deleted Secret"));

        let parsed = decrypt_encrypted_vault_for_epoch(vault_id, 1, &master, &archive).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].0, "Secret Plan");
        assert_eq!(parsed[0].1, "Meet at midnight near the dock.");
        assert_eq!(parsed[0].2, vec!["ops".to_string(), "urgent".to_string()]);
        assert_eq!(parsed[0].3, 1700000000000);
        assert_eq!(parsed[1].0, "Grocery List");

        // Wrong AAD (wrong vault_id) must fail
        assert!(decrypt_encrypted_vault_for_epoch(b"other-vault", 1, &master, &archive).is_err());

        // Wrong key_epoch must fail
        assert!(decrypt_encrypted_vault_for_epoch(vault_id, 2, &master, &archive).is_err());

        // Tampered header epoch must also fail AEAD check
        let mut tampered = archive.clone();
        tampered[5..13].copy_from_slice(&2_u64.to_be_bytes());
        assert!(decrypt_encrypted_vault_for_epoch(vault_id, 2, &master, &tampered).is_err());

        // Wrong master key must fail
        let wrong_master = generate_master_key();
        assert!(decrypt_encrypted_vault_for_epoch(vault_id, 1, &wrong_master, &archive).is_err());
    }
}
