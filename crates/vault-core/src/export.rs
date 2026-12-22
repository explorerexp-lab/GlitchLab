use vault_crypto::{build_aad, encrypt_v1, MasterKey};

use crate::db::NoteRecord;
use crate::CoreError;

/// Exports notes as plaintext Markdown with YAML-like frontmatter.
pub fn export_markdown(notes: &[NoteRecord]) -> String {
    let mut out = String::new();
    for note in notes {
        out.push_str("---\n");
        out.push_str(&format!("title: {}\n", note.title));
        out.push_str(&format!("tags: [{}]\n", note.tags.join(", ")));
        out.push_str(&format!("updated_at_ms: {}\n", note.updated_at_ms));
        out.push_str("---\n\n");
        out.push_str(&note.body);
        out.push_str("\n\n");
    }
    out
}

/// Exports notes as a single encrypted `.vault` v1 frame bound to `vault_id`.
pub fn export_encrypted_vault(
    vault_id: &[u8],
    master_key: &MasterKey,
    notes: &[NoteRecord],
) -> Result<Vec<u8>, CoreError> {
    let subkeys = vault_crypto::derive_subkeys(master_key)?;
    let payload: Vec<(&str, &str, &[String], i64)> = notes
        .iter()
        .map(|n| (n.title.as_str(), n.body.as_str(), n.tags.as_slice(), n.updated_at_ms))
        .collect();
    let json = serde_json::to_vec(&payload)?;
    let aad = build_aad(vault_id, b"archive", "vault_export");
    Ok(encrypt_v1(&subkeys.enc_key, &aad, &json)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_crypto::{decrypt_v1, generate_master_key};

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
    fn export_encrypted_vault_hides_plaintext_and_decrypts_with_matching_key_and_aad() {
        let vault_id = b"vault-export-test";
        let master = generate_master_key();
        let notes = sample_notes();

        let archive = export_encrypted_vault(vault_id, &master, &notes).unwrap();
        let lossy = String::from_utf8_lossy(&archive);
        assert!(!lossy.contains("Secret Plan"));
        assert!(!lossy.contains("midnight"));
        assert!(!lossy.contains("Grocery List"));

        let subkeys = vault_crypto::derive_subkeys(&master).unwrap();
        let aad = build_aad(vault_id, b"archive", "vault_export");
        let decrypted = decrypt_v1(&subkeys.enc_key, &aad, &archive).unwrap();

        let parsed: Vec<(String, String, Vec<String>, i64)> =
            serde_json::from_slice(&decrypted).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].0, "Secret Plan");
        assert_eq!(parsed[0].1, "Meet at midnight near the dock.");
        assert_eq!(parsed[0].2, vec!["ops".to_string(), "urgent".to_string()]);
        assert_eq!(parsed[0].3, 1700000000000);
        assert_eq!(parsed[1].0, "Grocery List");

        // Wrong AAD (wrong vault_id) must fail
        let wrong_aad = build_aad(b"other-vault", b"archive", "vault_export");
        assert!(decrypt_v1(&subkeys.enc_key, &wrong_aad, &archive).is_err());

        // Wrong master key must fail
        let wrong_master = generate_master_key();
        let wrong_subkeys = vault_crypto::derive_subkeys(&wrong_master).unwrap();
        assert!(decrypt_v1(&wrong_subkeys.enc_key, &aad, &archive).is_err());
    }
}
