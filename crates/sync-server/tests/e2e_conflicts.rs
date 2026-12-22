mod common;

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use common::{TestClient, TestServer};
use sync_proto::canonical_op_signing_bytes;
use uuid::Uuid;
use vault_core::crdt::{decide_lww, MergeDecision, NoteCrdtOp, NoteOpKind};
use vault_crypto::{build_aad, decrypt_v1, derive_subkeys, encrypt_v1, sign_bytes};

/// Helper to encrypt and sign a `NoteCrdtOp` into `(payload_cipher, signature)`
/// and insert it into the client's `sync_outbox`? No, we can push it directly via
/// `OutboxRow` or `VaultDb`. Here we build an `OutboxRow` so we can test `ConflictCopy`
/// end-to-end through `SyncClient::push_ops` and `TestServer`.
fn build_outbox_row(
    client: &TestClient,
    op: &NoteCrdtOp,
) -> vault_core::db::OutboxRow {
    let plain = serde_json::to_vec(op).expect("serialize NoteCrdtOp");
    let subkeys = derive_subkeys(&client.master_key).expect("derive_subkeys");
    let aad = build_aad(&client.vault_id, &op.note_id, "sync_op");
    let payload_cipher = encrypt_v1(&subkeys.enc_key, &aad, &plain).expect("encrypt_v1");
    let sig_msg = canonical_op_signing_bytes(
        &client.vault_id,
        &op.op_id,
        &client.device_id,
        op.key_epoch,
        &payload_cipher,
    );
    let sig = sign_bytes(&client.keypair, &sig_msg);
    vault_core::db::OutboxRow {
        op_id: op.op_id.clone(),
        entity_id: op.note_id.clone(),
        key_epoch: op.key_epoch,
        payload_cipher,
        signature_ed25519: sig.to_vec(),
        attempts: 0,
    }
}

fn decrypt_op(
    client: &TestClient,
    entity_id: &[u8],
    payload_cipher_b64: &str,
) -> NoteCrdtOp {
    let cipher = BASE64
        .decode(payload_cipher_b64)
        .expect("decode payload_cipher_b64");
    let subkeys = derive_subkeys(&client.master_key).expect("derive_subkeys");
    let aad = build_aad(&client.vault_id, entity_id, "sync_op");
    let plain = decrypt_v1(&subkeys.enc_key, &aad, &cipher).expect("decrypt_v1");
    serde_json::from_slice(&plain).expect("deserialize NoteCrdtOp")
}

#[tokio::test]
async fn two_device_offline_edits_converge_via_lww_and_conflict_copy() {
    let server = TestServer::spawn().await;
    let device_a = TestClient::new(&server);
    let device_b = device_a.register_peer_device(&server, b"device-b");

    let note_only_a = b"note-only-a";
    let note_only_b = b"note-only-b";
    let shared_note = b"note-shared";
    let conflict_copy_id = b"note-shared-conflict-a";

    // Both devices work offline:
    // - Each creates a unique note.
    // - Both concurrently edit `shared_note`, with Device A at lamport_clock = 5
    //   and Device B at lamport_clock = 6.
    device_a
        .upsert_note(note_only_a, "Only A", "Offline note from A", &["a".into()], 1)
        .expect("A upsert note_only_a");
    device_a
        .upsert_note(
            shared_note,
            "Shared Title (A)",
            "Body edited offline by A",
            &["shared".into()],
            5,
        )
        .expect("A upsert shared_note");

    device_b
        .upsert_note(note_only_b, "Only B", "Offline note from B", &["b".into()], 1)
        .expect("B upsert note_only_b");
    device_b
        .upsert_note(
            shared_note,
            "Shared Title (B)",
            "Body edited offline by B",
            &["shared".into()],
            6,
        )
        .expect("B upsert shared_note");

    // Reconnect: Device B pushes first, then Device A pushes.
    // Note: Because B pushed first, B's higher-clock (6) op gets an earlier
    // server cursor than A's lower-clock (5) op.
    let b_acks = device_b.push_outbox().await.expect("B push_outbox");
    assert_eq!(b_acks.len(), 2);
    let a_acks = device_a.push_outbox().await.expect("A push_outbox");
    assert_eq!(a_acks.len(), 2);

    // Documenting current `VaultDb::decrypt_and_apply_op` behavior:
    // `VaultDb::decrypt_and_apply_op` currently executes an unconditional
    // `ON CONFLICT(note_id) DO UPDATE SET ...` without tracking per-note
    // `(lamport_clock, device_id)` in SQLite. Therefore, blindly calling
    // `pull_and_apply(0)` applies ops in server-cursor order (B's clock 6 first,
    // then A's clock 5 second), which leaves A's older clock 5 edit in `notes`.
    let pull_a_raw = device_a.pull_and_apply(0).await.expect("A pull_and_apply");
    assert_eq!(pull_a_raw.ops.len(), 4);
    let notes_a_raw = device_a.db.list_notes().expect("A list_notes");
    assert_eq!(notes_a_raw.len(), 3);
    let shared_after_raw_apply = notes_a_raw
        .iter()
        .find(|n| n.note_id == shared_note)
        .expect("shared_note present on A");
    assert_eq!(shared_after_raw_apply.title, "Shared Title (A)");

    // Now test CRDT convergence via `crdt::decide_lww` + `NoteOpKind::ConflictCopy`:
    // Reset/inspect pulled ops on Device B using `decide_lww` before applying
    // remote `UpsertNote`s to `VaultDb`, preserving the losing concurrent edit
    // as a `ConflictCopy`.
    let pulled_on_b = device_b
        .sync_client
        .pull_ops(0, 100)
        .await
        .expect("B pull_ops");
    assert_eq!(pulled_on_b.ops.len(), 4);

    // Track local winning state on B for `shared_note` (clock 6, device-b).
    let mut local_clock_shared = 6_u64;
    let mut local_dev_shared = device_b.device_id.clone();

    // Known entities to try for AAD decryption.
    let entities: [&[u8]; 3] = [note_only_a, note_only_b, shared_note];
    let mut conflict_ops_to_push = Vec::new();

    for rec in &pulled_on_b.ops {
        // Find matching entity AAD and decrypt.
        let mut decoded = None;
        for ent in entities {
            let cipher = BASE64
                .decode(&rec.payload_cipher_b64)
                .expect("decode cipher");
            let subkeys = derive_subkeys(&device_b.master_key).expect("derive_subkeys");
            let aad = build_aad(&device_b.vault_id, ent, "sync_op");
            if let Ok(plain) = decrypt_v1(&subkeys.enc_key, &aad, &cipher) {
                let op: NoteCrdtOp = serde_json::from_slice(&plain).expect("parse op");
                decoded = Some((ent.to_vec(), cipher, op));
                break;
            }
        }
        let (entity_id, cipher, op) = decoded.expect("op should decrypt with known entity");

        if entity_id == shared_note && op.device_id != device_b.device_id {
            match decide_lww(
                op.lamport_clock,
                &op.device_id,
                local_clock_shared,
                &local_dev_shared,
            ) {
                MergeDecision::ApplyRemote => {
                    device_b
                        .db
                        .decrypt_and_apply_op(
                            &device_b.vault_id,
                            &entity_id,
                            &cipher,
                            &device_b.master_key,
                        )
                        .expect("apply winning remote op");
                    local_clock_shared = op.lamport_clock;
                    local_dev_shared = op.device_id.clone();
                }
                MergeDecision::KeepLocal => {
                    // Preserve the losing concurrent edit as a ConflictCopy!
                    if let NoteOpKind::UpsertNote {
                        title,
                        body,
                        tags,
                        updated_at_ms,
                    } = op.kind
                    {
                        let conflict_op = NoteCrdtOp::conflict_copy(
                            Uuid::now_v7().as_bytes().to_vec(),
                            conflict_copy_id.to_vec(),
                            device_b.key_epoch,
                            local_clock_shared + 1,
                            device_b.device_id.clone(),
                            shared_note.to_vec(),
                            format!("{title} (Conflict Copy)"),
                            body,
                            tags,
                            updated_at_ms,
                        );
                        conflict_ops_to_push.push(build_outbox_row(&device_b, &conflict_op));
                    }
                }
            }
        } else if entity_id != shared_note {
            device_b
                .db
                .decrypt_and_apply_op(
                    &device_b.vault_id,
                    &entity_id,
                    &cipher,
                    &device_b.master_key,
                )
                .expect("apply non-conflicting note");
        }
    }

    // Equal-clock tie-break check: device-b > device-a lexicographically.
    assert_eq!(
        decide_lww(10, b"device-b", 10, b"device-a"),
        MergeDecision::ApplyRemote
    );
    assert_eq!(
        decide_lww(10, b"device-a", 10, b"device-b"),
        MergeDecision::KeepLocal
    );

    // Device B pushes the ConflictCopy AND re-asserts/applies its winning shared_note
    // at clock 7? No, B already has clock 6 winning locally; let's push the ConflictCopy
    // and also push a fresh winning upsert or let A apply B's winning op + ConflictCopy
    // via `decide_lww` so both converge to identical state!
    assert_eq!(conflict_ops_to_push.len(), 1);
    let conflict_acks = device_b
        .sync_client
        .push_ops(&conflict_ops_to_push)
        .await
        .expect("push ConflictCopy");
    assert_eq!(conflict_acks.acks.len(), 1);

    // Apply ConflictCopy on Device B as well.
    device_b
        .db
        .decrypt_and_apply_op(
            &device_b.vault_id,
            conflict_copy_id,
            &conflict_ops_to_push[0].payload_cipher,
            &device_b.master_key,
        )
        .expect("B apply ConflictCopy");

    // Device A pulls all ops and applies them using `decide_lww` + `ConflictCopy`.
    // Reset A's shared_note tracking to A's local clock 5 so A accepts B's clock 6.
    device_a.track_entity(conflict_copy_id);
    let pulled_on_a = device_a
        .sync_client
        .pull_ops(0, 100)
        .await
        .expect("A pull_ops");
    assert_eq!(pulled_on_a.ops.len(), 5);

    let mut a_clock_shared = 5_u64;
    let mut a_dev_shared = device_a.device_id.clone();
    let all_entities: [&[u8]; 4] = [note_only_a, note_only_b, shared_note, conflict_copy_id];

    for rec in &pulled_on_a.ops {
        let mut decoded = None;
        for ent in all_entities {
            let cipher = BASE64
                .decode(&rec.payload_cipher_b64)
                .expect("decode cipher");
            let subkeys = derive_subkeys(&device_a.master_key).expect("derive_subkeys");
            let aad = build_aad(&device_a.vault_id, ent, "sync_op");
            if let Ok(plain) = decrypt_v1(&subkeys.enc_key, &aad, &cipher) {
                let op: NoteCrdtOp = serde_json::from_slice(&plain).expect("parse op");
                decoded = Some((ent.to_vec(), cipher, op));
                break;
            }
        }
        let (entity_id, cipher, op) = decoded.expect("decrypt op on A");

        if entity_id == shared_note {
            if decide_lww(op.lamport_clock, &op.device_id, a_clock_shared, &a_dev_shared)
                == MergeDecision::ApplyRemote
            {
                device_a
                    .db
                    .decrypt_and_apply_op(
                        &device_a.vault_id,
                        &entity_id,
                        &cipher,
                        &device_a.master_key,
                    )
                    .expect("A apply winning shared_note");
                a_clock_shared = op.lamport_clock;
                a_dev_shared = op.device_id.clone();
            }
        } else {
            device_a
                .db
                .decrypt_and_apply_op(
                    &device_a.vault_id,
                    &entity_id,
                    &cipher,
                    &device_a.master_key,
                )
                .expect("A apply other note or ConflictCopy");
        }
    }

    // Verify both Device A and Device B converged to the exact same 4 notes:
    // `note_only_a`, `note_only_b`, `shared_note` (winning B clock 6), and `conflict_copy_id`.
    let mut notes_a = device_a.db.list_notes().expect("A list_notes");
    let mut notes_b = device_b.db.list_notes().expect("B list_notes");
    notes_a.sort_by(|x, y| x.note_id.cmp(&y.note_id));
    notes_b.sort_by(|x, y| x.note_id.cmp(&y.note_id));

    assert_eq!(notes_a.len(), 4);
    assert_eq!(notes_b.len(), 4);

    for (na, nb) in notes_a.iter().zip(notes_b.iter()) {
        assert_eq!(na.note_id, nb.note_id);
        assert_eq!(na.title, nb.title);
        assert_eq!(na.body, nb.body);
        assert_eq!(na.tags, nb.tags);
        assert_eq!(na.conflict_of_id, nb.conflict_of_id);
    }

    let winning_shared = notes_a
        .iter()
        .find(|n| n.note_id == shared_note)
        .expect("winning shared_note");
    assert_eq!(winning_shared.title, "Shared Title (B)");
    assert_eq!(winning_shared.body, "Body edited offline by B");

    let conflict_note = notes_a
        .iter()
        .find(|n| n.note_id == conflict_copy_id)
        .expect("conflict copy");
    assert_eq!(
        conflict_note.conflict_of_id.as_deref(),
        Some(shared_note.as_slice())
    );
    assert_eq!(conflict_note.title, "Shared Title (A) (Conflict Copy)");
    assert_eq!(conflict_note.body, "Body edited offline by A");
}

#[tokio::test]
async fn outbox_drains_completely_after_reconnect() {
    let server = TestServer::spawn().await;
    let client = TestClient::new(&server);

    // Queue 3 offline edits.
    let op1 = client
        .upsert_note(b"drain-1", "Drain 1", "Body 1", &[], 1)
        .expect("upsert 1");
    let op2 = client
        .upsert_note(b"drain-2", "Drain 2", "Body 2", &[], 2)
        .expect("upsert 2");
    let op3 = client
        .upsert_note(b"drain-3", "Drain 3", "Body 3", &[], 3)
        .expect("upsert 3");

    let pending_before = client.db.pending_outbox(10).expect("pending_outbox");
    assert_eq!(pending_before.len(), 3);
    assert_eq!(pending_before[0].op_id, op1);
    assert_eq!(pending_before[1].op_id, op2);
    assert_eq!(pending_before[2].op_id, op3);

    // Drain via `TestClient::push_outbox` (which calls `SyncClient::push_ops` + `remove_outbox_op`).
    let acks = client.push_outbox().await.expect("push_outbox");
    assert_eq!(acks.len(), 3);
    assert!(acks.iter().all(|a| !a.deduplicated));
    assert!(acks[0].cursor < acks[1].cursor && acks[1].cursor < acks[2].cursor);

    let pending_after = client.db.pending_outbox(10).expect("pending_outbox");
    assert!(
        pending_after.is_empty(),
        "outbox should be empty after push_outbox"
    );

    // Also verify manual `push_ops` + `remove_outbox_op` lifecycle:
    // Queue another op, push via `sync_client.push_ops`, confirm it remains in outbox
    // until `remove_outbox_op` is explicitly called.
    let op4 = client
        .upsert_note(b"drain-4", "Drain 4", "Body 4", &[], 4)
        .expect("upsert 4");
    let rows = client.db.pending_outbox(10).expect("pending_outbox 4");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].op_id, op4);

    let resp = client.sync_client.push_ops(&rows).await.expect("push_ops");
    assert_eq!(resp.acks.len(), 1);
    assert!(!resp.acks[0].deduplicated);

    // Still present until removed.
    assert_eq!(client.db.pending_outbox(10).expect("still pending").len(), 1);

    client
        .db
        .remove_outbox_op(&op4)
        .expect("remove_outbox_op");
    assert!(
        client.db.pending_outbox(10).expect("empty after remove").is_empty()
    );
}

#[tokio::test]
async fn op_id_idempotency_deduplicates_without_duplicate_rows_on_pull() {
    let server = TestServer::spawn().await;
    let client = TestClient::new(&server);

    let note_id = b"idempotent-note";
    client
        .upsert_note(note_id, "Idempotent", "Only stored once", &["idemp".into()], 1)
        .expect("upsert_note");

    let rows = client.db.pending_outbox(10).expect("pending_outbox");
    assert_eq!(rows.len(), 1);

    // First push: accepted and assigned a cursor, deduplicated == false.
    let first_resp = client
        .sync_client
        .push_ops(&rows)
        .await
        .expect("first push_ops");
    assert_eq!(first_resp.acks.len(), 1);
    assert!(!first_resp.acks[0].deduplicated);
    let first_cursor = first_resp.acks[0].cursor;
    let first_op_id_b64 = first_resp.acks[0].op_id_b64.clone();

    // Second push of the exact same signed op: deduplicated == true with identical cursor.
    let second_resp = client
        .sync_client
        .push_ops(&rows)
        .await
        .expect("second push_ops");
    assert_eq!(second_resp.acks.len(), 1);
    assert!(second_resp.acks[0].deduplicated);
    assert_eq!(second_resp.acks[0].cursor, first_cursor);
    assert_eq!(second_resp.acks[0].op_id_b64, first_op_id_b64);

    // Pulling from cursor 0 must return exactly 1 row (no duplicate rows stored).
    let pulled = client.sync_client.pull_ops(0, 100).await.expect("pull_ops");
    assert_eq!(pulled.ops.len(), 1);
    assert_eq!(pulled.ops[0].cursor, first_cursor);
    assert_eq!(pulled.ops[0].op_id_b64, first_op_id_b64);

    // Verify the single pulled op decrypts cleanly to the original note.
    let op = decrypt_op(&client, note_id, &pulled.ops[0].payload_cipher_b64);
    assert!(matches!(
        op.kind,
        NoteOpKind::UpsertNote { ref title, .. } if title == "Idempotent"
    ));

    // Clean up outbox.
    client
        .db
        .remove_outbox_op(&rows[0].op_id)
        .expect("remove_outbox_op");
    assert!(client.db.pending_outbox(10).expect("empty outbox").is_empty());
}
