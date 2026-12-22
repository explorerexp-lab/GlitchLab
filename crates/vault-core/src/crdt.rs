use serde::{Deserialize, Serialize};

/// Minimal deterministic CRDT operation envelope for note mutations.
/// Production body merging can swap in an RGA/Yata/Automerge sequence CRDT
/// while preserving this encrypted wire envelope.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NoteCrdtOp {
    pub op_id: Vec<u8>,
    pub note_id: Vec<u8>,
    pub key_epoch: u64,
    pub lamport_clock: u64,
    pub device_id: Vec<u8>,
    pub kind: NoteOpKind,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum NoteOpKind {
    UpsertNote {
        title: String,
        body: String,
        tags: Vec<String>,
        updated_at_ms: i64,
    },
    DeleteNote {
        deleted_at_ms: i64,
    },
    ConflictCopy {
        original_note_id: Vec<u8>,
        title: String,
        body: String,
        tags: Vec<String>,
        updated_at_ms: i64,
    },
}

impl NoteCrdtOp {
    pub fn upsert(
        op_id: Vec<u8>,
        note_id: Vec<u8>,
        key_epoch: u64,
        lamport_clock: u64,
        device_id: Vec<u8>,
        title: String,
        body: String,
        tags: Vec<String>,
        updated_at_ms: i64,
    ) -> Self {
        Self {
            op_id,
            note_id,
            key_epoch,
            lamport_clock,
            device_id,
            kind: NoteOpKind::UpsertNote {
                title,
                body,
                tags,
                updated_at_ms,
            },
        }
    }

    pub fn delete(
        op_id: Vec<u8>,
        note_id: Vec<u8>,
        key_epoch: u64,
        lamport_clock: u64,
        device_id: Vec<u8>,
        deleted_at_ms: i64,
    ) -> Self {
        Self {
            op_id,
            note_id,
            key_epoch,
            lamport_clock,
            device_id,
            kind: NoteOpKind::DeleteNote { deleted_at_ms },
        }
    }

    pub fn conflict_copy(
        op_id: Vec<u8>,
        note_id: Vec<u8>,
        key_epoch: u64,
        lamport_clock: u64,
        device_id: Vec<u8>,
        original_note_id: Vec<u8>,
        title: String,
        body: String,
        tags: Vec<String>,
        updated_at_ms: i64,
    ) -> Self {
        Self {
            op_id,
            note_id,
            key_epoch,
            lamport_clock,
            device_id,
            kind: NoteOpKind::ConflictCopy {
                original_note_id,
                title,
                body,
                tags,
                updated_at_ms,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergeDecision {
    ApplyRemote,
    KeepLocal,
}

/// Last-writer-wins helper using `(lamport_clock, device_id)` as a total order.
pub fn lww_wins(
    candidate_clock: u64,
    candidate_device_id: &[u8],
    current_clock: u64,
    current_device_id: &[u8],
) -> bool {
    (candidate_clock, candidate_device_id) >= (current_clock, current_device_id)
}

/// Merge hook returning whether a remote op should overwrite local state.
pub fn decide_lww(
    remote_clock: u64,
    remote_device_id: &[u8],
    local_clock: u64,
    local_device_id: &[u8],
) -> MergeDecision {
    if lww_wins(remote_clock, remote_device_id, local_clock, local_device_id) {
        MergeDecision::ApplyRemote
    } else {
        MergeDecision::KeepLocal
    }
}

#[cfg(test)]
mod tests {
    use super::{decide_lww, lww_wins, MergeDecision, NoteCrdtOp, NoteOpKind};

    #[test]
    fn lww_wins_orders_by_clock_then_device_id() {
        // Higher clock wins regardless of device_id
        assert!(lww_wins(2, b"device-a", 1, b"device-z"));
        // Lower clock loses regardless of device_id
        assert!(!lww_wins(1, b"device-z", 2, b"device-a"));
        // Equal clock breaks ties by device_id
        assert!(lww_wins(5, b"device-b", 5, b"device-a"));
        assert!(!lww_wins(5, b"device-a", 5, b"device-b"));
        // Identical (clock, device_id) returns true
        assert!(lww_wins(5, b"device-a", 5, b"device-a"));
    }

    #[test]
    fn decide_lww_and_builders_work() {
        assert_eq!(
            decide_lww(3, b"dev-b", 3, b"dev-a"),
            MergeDecision::ApplyRemote
        );
        assert_eq!(
            decide_lww(2, b"dev-z", 3, b"dev-a"),
            MergeDecision::KeepLocal
        );

        let op = NoteCrdtOp::upsert(
            b"op1".to_vec(),
            b"n1".to_vec(),
            1,
            4,
            b"dev-a".to_vec(),
            "Title".into(),
            "Body".into(),
            vec!["t".into()],
            123,
        );
        assert!(matches!(op.kind, NoteOpKind::UpsertNote { .. }));

        let del_op = NoteCrdtOp::delete(
            b"op2".to_vec(),
            b"n1".to_vec(),
            1,
            5,
            b"dev-a".to_vec(),
            456,
        );
        assert!(matches!(
            del_op.kind,
            NoteOpKind::DeleteNote { deleted_at_ms: 456 }
        ));

        let conflict_op = NoteCrdtOp::conflict_copy(
            b"op3".to_vec(),
            b"n2".to_vec(),
            1,
            6,
            b"dev-b".to_vec(),
            b"n1".to_vec(),
            "Conflict".into(),
            "Body 2".into(),
            vec![],
            789,
        );
        assert!(matches!(
            conflict_op.kind,
            NoteOpKind::ConflictCopy { .. }
        ));
    }
}
