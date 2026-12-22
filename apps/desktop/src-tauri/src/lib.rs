pub mod commands;

pub use commands::{
    create_vault, delete_note, export_markdown, export_vault, list_notes, lock_vault,
    search_notes, sync_status, unlock_vault, upsert_note, AppState, BridgeError,
    CreateVaultRequest, CreateVaultResponse, DeleteNoteRequest, NoteDto, SearchNotesRequest,
    SyncState, SyncStatusDto, UnlockVaultRequest, UnlockVaultResponse, UpsertNoteRequest,
    UpsertNoteResponse, VaultState,
};

#[cfg(feature = "tauri-app")]
pub fn run() {
    use commands::tauri_commands::*;

    tauri::Builder::default()
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            cmd_create_vault,
            cmd_unlock_vault,
            cmd_lock_vault,
            cmd_upsert_note,
            cmd_list_notes,
            cmd_delete_note,
            cmd_search_notes,
            cmd_sync_status,
            cmd_export_vault,
            cmd_export_markdown,
        ])
        .run(tauri::generate_context!())
        .expect("error while running VaultNotes desktop application");
}
