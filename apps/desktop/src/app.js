"use strict";

(function () {
  // ---------------------------------------------------------------------------
  // Thin Tauri v2 Invoke Adapter + In-Memory Mock Fallback
  // ---------------------------------------------------------------------------
  const hasTauriRuntime = () =>
    typeof window !== "undefined" &&
    Boolean(window.__TAURI__ && window.__TAURI__.core && typeof window.__TAURI__.core.invoke === "function");

  const RECOVERY_WORDLIST = [
    "amber", "anchor", "arctic", "arrow", "atlas", "autumn", "badge", "bamboo",
    "beacon", "breeze", "bridge", "canyon", "carbon", "cedar", "cipher", "cloud",
    "cobalt", "compass", "copper", "coral", "crater", "crystal", "dawn", "delta",
    "drift", "echo", "ember", "emerald", "falcon", "fiber", "fjord", "flame",
    "forest", "frost", "galaxy", "glacier", "granite", "harbor", "hazel", "horizon",
    "indigo", "island", "ivory", "jade", "jasper", "kernel", "kestrel", "lagoon",
    "lantern", "larch", "ledge", "lichen", "linen", "lotus", "lunar", "magnet",
    "maple", "meadow", "mercury", "meteor", "mineral", "mist", "monolith", "mosaic",
    "nebula", "nectar", "nimbus", "north", "obsidian", "ocean", "olive", "onyx",
    "orbit", "orchid", "osprey", "oxide", "pebble", "pelican", "pepper", "phantom",
    "photon", "pine", "pioneer", "planet", "prism", "pulse", "quartz", "quiver",
    "raven", "reef", "ridge", "ripple", "river", "robin", "saffron", "sage",
    "sapphire", "saturn", "scarlet", "sculpt", "sequoia", "shadow", "shield", "signal",
    "silver", "slate", "solar", "solstice", "spark", "spruce", "starlight", "stone",
    "summit", "sunbeam", "surf", "timber", "topaz", "torrent", "trail", "tundra",
    "umbra", "valley", "vector", "velvet", "vertex", "vessel", "violet", "voyage",
    "walnut", "warden", "whisper", "willow", "winter", "xenon", "yarrow", "zenith"
  ];

  function createMockBackend() {
    let passphrase = "vault";
    let unlocked = false;
    let vaultId = "mock-vault-0001";
    let lastServerCursor = 42;
    let offlineMode = false;

    let notes = [
      {
        note_id: "note-1",
        key_epoch: 1,
        title: "VaultNotes Architecture",
        tags: ["design", "crypto"],
        body: "# VaultNotes Local-First Design\n\n- Master key wrapped with Argon2id KEK\n- XChaCha20-Poly1305 note & op encryption\n- Blind Tailscale sync relay (ciphertext only)",
        updated_at_ms: Date.now() - 3600_000 * 5,
        dirty_sync: false,
        conflict_of_id: null,
        is_deleted: false
      },
      {
        note_id: "note-2",
        key_epoch: 1,
        title: "Homelab Tailscale Checklist",
        tags: ["ops", "tailscale"],
        body: "## Deployment Steps\n\n1. Set `TS_AUTHKEY` in `.env`\n2. Run `docker compose -f docker/compose.tailscale.yml up -d --build`\n3. Verify with `./scripts/smoke-tailscale-sync.sh`",
        updated_at_ms: Date.now() - 3600_000 * 2,
        dirty_sync: true,
        conflict_of_id: null,
        is_deleted: false
      },
      {
        note_id: "note-3",
        key_epoch: 1,
        title: "Key Rotation Runbook",
        tags: ["security", "runbook"],
        body: "Rotate device signing keys every 90 days.\nRevoke lost devices via `/v1/devices/revoke` and bump `key_epoch`.",
        updated_at_ms: Date.now() - 1800_000,
        dirty_sync: false,
        conflict_of_id: null,
        is_deleted: false
      },
      {
        note_id: "note-3-conflict",
        key_epoch: 1,
        title: "Key Rotation Runbook (Mobile Edit)",
        tags: ["security", "runbook", "mobile"],
        body: "Rotate device signing keys every 90 days.\nRevoke lost devices via `/v1/devices/revoke` and bump `key_epoch`.\n\nAdded offline from phone: verify backup recovery phrase before rotating.",
        updated_at_ms: Date.now() - 600_000,
        dirty_sync: true,
        conflict_of_id: "note-3",
        is_deleted: false
      }
    ];

    function ensureUnlocked() {
      if (!unlocked) {
        throw new Error("Vault is locked");
      }
    }

    function generate24Words() {
      const words = [];
      const buf = new Uint32Array(24);
      if (typeof crypto !== "undefined" && crypto.getRandomValues) {
        crypto.getRandomValues(buf);
      } else {
        for (let i = 0; i < 24; i++) buf[i] = Math.floor(Math.random() * RECOVERY_WORDLIST.length);
      }
      for (let i = 0; i < 24; i++) {
        words.push(RECOVERY_WORDLIST[buf[i] % RECOVERY_WORDLIST.length]);
      }
      return words.join(" ");
    }

    return {
      async invoke(cmd, args = {}) {
        switch (cmd) {
          case "create_vault": {
            const nextPass = String(args.passphrase || "");
            if (!nextPass) throw new Error("Passphrase cannot be empty");
            passphrase = nextPass;
            vaultId = "mock-vault-" + Math.random().toString(16).slice(2, 8);
            unlocked = true;
            notes = [];
            lastServerCursor = 0;
            return {
              vault_id: vaultId,
              recovery_phrase: generate24Words()
            };
          }
          case "unlock_vault": {
            const candidate = String(args.passphrase || "");
            if (!candidate || candidate !== passphrase) {
              throw new Error("Invalid passphrase");
            }
            unlocked = true;
            return { unlocked: true, vault_id: vaultId };
          }
          case "lock_vault": {
            unlocked = false;
            return { locked: true };
          }
          case "list_notes": {
            ensureUnlocked();
            return notes
              .filter((n) => !n.is_deleted)
              .map((n) => ({ ...n, tags: [...n.tags] }))
              .sort((a, b) => b.updated_at_ms - a.updated_at_ms);
          }
          case "search_notes": {
            ensureUnlocked();
            const q = String(args.query || "").trim().toLowerCase();
            if (!q) {
              return this.invoke("list_notes");
            }
            return notes
              .filter((n) => {
                if (n.is_deleted) return false;
                const haystack = [n.title, n.body, ...(n.tags || [])].join("\n").toLowerCase();
                return haystack.includes(q);
              })
              .map((n) => ({ ...n, tags: [...n.tags] }))
              .sort((a, b) => b.updated_at_ms - a.updated_at_ms);
          }
          case "upsert_note": {
            ensureUnlocked();
            const id = args.note_id || "note-" + Date.now() + "-" + Math.random().toString(16).slice(2, 6);
            const now = Date.now();
            const idx = notes.findIndex((n) => n.note_id === id);
            const record = {
              note_id: id,
              key_epoch: 1,
              title: String(args.title || "Untitled"),
              body: String(args.body || ""),
              tags: Array.isArray(args.tags) ? args.tags.map(String) : [],
              updated_at_ms: now,
              dirty_sync: true,
              conflict_of_id: args.conflict_of_id !== undefined ? args.conflict_of_id : (idx >= 0 ? notes[idx].conflict_of_id : null),
              is_deleted: false
            };
            if (idx >= 0) {
              notes[idx] = record;
            } else {
              notes.unshift(record);
            }
            return { ...record, tags: [...record.tags] };
          }
          case "delete_note": {
            ensureUnlocked();
            const idx = notes.findIndex((n) => n.note_id === args.note_id);
            if (idx >= 0) {
              notes[idx].is_deleted = true;
              notes[idx].dirty_sync = true;
              notes[idx].updated_at_ms = Date.now();
            }
            return { deleted: true };
          }
          case "sync_status": {
            const queued = notes.filter((n) => n.dirty_sync).length;
            if (offlineMode) {
              return { status: "Offline", queued_count: queued, last_server_cursor: lastServerCursor };
            }
            if (queued > 0) {
              return { status: "Queued", queued_count: queued, last_server_cursor: lastServerCursor };
            }
            return { status: "Synced", queued_count: 0, last_server_cursor: lastServerCursor };
          }
          case "toggle_mock_sync_offline": {
            offlineMode = !offlineMode;
            return this.invoke("sync_status");
          }
          case "export_vault": {
            ensureUnlocked();
            const payload = JSON.stringify({
              format: "vaultnotes-encrypted-mock-v1",
              vault_id: vaultId,
              exported_at: new Date().toISOString(),
              note_count: notes.filter((n) => !n.is_deleted).length
            });
            return Array.from(new TextEncoder().encode(payload));
          }
          case "export_markdown": {
            ensureUnlocked();
            const note = notes.find((n) => n.note_id === args.note_id && !n.is_deleted);
            if (!note) throw new Error("Note not found");
            const safeTitle = (note.title || "untitled").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "note";
            const tagLine = note.tags.length ? `Tags: ${note.tags.join(", ")}\n\n` : "";
            return {
              filename: `${safeTitle}.md`,
              content: `# ${note.title || "Untitled"}\n\n${tagLine}${note.body}\n`
            };
          }
          default:
            throw new Error(`Unknown command: ${cmd}`);
        }
      }
    };
  }

  const mockBackend = createMockBackend();

  async function invokeCommand(cmd, args = {}) {
    if (hasTauriRuntime()) {
      return window.__TAURI__.core.invoke(cmd, args);
    }
    return mockBackend.invoke(cmd, args);
  }

  // ---------------------------------------------------------------------------
  // Application State (In-Memory Only — Never Persisted to localStorage)
  // ---------------------------------------------------------------------------
  const state = {
    unlocked: false,
    notes: [],
    selectedNoteId: null,
    dirtyEditor: false,
    searchQuery: "",
    pendingRecoveryPhrase: "",
    syncTimer: null
  };

  // ---------------------------------------------------------------------------
  // DOM References
  // ---------------------------------------------------------------------------
  const el = {
    authScreen: document.getElementById("auth-screen"),
    workspaceScreen: document.getElementById("workspace-screen"),
    mockBadgeAuth: document.getElementById("mock-badge-auth"),
    mockBadgeMain: document.getElementById("mock-badge-main"),

    tabUnlock: document.getElementById("tab-unlock"),
    tabCreate: document.getElementById("tab-create"),
    unlockForm: document.getElementById("unlock-form"),
    unlockPassphrase: document.getElementById("unlock-passphrase"),
    unlockError: document.getElementById("unlock-error"),

    createForm: document.getElementById("create-form"),
    createPassphrase: document.getElementById("create-passphrase"),
    createPassphraseConfirm: document.getElementById("create-passphrase-confirm"),
    createError: document.getElementById("create-error"),

    recoveryPanel: document.getElementById("recovery-panel"),
    recoveryWords: document.getElementById("recovery-words"),
    copyRecoveryBtn: document.getElementById("copy-recovery-btn"),
    copyRecoveryStatus: document.getElementById("copy-recovery-status"),
    recoveryAck: document.getElementById("recovery-ack"),
    enterVaultBtn: document.getElementById("enter-vault-btn"),

    syncBadge: document.getElementById("sync-badge"),
    syncBadgeText: document.getElementById("sync-badge-text"),
    lockBtn: document.getElementById("lock-btn"),

    searchInput: document.getElementById("search-input"),
    newNoteBtn: document.getElementById("new-note-btn"),
    noteList: document.getElementById("note-list"),
    emptyListMsg: document.getElementById("empty-list-msg"),

    editorEmpty: document.getElementById("editor-empty"),
    editorContainer: document.getElementById("editor-container"),
    saveStatus: document.getElementById("save-status"),
    saveBtn: document.getElementById("save-btn"),
    exportVaultBtn: document.getElementById("export-vault-btn"),
    exportMdBtn: document.getElementById("export-md-btn"),
    deleteBtn: document.getElementById("delete-btn"),

    deleteConfirmBar: document.getElementById("delete-confirm-bar"),
    deleteConfirmYes: document.getElementById("delete-confirm-yes"),
    deleteConfirmNo: document.getElementById("delete-confirm-no"),

    noteTitle: document.getElementById("note-title"),
    noteTags: document.getElementById("note-tags"),
    noteBody: document.getElementById("note-body"),

    conflictPanel: document.getElementById("conflict-panel"),
    conflictOrigMeta: document.getElementById("conflict-orig-meta"),
    conflictOrigTitle: document.getElementById("conflict-orig-title"),
    conflictOrigTags: document.getElementById("conflict-orig-tags"),
    conflictOrigBody: document.getElementById("conflict-orig-body"),
    conflictCopyMeta: document.getElementById("conflict-copy-meta"),
    conflictCopyTitle: document.getElementById("conflict-copy-title"),
    conflictCopyTags: document.getElementById("conflict-copy-tags"),
    conflictCopyBody: document.getElementById("conflict-copy-body"),
    keepOriginalBtn: document.getElementById("keep-original-btn"),
    keepConflictBtn: document.getElementById("keep-conflict-btn")
  };

  // ---------------------------------------------------------------------------
  // Helpers
  // ---------------------------------------------------------------------------
  function normalizeNote(raw) {
    return {
      note_id: raw.note_id ?? raw.noteId ?? "",
      key_epoch: raw.key_epoch ?? raw.keyEpoch ?? 1,
      title: raw.title ?? "",
      body: raw.body ?? "",
      tags: Array.isArray(raw.tags) ? raw.tags : [],
      updated_at_ms: raw.updated_at_ms ?? raw.updatedAtMs ?? Date.now(),
      dirty_sync: Boolean(raw.dirty_sync ?? raw.dirtySync),
      conflict_of_id: raw.conflict_of_id ?? raw.conflictOfId ?? null,
      is_deleted: Boolean(raw.is_deleted ?? raw.isDeleted)
    };
  }

  function formatTimestamp(ms) {
    if (!ms) return "";
    try {
      return new Date(ms).toLocaleString(undefined, {
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit"
      });
    } catch {
      return "";
    }
  }

  function parseTags(input) {
    return input
      .split(",")
      .map((t) => t.trim())
      .filter((t, idx, arr) => t.length > 0 && arr.indexOf(t) === idx);
  }

  function showError(node, message) {
    node.textContent = message;
    node.classList.remove("is-hidden");
  }

  function clearError(node) {
    node.textContent = "";
    node.classList.add("is-hidden");
  }

  function triggerDownload(filename, data, mimeType) {
    const blob = data instanceof Blob ? data : new Blob([data], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  // ---------------------------------------------------------------------------
  // Auth & Recovery Flow
  // ---------------------------------------------------------------------------
  function switchAuthTab(mode) {
    clearError(el.unlockError);
    clearError(el.createError);
    el.recoveryPanel.classList.add("is-hidden");

    if (mode === "unlock") {
      el.tabUnlock.classList.add("is-active");
      el.tabUnlock.setAttribute("aria-selected", "true");
      el.tabCreate.classList.remove("is-active");
      el.tabCreate.setAttribute("aria-selected", "false");
      el.unlockForm.classList.remove("is-hidden");
      el.createForm.classList.add("is-hidden");
      el.unlockPassphrase.focus();
    } else {
      el.tabCreate.classList.add("is-active");
      el.tabCreate.setAttribute("aria-selected", "true");
      el.tabUnlock.classList.remove("is-active");
      el.tabUnlock.setAttribute("aria-selected", "false");
      el.createForm.classList.remove("is-hidden");
      el.unlockForm.classList.add("is-hidden");
      el.createPassphrase.focus();
    }
  }

  function showRecoveryPhrase(phrase) {
    state.pendingRecoveryPhrase = phrase;
    el.createForm.classList.add("is-hidden");
    el.recoveryPanel.classList.remove("is-hidden");
    el.recoveryWords.textContent = "";
    el.recoveryAck.checked = false;
    el.enterVaultBtn.disabled = true;
    el.copyRecoveryStatus.textContent = "";

    const words = phrase.trim().split(/\s+/);
    for (const word of words) {
      const li = document.createElement("li");
      li.textContent = word;
      el.recoveryWords.appendChild(li);
    }
  }

  function wipeRecoveryPhrase() {
    state.pendingRecoveryPhrase = "";
    el.recoveryWords.textContent = "";
    el.recoveryAck.checked = false;
    el.enterVaultBtn.disabled = true;
    el.copyRecoveryStatus.textContent = "";
    el.recoveryPanel.classList.add("is-hidden");
  }

  async function enterWorkspace() {
    state.unlocked = true;
    el.authScreen.classList.add("is-hidden");
    el.workspaceScreen.classList.remove("is-hidden");
    await refreshNotes();
    await refreshSyncStatus();
    if (state.notes.length > 0 && !state.selectedNoteId) {
      selectNote(state.notes[0].note_id);
    }
    if (!state.syncTimer) {
      state.syncTimer = setInterval(() => {
        if (state.unlocked) {
          refreshSyncStatus().catch(() => {});
        }
      }, 10_000);
    }
  }

  async function lockWorkspace() {
    try {
      await invokeCommand("lock_vault");
    } catch {
      // Proceed with local memory wipe even if backend already locked.
    }

    if (state.syncTimer) {
      clearInterval(state.syncTimer);
      state.syncTimer = null;
    }

    state.unlocked = false;
    state.notes = [];
    state.selectedNoteId = null;
    state.dirtyEditor = false;
    state.searchQuery = "";
    wipeRecoveryPhrase();

    el.searchInput.value = "";
    el.noteList.textContent = "";
    el.noteTitle.value = "";
    el.noteTags.value = "";
    el.noteBody.value = "";
    el.unlockPassphrase.value = "";
    el.createPassphrase.value = "";
    el.createPassphraseConfirm.value = "";
    el.deleteConfirmBar.classList.add("is-hidden");
    el.conflictPanel.classList.add("is-hidden");
    el.editorContainer.classList.add("is-hidden");
    el.editorEmpty.classList.remove("is-hidden");

    el.workspaceScreen.classList.add("is-hidden");
    el.authScreen.classList.remove("is-hidden");
    switchAuthTab("unlock");
  }

  // ---------------------------------------------------------------------------
  // Sync Status Badge
  // ---------------------------------------------------------------------------
  async function refreshSyncStatus() {
    try {
      const raw = await invokeCommand("sync_status");
      let label = "Offline";
      let cls = "sync-offline";

      if (typeof raw === "string") {
        label = raw;
        if (raw.startsWith("Queued")) cls = "sync-queued";
        else if (raw === "Synced") cls = "sync-synced";
      } else if (raw && typeof raw === "object") {
        const status = raw.status || raw.state || "Offline";
        const count = Number(raw.queued_count ?? raw.queuedCount ?? raw.queued ?? 0);
        if (status === "Queued" || (typeof status === "string" && status.startsWith("Queued"))) {
          label = `Queued(${count})`;
          cls = "sync-queued";
        } else if (status === "Synced") {
          label = "Synced";
          cls = "sync-synced";
        } else {
          label = "Offline";
          cls = "sync-offline";
        }
      }

      el.syncBadge.classList.remove("sync-offline", "sync-queued", "sync-synced");
      el.syncBadge.classList.add(cls);
      el.syncBadgeText.textContent = label;
    } catch {
      el.syncBadge.classList.remove("sync-queued", "sync-synced");
      el.syncBadge.classList.add("sync-offline");
      el.syncBadgeText.textContent = "Offline";
    }
  }

  // ---------------------------------------------------------------------------
  // Notes List, Search, Editor & Conflict Diff View
  // ---------------------------------------------------------------------------
  async function refreshNotes() {
    const query = state.searchQuery.trim();
    const rawList = query
      ? await invokeCommand("search_notes", { query })
      : await invokeCommand("list_notes");

    state.notes = Array.isArray(rawList) ? rawList.map(normalizeNote) : [];
    renderNoteList();
  }

  function renderNoteList() {
    el.noteList.textContent = "";

    if (state.notes.length === 0) {
      el.emptyListMsg.classList.remove("is-hidden");
      return;
    }
    el.emptyListMsg.classList.add("is-hidden");

    for (const note of state.notes) {
      const li = document.createElement("li");
      li.className = "note-item";
      li.setAttribute("role", "option");
      const isSelected = note.note_id === state.selectedNoteId;
      if (isSelected) {
        li.classList.add("is-selected");
      }
      li.setAttribute("aria-selected", isSelected ? "true" : "false");

      const top = document.createElement("div");
      top.className = "note-item-top";

      const titleSpan = document.createElement("span");
      titleSpan.className = "note-item-title";
      titleSpan.textContent = note.title || "Untitled";
      top.appendChild(titleSpan);

      const badges = document.createElement("span");
      badges.className = "note-item-badges";
      if (note.conflict_of_id) {
        const cBadge = document.createElement("span");
        cBadge.className = "badge-conflict";
        cBadge.textContent = "Conflict";
        badges.appendChild(cBadge);
      }
      if (note.dirty_sync) {
        const dDot = document.createElement("span");
        dDot.className = "badge-dirty";
        dDot.title = "Pending sync";
        badges.appendChild(dDot);
      }
      top.appendChild(badges);

      const meta = document.createElement("div");
      meta.className = "note-item-meta";
      const tagText = note.tags.length ? note.tags.join(", ") : "No tags";
      meta.textContent = `${formatTimestamp(note.updated_at_ms)} \u00B7 ${tagText}`;

      li.appendChild(top);
      li.appendChild(meta);
      li.addEventListener("click", () => selectNote(note.note_id));

      el.noteList.appendChild(li);
    }
  }

  function findConflictPair(note) {
    if (!note) return null;
    if (note.conflict_of_id) {
      const original = state.notes.find((n) => n.note_id === note.conflict_of_id) || null;
      return { original, conflictCopy: note };
    }
    const copy = state.notes.find((n) => n.conflict_of_id === note.note_id) || null;
    if (copy) {
      return { original: note, conflictCopy: copy };
    }
    return null;
  }

  function renderConflictPanel(note) {
    const pair = findConflictPair(note);
    if (!pair) {
      el.conflictPanel.classList.add("is-hidden");
      return;
    }

    const { original, conflictCopy } = pair;
    el.conflictOrigMeta.textContent = original ? formatTimestamp(original.updated_at_ms) : "Original missing locally";
    el.conflictOrigTitle.textContent = original ? (original.title || "Untitled") : "(Unavailable)";
    el.conflictOrigTags.textContent = original && original.tags.length ? `Tags: ${original.tags.join(", ")}` : "No tags";
    el.conflictOrigBody.textContent = original ? original.body : "";
    el.keepOriginalBtn.disabled = !original;

    el.conflictCopyMeta.textContent = formatTimestamp(conflictCopy.updated_at_ms);
    el.conflictCopyTitle.textContent = conflictCopy.title || "Untitled";
    el.conflictCopyTags.textContent = conflictCopy.tags.length ? `Tags: ${conflictCopy.tags.join(", ")}` : "No tags";
    el.conflictCopyBody.textContent = conflictCopy.body;

    el.conflictPanel.classList.remove("is-hidden");
  }

  function selectNote(noteId) {
    const note = state.notes.find((n) => n.note_id === noteId);
    if (!note) {
      state.selectedNoteId = null;
      el.editorContainer.classList.add("is-hidden");
      el.editorEmpty.classList.remove("is-hidden");
      renderNoteList();
      return;
    }

    state.selectedNoteId = note.note_id;
    state.dirtyEditor = false;
    el.deleteConfirmBar.classList.add("is-hidden");

    el.editorEmpty.classList.add("is-hidden");
    el.editorContainer.classList.remove("is-hidden");

    el.noteTitle.value = note.title;
    el.noteTags.value = note.tags.join(", ");
    el.noteBody.value = note.body;
    el.saveStatus.textContent = note.dirty_sync ? "Saved locally (queued for sync)" : "Saved";

    renderConflictPanel(note);
    renderNoteList();
  }

  async function createNewNote() {
    const created = normalizeNote(
      await invokeCommand("upsert_note", {
        note_id: null,
        title: "Untitled Note",
        body: "",
        tags: [],
        conflict_of_id: null
      })
    );
    state.searchQuery = "";
    el.searchInput.value = "";
    await refreshNotes();
    await refreshSyncStatus();
    selectNote(created.note_id);
    el.noteTitle.focus();
    el.noteTitle.select();
  }

  async function saveCurrentNote() {
    if (!state.selectedNoteId) return;
    const current = state.notes.find((n) => n.note_id === state.selectedNoteId);
    const title = el.noteTitle.value.trim() || "Untitled";
    const tags = parseTags(el.noteTags.value);
    const body = el.noteBody.value;

    el.saveStatus.textContent = "Saving...";
    const saved = normalizeNote(
      await invokeCommand("upsert_note", {
        note_id: state.selectedNoteId,
        title,
        body,
        tags,
        conflict_of_id: current ? current.conflict_of_id : null
      })
    );

    state.dirtyEditor = false;
    await refreshNotes();
    await refreshSyncStatus();
    selectNote(saved.note_id);
    el.saveStatus.textContent = "Saved";
  }

  async function deleteCurrentNote() {
    if (!state.selectedNoteId) return;
    const idToDelete = state.selectedNoteId;
    await invokeCommand("delete_note", { note_id: idToDelete });
    el.deleteConfirmBar.classList.add("is-hidden");
    state.selectedNoteId = null;
    await refreshNotes();
    await refreshSyncStatus();
    if (state.notes.length > 0) {
      selectNote(state.notes[0].note_id);
    } else {
      selectNote(null);
    }
  }

  async function resolveConflict(choice) {
    const selected = state.notes.find((n) => n.note_id === state.selectedNoteId);
    const pair = findConflictPair(selected);
    if (!pair) return;

    const { original, conflictCopy } = pair;
    if (choice === "original" && original) {
      await invokeCommand("delete_note", { note_id: conflictCopy.note_id });
      await refreshNotes();
      await refreshSyncStatus();
      selectNote(original.note_id);
      el.saveStatus.textContent = "Conflict resolved (kept original)";
      return;
    }

    if (choice === "conflict") {
      if (original) {
        const updated = normalizeNote(
          await invokeCommand("upsert_note", {
            note_id: original.note_id,
            title: conflictCopy.title,
            body: conflictCopy.body,
            tags: conflictCopy.tags,
            conflict_of_id: null
          })
        );
        await invokeCommand("delete_note", { note_id: conflictCopy.note_id });
        await refreshNotes();
        await refreshSyncStatus();
        selectNote(updated.note_id);
      } else {
        const promoted = normalizeNote(
          await invokeCommand("upsert_note", {
            note_id: conflictCopy.note_id,
            title: conflictCopy.title,
            body: conflictCopy.body,
            tags: conflictCopy.tags,
            conflict_of_id: null
          })
        );
        await refreshNotes();
        await refreshSyncStatus();
        selectNote(promoted.note_id);
      }
      el.saveStatus.textContent = "Conflict resolved (kept conflict copy)";
    }
  }

  async function exportVaultArchive() {
    const raw = await invokeCommand("export_vault");
    let bytes;
    if (raw instanceof Uint8Array) {
      bytes = raw;
    } else if (Array.isArray(raw)) {
      bytes = new Uint8Array(raw);
    } else if (typeof raw === "string") {
      const bin = atob(raw);
      bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    } else {
      throw new Error("Unsupported vault export format");
    }
    triggerDownload("vaultnotes-backup.vault", bytes, "application/octet-stream");
    el.saveStatus.textContent = "Exported encrypted .vault";
  }

  async function exportPlaintextMarkdown() {
    if (!state.selectedNoteId) return;
    const res = await invokeCommand("export_markdown", { note_id: state.selectedNoteId });
    const filename = (res && res.filename) ? res.filename : "note.md";
    const content = typeof res === "string" ? res : (res && res.content ? res.content : "");
    triggerDownload(filename, content, "text/markdown;charset=utf-8");
    el.saveStatus.textContent = "Exported plaintext .md";
  }

  // ---------------------------------------------------------------------------
  // Event Wiring
  // ---------------------------------------------------------------------------
  function init() {
    if (!hasTauriRuntime()) {
      el.mockBadgeAuth.classList.remove("is-hidden");
      el.mockBadgeMain.classList.remove("is-hidden");
      el.syncBadge.title = "Sync status (click in mock mode to toggle Offline)";
      el.syncBadge.addEventListener("click", async () => {
        if (!hasTauriRuntime()) {
          await invokeCommand("toggle_mock_sync_offline");
          await refreshSyncStatus();
        }
      });
    }

    el.tabUnlock.addEventListener("click", () => switchAuthTab("unlock"));
    el.tabCreate.addEventListener("click", () => switchAuthTab("create"));

    el.unlockForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      clearError(el.unlockError);
      try {
        await invokeCommand("unlock_vault", { passphrase: el.unlockPassphrase.value });
        el.unlockPassphrase.value = "";
        await enterWorkspace();
      } catch (err) {
        showError(el.unlockError, err && err.message ? err.message : String(err));
      }
    });

    el.createForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      clearError(el.createError);
      const pass = el.createPassphrase.value;
      const confirm = el.createPassphraseConfirm.value;
      if (!pass) {
        showError(el.createError, "Passphrase is required.");
        return;
      }
      if (pass !== confirm) {
        showError(el.createError, "Passphrases do not match.");
        return;
      }
      try {
        const res = await invokeCommand("create_vault", { passphrase: pass });
        el.createPassphrase.value = "";
        el.createPassphraseConfirm.value = "";
        const phrase = res.recovery_phrase || res.recoveryPhrase || "";
        showRecoveryPhrase(phrase);
      } catch (err) {
        showError(el.createError, err && err.message ? err.message : String(err));
      }
    });

    el.copyRecoveryBtn.addEventListener("click", async () => {
      if (!state.pendingRecoveryPhrase) return;
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(state.pendingRecoveryPhrase);
          el.copyRecoveryStatus.textContent = "Copied to clipboard";
        } else {
          el.copyRecoveryStatus.textContent = "Clipboard unavailable — write words down manually";
        }
      } catch {
        el.copyRecoveryStatus.textContent = "Copy failed — write words down manually";
      }
    });

    el.recoveryAck.addEventListener("change", () => {
      el.enterVaultBtn.disabled = !el.recoveryAck.checked;
    });

    el.enterVaultBtn.addEventListener("click", async () => {
      if (!el.recoveryAck.checked) return;
      wipeRecoveryPhrase();
      await enterWorkspace();
    });

    el.lockBtn.addEventListener("click", () => {
      lockWorkspace();
    });

    el.searchInput.addEventListener("input", async () => {
      state.searchQuery = el.searchInput.value;
      await refreshNotes();
    });

    el.newNoteBtn.addEventListener("click", () => {
      createNewNote().catch((err) => {
        el.saveStatus.textContent = err && err.message ? err.message : "Failed to create note";
      });
    });

    const markDirty = () => {
      state.dirtyEditor = true;
      el.saveStatus.textContent = "Unsaved changes";
    };
    el.noteTitle.addEventListener("input", markDirty);
    el.noteTags.addEventListener("input", markDirty);
    el.noteBody.addEventListener("input", markDirty);

    el.saveBtn.addEventListener("click", () => {
      saveCurrentNote().catch((err) => {
        el.saveStatus.textContent = err && err.message ? err.message : "Save failed";
      });
    });

    el.deleteBtn.addEventListener("click", () => {
      if (!state.selectedNoteId) return;
      el.deleteConfirmBar.classList.remove("is-hidden");
    });

    el.deleteConfirmNo.addEventListener("click", () => {
      el.deleteConfirmBar.classList.add("is-hidden");
    });

    el.deleteConfirmYes.addEventListener("click", () => {
      deleteCurrentNote().catch((err) => {
        el.saveStatus.textContent = err && err.message ? err.message : "Delete failed";
      });
    });

    el.exportVaultBtn.addEventListener("click", () => {
      exportVaultArchive().catch((err) => {
        el.saveStatus.textContent = err && err.message ? err.message : "Vault export failed";
      });
    });

    el.exportMdBtn.addEventListener("click", () => {
      exportPlaintextMarkdown().catch((err) => {
        el.saveStatus.textContent = err && err.message ? err.message : "Markdown export failed";
      });
    });

    el.keepOriginalBtn.addEventListener("click", () => {
      resolveConflict("original").catch((err) => {
        el.saveStatus.textContent = err && err.message ? err.message : "Conflict resolution failed";
      });
    });

    el.keepConflictBtn.addEventListener("click", () => {
      resolveConflict("conflict").catch((err) => {
        el.saveStatus.textContent = err && err.message ? err.message : "Conflict resolution failed";
      });
    });
  }

  init();
})();
