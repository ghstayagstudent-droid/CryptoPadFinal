"use strict";

// Small same-origin API wrapper shared by the landing page and workspace.
async function api(path, body) {
  let response;
  try {
    response = await fetch(path, {
      method: body === undefined ? "GET" : "POST",
      headers: body === undefined ? {} : { "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new Error("Could not reach the CryptoPad server. Open the app through its Flask server.");
  }
  let data;
  try {
    data = await response.json();
  } catch {
    if (response.status === 404 || response.status === 405 || response.ok) {
      throw new Error("The CryptoPad server returned an unexpected page. Restart it from the updated project folder, then refresh.");
    }
    throw new Error(`The CryptoPad server returned an error (HTTP ${response.status}). Check the server console and try again.`);
  }
  if (!response.ok || data.ok === false) throw new Error(data.error || "Request failed.");
  return data;
}

const encryptedNoteHeader = "CRYPTOPAD-ENCRYPTED-NOTE-V1";
const readableNoteHeader = "CRYPTOPAD-READABLE-NOTE-V2";
const encodedPreviewHeader = "CRYPTOPAD-READABLE-NOTE-V3";
const savedNoteHeaders = [encryptedNoteHeader, readableNoteHeader, encodedPreviewHeader];
const editHandoffStorageKey = "cryptopad-edit-handoff";

function isSavedNote(source) {
  return savedNoteHeaders.some((header) => source?.startsWith(header));
}

function openPreviewDatabase() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open("cryptopad-local-previews", 1);
    request.onupgradeneeded = () => request.result.createObjectStore("notes");
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

async function previewId(source) {
  const normalized = source.trim().replace(/\r\n?/g, "\n");
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(normalized));
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function rememberPreview(source, text) {
  if (!source?.startsWith(encryptedNoteHeader)) return;
  let database;
  try {
    const id = await previewId(source);
    const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(text));
    database = await openPreviewDatabase();
    await new Promise((resolve, reject) => {
      const transaction = database.transaction("notes", "readwrite");
      transaction.oncomplete = resolve;
      transaction.onabort = () => reject(transaction.error);
      transaction.objectStore("notes").put({ key, iv, ciphertext }, id);
    });
  } catch {
    // A browser that blocks local storage can still use the active session and edit unlock.
  } finally {
    database?.close();
  }
}

async function readRememberedPreview(source) {
  let database;
  try {
    const id = await previewId(source);
    database = await openPreviewDatabase();
    const record = await new Promise((resolve, reject) => {
      const request = database.transaction("notes").objectStore("notes").get(id);
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
    if (!record) return null;
    const { key, iv, ciphertext } = record;
    const text = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ciphertext);
    return new TextDecoder().decode(text);
  } catch {
    return null;
  } finally {
    database?.close();
  }
}

async function decryptMessage(source) {
  if (!source) throw new Error("Choose an encrypted note or paste an encrypted packet first.");
  if (isSavedNote(source)) {
    const encoded = source.startsWith(encodedPreviewHeader);
    if (encoded || source.startsWith(readableNoteHeader)) {
      const separator = /\r?\n\r?\n/.exec(source);
      if (!separator) throw new Error("The saved note is missing its read-only preview.");
      const preview = source.slice(separator.index + separator[0].length);
      if (!encoded) return { text: preview };
      try {
        const bytes = Uint8Array.from(atob(preview.trim()), (character) => character.charCodeAt(0));
        const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
        return { text };
      } catch {
        throw new Error("The saved note has an invalid read-only preview.");
      }
    }
    const remembered = await readRememberedPreview(source);
    if (remembered !== null) return { text: remembered };
    const result = await api("/api/decrypt-saved", { file_text: source });
    if (!result.preview_unavailable) await rememberPreview(source, result.text);
    return result;
  }
  let packet;
  try {
    packet = JSON.parse(source);
  } catch {
    throw new Error("Choose a saved CryptoPad note or a valid JSON packet.");
  }
  return api("/api/decrypt", { packet });
}

function importedNote(text, filename = "") {
  const source = text.trimStart();
  const saved = isSavedNote(source);
  const encrypted = saved || /\.json$/i.test(filename)
    || /^\s*\{[\s\S]*?"ciphertext"\s*:/.test(source);
  return { source: saved ? source : text, title: filename.replace(/\.(txt|json)$/i, ""), plain_text: !encrypted };
}

function previewNote(note) {
  if (!note?.source.trim()) throw new Error("Choose a text file or paste a message first.");
  return note.plain_text ? { text: note.source } : decryptMessage(note.source);
}

async function encryptNote(text, masterKey, source) {
  if (!text.trim()) throw new Error("Write or open a text message first.");
  if (!masterKey.trim()) throw new Error("Enter your master key before encrypting the saved note.");
  if (isSavedNote(source)) {
    return api("/api/reencrypt-saved", { text, master_key: masterKey, file_text: source });
  }
  return api("/api/encrypt", { text, master_key: masterKey });
}

function downloadNote(fileText, title) {
  if (!fileText.startsWith(`${encryptedNoteHeader}\n`)) {
    throw new Error("Restart CryptoPad’s server to save in the encrypted format.");
  }
  const url = URL.createObjectURL(new Blob([fileText], { type: "text/plain;charset=utf-8" }));
  const safeTitle = title.trim().toLowerCase().replace(/[^a-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 60);
  const link = document.createElement("a");
  link.href = url;
  link.download = `${safeTitle || "cryptopad-encrypted"}.txt`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function showStatus(message, bad = false) {
  const status = document.getElementById("status");
  if (!status) return;
  status.textContent = message;
  status.dataset.state = bad ? "error" : "success";
}

function showDecryptDialog(message, title = "Decrypted message") {
  const dialog = document.getElementById("decrypt-dialog");
  const output = document.getElementById("decrypted-message");
  if (!dialog || !output) return;
  document.getElementById("decrypt-dialog-title").textContent = title;
  output.textContent = message;
  if (!dialog.open) dialog.showModal();
}

function showSaveWarning(message, masterKeyField, focusMasterKey = true, title = "Could not save") {
  const dialog = document.getElementById("decrypt-dialog");
  if (!dialog) {
    alert(message);
    if (focusMasterKey) masterKeyField.focus();
    return;
  }
  if (focusMasterKey) dialog.addEventListener("close", () => masterKeyField.focus(), { once: true });
  showDecryptDialog(message, title);
}

function bindPasswordToggles() {
  document.querySelectorAll("[data-password-toggle]").forEach((toggle) => {
    toggle.addEventListener("click", () => {
      const input = document.getElementById(toggle.dataset.passwordToggle);
      if (!input) return;
      const visible = input.type === "password";
      input.type = visible ? "text" : "password";
      toggle.setAttribute("aria-pressed", String(visible));
      const fieldName = input.id === "confirm-passphrase" ? "confirmation key" : "master key";
      const action = visible ? "Hide" : "Show";
      toggle.setAttribute("aria-label", `${action} ${fieldName}`);
      toggle.title = `${action} ${fieldName}`;
    });
  });
}

// Read only small text documents; binary/oversized files do not belong in a note editor.
async function readTextFile(file) {
  const megabyte = 1024 * 1024;
  if (!file) return "";
  if (file.size > 16 * megabyte) throw new Error("Choose a saved note smaller than 16 MB.");
  if (file.size > 5 * megabyte && !isSavedNote((await file.slice(0, 128).text()).trimStart())) {
    throw new Error("Choose a text file smaller than 5 MB.");
  }
  const text = await file.text();
  if (text.includes("\u0000") && !text.trimStart().startsWith(readableNoteHeader)) {
    throw new Error("That file does not look like a text document.");
  }
  return text;
}

// Shared file drop behavior: prevent the browser from navigating to the dropped file,
// provide a visible drag state, and pass the first selected text file to the page.
function enableTextFileDrop(surface, dropzone, onText, onError = (error) => showStatus(error.message, true)) {
  if (!surface) return;
  const setDragging = (active) => dropzone?.classList.toggle("is-dragging", active);
  surface.addEventListener("dragenter", (event) => {
    event.preventDefault();
    setDragging(true);
  });
  surface.addEventListener("dragover", (event) => event.preventDefault());
  surface.addEventListener("dragleave", (event) => {
    if (!surface.contains(event.relatedTarget)) setDragging(false);
  });
  surface.addEventListener("drop", async (event) => {
    event.preventDefault();
    setDragging(false);
    const file = event.dataTransfer?.files?.[0];
    if (!file) return;
    try {
      await onText(await readTextFile(file), file);
    } catch (error) {
      onError(error);
    }
  });
}

// Build a fresh session keypair and present only its public portion in the UI.
async function generateKey(masterKey, verifyExisting = false) {
  const data = await api("/api/session", { master_key: masterKey, verify_existing: verifyExisting });
  const status = document.getElementById("key-status");
  if (status) status.innerHTML = `<i></i> Active Â· ${data.key_bits}-bit ElGamal key`;
  showStatus("New temporary keypair generated.");
}

function bindDialog() {
  const dialog = document.getElementById("decrypt-dialog");
  if (!dialog) return;
  document.getElementById("close-decrypt-dialog").addEventListener("click", () => dialog.close());
  document.getElementById("decrypt-dialog-done").addEventListener("click", () => dialog.close());
  dialog.addEventListener("close", () => {
    document.getElementById("decrypted-message").textContent = "";
  });
  dialog.addEventListener("click", (event) => {
    if (event.target === dialog) dialog.close();
  });
}

function bindEditConfirmation() {
  const dialog = document.getElementById("decrypt-dialog");
  const preview = document.getElementById("decrypted-message");
  const editButton = document.getElementById("request-note-edit");
  const form = document.getElementById("confirm-note-edit");
  if (!form) return;
  const keyField = document.getElementById("confirm-edit-key");
  const status = document.getElementById("confirm-edit-status");
  const confirmButton = document.getElementById("confirm-note-submit");
  let request = null;

  editButton.addEventListener("click", () => {
    form.hidden = false;
    editButton.hidden = true;
    confirmButton.hidden = false;
    keyField.value = "";
    keyField.focus();
  });
  keyField.addEventListener("input", () => {
    keyField.removeAttribute("aria-invalid");
    if (!confirmButton.disabled) status.textContent = "";
  });
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const pending = request;
    if (!pending || confirmButton.disabled) return;
    const masterKey = keyField.value;
    if (!masterKey.trim()) {
      keyField.setAttribute("aria-invalid", "true");
      status.textContent = "Enter the master key to edit this message.";
      return;
    }
    confirmButton.disabled = true;
    status.textContent = "Verifying master key…";
    try {
      const result = await pending.verify(masterKey);
      if (request !== pending || !dialog.open) return;
      await pending.onConfirmed(result, masterKey);
      request = null;
      form.hidden = true;
      confirmButton.hidden = true;
      keyField.value = "";
      status.textContent = "";
    } catch (error) {
      if (request === pending && dialog.open) {
        keyField.setAttribute("aria-invalid", "true");
        status.textContent = error.message;
        keyField.focus();
      }
    } finally {
      confirmButton.disabled = false;
    }
  });
  dialog.addEventListener("close", () => {
    request = null;
    preview.hidden = false;
    editButton.hidden = true;
    form.hidden = true;
    confirmButton.hidden = true;
    keyField.removeAttribute("aria-invalid");
    keyField.value = "";
    status.textContent = "";
  });

  return (result, verify, onConfirmed) => {
    request = { verify, onConfirmed };
    preview.hidden = false;
    editButton.hidden = false;
    if (result.preview_unavailable) {
      showDecryptDialog("This browser can remember a preview after you unlock the note. Choose Edit message and enter the note's master key to open it.", "Preview unavailable");
    } else {
      showDecryptDialog(result.text, "Read-only preview");
    }
  };
}

function bindLandingPage(showEditablePreview) {
  const startForm = document.querySelector("#home form.form-stack");
  startForm?.addEventListener("submit", async (event) => {
    event.preventDefault();
    const first = document.getElementById("master-passphrase").value;
    const confirmation = document.getElementById("confirm-passphrase").value;
    if (first !== confirmation) {
      alert("The passphrases do not match.");
      return;
    }
    try {
      await generateKey(first);
      location.href = "workspace.html";
    } catch (error) {
      alert(error.message);
    }
  });

  const decryptForm = document.getElementById("decrypt-form");
  if (!decryptForm) return;
  let selectedNote = null;
  const fileInput = document.getElementById("landing-file-input");
  const help = document.getElementById("landing-file-help");
  const decryptButton = decryptForm.querySelector("button[type='submit']");
  const showFilePreview = async () => {
    const note = selectedNote;
    decryptButton.disabled = true;
    try {
      const result = await previewNote(note);
      if (note !== selectedNote) return;
      showEditablePreview(
        result,
        (confirmedKey) => api("/api/edit-handoff", { ...note, master_key: confirmedKey }),
        ({ token }) => {
          sessionStorage.setItem(editHandoffStorageKey, token);
          location.href = "workspace.html";
        },
      );
    } catch (error) {
      if (note === selectedNote) showDecryptDialog(error.message, "Could not preview file");
    } finally {
      if (note === selectedNote) decryptButton.disabled = false;
    }
  };
  const showFileError = (error) => {
    selectedNote = null;
    decryptButton.disabled = true;
    help.textContent = error.message;
  };
  const loadFile = async (text, file) => {
    selectedNote = importedNote(text, file.name);
    help.textContent = `Loaded ${file.name} · ${(file.size / 1024).toFixed(1)} KB`;
    await showFilePreview();
  };
  enableTextFileDrop(document.getElementById("home"), document.getElementById("landing-dropzone"), loadFile, showFileError);
  fileInput?.addEventListener("change", async () => {
    try {
      const file = fileInput.files?.[0];
      if (file) await loadFile(await readTextFile(file), file);
    } catch (error) {
      showFileError(error);
    } finally {
      fileInput.value = "";
    }
  });
  decryptForm.addEventListener("submit", (event) => {
    event.preventDefault();
    showFilePreview();
  });

}

function bindWorkspace() {
  const editor = document.getElementById("note-content");
  if (!editor) return;
  const count = document.getElementById("word-count");
  const updateCount = () => {
    const text = editor.value.trim();
    count.textContent = `Words: ${text ? text.split(/\s+/).length : 0} Â· Chars: ${editor.value.length}`;
  };
  const packetField = document.getElementById("packet-output");
  const masterKeyField = document.getElementById("master-key");
  const titleField = document.getElementById("note-title");
  let currentPacket = null;
  let currentFileText = null;
  let currentFileMasterKey = null;
  let decryptedSource = null;
  let revision = 0;
  const resetResult = () => {
    currentPacket = null;
    currentFileText = null;
    currentFileMasterKey = null;
    revision += 1;
  };
  const updateEditor = () => {
    if (currentFileText) {
      packetField.value = "";
      showStatus("Message changed. Encrypt it again before saving.");
    }
    resetResult();
    updateCount();
  };
  editor.addEventListener("input", updateEditor);
  packetField.addEventListener("input", resetResult);
  masterKeyField.addEventListener("input", () => { revision += 1; });

  const openEditor = async ({ text, source, master_key: masterKey, title }) => {
    const pendingRevision = revision;
    await rememberPreview(source, text);
    if (pendingRevision !== revision) return;
    decryptedSource = source;
    editor.value = text;
    masterKeyField.value = masterKey;
    if (title !== undefined) titleField.value = title;
    packetField.value = "";
    updateEditor();
    const action = source ? "Re-encrypt message" : "Encrypt message";
    showStatus(`Editing unlocked. After making changes, choose ${action}.`);
    document.getElementById("encrypt-label").textContent = action;
    document.getElementById("decrypt-dialog").close();
    editor.focus();
  };
  const restoreHandoff = async () => {
    const pendingRevision = revision;
    try {
      const token = sessionStorage.getItem(editHandoffStorageKey);
      if (!token) return;
      sessionStorage.removeItem(editHandoffStorageKey);
      const draft = await api("/api/edit-handoff/consume", { token });
      if (pendingRevision === revision) await openEditor(draft);
    } catch (error) {
      showStatus(error.message, true);
    }
  };
  restoreHandoff();

  const editorCard = document.querySelector(".editor-card");
  const previewImportedNote = async (note) => {
    const pendingRevision = ++revision;
    const result = await previewNote(note);
    if (pendingRevision !== revision) return;
    if (result.preview_unavailable) {
      showDecryptDialog("Open this older encrypted note from the home page to unlock it with its master key.", "Preview unavailable");
    } else {
      showDecryptDialog(result.text, "Read-only preview");
    }
  };
  const importText = (text, file) => previewImportedNote(importedNote(text, file.name));
  enableTextFileDrop(editorCard, editorCard, importText);
  document.getElementById("plaintext-file-input")?.addEventListener("change", async (event) => {
    const input = event.currentTarget;
    try {
      const file = input.files?.[0];
      if (file) await importText(await readTextFile(file), file);
    } catch (error) {
      showStatus(error.message, true);
    } finally {
      input.value = "";
    }
  });

  api("/api/key").then((data) => {
    document.getElementById("key-status").innerHTML = `<i></i> Active Â· ${data.key_bits}-bit ElGamal key`;
  }).catch(() => {
    document.getElementById("key-status").textContent = "No key loaded";
  });

  document.getElementById("encrypt-button").addEventListener("click", async () => {
    const pendingRevision = revision;
    try {
      const masterKey = masterKeyField.value;
      const text = editor.value;
      const result = await encryptNote(text, masterKey, decryptedSource);
      await rememberPreview(result.file_text, text);
      if (pendingRevision !== revision) return;
      currentPacket = result.packet ?? null;
      currentFileText = result.file_text;
      currentFileMasterKey = masterKey;
      packetField.value = currentFileText;
      showStatus(decryptedSource ? "Edited message re-encrypted. Choose Save as .txt." : "Message encrypted successfully.");
    } catch (error) {
      showStatus(error.message, true);
    }
  });
  document.getElementById("decrypt-button").addEventListener("click", async () => {
    try {
      await previewImportedNote(importedNote(packetField.value));
    } catch (error) {
      showStatus(error.message, true);
    }
  });
  document.getElementById("clear-button").addEventListener("click", () => {
    editor.value = "";
    packetField.value = "";
    decryptedSource = null;
    updateEditor();
    document.getElementById("encrypt-label").textContent = "Encrypt message";
    showStatus("Editor cleared.");
  });
  document.getElementById("save-packet").addEventListener("click", async () => {
    const pendingRevision = revision;
    let packet = currentPacket;
    try {
      packet = packet || JSON.parse(packetField.value);
    } catch {
      // No valid packet means the message has not been encrypted yet.
    }
    const isEncrypted = packet?.version === 1 && typeof packet.ciphertext === "string";

    if (!masterKeyField.value.trim()) {
      const message = isEncrypted || currentFileText
        ? "Enter the matching master key you created when starting the session before saving."
        : "Encrypt your message and enter the matching master key before saving.";
      showSaveWarning(message, masterKeyField);
      return;
    }

    try {
      if (currentFileText && currentFileMasterKey === masterKeyField.value) {
        const title = decryptedSource ? `${titleField.value.trim() || "cryptopad"}-edited` : titleField.value;
        downloadNote(currentFileText, title);
        showStatus("Encrypted note saved.");
        return;
      }
      if (currentFileText && isSavedNote(decryptedSource)) {
        showSaveWarning("Enter the master key used to re-encrypt this note before saving.", masterKeyField);
        return;
      }
      const result = await api("/api/export", {
        packet: isEncrypted ? packet : null,
        master_key: masterKeyField.value,
      });
      if (pendingRevision !== revision) return;
      if (result.master_key_verified !== true) {
        showSaveWarning(
          "CryptoPad could not verify this master key against the one created on the landing page. Saving was stopped.",
          masterKeyField,
        );
        return;
      }
      try {
        await decryptMessage(result.file_text);
      } catch {
        // Preview storage is optional. The encrypted file can still be saved.
      }
      if (pendingRevision !== revision) return;
      packetField.value = result.file_text;
      currentFileText = result.file_text;
      currentFileMasterKey = masterKeyField.value;
      downloadNote(currentFileText, titleField.value);
      showStatus("Encrypted note saved.");
    } catch (error) {
      if (error.message === "The workspace master key must match the master key created when starting the session.") {
        const message = isEncrypted
          ? "The workspace master key must match the master key you created when starting the session."
          : "Encrypt your message and enter the matching master key before saving.";
        showSaveWarning(message, masterKeyField);
        return;
      }
      if (error.message === "Encrypt a message before saving.") {
        showSaveWarning("Encrypt your message first before saving.", masterKeyField, false);
        return;
      }
      showStatus(error.message, true);
    }
  });
  document.getElementById("lock-button").addEventListener("click", async () => {
    try {
      await api("/api/lock", {});
    } finally {
      location.href = "index.html";
    }
  });
}

document.addEventListener("DOMContentLoaded", () => {
  bindPasswordToggles();
  bindDialog();
  const showEditablePreview = bindEditConfirmation();
  bindLandingPage(showEditablePreview);
  bindWorkspace();
});
