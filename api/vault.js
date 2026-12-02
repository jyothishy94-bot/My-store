/**
 * CodeVault - Complete Frontend Controller (AES-256 Encrypted Vault + Unencrypted C++ Compiler)
 * Replace your entire JS file with this code. No Vercel env variable changes required.
 */

const CONFIG = {
  API: {
    LIST: "/api/files",       // GET: returns list of files [{ name, path, sha, content }]
    SAVE: "/api/save",        // POST: { path, content, message, sha }
    DELETE: "/api/delete",    // POST: { path, sha }
    COMPILE: "/api/compile"   // POST: { code, board, libraries, filename }
  },
  STORAGE_KEYS: {
    PASS_HASH: "cv_master_hash_v1",
    PASS_SALT: "cv_master_salt_v1",
    CACHE: "cv_vault_cache_v1"
  }
};

// Detects common API keys so raw secrets are never accidentally pushed unencrypted
const SECRET_REGEX = /AIza[0-9A-Za-z\-_]{35}|sk-[a-zA-Z0-9]{20,}|ghp_[a-zA-Z0-9]{36}|gho_[a-zA-Z0-9]{36}/;

const state = {
  unlockedPassword: null,
  activeTab: "edit",
  files: [],
  currentFile: null // { name, path, sha }
};

// ============================================================================
// 1. CRYPTOGRAPHY ENGINE (Web Crypto API: PBKDF2 + AES-256-GCM)
// ============================================================================

function bytesToBase64(bytes) {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

function base64ToBytes(b64) {
  const binary = atob(b64.replace(/\s/g, ""));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function hashPasswordWithSalt(password, saltBytes) {
  const enc = new TextEncoder();
  const data = new Uint8Array(saltBytes.length + enc.encode(password).length);
  data.set(saltBytes, 0);
  data.set(enc.encode(password), saltBytes.length);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return bytesToBase64(new Uint8Array(digest));
}

async function deriveAesKey(password, saltBytes) {
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: saltBytes,
      iterations: 100000,
      hash: "SHA-256"
    },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function encryptSecretText(plainText, password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveAesKey(password, salt);

  const encryptedBuffer = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    new TextEncoder().encode(plainText)
  );

  const encryptedBytes = new Uint8Array(encryptedBuffer);
  const combined = new Uint8Array(salt.length + iv.length + encryptedBytes.length);
  combined.set(salt, 0);
  combined.set(iv, salt.length);
  combined.set(encryptedBytes, salt.length + iv.length);

  return "ENC_V1:" + bytesToBase64(combined);
}

async function decryptSecretText(storedText, password) {
  if (!storedText || !storedText.startsWith("ENC_V1:")) {
    return storedText;
  }
  if (!password) {
    throw new Error("Vault is locked. Unlock to decrypt this file.");
  }

  const combined = base64ToBytes(storedText.slice(7));
  const salt = combined.slice(0, 16);
  const iv = combined.slice(16, 28);
  const ciphertext = combined.slice(28);

  const key = await deriveAesKey(password, salt);
  const decryptedBuffer = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv },
    key,
    ciphertext
  );

  return new TextDecoder().decode(decryptedBuffer);
}

// ============================================================================
// 2. FILE TYPE & COMPILATION RULES
// ============================================================================

function isCppOrArduino(typeValue, fileName) {
  const t = (typeValue || "").toLowerCase();
  const n = (fileName || "").toLowerCase();
  return (
    t.includes("c++") ||
    t.includes("cpp") ||
    t.includes("arduino") ||
    t.includes(".ino") ||
    n.endsWith(".ino") ||
    n.endsWith(".cpp") ||
    n.endsWith(".h")
  );
}

function getExtensionForType(typeValue) {
  const t = (typeValue || "").toLowerCase();
  if (t.includes("c++") || t.includes("cpp") || t.includes("arduino") || t.includes(".ino")) return ".ino";
  if (t.includes("python") || t.includes(".py")) return ".py";
  if (t.includes("json")) return ".json";
  if (t.includes("markdown") || t.includes(".md")) return ".md";
  return ".txt";
}

function buildSafeFilePath(title, typeValue) {
  const cleanTitle = (title || "untitled")
    .trim()
    .replace(/[^a-zA-Z0-9._\-\s]/g, "")
    .replace(/\s+/g, "_");

  const ext = getExtensionForType(typeValue);
  if (/\.(ino|cpp|h|py|json|md|txt|env)$/i.test(cleanTitle)) {
    return cleanTitle;
  }
  return cleanTitle + ext;
}

// ============================================================================
// 3. DOM HELPERS & FLEXIBLE ELEMENT FINDER
// ============================================================================

function findEl(selectors) {
  for (const sel of selectors) {
    const el = document.querySelector(sel);
    if (el) return el;
  }
  return null;
}

function findButtonByText(text) {
  const target = text.trim().toLowerCase();
  const buttons = Array.from(document.querySelectorAll("button"));
  return buttons.find((b) => b.textContent.trim().toLowerCase().includes(target)) || null;
}

function showBanner(message, isError = false) {
  let banner = document.getElementById("cvStatusBanner");
  if (!banner) {
    banner = document.createElement("div");
    banner.id = "cvStatusBanner";
    banner.style.cssText =
      "padding:12px 14px;border-radius:10px;margin:12px 0;font-size:13px;line-height:1.45;word-break:break-word;font-family:system-ui,sans-serif;";
    const main = document.querySelector("main") || document.body;
    main.insertBefore(banner, main.firstChild);
  }

  banner.style.display = "block";
  banner.style.background = isError ? "#fde8e8" : "#e6f4ea";
  banner.style.color = isError ? "#9b1c1c" : "#137333";
  banner.style.border = isError ? "1px solid #f8b4b4" : "1px solid #ceead6";
  banner.textContent = message;
}

function clearBanner() {
  const banner = document.getElementById("cvStatusBanner");
  if (banner) banner.style.display = "none";
}

// ============================================================================
// 4. VAULT LOCK / UNLOCK OVERLAY
// ============================================================================

function ensureLockScreen() {
  if (document.getElementById("cvLockOverlay")) return;

  const overlay = document.createElement("div");
  overlay.id = "cvLockOverlay";
  overlay.style.cssText =
    "position:fixed;inset:0;background:rgba(248,250,252,0.98);z-index:9999;display:flex;align-items:center;justify-content:center;padding:20px;font-family:system-ui,-apple-system,sans-serif;";

  const hasPassword = Boolean(localStorage.getItem(CONFIG.STORAGE_KEYS.PASS_HASH));

  overlay.innerHTML = `
    <div style="width:100%;max-width:360px;background:#ffffff;border:1px solid #e2e8f0;border-radius:16px;padding:24px;box-shadow:0 10px 25px rgba(15,23,42,0.08);">
      <div style="font-size:20px;font-weight:700;color:#1d4ed8;margin-bottom:6px;">CodeVault Locked</div>
      <p id="cvLockSubtitle" style="font-size:13px;color:#475569;margin:0 0 16px 0;">
        ${
          hasPassword
            ? "Enter your Vault password to unlock and decrypt stored API keys."
            : "Create a Vault password. Your keys will be AES-256 encrypted before saving to GitHub."
        }
      </p>
      <input
        id="cvMasterPassInput"
        type="password"
        placeholder="${hasPassword ? "Enter Vault password" : "Create new Vault password"}"
        style="width:100%;box-sizing:border-box;padding:12px;border:1px solid #cbd5e1;border-radius:10px;font-size:15px;margin-bottom:12px;outline:none;"
      />
      <div id="cvLockError" style="color:#dc2626;font-size:12px;margin-bottom:10px;display:none;"></div>
      <button
        id="cvUnlockSubmitBtn"
        style="width:100%;padding:12px;background:#1d4ed8;color:#ffffff;border:none;border-radius:10px;font-size:15px;font-weight:600;cursor:pointer;"
      >
        ${hasPassword ? "Unlock Vault" : "Set Password & Unlock"}
      </button>
    </div>
  `;

  document.body.appendChild(overlay);

  const input = document.getElementById("cvMasterPassInput");
  const btn = document.getElementById("cvUnlockSubmitBtn");
  const errBox = document.getElementById("cvLockError");

  async function handleUnlock() {
    const pass = input.value.trim();
    if (pass.length < 4) {
      errBox.textContent = "Password must be at least 4 characters.";
      errBox.style.display = "block";
      return;
    }

    const savedHash = localStorage.getItem(CONFIG.STORAGE_KEYS.PASS_HASH);
    const savedSalt = localStorage.getItem(CONFIG.STORAGE_KEYS.PASS_SALT);

    if (!savedHash || !savedSalt) {
      const salt = crypto.getRandomValues(new Uint8Array(16));
      const hash = await hashPasswordWithSalt(pass, salt);
      localStorage.setItem(CONFIG.STORAGE_KEYS.PASS_SALT, bytesToBase64(salt));
      localStorage.setItem(CONFIG.STORAGE_KEYS.PASS_HASH, hash);
      state.unlockedPassword = pass;
      overlay.style.display = "none";
      input.value = "";
      syncFromGitHub();
      return;
    }

    const computedHash = await hashPasswordWithSalt(pass, base64ToBytes(savedSalt));
    if (computedHash !== savedHash) {
      errBox.textContent = "Incorrect Vault password.";
      errBox.style.display = "block";
      return;
    }

    errBox.style.display = "none";
    state.unlockedPassword = pass;
    overlay.style.display = "none";
    input.value = "";
    syncFromGitHub();
  }

  btn.addEventListener("click", handleUnlock);
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter") handleUnlock();
  });
}

function lockVault() {
  state.unlockedPassword = null;
  const contentEl = getEditorElements().contentEl;
  if (contentEl) contentEl.value = "";
  ensureLockScreen();
  const overlay = document.getElementById("cvLockOverlay");
  if (overlay) overlay.style.display = "flex";
}

// ============================================================================
// 5. EDITOR, VAULT LIST, SAVE & COMPILE ACTIONS
// ============================================================================

function getEditorElements() {
  const inputs = Array.from(document.querySelectorAll("input[type='text'], input:not([type])"));
  const selects = Array.from(document.querySelectorAll("select"));
  const textareas = Array.from(document.querySelectorAll("textarea"));

  return {
    titleEl: findEl(["#noteTitle", "#fileName", "#titleInput"]) || inputs[0] || null,
    typeEl: findEl(["#fileType", "#languageSelect", "#typeSelect"]) || selects[0] || null,
    contentEl: findEl(["#codeEditor", "#noteContent", "#contentInput"]) || textareas[0] || null,
    boardEl: findEl(["#boardSelect", "#compilerBoard"]) || selects[1] || null,
    libsEl: findEl(["#librariesInput", "#optionalLibs"]) || inputs[1] || null
  };
}

async function saveToGitHub() {
  clearBanner();

  if (!state.unlockedPassword) {
    lockVault();
    return;
  }

  const { titleEl, typeEl, contentEl } = getEditorElements();
  const title = titleEl ? titleEl.value.trim() : "";
  const typeValue = typeEl ? typeEl.value : "";
  const rawContent = contentEl ? contentEl.value : "";

  if (!title) {
    showBanner("Please enter a title / filename before saving.", true);
    return;
  }
  if (!rawContent.trim()) {
    showBanner("Content cannot be empty.", true);
    return;
  }

  const path = state.currentFile?.path || buildSafeFilePath(title, typeValue);
  const cppMode = isCppOrArduino(typeValue, path);
  let payloadContent = rawContent;

  if (cppMode) {
    // NEVER encrypt C++ / Arduino files so GitHub Actions can compile them directly
    if (SECRET_REGEX.test(rawContent)) {
      showBanner(
        "Blocked: C++ / Arduino files stay unencrypted so GitHub can compile them, and GitHub rejects raw API keys (Error 409). Replace the key in your C++ code with \"YOUR_GEMINI_API_KEY\" and save the actual key as a separate Encrypted Secret/Note.",
        true
      );
      return;
    }
    payloadContent = rawContent;
  } else {
    // Encrypt all non-C++ notes, secrets, .txt, .md, .json files with AES-256-GCM
    payloadContent = await encryptSecretText(rawContent, state.unlockedPassword);
  }

  const saveBtn = findButtonByText("Save to GitHub");
  const originalLabel = saveBtn ? saveBtn.textContent : "Save to GitHub";
  if (saveBtn) {
    saveBtn.disabled = true;
    saveBtn.textContent = cppMode ? "Saving C++..." : "Encrypting & Saving...";
  }

  try {
    const res = await fetch(CONFIG.API.SAVE, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        path,
        name: path,
        content: payloadContent,
        sha: state.currentFile?.sha || undefined,
        encrypted: !cppMode,
        message: cppMode ? `Update sketch ${path}` : `Update encrypted vault item ${path}`
      })
    });

    const result = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(result.error || result.message || `HTTP ${res.status}`);
    }

    state.currentFile = {
      name: path,
      path,
      sha: result.sha || result.content?.sha || state.currentFile?.sha
    };

    showBanner(
      cppMode
        ? `Saved unencrypted C++ file "${path}" to GitHub (ready for compilation).`
        : `Encrypted with AES-256 and saved "${path}" safely to GitHub.`
    );

    await syncFromGitHub(true);
  } catch (err) {
    showBanner(`Save failed: ${err.message}`, true);
  } finally {
    if (saveBtn) {
      saveBtn.disabled = false;
      saveBtn.textContent = originalLabel;
    }
  }
}

async function compileCppFirmware() {
  clearBanner();

  const { titleEl, typeEl, contentEl, boardEl, libsEl } = getEditorElements();
  const rawCode = contentEl ? contentEl.value : "";
  const title = titleEl ? titleEl.value.trim() : "sketch.ino";
  const typeValue = typeEl ? typeEl.value : "C++ / Arduino (.ino / .cpp)";
  const board = boardEl ? boardEl.value : "esp32:esp32:esp32";
  const libraries = libsEl ? libsEl.value.trim() : "";

  if (!rawCode.trim()) {
    showBanner("Paste your C++ / Arduino code in the editor before compiling.", true);
    return;
  }

  if (rawCode.startsWith("ENC_V1:")) {
    showBanner("Cannot compile encrypted text. Open a raw C++ / Arduino sketch first.", true);
    return;
  }

  const compileBtn =
    findButtonByText("Compile") ||
    findButtonByText("Build") ||
    findButtonByText(".bin");
  const originalLabel = compileBtn ? compileBtn.textContent : "Compile .bin";

  if (compileBtn) {
    compileBtn.disabled = true;
    compileBtn.textContent = "Compiling .bin on GitHub...";
  }

  try {
    // Always sends unencrypted raw C++ code to the compiler backend
    const res = await fetch(CONFIG.API.COMPILE, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        filename: buildSafeFilePath(title, typeValue),
        code: rawCode,
        board,
        libraries
      })
    });

    const contentType = res.headers.get("content-type") || "";
    if (!res.ok) {
      const errData = await res.json().catch(() => ({}));
      throw new Error(errData.error || errData.message || `Compiler error HTTP ${res.status}`);
    }

    if (contentType.includes("application/octet-stream") || contentType.includes("application/macbinary")) {
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${(title || "firmware").replace(/\s+/g, "_")}.bin`;
      a.click();
      URL.revokeObjectURL(url);
      showBanner("Firmware compiled successfully! Downloading .bin file...");
    } else {
      const data = await res.json();
      if (data.downloadUrl || data.url) {
        window.open(data.downloadUrl || data.url, "_blank");
        showBanner("Firmware compiled! Opening .bin download link...");
      } else {
        showBanner(data.message || "Compilation triggered on GitHub Actions.");
      }
    }
  } catch (err) {
    showBanner(`Compilation failed: ${err.message}`, true);
  } finally {
    if (compileBtn) {
      compileBtn.disabled = false;
      compileBtn.textContent = originalLabel;
    }
  }
}

async function syncFromGitHub(silent = false) {
  if (!state.unlockedPassword) return;

  const syncBtn = findButtonByText("Sync");
  if (syncBtn) syncBtn.disabled = true;

  try {
    const res = await fetch(CONFIG.API.LIST);
    if (!res.ok) throw new Error(`Sync failed (HTTP ${res.status})`);
    const data = await res.json();
    const list = Array.isArray(data) ? data : data.files || [];

    state.files = list;
    localStorage.setItem(CONFIG.STORAGE_KEYS.CACHE, JSON.stringify(list));
    renderVaultList();

    if (!silent) {
      showBanner(`Synced ${list.length} file(s) from GitHub.`);
    }
  } catch (err) {
    const cached = localStorage.getItem(CONFIG.STORAGE_KEYS.CACHE);
    if (cached) {
      state.files = JSON.parse(cached);
      renderVaultList();
    }
    if (!silent) {
      showBanner(`Sync notice: ${err.message}`, true);
    }
  } finally {
    if (syncBtn) syncBtn.disabled = false;
  }
}

async function openVaultFile(file) {
  if (!state.unlockedPassword) {
    lockVault();
    return;
  }

  try {
    let rawStored = file.content || "";
    if (!rawStored && file.path) {
      const res = await fetch(`${CONFIG.API.LIST}?path=${encodeURIComponent(file.path)}`);
      const data = await res.json();
      rawStored = data.content || "";
      file.sha = data.sha || file.sha;
    }

    const readableText = await decryptSecretText(rawStored, state.unlockedPassword);
    state.currentFile = { name: file.name || file.path, path: file.path || file.name, sha: file.sha };

    const { titleEl, typeEl, contentEl } = getEditorElements();
    if (titleEl) titleEl.value = state.currentFile.name;
    if (contentEl) contentEl.value = readableText;
    if (typeEl && isCppOrArduino("", state.currentFile.name)) {
      const cppOption = Array.from(typeEl.options).find((o) =>
        isCppOrArduino(o.value, "") || isCppOrArduino(o.text, "")
      );
      if (cppOption) typeEl.value = cppOption.value;
    }

    const editTabBtn = findButtonByText("New / Edit");
    if (editTabBtn) editTabBtn.click();
    showBanner(`Loaded "${state.currentFile.name}".`);
  } catch (err) {
    showBanner(`Could not open file: ${err.message}`, true);
  }
}

function renderVaultList() {
  const vaultContainer = findEl(["#vaultList", "#vaultContainer", "#filesList"]);
  if (!vaultContainer) return;

  if (!state.files.length) {
    vaultContainer.innerHTML = `<p style="color:#64748b;font-size:14px;">No files in vault yet.</p>`;
    return;
  }

  vaultContainer.innerHTML = "";
  state.files.forEach((file) => {
    const isCpp = isCppOrArduino("", file.name || file.path);
    const card = document.createElement("div");
    card.style.cssText =
      "display:flex;justify-content:space-between;align-items:center;padding:12px;border:1px solid #e2e8f0;border-radius:10px;margin-bottom:8px;background:#fff;cursor:pointer;";
    card.innerHTML = `
      <div>
        <div style="font-weight:600;color:#0f172a;font-size:14px;">${file.name || file.path}</div>
        <div style="font-size:12px;color:${isCpp ? "#1d4ed8" : "#15803d"};">
          ${isCpp ? "Unencrypted C++ (Compilable)" : "AES-256 Encrypted Secret/Note"}
        </div>
      </div>
      <span style="font-size:12px;color:#475569;">Open →</span>
    `;
    card.addEventListener("click", () => openVaultFile(file));
    vaultContainer.appendChild(card);
  });
}

function resetNewBlank() {
  state.currentFile = null;
  clearBanner();
  const { titleEl, contentEl } = getEditorElements();
  if (titleEl) titleEl.value = "";
  if (contentEl) contentEl.value = "";
}

// ============================================================================
// 6. INITIALIZATION & BUTTON WIRING
// ============================================================================

document.addEventListener("DOMContentLoaded", () => {
  const saveBtn = findButtonByText("Save to GitHub");
  const newBtn = findButtonByText("New Blank");
  const syncBtn = findButtonByText("Sync");
  const lockBtn = findButtonByText("Lock");
  const compileBtn =
    findButtonByText("Compile") ||
    findButtonByText("Build") ||
    findButtonByText(".bin");

  if (saveBtn) {
    saveBtn.onclick = (e) => {
      e.preventDefault();
      saveToGitHub();
    };
  }

  if (newBtn) {
    newBtn.onclick = (e) => {
      e.preventDefault();
      resetNewBlank();
    };
  }

  if (syncBtn) {
    syncBtn.onclick = (e) => {
      e.preventDefault();
      syncFromGitHub(false);
    };
  }

  if (lockBtn) {
    lockBtn.onclick = (e) => {
      e.preventDefault();
      lockVault();
    };
  }

  if (compileBtn) {
    compileBtn.onclick = (e) => {
      e.preventDefault();
      compileCppFirmware();
    };
  }

  // Start locked on page load so stored keys stay protected
  lockVault();
});
