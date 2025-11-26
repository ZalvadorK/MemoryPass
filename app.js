/* ==========================================================
   SimplePass — v0.2
   Funcionalidades añadidas:
   - editar entradas
   - mostrar/ocultar contraseña por fila
   - exportar / importar (archivo encriptado con metadata)
   - verificación de integridad (checksum SHA-256)
   - mejor manejo de errores y mensajes
   - PBKDF2 con más iteraciones
   ========================================================== */

const $ = s => document.querySelector(s);
const $$ = s => document.querySelectorAll(s);

const masterPasswordInput = $('#master-password-input');
const lockScreen = $('#lock-screen');
const app = $('#app');
const lockMsg = $('#lock-msg');
const addEntryBtn = $('#add-entry-btn');
const entryModal = $('#entry-modal');
const cancelEntryBtn = $('#cancel-entry-btn');
const entryForm = $('#entry-form');
const vaultTable = $('#vault-table tbody');
const emptyMsg = $('#empty-msg');
const exportBtn = $('#export-btn');
const importBtn = $('#import-btn');
const lockBtn = $('#lock-btn');

const rowTemplate = document.getElementById('row-template');

let masterKey = null;
let currentVault = []; // cache decrypted vault in memory while unlocked
let editingIndex = null;

const VAULT_KEY = "simplepass_vault";
const MASTER_SET_KEY = "simplepass_master_set";
const META_VERSION = 1;

/* ==========================================================
   CRYPTO HELPERS
   - deriveKey: PBKDF2 con más iteraciones
   - encryptData / decryptData: AES-GCM
   - checksum: SHA-256 sobre JSON string del vault (integridad)
   ========================================================== */

async function deriveKey(password) {
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  // Aumentamos iteraciones para mayor seguridad (ej. 150k)
  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: enc.encode("SimplePassSalt_v1"), // cambiar si migras formatos
      iterations: 150000,
      hash: "SHA-256"
    },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function sha256Hex(str) {
  const enc = new TextEncoder();
  const data = enc.encode(str);
  const hash = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(hash)).map(b => b.toString(16).padStart(2,'0')).join('');
}

async function encryptDataWithChecksum(dataObj) {
  // dataObj: array de entradas
  const json = JSON.stringify(dataObj);
  const checksum = await sha256Hex(json);
  const enc = new TextEncoder();
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encoded = enc.encode(json);
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, masterKey, encoded);

  return {
    version: META_VERSION,
    iv: Array.from(iv),
    data: Array.from(new Uint8Array(ciphertext)),
    checksum // checksum del JSON original para verificación posterior
  };
}

async function decryptBundle(bundle) {
  try {
    if (!bundle || !bundle.iv || !bundle.data) return { ok: false, error: 'Formato inválido' };
    const iv = new Uint8Array(bundle.iv);
    const data = new Uint8Array(bundle.data);
    const decrypted = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, masterKey, data);
    const dec = new TextDecoder();
    const json = dec.decode(decrypted);
    const parsed = JSON.parse(json);

    // verificar checksum si está presente
    if (bundle.checksum) {
      const cs = await sha256Hex(json);
      if (cs !== bundle.checksum) {
        return { ok: false, error: 'Checksum no coincide (integridad comprometida)' };
      }
    }
    return { ok: true, vault: parsed };
  } catch (err) {
    return { ok: false, error: 'Fallo al desencriptar. ¿Contraseña incorrecta?' };
  }
}

/* ==========================================================
   BOOT / UI INIT
   ========================================================== */
function showLockScreen(showSetup) {
  lockScreen.style.display = "flex";
  $('#setup-btn').style.display = showSetup ? 'inline-block' : 'none';
  $('#unlock-btn').style.display = showSetup ? 'none' : 'inline-block';
  lockMsg.textContent = '';
  masterPasswordInput.value = '';
  currentVault = [];
  editingIndex = null;
}

function init() {
  const masterSet = localStorage.getItem(MASTER_SET_KEY);
  showLockScreen(!masterSet);
  app.style.display = 'none';
}
init();

/* ==========================================================
   SETUP contraseña maestra
   ========================================================== */
$('#setup-btn').addEventListener('click', async () => {
  const pw = masterPasswordInput.value.trim();
  if (pw.length < 6) {
    lockMsg.textContent = "La contraseña maestra debe tener al menos 6 caracteres.";
    return;
  }
  try {
    masterKey = await deriveKey(pw);
    localStorage.setItem(MASTER_SET_KEY, "1");
    lockScreen.style.display = "none";
    app.style.display = '';
    currentVault = [];
    await persistVault(); // guarda una bóveda vacía en el nuevo formato
    renderVault(currentVault);
  } catch (err) {
    console.error(err);
    lockMsg.textContent = "Error al generar clave maestra.";
  }
});

/* ==========================================================
   DESBLOQUEAR
   ========================================================== */
$('#unlock-btn').addEventListener('click', async () => {
  const pw = masterPasswordInput.value.trim();
  if (!pw) {
    lockMsg.textContent = "Introduce tu contraseña maestra.";
    return;
  }
  try {
    masterKey = await deriveKey(pw);
    const stored = localStorage.getItem(VAULT_KEY);
    if (!stored) {
      // sin bóveda previa -> iniciar vacío
      currentVault = [];
      lockScreen.style.display = "none";
      app.style.display = '';
      renderVault(currentVault);
      return;
    }
    const bundle = JSON.parse(stored);
    const result = await decryptBundle(bundle);
    if (!result.ok) {
      lockMsg.textContent = result.error;
      masterKey = null;
      return;
    }
    currentVault = result.vault || [];
    lockScreen.style.display = "none";
    app.style.display = '';
    renderVault(currentVault);
  } catch (err) {
    console.error(err);
    lockMsg.textContent = "Error al desbloquear.";
    masterKey = null;
  }
});

/* ==========================================================
   PERSISTENCIA: guardar bóveda en localStorage (encriptada)
   ========================================================== */
async function persistVault() {
  // guarda currentVault (array) en localStorage en modo encriptado con checksum
  try {
    const bundle = await encryptDataWithChecksum(currentVault);
    localStorage.setItem(VAULT_KEY, JSON.stringify(bundle));
  } catch (err) {
    console.error(err);
    throw new Error('Error al guardar bóveda');
  }
}

/* ==========================================================
   RENDERING: tabla y filas con acciones (mostrar/editar/eliminar)
   ========================================================== */
function renderVault(vault) {
  vaultTable.innerHTML = "";

  if (!vault || vault.length === 0) {
    emptyMsg.style.display = 'block';
    return;
  }
  emptyMsg.style.display = 'none';

  vault.forEach((entry, index) => {
    const tr = document.createElement('tr');

    // celdas
    const tdService = document.createElement('td');
    tdService.textContent = entry.service;

    const tdUser = document.createElement('td');
    tdUser.textContent = entry.username;

    const tdPass = document.createElement('td');
    tdPass.className = 'cell-password';
    tdPass.textContent = '••••••••';
    tdPass.dataset.index = index;

    const tdNotes = document.createElement('td');
    tdNotes.textContent = entry.notes || '';

    const tdActions = document.createElement('td');

    // mostrar/ocultar
    const showBtn = document.createElement('button');
    showBtn.type = 'button';
    showBtn.className = 'show-password-btn';
    showBtn.textContent = 'Mostrar';
    showBtn.title = 'Mostrar contraseña';

    // editar
    const editBtn = document.createElement('button');
    editBtn.type = 'button';
    editBtn.className = 'edit-btn';
    editBtn.textContent = 'Editar';

    // eliminar
    const delBtn = document.createElement('button');
    delBtn.type = 'button';
    delBtn.className = 'delete-btn';
    delBtn.textContent = 'Eliminar';

    tdActions.append(showBtn, editBtn, delBtn);

    tr.append(tdService, tdUser, tdPass, tdNotes, tdActions);
    vaultTable.appendChild(tr);

    // event listeners por fila
    showBtn.addEventListener('click', async () => {
      const currentlyShown = showBtn.dataset.shown === '1';
      if (!currentlyShown) {
        // mostrar contraseña
        tdPass.textContent = entry.password;
        showBtn.textContent = 'Ocultar';
        showBtn.dataset.shown = '1';
        // ocultar automáticamente en 8s
        setTimeout(() => {
          tdPass.textContent = '••••••••';
          showBtn.textContent = 'Mostrar';
          showBtn.dataset.shown = '0';
        }, 8000);
      } else {
        tdPass.textContent = '••••••••';
        showBtn.textContent = 'Mostrar';
        showBtn.dataset.shown = '0';
      }
    });

    editBtn.addEventListener('click', () => {
      openEntryModalForEdit(index);
    });

    delBtn.addEventListener('click', async () => {
      if (!confirm(`Eliminar entrada "${entry.service}" ?`)) return;
      currentVault.splice(index, 1);
      await persistVault();
      renderVault(currentVault);
    });
  });
}

/* ==========================================================
   MODAL: Añadir / Editar entradas
   ========================================================== */
function openEntryModalForEdit(index) {
  const entry = currentVault[index];
  if (!entry) return;
  editingIndex = index;
  $('#entry-modal-title').textContent = 'Editar entrada';
  $('#entry-service').value = entry.service;
  $('#entry-username').value = entry.username;
  $('#entry-password').value = entry.password;
  $('#entry-notes').value = entry.notes || '';
  entryModal.classList.remove('hidden');
}

addEntryBtn.addEventListener('click', () => {
  editingIndex = null;
  $('#entry-modal-title').textContent = 'Nueva entrada';
  entryForm.reset();
  entryModal.classList.remove('hidden');
});

cancelEntryBtn.addEventListener('click', () => {
  entryModal.classList.add('hidden');
  editingIndex = null;
});

entryForm.addEventListener('submit', async e => {
  e.preventDefault();
  const service = $('#entry-service').value.trim();
  const username = $('#entry-username').value.trim();
  const password = $('#entry-password').value.trim();
  const notes = $('#entry-notes').value.trim();

  if (!service || !username || !password) {
    alert('Servicio, usuario y contraseña son obligatorios.');
    return;
  }

  if (editingIndex !== null) {
    // editar
    currentVault[editingIndex] = { service, username, password, notes };
  } else {
    // nuevo
    currentVault.push({ service, username, password, notes });
  }

  try {
    await persistVault();
    renderVault(currentVault);
    entryModal.classList.add('hidden');
    entryForm.reset();
    editingIndex = null;
  } catch (err) {
    alert('Error al guardar la entrada. Revisa la consola.');
    console.error(err);
  }
});

/* ==========================================================
   EXPORT / IMPORT
   - Exporta el objeto bundle (ya encriptado) en un archivo .simplepass.json
   - Importa desde archivo y verifica versión/integridad al desencriptar
   ========================================================== */

function downloadObjectAsJson(obj, filename) {
  const dataStr = "data:application/json;charset=utf-8," + encodeURIComponent(JSON.stringify(obj, null, 2));
  const dlAnchor = document.createElement('a');
  dlAnchor.setAttribute("href", dataStr);
  dlAnchor.setAttribute("download", filename);
  document.body.appendChild(dlAnchor);
  dlAnchor.click();
  dlAnchor.remove();
}

exportBtn.addEventListener('click', async () => {
  try {
    // asegurarnos de que la bóveda actual está persistida con la masterKey
    await persistVault();
    const bundle = JSON.parse(localStorage.getItem(VAULT_KEY));
    if (!bundle) {
      alert('Nada que exportar.');
      return;
    }
    // añadimos metadata amigable
    const exportObj = {
      exportedAt: new Date().toISOString(),
      app: 'SimplePass',
      formatVersion: META_VERSION,
      bundle
    };
    downloadObjectAsJson(exportObj, `simplepass_export_${new Date().toISOString().slice(0,19)}.simplepass.json`);
  } catch (err) {
    console.error(err);
    alert('Error al exportar. Revisa la consola.');
  }
});

importBtn.addEventListener('click', () => {
  // crear input file temporal
  const input = document.createElement('input');
  input.type = 'file';
  input.accept = '.json,.simplepass.json,application/json';
  input.addEventListener('change', async (ev) => {
    const file = ev.target.files[0];
    if (!file) return;
    try {
      const text = await file.text();
      const parsed = JSON.parse(text);
      if (!parsed.bundle) {
        alert('Archivo no parece ser una exportación válida de SimplePass.');
        return;
      }
      // Intentamos desencriptar el bundle con la masterKey actual
      if (!masterKey) {
        alert('Debes desbloquear la app (introducir contraseña maestra) antes de importar.');
        return;
      }
      const result = await decryptBundle(parsed.bundle);
      if (!result.ok) {
        alert('No se pudo desencriptar el archivo importado: ' + result.error);
        return;
      }
      // sustituir localmente (podríamos pedir confirmación — aquí lo hacemos directo)
      if (!confirm('Se importará la bóveda del archivo y reemplazará la actual. ¿Continuar?')) return;

      currentVault = result.vault || [];
      await persistVault();
      renderVault(currentVault);
      alert('Importación completada.');
    } catch (err) {
      console.error(err);
      alert('Error al importar el archivo. Revisa la consola.');
    }
  });
  input.click();
});

/* ==========================================================
   BLOQUEAR (cerrar sesión)
   ========================================================== */
lockBtn.addEventListener('click', () => {
  masterKey = null;
  currentVault = [];
  app.style.display = 'none';
  showLockScreen(false);
});

/* ==========================================================
   Mejores mensajes (pequeño helper)
   ========================================================== */
function setLockMessage(msg, positive = false) {
  lockMsg.textContent = msg;
  lockMsg.style.color = positive ? 'green' : 'crimson';
}

/* ==========================================================
   Inicial render vacío por si está desbloqueado
   ========================================================== */
if (localStorage.getItem(MASTER_SET_KEY)) {
  // stay on lock until user unlocks
} else {
  // no master set -> allow setup path
  app.style.display = 'none';
}
