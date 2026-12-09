// ============================================================
// Suno Downloader 2026 — клиентская логика
// Поддерживает два режима:
//   1) напрямую через api.downloadsuno.com (CORS может блокировать)
//   2) через бэкенд /api/* на этом же домене (рекомендуется, обходит CORS)
// ============================================================

const API_ORIGIN = "https://api.downloadsuno.com";
const getApiOrigin = () =>
  document.getElementById("backendModeCheckbox").checked ? "" : API_ORIGIN;

// --- Валидация ссылки Suno ---
function validateSunoUrl(url) {
  try {
    const u = new URL(url.trim());
    if (u.protocol !== "https:") return false;
    if (!["suno.com", "www.suno.com", "app.suno.ai"].includes(u.hostname)) return false;
    return /^\/(s|song|hook)\/[^/]+\/?$/i.test(u.pathname);
  } catch {
    return false;
  }
}

// --- Безопасное имя файла ---
function safeFilename(name) {
  return (name || "suno-song")
    .replace(/[<>:"/\\|?*\x00-\x1f]/g, "-")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 70);
}

// --- Декодирование base64url ---
function base64UrlToBytes(b64url) {
  const b64 = b64url.replace(/-/g, "+").replace(/_/g, "/");
  const decoded = atob(b64.padEnd(Math.ceil(b64.length / 4) * 4, "="));
  return Uint8Array.from(decoded, (c) => c.charCodeAt(0));
}

// --- Начальный счётчик AES-CTR: расшифрованный IV + смещение блока (16 байт, big-endian) ---
function counterAt(iv, blockOffset) {
  let n = 0n;
  for (const byte of iv) n = (n << 8n) | BigInt(byte);
  n = (n + blockOffset) & ((1n << 128n) - 1n);
  const counter = new Uint8Array(16);
  for (let i = 15; i >= 0; i--) {
    counter[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return counter;
}

// --- Расшифровка прав (AES-GCM) ---
async function decryptRight(encoded, songId, key) {
  const raw = base64UrlToBytes(encoded);
  if (raw.byteLength < 28) throw new Error("Некоректные данные прав Suno.");
  try {
    const plain = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: raw.slice(0, 12),
        additionalData: new TextEncoder().encode(songId.toLowerCase()),
      },
      key,
      raw.slice(12)
    );
    return new Uint8Array(plain);
  } catch {
    throw new Error("Не удалось расшифровать права Suno.");
  }
}

// --- Расшифровка аудиопотока (AES-CTR) ---
async function decryptAudioStream(songId, rights, fetcher, onProgress, audioUrl) {
  const id = songId.toLowerCase();
  if (!crypto?.subtle) throw new Error("Браузер не поддерживает WebCrypto.");

  const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(rights.glt));
  const gcmKey = await crypto.subtle.importKey("raw", hash, "AES-GCM", false, ["decrypt"]);

  const aesKeyBytes = await decryptRight(rights.key, id, gcmKey);
  const ivBytes = await decryptRight(rights.iv, id, gcmKey);
  if (ivBytes.length !== 16) throw new Error("Некоректный IV аудио.");

  const ctrKey = await crypto.subtle.importKey("raw", aesKeyBytes, "AES-CTR", false, ["decrypt"]);

  const resp = await fetcher(audioUrl, { cache: "no-store" });
  if (!resp.ok || !resp.body) throw new Error("Зашифрованный аудиофайл недоступен.");

  const reader = resp.body.getReader();
  const chunks = [];
  let leftover = new Uint8Array(0);
  let total = 0;
  let counter = 0n;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;

      const merged = new Uint8Array(leftover.length + value.length);
      merged.set(leftover, 0);
      merged.set(value, leftover.length);

      const align = Math.floor(merged.length / 16) * 16;
      if (align > 0) {
        const block = merged.slice(0, align);
        const plain = await crypto.subtle.decrypt(
          { name: "AES-CTR", counter: counterAt(ivBytes, counter), length: 128 },
          ctrKey,
          block
        );
        chunks.push(new Uint8Array(plain));
        counter += BigInt(align / 16);
        leftover = merged.slice(align);
      } else {
        leftover = merged;
      }
      onProgress?.(total, null);
    }

    if (leftover.length) {
      const plain = await crypto.subtle.decrypt(
        { name: "AES-CTR", counter: counterAt(ivBytes, counter), length: 128 },
        ctrKey,
        leftover
      );
      chunks.push(new Uint8Array(plain));
    }
  } finally {
    reader.releaseLock();
  }

  if (!chunks.length) throw new Error("Аудиофайл пуст.");

  // Определяем реальный формат по magic bytes
  const first = chunks[0];
  const startsWith = (sig, offset = 0) =>
    first.length >= offset + sig.length &&
    sig.every((byte, i) => first[offset + i] === byte);
  const asciiAt = (offset, str) =>
    first.length >= offset + str.length &&
    [...str].every((ch, i) => first[offset + i] === ch.charCodeAt(0));

  let mime = null;
  let ext = null;
  if (startsWith([0x1a, 0x45, 0xdf, 0xa3])) {
    mime = "audio/webm";
    ext = "webm";
  } else if (asciiAt(4, "ftyp")) {
    mime = "audio/mp4";
    ext = "m4a";
  } else if (asciiAt(0, "OggS")) {
    mime = "audio/ogg";
    ext = "ogg";
  } else if (asciiAt(0, "RIFF") && asciiAt(8, "WAVE")) {
    mime = "audio/wav";
    ext = "wav";
  } else if (asciiAt(0, "fLaC")) {
    mime = "audio/flac";
    ext = "flac";
  } else if (first[0] === 0xff && (first[1] === 0xf1 || first[1] === 0xf9)) {
    mime = "audio/aac";
    ext = "aac";
  } else if (asciiAt(0, "ID3") || (first[0] === 0xff && (first[1] & 0xe0) === 0xe0)) {
    mime = "audio/mpeg";
    ext = "mp3";
  }

  if (!ext) {
    console.warn("Неизвестные magic bytes аудио:", Array.from(first.slice(0, 16)));
    throw new Error(
      "Suno вернул данные в неизвестном формате. Возможно, API изменился или запрос заблокирован."
    );
  }

  return { blob: new Blob(chunks, { type: mime }), extension: ext };
}

// --- Запрос с поддержкой бэкенда ---
async function apiFetch(path, options = {}) {
  const origin = getApiOrigin();
  const url = origin + path;
  const resp = await fetch(url, {
    ...options,
    headers: { Accept: "application/json", ...(options.headers || {}) },
  });
  const data = await resp.json().catch(() => null);
  if (!resp.ok) {
    throw new Error(data?.error || `Ошибка запроса (HTTP ${resp.status})`);
  }
  return data;
}

// --- Загрузка и расшифровка трека ---
async function loadSong(url, onProgress) {
  const api = getApiOrigin();
  let songId;
  let rights;
  let serverAudio = false;
  let info = { title: "", image: null, duration: null, artist: "", sharerDisplayName: "" };

  const parsed = new URL(url.trim());

  if (/^\/hook\//i.test(parsed.pathname)) {
    // Hook: сначала audio-source
    const src = await apiFetch("/api/audio-source?url=" + encodeURIComponent(url));
    songId = src.contentId;
    serverAudio = src.serverAudio === true;
    rights = await apiFetch("/api/rights", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ content_params: { content_id: songId, content_type: "clip" } }),
    });
  } else {
    const data = await apiFetch("/api/song-info", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });
    songId = data.contentId;
    serverAudio = data.serverAudio === true;
    info = {
      title: data.title || "",
      image: data.image || null,
      duration: data.duration ?? null,
      artist: data.artist || "",
      sharerDisplayName: data.sharerDisplayName || "",
    };
    if (data.assets?.[0] && !data.assets[0].encrypted) {
      // Уже готовое аудио
      return { ...info, sourceUrl: url, contentId: songId, serverAudio, assets: [data.assets[0]] };
    }
    rights = await apiFetch("/api/rights", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ content_params: { content_id: songId, content_type: "clip" } }),
    });
  }

  if (!songId) throw new Error("Не удалось определить ID песни.");
  if (!rights?.key || !rights?.iv || !rights?.glt) {
    throw new Error("Suno вернул неполные данные прав.");
  }

  onProgress?.(0, null);
  const audioUrl = api + "/api/audio-file?content_id=" + encodeURIComponent(songId);
  const { blob, extension } = await decryptAudioStream(
    songId,
    rights,
    (u, opts) => fetch(u, opts),
    onProgress,
    audioUrl
  );
  const objectUrl = URL.createObjectURL(blob);

  return {
    ...info,
    sourceUrl: url,
    contentId: songId,
    serverAudio,
    assets: [
      {
        type: "audio",
        extension,
        previewUrl: objectUrl,
        downloadUrl: objectUrl,
        blob,
      },
    ],
  };
}

// --- Определение расширения по MIME-типу blob ---
function guessExtension(blob) {
  const t = (blob.type || "").toLowerCase();
  if (t.includes("webm")) return "webm";
  if (t.includes("mp4") || t.includes("m4a")) return "m4a";
  if (t.includes("aac")) return "aac";
  if (t.includes("wav")) return "wav";
  if (t.includes("ogg") || t.includes("opus")) return "ogg";
  if (t.includes("flac")) return "flac";
  if (t.includes("mpeg") || t.includes("mp3")) return "mp3";
  return "bin";
}

// --- Конвертация в MP3/WAV ---
// WAV делаем в браузере через Web Audio API (быстро). Настоящий MP3 браузер
// закодировать не умеет, поэтому для MP3 используем серверную конвертацию.
// Если браузер не может декодировать контейнер (например, WebM/Opus в Safari),
// пробуем сервер, а в крайнем случае отдаём исходный файл без конвертации.
async function convertAudio(blob, targetFormat, sourceExt, { contentId, serverAudio } = {}) {
  const srcExt = sourceExt || guessExtension(blob);
  if (targetFormat === "original") return { blob, ext: srcExt };

  // Исходник уже MP3 — конвертировать нечего
  if (targetFormat === "mp3" && srcExt === "mp3") return { blob, ext: "mp3" };

  const fetchServerConverted = async (format) => {
    if (!serverAudio || !contentId) return null;
    try {
      const resp = await fetch(
        `/api/prepared-audio?id=${encodeURIComponent(contentId)}&format=${format}`
      );
      const type = resp.headers.get("content-type") || "";
      if (!resp.ok) return null;
      if (!type.startsWith("audio/") && !type.includes("octet-stream")) return null;
      const serverBlob = await resp.blob();
      return serverBlob.size > 0 ? serverBlob : null;
    } catch (err) {
      console.warn("convertAudio: серверная конвертация недоступна:", err);
      return null;
    }
  };

  // MP3 с сервера — настоящий MP3, а не WAV-заглушка
  if (targetFormat === "mp3") {
    const mp3Blob = await fetchServerConverted("mp3");
    if (mp3Blob) return { blob: mp3Blob, ext: "mp3", server: true };
  }

  const arrayBuffer = await blob.arrayBuffer();
  const AudioCtx = window.AudioContext || window.webkitAudioContext;
  const ctx = new AudioCtx();
  try {
    const audioBuffer = await ctx.decodeAudioData(arrayBuffer);
    return { blob: encodeWav(audioBuffer), ext: "wav" };
  } catch (err) {
    console.warn("convertAudio: не удалось декодировать аудио в браузере:", srcExt, err);
    const serverBlob = await fetchServerConverted(targetFormat === "mp3" ? "mp3" : "wav");
    if (serverBlob) {
      return { blob: serverBlob, ext: targetFormat, server: true };
    }
    return { blob, ext: srcExt, fallback: true };
  } finally {
    await ctx.close();
  }
}

function encodeWav(audioBuffer) {
  const numCh = Math.min(audioBuffer.numberOfChannels, 2);
  const len = audioBuffer.length;
  const buffer = new ArrayBuffer(44 + len * numCh * 2);
  const view = new DataView(buffer);
  const writeStr = (off, s) => {
    for (let i = 0; i < s.length; i++) view.setUint8(off + i, s.charCodeAt(i));
  };
  writeStr(0, "RIFF");
  view.setUint32(4, 36 + len * numCh * 2, true);
  writeStr(8, "WAVE");
  writeStr(12, "fmt ");
  view.setUint32(16, 16, true);
  view.setUint16(20, 1, true);
  view.setUint16(22, numCh, true);
  view.setUint32(24, audioBuffer.sampleRate, true);
  view.setUint32(28, audioBuffer.sampleRate * numCh * 2, true);
  view.setUint16(32, numCh * 2, true);
  view.setUint16(34, 16, true);
  writeStr(36, "data");
  view.setUint32(40, len * numCh * 2, true);
  let offset = 44;
  for (let i = 0; i < len; i++) {
    for (let ch = 0; ch < numCh; ch++) {
      let s = Math.max(-1, Math.min(1, audioBuffer.getChannelData(ch)[i]));
      view.setInt16(offset, s < 0 ? s * 0x8000 : s * 0x7fff, true);
      offset += 2;
    }
  }
  return new Blob([buffer], { type: "audio/wav" });
}

// --- Скачивание blob ---
function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60000);
}

// --- Форматирование длительности ---
function formatDuration(sec) {
  if (sec == null || !isFinite(sec)) return "--:--";
  const s = Math.round(sec);
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}

// ============================================================
// UI: Вкладки
// ============================================================
document.querySelectorAll(".tab-button").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab-button").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById(btn.dataset.tab + "Tab").classList.add("active");
  });
});

// ============================================================
// UI: Одиночная загрузка
// ============================================================
let currentSingleResult = null;

const singleStatus = document.getElementById("singleStatus");
const singleResult = document.getElementById("singleResult");
const singleForm = document.getElementById("singleForm");
const singleSubmitBtn = document.getElementById("singleSubmitBtn");

singleForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const url = document.getElementById("singleUrl").value.trim();
  if (!validateSunoUrl(url)) {
    singleStatus.className = "status-msg error";
    singleStatus.textContent = "Введите корректную HTTPS-ссылку на Suno (/s/, /song/ или /hook/).";
    return;
  }

  singleSubmitBtn.disabled = true;
  singleStatus.className = "status-msg";
  singleStatus.textContent = "Загрузка и расшифровка аудио…";
  singleResult.classList.add("hidden");

  try {
    const song = await loadSong(url, (loaded, total) => {
      if (total) singleStatus.textContent = `Расшифровка… ${Math.round((loaded / total) * 100)}%`;
    });
    currentSingleResult = song;

    document.getElementById("songTitle").textContent = song.title || "Без названия";
    document.getElementById("songArtist").textContent = song.artist || song.sharerDisplayName || "Неизвестный автор";
    document.getElementById("songDuration").textContent = "Длительность: " + formatDuration(song.duration);
    document.getElementById("songImage").src = song.image || "";
    document.getElementById("songImage").style.display = song.image ? "block" : "none";
    document.getElementById("sunoSourceLink").href = song.sourceUrl;

    singleStatus.className = "status-msg success";
    singleStatus.textContent = "Песня загружена. Нажмите «Скачать файл».";
    singleResult.classList.remove("hidden");
  } catch (err) {
    singleStatus.className = "status-msg error";
    singleStatus.textContent = "Ошибка: " + err.message;
  } finally {
    singleSubmitBtn.disabled = false;
  }
});

document.getElementById("downloadSingleBtn").addEventListener("click", async () => {
  if (!currentSingleResult) return;
  const btn = document.getElementById("downloadSingleBtn");
  btn.disabled = true;
  const format = document.getElementById("singleFormat").value;
  singleStatus.className = "status-msg";
  singleStatus.textContent =
    format === "mp3" && currentSingleResult.serverAudio
      ? "Готовим MP3 на сервере (первый раз может занять до минуты)…"
      : "Подготовка файла…";
  try {
    const asset = currentSingleResult.assets[0];
    const rawBlob = asset.blob || await (await fetch(asset.downloadUrl)).blob();
    const { blob, ext, fallback } = await convertAudio(rawBlob, format, asset.extension, {
      contentId: currentSingleResult.contentId,
      serverAudio: currentSingleResult.serverAudio,
    });
    const filename = `[downloadsuno]${safeFilename(currentSingleResult.title)}.${ext}`;
    downloadBlob(blob, filename);
    singleStatus.className = "status-msg success";
    singleStatus.textContent = fallback
      ? `Конвертация недоступна в браузере — сохранён исходный файл (.${ext}).`
      : format === "mp3" && ext === "wav"
        ? "MP3 недоступен — сохранён WAV."
        : `Скачивание начато (.${ext}).`;
  } catch (err) {
    singleStatus.className = "status-msg error";
    singleStatus.textContent = "Не удалось подготовить файл: " + err.message;
  } finally {
    btn.disabled = false;
  }
});

// ============================================================
// UI: Пакетная загрузка
// ============================================================
const bulkForm = document.getElementById("bulkForm");
const bulkStatus = document.getElementById("bulkStatus");
const bulkSubmitBtn = document.getElementById("bulkSubmitBtn");
const bulkList = document.getElementById("bulkList");
const bulkProgressContainer = document.getElementById("bulkProgressContainer");
const bulkProgressBar = document.getElementById("bulkProgressBar");
const bulkProgressText = document.getElementById("bulkProgressText");

bulkForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const raw = document.getElementById("bulkUrls").value.trim();
  const urls = raw.split("\n").map((u) => u.trim()).filter(Boolean).slice(0, 20);

  if (!urls.length) {
    bulkStatus.className = "status-msg error";
    bulkStatus.textContent = "Вставьте хотя бы одну ссылку.";
    return;
  }

  const invalid = urls.find((u) => !validateSunoUrl(u));
  if (invalid) {
    bulkStatus.className = "status-msg error";
    bulkStatus.textContent = "Некорректная ссылка: " + invalid;
    return;
  }

  const format = document.getElementById("bulkFormat").value;
  bulkSubmitBtn.disabled = true;
  bulkStatus.className = "status-msg";
  bulkStatus.textContent = "Обработка треков…";
  bulkList.innerHTML = "";
  bulkProgressContainer.classList.remove("hidden");

  const results = [];
  let completed = 0;

  for (let i = 0; i < urls.length; i++) {
    const li = document.createElement("li");
    li.className = "bulk-track-item";
    li.innerHTML = `<span>${i + 1}. ${new URL(urls[i]).pathname}</span><span class="track-state">Ожидание…</span>`;
    bulkList.appendChild(li);
  }

  for (let i = 0; i < urls.length; i++) {
    const li = bulkList.children[i];
    const state = li.querySelector(".track-state");
    try {
      state.textContent = "Загрузка…";
      const song = await loadSong(urls[i]);
      const asset = song.assets[0];
      const blob = asset.blob || await (await fetch(asset.downloadUrl)).blob();
      state.textContent = "Конвертация…";
      const { blob: outBlob, ext, fallback } = await convertAudio(blob, format, asset.extension, {
        contentId: song.contentId,
        serverAudio: song.serverAudio,
      });
      results.push({
        name: `${String(i + 1).padStart(2, "0")} - ${safeFilename(song.title || "suno-song")}.${ext}`,
        blob: outBlob,
      });
      state.textContent = fallback ? `Готово (оригинал .${ext})` : "Готово";
      state.style.color = "#3fb950";
    } catch (err) {
      state.textContent = "Ошибка: " + err.message;
      state.style.color = "#f85149";
    }
    completed++;
    bulkProgressBar.style.width = `${(completed / urls.length) * 100}%`;
    bulkProgressText.textContent = `${completed} / ${urls.length} обработано`;
  }

  if (results.length) {
    bulkStatus.className = "status-msg success";
    bulkStatus.textContent = `Готово: ${results.length} из ${urls.length}. Создание ZIP-архива…`;
    const zip = new JSZip();
    results.forEach((r) => zip.file(r.name, r.blob));
    const zipBlob = await zip.generateAsync({ type: "blob" });
    downloadBlob(zipBlob, "suno-downloader-2026.zip");
    bulkStatus.textContent = "ZIP-архив скачан.";
  } else {
    bulkStatus.className = "status-msg error";
    bulkStatus.textContent = "Не удалось загрузить ни одного трека.";
  }

  bulkSubmitBtn.disabled = false;
});
