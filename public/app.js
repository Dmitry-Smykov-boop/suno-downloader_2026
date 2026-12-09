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

// --- PCM 16-bit для MP3-энкодера ---
function pcm16(channel) {
  const out = new Int16Array(channel.length);
  for (let i = 0; i < channel.length; i++) {
    const sample = Math.max(-1, Math.min(1, channel[i]));
    out[i] = sample < 0 ? sample * 0x8000 : sample * 0x7fff;
  }
  return out;
}

// --- MP3-энкодинг в браузере через lamejs ---
async function encodeMp3(audioBuffer) {
  const lamejs = window.lamejs;
  if (!lamejs) throw new Error("MP3-энкодер не загрузился.");
  const channels = Math.min(audioBuffer.numberOfChannels, 2);
  if (!channels || !audioBuffer.length) throw new Error("Пустой аудиобуфер.");
  const encoder = new lamejs.Mp3Encoder(channels, audioBuffer.sampleRate, 192);
  const left = pcm16(audioBuffer.getChannelData(0));
  const right = channels === 2 ? pcm16(audioBuffer.getChannelData(1)) : null;
  const chunks = [];
  for (let offset = 0; offset < left.length; offset += 1152) {
    const end = Math.min(offset + 1152, left.length);
    const encoded =
      channels === 2 && right
        ? encoder.encodeBuffer(left.subarray(offset, end), right.subarray(offset, end))
        : encoder.encodeBuffer(left.subarray(offset, end));
    if (encoded.length) chunks.push(new Uint8Array(encoded));
  }
  const tail = encoder.flush();
  if (tail.length) chunks.push(new Uint8Array(tail));
  return new Blob(chunks, { type: "audio/mpeg" });
}

// --- Конвертация в MP3/WAV ---
// WAV и MP3 делаем в браузере (быстро). Если браузер не может декодировать
// контейнер (например, MP4/Opus в Safari) или lamejs не загрузился,
// используем серверную конвертацию. В крайнем случае отдаём оригинал.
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

  const arrayBuffer = await blob.arrayBuffer();
  const AudioCtx = window.AudioContext || window.webkitAudioContext;
  const ctx = new AudioCtx();
  let audioBuffer = null;
  try {
    audioBuffer = await ctx.decodeAudioData(arrayBuffer);
  } catch (err) {
    console.warn("convertAudio: не удалось декодировать аудио в браузере:", srcExt, err);
  } finally {
    await ctx.close().catch(() => {});
  }

  if (audioBuffer) {
    if (targetFormat === "wav") {
      return { blob: encodeWav(audioBuffer), ext: "wav" };
    }
    try {
      return { blob: await encodeMp3(audioBuffer), ext: "mp3" };
    } catch (err) {
      console.warn("convertAudio: MP3 в браузере недоступен:", err);
    }
  }

  const serverBlob = await fetchServerConverted(targetFormat === "mp3" ? "mp3" : "wav");
  if (serverBlob) {
    return { blob: serverBlob, ext: targetFormat, server: true };
  }

  return { blob, ext: srcExt, fallback: true };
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
// UI
// ============================================================

// --- Словарь интерфейса ---
const I18N = {
  ru: {
    "page.title": "Suno Downloader 2026 – MP3, обложка, текст и видео",
    "nav.about": "О нас",
    "hero.subtitle": "Музыка, обложка, текст и видео из Suno AI — по одной ссылке",
    "chip.cover": "Обложка",
    "chip.lyrics": "Текст",
    "chip.video": "Видео",
    "mode.backend": "Через бэкенд (обход CORS)",
    "tab.single": "Одна песня",
    "tab.bulk": "Пакетно · до 20",
    "single.placeholder": "Вставьте ссылку на песню Suno (https://suno.com/song/... или https://suno.com/s/...)",
    "form.hint": "Формат и доп. файлы — в окне «Скачать»",
    "form.getSong": "Получить песню",
    "result.ready": "Готово к скачиванию",
    "result.download": "Скачать",
    "result.downloadHint": "{format} · обложка · текст",
    "result.openSuno": "Открыть в Suno ↗",
    "result.untitled": "Без названия",
    "result.unknownArtist": "Неизвестный автор",
    "result.duration": "Длительность: {time}",
    "assets.title": "Обложка, текст и видео",
    "assets.loading": "Загружаем дополнительные файлы…",
    "assets.available": "Доступно: {list}",
    "assets.none": "Дополнительные файлы недоступны",
    "asset.cover": "Обложка",
    "asset.lyrics": "Текст песни",
    "asset.video": "Видео",
    "asset.unavailable": "недоступный",
    "lyrics.show": "Показать текст песни",
    "lyrics.export": "Экспорт:",
    "lyrics.copy": "Копировать",
    "lyrics.copied": "Текст скопирован",
    "lyrics.copyFailed": "Не удалось скопировать текст",
    "lyrics.words": "{count} слов",
    "lyrics.downloaded": "Текст сохранён: {format}",
    "bulk.placeholder": "Вставьте до 20 ссылок Suno (каждая с новой строки)",
    "format.label": "Формат аудио",
    "format.mp3": "MP3",
    "format.wav": "WAV",
    "format.original": "Оригинал (M4A)",
    "bulk.submit": "Обработать и скачать ZIP",
    "bulk.progress": "{done} / {total} обработано",
    "footer.text": "MP3 · WAV · обложка · текст · видео. Развёрнуто на Render в 2026.",
    "footer.note": "Используйте файлы, на которые у вас есть права.",

    "player.now": "Сейчас играет",
    "player.emptyTitle": "Ничего не играет",
    "player.emptySub": "Загрузите песню — она появится в очереди",
    "player.play": "Играть",
    "player.pause": "Пауза",
    "player.prev": "Предыдущий трек",
    "player.next": "Следующий трек",
    "player.mute": "Выключить звук",
    "player.unmute": "Включить звук",
    "player.volume": "Громкость",
    "player.seek": "Перемотка",
    "player.queue": "Очередь",
    "player.history": "История",
    "player.clear": "Очистить",
    "player.queueEmpty": "Очередь пуста",
    "player.historyEmpty": "История пока пуста",
    "player.error": "Не удалось воспроизвести трек",
    "player.removed": "Удалено из очереди",
    "player.clearedQueue": "Очередь очищена",
    "player.clearedHistory": "История очищена",

    "modal.close": "Закрыть окно скачивания",
    "modal.eyebrow": "Скачивание трека",
    "modal.format": "Формат аудио",
    "modal.extras": "Дополнительно",
    "modal.extrasLoading": "Загружаем список файлов…",
    "modal.extrasPick": "Отметьте файлы для ZIP",
    "modal.extrasNone": "Дополнительных файлов нет",
    "modal.hint.mp3": "Универсальный вариант",
    "modal.hint.wav": "Без потерь · для монтажа",
    "modal.hint.original": "Оригинал, как в Suno",
    "modal.fmt.mp3.desc": "192 кбит/с · везде",
    "modal.fmt.wav.desc": "Без потерь · для монтажа",
    "modal.fmt.original.name": "Оригинал",
    "modal.fmt.original.desc": "Как в Suno · M4A",
    "modal.inZip": "В ZIP",
    "modal.skip": "Не нужно",
    "modal.none": "Нет",
    "modal.download": "Скачать {format}",
    "modal.preparing": "Готовим {format}…",
    "modal.zipCount": "ZIP · {count} {files}",
    "modal.zipBuilding": "Собираем ZIP-архив…",
    "modal.zipCover": "Добавляем обложку…",
    "modal.zipVideo": "Добавляем видео…",
    "modal.zipPacking": "Упаковываем архив…",
    "modal.done": "Готово: .{ext} · {size}",
    "modal.doneZip": "Готово: ZIP · {size}",
    "modal.fallback": "Конвертация недоступна — сохранён оригинал (.{ext}).",
    "modal.downloadError": "Не удалось скачать: {message}",
    "modal.zipError": "Не удалось собрать ZIP: {message}",
    "modal.noExtras": "не удалось получить список файлов",

    "status.invalid": "Введите корректную HTTPS-ссылку на Suno (/s/, /song/ или /hook/).",
    "status.loading": "Загрузка и расшифровка аудио…",
    "status.decrypting": "Расшифровка… {percent}%",
    "status.loaded": "Песня загружена. Скачайте аудио или дополнительные файлы.",
    "status.error": "Ошибка: {message}",
    "status.extrasUnavailable": "Обложка, текст и видео недоступны",

    "bulk.noLinks": "Вставьте хотя бы одну ссылку.",
    "bulk.invalid": "Некорректная ссылка: {url}",
    "bulk.processing": "Обработка треков…",
    "bulk.waiting": "Ожидание…",
    "bulk.loadingTrack": "Загрузка…",
    "bulk.converting": "Конвертация…",
    "bulk.done": "Готово",
    "bulk.original": "Готово (оригинал .{ext})",
    "bulk.error": "Ошибка: {message}",
    "bulk.zipBuilding": "Готово: {done} из {total}. Создание ZIP-архива…",
    "bulk.zipDone": "ZIP-архив скачан.",
    "bulk.allFailed": "Не удалось загрузить ни одного трека.",

    "toast.downloaded": "Скачано: {format} · {size}",
    "toast.original": "Сохранён оригинал .{ext}",
    "toast.downloadFailed": "Не удалось подготовить файл",
    "toast.zipReady": "ZIP готов · {size}",
    "toast.zipFailed": "Не удалось собрать ZIP",
    "toast.addedQueue": "Добавлено в очередь",

    "about.close": "Закрыть",
    "about.eyebrow": "О приложении",
    "about.lead": "Скачивайте треки из Suno AI в удобном формате, слушайте их прямо на странице и забирайте обложку с текстом.",
    "about.audio.title": "Конвертация аудио",
    "about.audio.desc": "MP3, WAV и оригинал M4A",
    "about.lyrics.title": "Экспорт текста",
    "about.lyrics.desc": "TXT, SRT и LRC",
    "about.player.title": "Встроенный плеер",
    "about.player.desc": "Прослушивание, очередь и история",
    "about.cover.title": "Обложка в полном размере",
    "about.cover.desc": "JPG или PNG из CDN Suno",
    "about.responsive.title": "ПК и смартфоны",
    "about.responsive.desc": "Адаптивный интерфейс на любом экране",
    "about.coverstudio.title": "AI Cover Studio",
    "about.coverstudio.desc": "Создание собственных обложек",
    "about.video.title": "AI Music Video",
    "about.video.desc": "Создание клипов из своих песен",
    "about.free.title": "Без регистрации",
    "about.free.desc": "Прямые ссылки на файлы",
    "about.note": "Проект не связан с Suno AI. Используйте файлы, на которые у вас есть права.",
    "about.more": "Подробнее на downloadsuno.com",
    "about.ok": "Понятно",

    "steps.title": "Как это работает",
    "steps.subtitle": "Три шага — и файлы уже у вас",
    "steps.one.title": "Вставьте ссылку",
    "steps.one.desc": "Скопируйте адрес песни из Suno и вставьте его в поле выше.",
    "steps.two.title": "Выберите формат",
    "steps.two.desc": "MP3, WAV или оригинал — плюс обложка, текст и видео.",
    "steps.three.title": "Скачайте файлы",
    "steps.three.desc": "По отдельности или всё сразу одним ZIP-архивом."
  },
  en: {
    "page.title": "Suno Downloader 2026 – MP3, cover, lyrics and video",
    "nav.about": "About",
    "hero.subtitle": "Music, cover art, lyrics and video from Suno AI — with one link",
    "chip.cover": "Cover",
    "chip.lyrics": "Lyrics",
    "chip.video": "Video",
    "mode.backend": "Use backend (bypass CORS)",
    "tab.single": "Single song",
    "tab.bulk": "Batch · up to 20",
    "single.placeholder": "Paste a Suno song link (https://suno.com/song/... or https://suno.com/s/...)",
    "form.hint": "Pick a format and extras in the “Download” dialog",
    "form.getSong": "Get song",
    "result.ready": "Ready to download",
    "result.download": "Download",
    "result.downloadHint": "{format} · cover · lyrics",
    "result.openSuno": "Open in Suno ↗",
    "result.untitled": "Untitled",
    "result.unknownArtist": "Unknown artist",
    "result.duration": "Duration: {time}",
    "assets.title": "Cover, lyrics and video",
    "assets.loading": "Loading extra files…",
    "assets.available": "Available: {list}",
    "assets.none": "No extra files available",
    "asset.cover": "Cover",
    "asset.lyrics": "Lyrics",
    "asset.video": "Video",
    "asset.unavailable": "unavailable",
    "lyrics.show": "Show lyrics",
    "lyrics.export": "Export:",
    "lyrics.copy": "Copy",
    "lyrics.copied": "Lyrics copied",
    "lyrics.copyFailed": "Could not copy lyrics",
    "lyrics.words": "{count} words",
    "lyrics.downloaded": "Lyrics saved: {format}",
    "bulk.placeholder": "Paste up to 20 Suno links (one per line)",
    "format.label": "Audio format",
    "format.mp3": "MP3",
    "format.wav": "WAV",
    "format.original": "Original (M4A)",
    "bulk.submit": "Process and download ZIP",
    "bulk.progress": "{done} / {total} processed",
    "footer.text": "MP3 · WAV · cover · lyrics · video. Deployed on Render in 2026.",
    "footer.note": "Only use files you have the rights to.",

    "player.now": "Now playing",
    "player.emptyTitle": "Nothing is playing",
    "player.emptySub": "Load a song — it will appear in the queue",
    "player.play": "Play",
    "player.pause": "Pause",
    "player.prev": "Previous track",
    "player.next": "Next track",
    "player.mute": "Mute",
    "player.unmute": "Unmute",
    "player.volume": "Volume",
    "player.seek": "Seek",
    "player.queue": "Queue",
    "player.history": "History",
    "player.clear": "Clear",
    "player.queueEmpty": "The queue is empty",
    "player.historyEmpty": "No listening history yet",
    "player.error": "Could not play this track",
    "player.removed": "Removed from the queue",
    "player.clearedQueue": "Queue cleared",
    "player.clearedHistory": "History cleared",

    "modal.close": "Close download dialog",
    "modal.eyebrow": "Download track",
    "modal.format": "Audio format",
    "modal.extras": "Extras",
    "modal.extrasLoading": "Loading file list…",
    "modal.extrasPick": "Check files for the ZIP",
    "modal.extrasNone": "No extra files",
    "modal.hint.mp3": "Works everywhere",
    "modal.hint.wav": "Lossless · for editing",
    "modal.hint.original": "Original, as in Suno",
    "modal.fmt.mp3.desc": "192 kbps · everywhere",
    "modal.fmt.wav.desc": "Lossless · for editing",
    "modal.fmt.original.name": "Original",
    "modal.fmt.original.desc": "As in Suno · M4A",
    "modal.inZip": "In ZIP",
    "modal.skip": "Skip",
    "modal.none": "None",
    "modal.download": "Download {format}",
    "modal.preparing": "Preparing {format}…",
    "modal.zipCount": "ZIP · {count} {files}",
    "modal.zipBuilding": "Building the ZIP archive…",
    "modal.zipCover": "Adding cover art…",
    "modal.zipVideo": "Adding video…",
    "modal.zipPacking": "Packing the archive…",
    "modal.done": "Done: .{ext} · {size}",
    "modal.doneZip": "Done: ZIP · {size}",
    "modal.fallback": "Conversion unavailable — original saved (.{ext}).",
    "modal.downloadError": "Download failed: {message}",
    "modal.zipError": "Could not build the ZIP: {message}",
    "modal.noExtras": "could not load the file list",

    "status.invalid": "Enter a valid HTTPS Suno link (/s/, /song/ or /hook/).",
    "status.loading": "Downloading and decrypting audio…",
    "status.decrypting": "Decrypting… {percent}%",
    "status.loaded": "Song loaded. Download the audio or extra files.",
    "status.error": "Error: {message}",
    "status.extrasUnavailable": "Cover, lyrics and video are unavailable",

    "bulk.noLinks": "Paste at least one link.",
    "bulk.invalid": "Invalid link: {url}",
    "bulk.processing": "Processing tracks…",
    "bulk.waiting": "Waiting…",
    "bulk.loadingTrack": "Loading…",
    "bulk.converting": "Converting…",
    "bulk.done": "Done",
    "bulk.original": "Done (original .{ext})",
    "bulk.error": "Error: {message}",
    "bulk.zipBuilding": "Done: {done} of {total}. Building the ZIP archive…",
    "bulk.zipDone": "ZIP archive downloaded.",
    "bulk.allFailed": "No tracks could be loaded.",

    "toast.downloaded": "Downloaded: {format} · {size}",
    "toast.original": "Original saved (.{ext})",
    "toast.downloadFailed": "Could not prepare the file",
    "toast.zipReady": "ZIP ready · {size}",
    "toast.zipFailed": "Could not build the ZIP",
    "toast.addedQueue": "Added to the queue",

    "about.close": "Close",
    "about.eyebrow": "About the app",
    "about.lead": "Download Suno AI tracks in the format you need, play them right on the page and grab the cover art and lyrics.",
    "about.audio.title": "Audio conversion",
    "about.audio.desc": "MP3, WAV and original M4A",
    "about.lyrics.title": "Lyrics export",
    "about.lyrics.desc": "TXT, SRT and LRC",
    "about.player.title": "Built-in player",
    "about.player.desc": "Playback, queue and history",
    "about.cover.title": "Full-size cover art",
    "about.cover.desc": "JPG or PNG from the Suno CDN",
    "about.responsive.title": "Desktop and mobile",
    "about.responsive.desc": "Responsive interface on any screen",
    "about.coverstudio.title": "AI Cover Studio",
    "about.coverstudio.desc": "Create your own cover art",
    "about.video.title": "AI Music Video",
    "about.video.desc": "Turn your songs into music videos",
    "about.free.title": "No sign-up",
    "about.free.desc": "Direct links to your files",
    "about.note": "This project is not affiliated with Suno AI. Only use files you have the rights to.",
    "about.more": "Learn more at downloadsuno.com",
    "about.ok": "Got it",

    "steps.title": "How it works",
    "steps.subtitle": "Three steps and your files are ready",
    "steps.one.title": "Paste the link",
    "steps.one.desc": "Copy a Suno song link and paste it into the field above.",
    "steps.two.title": "Pick a format",
    "steps.two.desc": "MP3, WAV or the original — plus cover art, lyrics and video.",
    "steps.three.title": "Download files",
    "steps.three.desc": "One by one or everything at once in a ZIP archive."
  }
};

const FORMAT_LABELS = { mp3: "MP3", wav: "WAV", original: "M4A" };
const FORMAT_HINTS = {
  mp3: "modal.hint.mp3",
  wav: "modal.hint.wav",
  original: "modal.hint.original"
};

let currentLang = "ru";
try {
  const savedLang = localStorage.getItem("suno-lang");
  if (savedLang && I18N[savedLang]) currentLang = savedLang;
} catch {
  /* ignore */
}

function tr(key, vars) {
  const dict = I18N[currentLang] || I18N.ru;
  let text = dict[key] ?? I18N.ru[key] ?? key;
  if (vars) {
    for (const [name, value] of Object.entries(vars)) {
      text = text.replaceAll(`{${name}}`, String(value));
    }
  }
  return text;
}

function plural(n, forms) {
  const mod10 = n % 10;
  const mod100 = n % 100;
  if (mod10 === 1 && mod100 !== 11) return forms[0];
  if (mod10 >= 2 && mod10 <= 4 && (mod100 < 12 || mod100 > 14)) return forms[1];
  return forms[2];
}

function filesLabel(n) {
  if (currentLang === "ru") return plural(n, ["файл", "файла", "файлов"]);
  return n === 1 ? "file" : "files";
}

// --- DOM ---
const $ = (id) => document.getElementById(id);

const singleStatus = $("singleStatus");
const singleResult = $("singleResult");
const singleForm = $("singleForm");
const singleSubmitBtn = $("singleSubmitBtn");
const songImage = $("songImage");
const songTitleEl = $("songTitle");
const songArtistEl = $("songArtist");
const songDurationEl = $("songDuration");
const sunoSourceLink = $("sunoSourceLink");
const downloadSingleBtn = $("downloadSingleBtn");
const downloadBtnHint = $("downloadBtnHint");

const assetsStatus = $("assetsStatus");
const downloadCoverBtn = $("downloadCoverBtn");
const downloadLyricsBtn = $("downloadLyricsBtn");
const downloadVideoBtn = $("downloadVideoBtn");
const coverFormat = $("coverFormat");
const lyricsFormat = $("lyricsFormat");
const videoFormat = $("videoFormat");
const lyricsPreview = $("lyricsPreview");
const lyricsText = $("lyricsText");
const copyLyricsBtn = $("copyLyricsBtn");

const downloadModal = $("downloadModal");
const downloadModalClose = $("downloadModalClose");
const downloadModalCover = $("downloadModalCover");
const downloadModalTitle = $("downloadModalTitle");
const downloadModalMeta = $("downloadModalMeta");
const formatCards = Array.from(document.querySelectorAll(".format-card"));
const formatHint = $("formatHint");
const modalDownloadBtn = $("modalDownloadBtn");
const modalDownloadLabel = $("modalDownloadLabel");
const modalZipBtn = $("modalZipBtn");
const modalZipLabel = $("modalZipLabel");
const modalStatus = $("modalStatus");
const extrasHint = $("extrasHint");

const modalExtraEls = {
  image: $("modalExtraCover"),
  lyrics: $("modalExtraLyrics"),
  video: $("modalExtraVideo")
};
const modalExtraFormats = {
  image: $("modalCoverFormat"),
  lyrics: $("modalLyricsFormat"),
  video: $("modalVideoFormat")
};

const aboutModal = $("aboutModal");
const aboutBtn = $("aboutBtn");
const aboutClose = $("aboutClose");
const aboutOkBtn = $("aboutOkBtn");

const playerCard = $("playerCard");
const playerAudio = $("playerAudio");
const playerPlay = $("playerPlay");
const playerPrev = $("playerPrev");
const playerNext = $("playerNext");
const playerMute = $("playerMute");
const playerVolume = $("playerVolume");
const playerSeek = $("playerSeek");
const playerCurrent = $("playerCurrent");
const playerDuration = $("playerDuration");
const playerTitleEl = $("playerTitle");
const playerSubtitle = $("playerSubtitle");
const playerQueueEl = $("playerQueue");
const playerHistoryEl = $("playerHistory");
const queueCountEl = $("queueCount");
const clearPlaylistBtn = $("clearPlaylistBtn");
const playerTabs = Array.from(document.querySelectorAll(".player-tab"));
const lyricsChips = Array.from(document.querySelectorAll(".lyrics-chip"));

// --- Состояние ---
let currentSingleResult = null;
let selectedFormat = "mp3";
let lyricsExportFormat = "txt";
let modalSong = null;
let modalBusy = false;
let lastFocusedElement = null;
let aboutLastFocus = null;
let singleStatusState = null;
let bulkStatusState = null;
let modalStatusState = null;

try {
  const savedFormat = localStorage.getItem("suno-format");
  if (savedFormat && FORMAT_LABELS[savedFormat]) selectedFormat = savedFormat;
  const savedLyrics = localStorage.getItem("suno-lyrics-format");
  if (savedLyrics && ["txt", "lrc", "srt"].includes(savedLyrics)) lyricsExportFormat = savedLyrics;
} catch {
  /* ignore */
}

// ============================================================
// Утилиты
// ============================================================
function humanSize(bytes) {
  if (!Number.isFinite(bytes) || bytes <= 0) return "";
  if (bytes >= 1024 * 1024) return (bytes / (1024 * 1024)).toFixed(1).replace(".", ",") + " МБ";
  return Math.max(1, Math.round(bytes / 1024)) + " КБ";
}

function sameOriginMedia(url) {
  try {
    const parsed = new URL(url, window.location.origin);
    return parsed.pathname === "/api/media" ? parsed.pathname + parsed.search : url;
  } catch {
    return url;
  }
}

function setSingleStatus(key, vars, type) {
  singleStatusState = key ? { key, vars, type: type || "" } : null;
  singleStatus.textContent = key ? tr(key, vars) : "";
  singleStatus.className = "status-msg" + (type ? " " + type : "");
}

function setBulkStatus(key, vars, type) {
  bulkStatusState = key ? { key, vars, type: type || "" } : null;
  bulkStatus.textContent = key ? tr(key, vars) : "";
  bulkStatus.className = "status-msg" + (type ? " " + type : "");
}

function setModalStatus(key, vars, type) {
  modalStatusState = key ? { key, vars, type: type || "" } : null;
  modalStatus.textContent = key ? tr(key, vars) : "";
  modalStatus.className = "modal-status" + (type ? " " + type : "");
}

function showToast(message, type = "success") {
  const box = $("toasts");
  if (!box) return;
  const toast = document.createElement("div");
  toast.className = "toast" + (type === "error" ? " error" : "");
  toast.textContent = message;
  box.appendChild(toast);
  setTimeout(() => {
    toast.classList.add("toast-out");
    setTimeout(() => toast.remove(), 400);
  }, 3200);
}

function updateDownloadHint() {
  if (!downloadBtnHint) return;
  downloadBtnHint.textContent = tr("result.downloadHint", { format: FORMAT_LABELS[selectedFormat] });
}

// ============================================================
// Язык
// ============================================================
function applyI18n() {
  document.documentElement.lang = currentLang;
  document.title = tr("page.title");

  document.querySelectorAll("[data-i18n]").forEach((el) => {
    el.textContent = tr(el.dataset.i18n);
  });
  document.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
    el.placeholder = tr(el.dataset.i18nPlaceholder);
  });
  document.querySelectorAll("[data-i18n-aria]").forEach((el) => {
    el.setAttribute("aria-label", tr(el.dataset.i18nAria));
  });
  document.querySelectorAll(".lang-btn").forEach((btn) => {
    btn.classList.toggle("is-active", btn.dataset.lang === currentLang);
  });

  updateDownloadHint();

  if (currentSingleResult) {
    updateSingleHeader(currentSingleResult);
    renderExtras(currentSingleResult);
  }

  if (modalSong) {
    setFormat(selectedFormat, false);
    updateFormatSizes(modalSong);
    renderModalExtras(modalSong);
    updateZipLabel();
    if (modalStatusState) {
      setModalStatus(modalStatusState.key, modalStatusState.vars, modalStatusState.type);
    }
  }

  renderQueue();
  renderHistory();
  updatePlayerNow();

  if (singleStatusState) {
    setSingleStatus(singleStatusState.key, singleStatusState.vars, singleStatusState.type);
  }
  if (bulkStatusState) {
    setBulkStatus(bulkStatusState.key, bulkStatusState.vars, bulkStatusState.type);
  }
}

function setLang(lang) {
  if (!I18N[lang] || lang === currentLang) return;
  currentLang = lang;
  try {
    localStorage.setItem("suno-lang", lang);
  } catch {
    /* ignore */
  }
  applyI18n();
}

// ============================================================
// Вкладки
// ============================================================
document.querySelectorAll(".tab-button").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab-button").forEach((b) => {
      b.classList.remove("active");
      b.setAttribute("aria-selected", "false");
    });
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    btn.setAttribute("aria-selected", "true");
    $(btn.dataset.tab + "Tab").classList.add("active");
  });
});

// ============================================================
// Одиночная загрузка
// ============================================================
songImage.addEventListener("error", () => {
  songImage.style.visibility = "hidden";
});
songImage.addEventListener("load", () => {
  songImage.style.visibility = "visible";
});

function updateSingleHeader(song) {
  songTitleEl.textContent = song.title || tr("result.untitled");
  songArtistEl.textContent = song.artist || song.sharerDisplayName || tr("result.unknownArtist");
  songDurationEl.textContent = tr("result.duration", { time: formatDuration(song.duration) });
  sunoSourceLink.href = song.sourceUrl;
}

function parseExtras(data) {
  const assets = Array.isArray(data.assets) ? data.assets : [];
  return {
    lyrics: typeof data.lyrics === "string" ? data.lyrics : "",
    image: assets.find((asset) => asset && asset.type === "image" && asset.downloadUrl) || null,
    video: assets.find((asset) => asset && asset.type === "video" && asset.downloadUrl) || null
  };
}

function resetExtrasUI() {
  assetsStatus.textContent = tr("assets.loading");
  downloadCoverBtn.disabled = true;
  downloadLyricsBtn.disabled = true;
  downloadVideoBtn.disabled = true;
  downloadCoverBtn.classList.remove("is-unavailable");
  downloadLyricsBtn.classList.remove("is-unavailable");
  downloadVideoBtn.classList.remove("is-unavailable");
  coverFormat.textContent = "JPG";
  lyricsFormat.textContent = "TXT";
  videoFormat.textContent = "MP4";
  lyricsPreview.classList.add("hidden");
  lyricsPreview.open = false;
  lyricsText.textContent = "";
  songImage.style.visibility = "visible";
}

function renderExtras(song) {
  const extras = song.extras;
  if (!extras) return;
  const available = [];

  const hasCover = !!extras.image;
  downloadCoverBtn.disabled = !hasCover;
  downloadCoverBtn.classList.toggle("is-unavailable", !hasCover);
  if (hasCover) {
    available.push(tr("chip.cover").toLowerCase());
    coverFormat.textContent = String(extras.image.extension || "jpg").toUpperCase();
    if (extras.image.previewUrl) {
      songImage.src = sameOriginMedia(extras.image.previewUrl);
      songImage.style.display = "block";
    }
  } else {
    coverFormat.textContent = tr("asset.unavailable");
  }

  const lyrics = (extras.lyrics || "").trim();
  downloadLyricsBtn.disabled = !lyrics;
  downloadLyricsBtn.classList.toggle("is-unavailable", !lyrics);
  if (lyrics) {
    available.push(tr("chip.lyrics").toLowerCase());
  } else {
    lyricsFormat.textContent = tr("asset.unavailable");
  }

  const hasVideo = !!extras.video;
  downloadVideoBtn.disabled = !hasVideo;
  downloadVideoBtn.classList.toggle("is-unavailable", !hasVideo);
  if (hasVideo) {
    available.push(tr("chip.video").toLowerCase());
    videoFormat.textContent = String(extras.video.extension || "mp4").toUpperCase();
  } else {
    videoFormat.textContent = tr("asset.unavailable");
  }

  assetsStatus.textContent = available.length
    ? tr("assets.available", { list: available.join(", ") })
    : tr("assets.none");

  renderLyrics(song);

  if (modalSong === song) {
    renderModalExtras(song);
    updateZipLabel();
  }
}

async function loadSingleExtras(song) {
  if (song.extras) return song.extras;
  if (song.extrasPromise) return song.extrasPromise;

  song.extrasPromise = (async () => {
    try {
      const data = await apiFetch("/api/resolve?url=" + encodeURIComponent(song.sourceUrl));
      if (currentSingleResult !== song) return null;
      song.extras = parseExtras(data);
      renderExtras(song);
      return song.extras;
    } catch (err) {
      if (currentSingleResult === song) {
        assetsStatus.textContent = tr("status.extrasUnavailable");
      }
      console.warn("extras error:", err);
      return null;
    } finally {
      song.extrasPromise = null;
    }
  })();

  return song.extrasPromise;
}

function formatLyricsTime(seconds, withMs) {
  const safe = Math.max(0, seconds || 0);
  const totalMs = Math.round(safe * 1000);
  const mm = String(Math.floor(totalMs / 60000)).padStart(2, "0");
  const ss = String(Math.floor((totalMs % 60000) / 1000)).padStart(2, "0");
  if (withMs) {
    const ms = String(totalMs % 1000).padStart(3, "0");
    return `00:${mm}:${ss},${ms}`;
  }
  const cs = String(Math.floor((totalMs % 1000) / 10)).padStart(2, "0");
  return `${mm}:${ss}.${cs}`;
}

function buildLyricsFile(song, format) {
  const raw = (song.extras?.lyrics || "").trim();
  const lines = raw.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
  const duration = Number(song.duration) || Math.max(lines.length * 4, 20);
  const step = duration / Math.max(lines.length, 1);

  if (format === "lrc") {
    const body = lines.map((line, index) => `[${formatLyricsTime(index * step, false)}]${line}`).join("\n");
    const header = `[ti:${song.title || ""}]\n[ar:${song.artist || ""}]\n`;
    return { blob: new Blob([header + body + "\n"], { type: "text/plain;charset=utf-8" }), ext: "lrc" };
  }

  if (format === "srt") {
    const blocks = lines.map((line, index) => {
      const start = index * step;
      const end = Math.min(duration, (index + 1) * step);
      return `${index + 1}\n${formatLyricsTime(start, true)} --> ${formatLyricsTime(end, true)}\n${line}\n`;
    });
    return { blob: new Blob([blocks.join("\n")], { type: "text/plain;charset=utf-8" }), ext: "srt" };
  }

  return { blob: new Blob([raw + "\n"], { type: "text/plain;charset=utf-8" }), ext: "txt" };
}

function renderLyrics(song) {
  const lyrics = (song.extras?.lyrics || "").trim();
  if (!lyrics) {
    lyricsPreview.classList.add("hidden");
    lyricsText.textContent = "";
    return;
  }

  lyricsPreview.classList.remove("hidden");
  lyricsText.textContent = lyrics;
  lyricsFormat.textContent = lyricsExportFormat.toUpperCase();
  lyricsChips.forEach((chip) => {
    chip.classList.toggle("is-active", chip.dataset.lyricsFormat === lyricsExportFormat);
  });
}

function downloadLyrics() {
  const song = currentSingleResult;
  const lyrics = (song?.extras?.lyrics || "").trim();
  if (!song || !lyrics) return;

  const { blob, ext } = buildLyricsFile(song, lyricsExportFormat);
  downloadBlob(blob, `${safeFilename(song.title)} - lyrics.${ext}`);
  showToast(tr("lyrics.downloaded", { format: ext.toUpperCase() }));
}

function downloadExtra(kind) {
  const song = currentSingleResult;
  if (!song || !song.extras) return;

  if (kind === "lyrics") {
    downloadLyrics();
    return;
  }

  const asset = song.extras[kind];
  if (!asset || !asset.downloadUrl) return;
  const rawExt = String(asset.extension || (kind === "image" ? "jpg" : "mp4"));
  const ext = rawExt.replace(/[^a-z0-9]/gi, "").slice(0, 12) || "bin";
  const label = kind === "image" ? "cover" : "video";

  const link = document.createElement("a");
  link.href = sameOriginMedia(asset.downloadUrl);
  link.download = `${safeFilename(song.title)} - ${label}.${ext}`;
  link.rel = "noopener";
  document.body.appendChild(link);
  link.click();
  link.remove();
}

downloadCoverBtn.addEventListener("click", () => downloadExtra("image"));
downloadLyricsBtn.addEventListener("click", () => downloadExtra("lyrics"));
downloadVideoBtn.addEventListener("click", () => downloadExtra("video"));

lyricsChips.forEach((chip) => {
  chip.addEventListener("click", () => {
    lyricsExportFormat = chip.dataset.lyricsFormat;
    try {
      localStorage.setItem("suno-lyrics-format", lyricsExportFormat);
    } catch {
      /* ignore */
    }
    if (currentSingleResult) renderLyrics(currentSingleResult);
    if (modalSong) {
      renderModalExtras(modalSong);
      updateZipLabel();
    }
  });
});

copyLyricsBtn.addEventListener("click", async () => {
  const lyrics = (currentSingleResult?.extras?.lyrics || "").trim();
  if (!lyrics) return;
  try {
    await navigator.clipboard.writeText(lyrics);
    showToast(tr("lyrics.copied"));
  } catch {
    showToast(tr("lyrics.copyFailed"), "error");
  }
});

async function loadSingleSong(url, { autoplay = false } = {}) {
  if (!validateSunoUrl(url)) {
    setSingleStatus("status.invalid", null, "error");
    return null;
  }

  singleSubmitBtn.disabled = true;
  setSingleStatus("status.loading");
  singleResult.classList.add("hidden");
  currentSingleResult = null;
  resetExtrasUI();

  try {
    const song = await loadSong(url, (loaded, total) => {
      if (total) setSingleStatus("status.decrypting", { percent: Math.round((loaded / total) * 100) });
    });
    currentSingleResult = song;

    updateSingleHeader(song);
    songImage.src = song.image || "";
    songImage.style.display = song.image ? "block" : "none";

    setSingleStatus("status.loaded", null, "success");
    singleResult.classList.remove("hidden");

    const index = addToQueue(song);
    playerCard.classList.remove("hidden");
    if (queueIndex === -1 || !playerAudio.getAttribute("src")) {
      selectTrack(index, { autoplay });
    } else if (autoplay) {
      selectTrack(index, { autoplay: true });
    }

    void loadSingleExtras(song);
    return song;
  } catch (err) {
    setSingleStatus("status.error", { message: err.message }, "error");
    return null;
  } finally {
    singleSubmitBtn.disabled = false;
  }
}

singleForm.addEventListener("submit", (event) => {
  event.preventDefault();
  loadSingleSong($("singleUrl").value.trim());
});

// ============================================================
// Диалог скачивания
// ============================================================
function estimateSize(song, format) {
  const duration = Number(song.duration) || 0;
  if (format === "original") {
    const size = song.assets?.[0]?.blob?.size;
    return size ? humanSize(size) : "";
  }
  if (format === "mp3" && duration) return "≈ " + humanSize(duration * 24000);
  if (format === "wav" && duration) return "≈ " + humanSize(duration * 176400);
  return "";
}

function updateFormatSizes(song) {
  for (const card of formatCards) {
    const sizeEl = card.querySelector("[data-size]");
    if (sizeEl) sizeEl.textContent = estimateSize(song, card.dataset.format) || "—";
  }
}

function setFormat(format, remember = true) {
  if (!FORMAT_LABELS[format]) format = "mp3";
  selectedFormat = format;

  for (const card of formatCards) {
    const active = card.dataset.format === format;
    card.classList.toggle("selected", active);
    card.setAttribute("aria-checked", String(active));
  }

  formatHint.textContent = tr(FORMAT_HINTS[format]);
  modalDownloadLabel.textContent = tr("modal.download", { format: FORMAT_LABELS[format] });
  updateDownloadHint();

  if (remember) {
    try {
      localStorage.setItem("suno-format", format);
    } catch {
      /* ignore */
    }
  }
}

function extraAvailability(song) {
  const extras = song.extras;
  return {
    image: !!(extras && extras.image && extras.image.downloadUrl),
    lyrics: !!(extras && typeof extras.lyrics === "string" && extras.lyrics.trim()),
    video: !!(extras && extras.video && extras.video.downloadUrl)
  };
}

function renderModalExtras(song) {
  const has = extraAvailability(song);
  const extras = song.extras;

  for (const kind of Object.keys(modalExtraEls)) {
    const el = modalExtraEls[kind];
    const available = has[kind];
    const firstRender = el.dataset.init !== "1";

    el.disabled = !available;
    if (available && (firstRender || el.getAttribute("aria-pressed") !== "true")) {
      el.setAttribute("aria-pressed", "true");
    }
    if (!available) el.setAttribute("aria-pressed", "false");
    el.dataset.init = "1";

    const stateEl = el.querySelector("[data-state]");
    if (stateEl) stateEl.textContent = available ? tr("modal.inZip") : tr("modal.none");
  }

  if (extras?.image) {
    modalExtraFormats.image.textContent = String(extras.image.extension || "jpg").toUpperCase();
  } else {
    modalExtraFormats.image.textContent = tr("asset.unavailable");
  }

  if (extras?.video) {
    modalExtraFormats.video.textContent = String(extras.video.extension || "mp4").toUpperCase();
  } else {
    modalExtraFormats.video.textContent = tr("asset.unavailable");
  }

  if (extras?.lyrics) {
    const wordCount = extras.lyrics.trim().split(/\s+/).length;
    modalExtraFormats.lyrics.textContent = `${lyricsExportFormat.toUpperCase()} · ${tr("lyrics.words", { count: wordCount })}`;
  } else {
    modalExtraFormats.lyrics.textContent = tr("asset.unavailable");
  }

  const any = has.image || has.lyrics || has.video;
  extrasHint.textContent = extras
    ? any
      ? tr("modal.extrasPick")
      : tr("modal.extrasNone")
    : tr("modal.extrasLoading");
}

function pickedExtras(song) {
  const has = extraAvailability(song);
  return Object.keys(modalExtraEls).filter(
    (kind) => has[kind] && modalExtraEls[kind].getAttribute("aria-pressed") === "true"
  );
}

function updateZipLabel() {
  const song = modalSong;
  if (!song) return;
  const total = pickedExtras(song).length + 1;
  modalZipLabel.textContent = tr("modal.zipCount", { count: total, files: filesLabel(total) });
}

function openDownloadModal() {
  const song = currentSingleResult;
  if (!song) return;

  modalSong = song;
  modalBusy = false;
  lastFocusedElement = document.activeElement;
  setModalStatus(null);

  downloadModalCover.src = song.image || "";
  downloadModalCover.style.display = song.image ? "block" : "none";
  downloadModalTitle.textContent = song.title || tr("result.untitled");
  downloadModalMeta.textContent =
    (song.artist || song.sharerDisplayName || tr("result.unknownArtist")) + " · " + formatDuration(song.duration);

  modalDownloadBtn.disabled = false;
  modalZipBtn.disabled = false;

  setFormat(selectedFormat, false);
  updateFormatSizes(song);
  renderModalExtras(song);
  updateZipLabel();

  downloadModal.classList.remove("hidden");
  downloadModal.setAttribute("aria-hidden", "false");
  document.body.classList.add("modal-open");

  const activeCard = formatCards.find((card) => card.dataset.format === selectedFormat);
  requestAnimationFrame(() => activeCard?.focus());

  if (!song.extras) {
    void loadSingleExtras(song).then((extras) => {
      if (modalSong === song && extras) {
        renderModalExtras(song);
        updateZipLabel();
      }
    });
  }
}

function closeDownloadModal() {
  if (downloadModal.classList.contains("hidden")) return;
  downloadModal.classList.add("hidden");
  downloadModal.setAttribute("aria-hidden", "true");
  document.body.classList.remove("modal-open");
  modalSong = null;
  modalBusy = false;
  setModalStatus(null);
  if (lastFocusedElement && typeof lastFocusedElement.focus === "function") {
    lastFocusedElement.focus();
  }
  lastFocusedElement = null;
}

async function getAudioForFormat(song, format) {
  if (!song.formatCache) song.formatCache = {};
  if (song.formatCache[format]) return song.formatCache[format];

  const asset = song.assets[0];
  const rawBlob = asset.blob || (await (await fetch(asset.downloadUrl)).blob());
  const result = await convertAudio(rawBlob, format, asset.extension, {
    contentId: song.contentId,
    serverAudio: song.serverAudio
  });
  song.formatCache[format] = result;
  return result;
}

async function fetchAssetBlob(url) {
  const resp = await fetch(sameOriginMedia(url));
  if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
  const blob = await resp.blob();
  if (!blob.size) throw new Error("empty file");
  return blob;
}

function setModalBusy(busy) {
  modalBusy = busy;
  modalDownloadBtn.disabled = busy;
  modalZipBtn.disabled = busy;
  modalDownloadBtn.classList.toggle("is-loading", busy);
}

async function downloadSelectedAudio() {
  const song = modalSong;
  if (!song || modalBusy) return;

  setModalBusy(true);
  setModalStatus("modal.preparing", { format: FORMAT_LABELS[selectedFormat] });
  try {
    const { blob, ext, fallback } = await getAudioForFormat(song, selectedFormat);
    downloadBlob(blob, `${safeFilename(song.title)}.${ext}`);

    const card = formatCards.find((c) => c.dataset.format === selectedFormat);
    const sizeEl = card?.querySelector("[data-size]");
    if (sizeEl) sizeEl.textContent = humanSize(blob.size);

    if (fallback) {
      setModalStatus("modal.fallback", { ext }, "success");
      showToast(tr("toast.original", { ext }));
    } else {
      setModalStatus("modal.done", { ext, size: humanSize(blob.size) }, "success");
      showToast(tr("toast.downloaded", { format: FORMAT_LABELS[selectedFormat], size: humanSize(blob.size) }));
    }
    closeDownloadModal();
  } catch (err) {
    setModalStatus("modal.downloadError", { message: err.message }, "error");
    showToast(tr("toast.downloadFailed"), "error");
  } finally {
    setModalBusy(false);
  }
}

async function downloadZip() {
  const song = modalSong;
  if (!song || modalBusy) return;

  setModalBusy(true);
  setModalStatus("modal.zipBuilding");
  try {
    if (!song.extras) await loadSingleExtras(song);
    if (!song.extras) throw new Error(tr("modal.noExtras"));

    const base = safeFilename(song.title || "suno-song");
    const zip = new JSZip();
    const { blob, ext } = await getAudioForFormat(song, selectedFormat);
    zip.file(`${base}.${ext}`, blob);

    const extras = song.extras;
    const picked = pickedExtras(song);

    if (picked.includes("image")) {
      setModalStatus("modal.zipCover");
      const imageExt = String(extras.image.extension || "jpg").replace(/[^a-z0-9]/gi, "") || "jpg";
      zip.file(`${base} - cover.${imageExt}`, await fetchAssetBlob(extras.image.downloadUrl));
    }

    if (picked.includes("lyrics")) {
      const lyricsFile = buildLyricsFile(song, lyricsExportFormat);
      zip.file(`${base} - lyrics.${lyricsFile.ext}`, lyricsFile.blob);
    }

    if (picked.includes("video")) {
      setModalStatus("modal.zipVideo");
      const videoExt = String(extras.video.extension || "mp4").replace(/[^a-z0-9]/gi, "") || "mp4";
      zip.file(`${base} - video.${videoExt}`, await fetchAssetBlob(extras.video.downloadUrl));
    }

    setModalStatus("modal.zipPacking");
    const zipBlob = await zip.generateAsync({ type: "blob", compression: "STORE" });
    downloadBlob(zipBlob, `${base}.zip`);
    setModalStatus("modal.doneZip", { size: humanSize(zipBlob.size) }, "success");
    showToast(tr("toast.zipReady", { size: humanSize(zipBlob.size) }));
    closeDownloadModal();
  } catch (err) {
    setModalStatus("modal.zipError", { message: err.message }, "error");
    showToast(tr("toast.zipFailed"), "error");
  } finally {
    setModalBusy(false);
  }
}

formatCards.forEach((card, index) => {
  card.addEventListener("click", () => setFormat(card.dataset.format));
  card.addEventListener("keydown", (event) => {
    if (!["ArrowRight", "ArrowDown", "ArrowLeft", "ArrowUp"].includes(event.key)) return;
    event.preventDefault();
    const direction = event.key === "ArrowRight" || event.key === "ArrowDown" ? 1 : -1;
    const next = formatCards[(index + direction + formatCards.length) % formatCards.length];
    setFormat(next.dataset.format);
    next.focus();
  });
});

for (const el of Object.values(modalExtraEls)) {
  el.addEventListener("click", () => {
    if (el.disabled) return;
    const pressed = el.getAttribute("aria-pressed") === "true";
    el.setAttribute("aria-pressed", String(!pressed));
    el.querySelector("[data-state]").textContent = pressed ? tr("modal.skip") : tr("modal.inZip");
    updateZipLabel();
  });
}

downloadSingleBtn.addEventListener("click", openDownloadModal);
downloadModalClose.addEventListener("click", closeDownloadModal);
modalDownloadBtn.addEventListener("click", downloadSelectedAudio);
modalZipBtn.addEventListener("click", downloadZip);
downloadModal.addEventListener("click", (event) => {
  if (event.target === downloadModal) closeDownloadModal();
});
downloadModalCover.addEventListener("error", () => {
  downloadModalCover.style.display = "none";
});

// ============================================================
// Плеер
// ============================================================
const queue = [];
let queueIndex = -1;
let playerHistory = [];
let activePlaylist = "queue";
let isSeeking = false;

try {
  const savedHistory = JSON.parse(localStorage.getItem("suno-history") || "[]");
  if (Array.isArray(savedHistory)) playerHistory = savedHistory.filter((item) => item && item.url);
} catch {
  playerHistory = [];
}

function trackFromSong(song) {
  return {
    id: song.contentId || song.sourceUrl,
    title: song.title || tr("result.untitled"),
    artist: song.artist || song.sharerDisplayName || tr("result.unknownArtist"),
    image: song.image || "",
    duration: song.duration,
    blobUrl: song.assets?.[0]?.previewUrl || null,
    sourceUrl: song.sourceUrl,
    song,
    fallbackTried: false
  };
}

function addToQueue(song) {
  const id = song.contentId || song.sourceUrl;
  const existing = queue.findIndex((track) => track.id === id);
  if (existing >= 0) {
    queue[existing].song = song;
    queue[existing].blobUrl = song.assets?.[0]?.previewUrl || queue[existing].blobUrl;
    renderQueue();
    return existing;
  }
  queue.push(trackFromSong(song));
  renderQueue();
  return queue.length - 1;
}

function setPlayIcon(playing) {
  const iconPlay = playerPlay.querySelector(".icon-play");
  const iconPause = playerPlay.querySelector(".icon-pause");
  iconPlay?.classList.toggle("hidden", playing);
  iconPause?.classList.toggle("hidden", !playing);
  playerPlay.setAttribute("aria-label", tr(playing ? "player.pause" : "player.play"));
}

function updatePlayerNow() {
  const track = queueIndex >= 0 ? queue[queueIndex] : null;
  const eyebrow = document.querySelector(".player-eyebrow");
  if (eyebrow) eyebrow.classList.toggle("hidden", !track);
  if (track) {
    playerTitleEl.textContent = track.title;
    playerSubtitle.textContent = track.artist;
  } else {
    playerTitleEl.textContent = tr("player.emptyTitle");
    playerSubtitle.textContent = tr("player.emptySub");
  }
  setPlayIcon(!playerAudio.paused && !playerAudio.ended);
}

function selectTrack(index, { autoplay = false } = {}) {
  if (index < 0 || index >= queue.length) return;
  queueIndex = index;
  const track = queue[index];

  playerAudio.src = track.blobUrl || "";
  playerAudio.load();
  playerSeek.value = "0";
  playerCurrent.textContent = "0:00";
  playerDuration.textContent = formatDuration(track.duration);

  updatePlayerNow();
  renderQueue();

  if (autoplay) startPlayback();
}

function startPlayback() {
  const track = queue[queueIndex];
  if (!track) return;

  playerAudio
    .play()
    .then(() => {
      setPlayIcon(true);
      addHistory(track);
    })
    .catch(async () => {
      if (!track.fallbackTried && track.song) {
        track.fallbackTried = true;
        try {
          const { blob } = await getAudioForFormat(track.song, "mp3");
          track.blobUrl = URL.createObjectURL(blob);
          playerAudio.src = track.blobUrl;
          playerAudio.load();
          startPlayback();
          return;
        } catch (err) {
          console.warn("player fallback error:", err);
        }
      }
      showToast(tr("player.error"), "error");
    });
}

function togglePlayback() {
  if (queueIndex < 0 && queue.length) selectTrack(0);
  if (!playerAudio.getAttribute("src")) {
    showToast(tr("player.error"), "error");
    return;
  }
  if (playerAudio.paused) startPlayback();
  else playerAudio.pause();
}

function nextTrack(auto = false) {
  if (!queue.length) return;
  const next = queueIndex < 0 ? 0 : (queueIndex + 1) % queue.length;
  selectTrack(next, { autoplay: true });
}

function prevTrack() {
  if (!queue.length) return;
  if (playerAudio.currentTime > 3) {
    playerAudio.currentTime = 0;
    return;
  }
  const prev = queueIndex <= 0 ? queue.length - 1 : queueIndex - 1;
  selectTrack(prev, { autoplay: true });
}

function removeFromQueue(index) {
  if (index < 0 || index >= queue.length) return;
  const wasCurrent = index === queueIndex;
  queue.splice(index, 1);

  if (wasCurrent) {
    playerAudio.pause();
    if (queue.length) {
      queueIndex = Math.min(index, queue.length - 1);
      selectTrack(queueIndex);
    } else {
      queueIndex = -1;
      stopPlayer();
    }
  } else if (index < queueIndex) {
    queueIndex -= 1;
  }

  renderQueue();
  showToast(tr("player.removed"));
}

function stopPlayer() {
  playerAudio.pause();
  playerAudio.removeAttribute("src");
  playerAudio.load();
  playerSeek.value = "0";
  playerCurrent.textContent = "0:00";
  playerDuration.textContent = "0:00";
  updatePlayerNow();
}

function playerItem(track, index) {
  const li = document.createElement("li");
  li.className = "player-item" + (index === queueIndex ? " is-active" : "");
  li.tabIndex = 0;

  const cover = document.createElement("img");
  cover.className = "player-item-cover";
  cover.alt = "";
  if (track.image) cover.src = track.image;
  else cover.style.visibility = "hidden";

  const body = document.createElement("div");
  body.className = "player-item-body";

  const title = document.createElement("span");
  title.className = "player-item-title";
  title.textContent = track.title;

  const meta = document.createElement("span");
  meta.className = "player-item-meta";
  meta.textContent = track.artist;

  body.append(title, meta);

  const duration = document.createElement("span");
  duration.className = "player-item-duration";
  duration.textContent = formatDuration(track.duration);

  const remove = document.createElement("button");
  remove.type = "button";
  remove.className = "player-item-remove";
  remove.setAttribute("aria-label", "×");
  remove.textContent = "×";
  remove.addEventListener("click", (event) => {
    event.stopPropagation();
    removeFromQueue(index);
  });

  li.append(cover, body, duration, remove);
  li.addEventListener("click", () => selectTrack(index, { autoplay: true }));
  li.addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      selectTrack(index, { autoplay: true });
    }
  });

  return li;
}

function renderQueue() {
  queueCountEl.textContent = String(queue.length);
  playerQueueEl.innerHTML = "";

  if (!queue.length) {
    const li = document.createElement("li");
    li.className = "player-empty";
    li.textContent = tr("player.queueEmpty");
    playerQueueEl.appendChild(li);
    return;
  }

  queue.forEach((track, index) => {
    playerQueueEl.appendChild(playerItem(track, index));
  });
}

function addHistory(track) {
  const entry = {
    id: track.id,
    title: track.title,
    artist: track.artist,
    image: track.image,
    duration: track.duration,
    url: track.sourceUrl,
    at: Date.now()
  };
  playerHistory = playerHistory.filter((item) => item.id !== entry.id);
  playerHistory.unshift(entry);
  playerHistory = playerHistory.slice(0, 12);
  saveHistory();
  renderHistory();
}

function saveHistory() {
  try {
    localStorage.setItem("suno-history", JSON.stringify(playerHistory));
  } catch {
    /* ignore */
  }
}

function historyItem(entry, index) {
  const li = document.createElement("li");
  li.className = "player-item";
  li.tabIndex = 0;

  const cover = document.createElement("img");
  cover.className = "player-item-cover";
  cover.alt = "";
  if (entry.image) cover.src = entry.image;
  else cover.style.visibility = "hidden";

  const body = document.createElement("div");
  body.className = "player-item-body";

  const title = document.createElement("span");
  title.className = "player-item-title";
  title.textContent = entry.title || tr("result.untitled");

  const meta = document.createElement("span");
  meta.className = "player-item-meta";
  meta.textContent = entry.artist || tr("result.unknownArtist");

  body.append(title, meta);

  const duration = document.createElement("span");
  duration.className = "player-item-duration";
  duration.textContent = formatDuration(entry.duration);

  const remove = document.createElement("button");
  remove.type = "button";
  remove.className = "player-item-remove";
  remove.setAttribute("aria-label", "×");
  remove.textContent = "×";
  remove.addEventListener("click", (event) => {
    event.stopPropagation();
    playerHistory.splice(index, 1);
    saveHistory();
    renderHistory();
  });

  const play = () => {
    const liveIndex = queue.findIndex((track) => track.id === entry.id);
    if (liveIndex >= 0) {
      selectTrack(liveIndex, { autoplay: true });
      return;
    }
    document.querySelector('.tab-button[data-tab="single"]')?.click();
    $("singleUrl").value = entry.url;
    void loadSingleSong(entry.url, { autoplay: true });
  };

  li.append(cover, body, duration, remove);
  li.addEventListener("click", play);
  li.addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      play();
    }
  });

  return li;
}

function renderHistory() {
  playerHistoryEl.innerHTML = "";

  if (!playerHistory.length) {
    const li = document.createElement("li");
    li.className = "player-empty";
    li.textContent = tr("player.historyEmpty");
    playerHistoryEl.appendChild(li);
    return;
  }

  playerHistory.forEach((entry, index) => {
    playerHistoryEl.appendChild(historyItem(entry, index));
  });
}

function switchPlaylist(name) {
  activePlaylist = name;
  playerTabs.forEach((tab) => tab.classList.toggle("active", tab.dataset.ptab === name));
  playerQueueEl.classList.toggle("hidden", name !== "queue");
  playerHistoryEl.classList.toggle("hidden", name !== "history");
}

playerPlay.addEventListener("click", togglePlayback);
playerNext.addEventListener("click", () => nextTrack());
playerPrev.addEventListener("click", prevTrack);

playerAudio.addEventListener("play", () => setPlayIcon(true));
playerAudio.addEventListener("pause", () => setPlayIcon(false));
playerAudio.addEventListener("ended", () => nextTrack());
playerAudio.addEventListener("loadedmetadata", () => {
  playerDuration.textContent = formatDuration(playerAudio.duration);
});
playerAudio.addEventListener("timeupdate", () => {
  const duration = playerAudio.duration;
  if (!Number.isFinite(duration) || duration <= 0) return;
  if (!isSeeking) {
    playerSeek.value = String(Math.round((playerAudio.currentTime / duration) * 1000));
    playerCurrent.textContent = formatDuration(playerAudio.currentTime);
  }
});
playerSeek.addEventListener("pointerdown", () => {
  isSeeking = true;
});
playerSeek.addEventListener("pointerup", () => {
  isSeeking = false;
});
playerSeek.addEventListener("input", () => {
  isSeeking = true;
  const duration = playerAudio.duration;
  if (!Number.isFinite(duration) || duration <= 0) return;
  const time = (Number(playerSeek.value) / 1000) * duration;
  playerCurrent.textContent = formatDuration(time);
  playerAudio.currentTime = time;
});
playerSeek.addEventListener("change", () => {
  isSeeking = false;
});
playerAudio.addEventListener("volumechange", () => {
  playerMute.setAttribute("aria-label", tr(playerAudio.muted || playerAudio.volume === 0 ? "player.unmute" : "player.mute"));
});

playerVolume.addEventListener("input", () => {
  const value = Number(playerVolume.value) / 100;
  playerAudio.volume = value;
  playerAudio.muted = value === 0;
  try {
    localStorage.setItem("suno-volume", String(value));
  } catch {
    /* ignore */
  }
});

playerMute.addEventListener("click", () => {
  playerAudio.muted = !playerAudio.muted;
});

playerTabs.forEach((tab) => {
  tab.addEventListener("click", () => switchPlaylist(tab.dataset.ptab));
});

clearPlaylistBtn.addEventListener("click", () => {
  if (activePlaylist === "queue") {
    queue.length = 0;
    queueIndex = -1;
    stopPlayer();
    renderQueue();
    showToast(tr("player.clearedQueue"));
  } else {
    playerHistory = [];
    saveHistory();
    renderHistory();
    showToast(tr("player.clearedHistory"));
  }
});

const savedVolumeRaw = (() => {
  try {
    return localStorage.getItem("suno-volume");
  } catch {
    return null;
  }
})();
playerAudio.volume = savedVolumeRaw === null ? 0.8 : Math.min(1, Math.max(0, Number(savedVolumeRaw) || 0));
playerVolume.value = String(Math.round(playerAudio.volume * 100));

// ============================================================
// О нас
// ============================================================
function openAbout() {
  aboutLastFocus = document.activeElement;
  aboutModal.classList.remove("hidden");
  aboutModal.setAttribute("aria-hidden", "false");
  document.body.classList.add("modal-open");
  requestAnimationFrame(() => aboutClose.focus());
}

function closeAbout() {
  if (aboutModal.classList.contains("hidden")) return;
  aboutModal.classList.add("hidden");
  aboutModal.setAttribute("aria-hidden", "true");
  if (downloadModal.classList.contains("hidden")) {
    document.body.classList.remove("modal-open");
  }
  if (aboutLastFocus && typeof aboutLastFocus.focus === "function") {
    aboutLastFocus.focus();
  }
  aboutLastFocus = null;
}

aboutBtn.addEventListener("click", openAbout);
aboutClose.addEventListener("click", closeAbout);
aboutOkBtn.addEventListener("click", closeAbout);
aboutModal.addEventListener("click", (event) => {
  if (event.target === aboutModal) closeAbout();
});

// --- Клавиатура для модальных окон ---
function trapFocus(container, event) {
  const focusable = Array.from(container.querySelectorAll("button:not(:disabled), a[href]")).filter(
    (el) => el.offsetParent !== null
  );
  if (!focusable.length) return;
  const first = focusable[0];
  const last = focusable[focusable.length - 1];

  if (event.shiftKey && document.activeElement === first) {
    event.preventDefault();
    last.focus();
  } else if (!event.shiftKey && document.activeElement === last) {
    event.preventDefault();
    first.focus();
  }
}

document.addEventListener("keydown", (event) => {
  const openModal = !aboutModal.classList.contains("hidden")
    ? aboutModal
    : !downloadModal.classList.contains("hidden")
      ? downloadModal
      : null;
  if (!openModal) return;

  if (event.key === "Escape") {
    if (openModal === aboutModal) closeAbout();
    else closeDownloadModal();
    return;
  }

  if (event.key === "Tab") trapFocus(openModal, event);
});

// ============================================================
// Пакетная загрузка
// ============================================================
const bulkForm = $("bulkForm");
const bulkStatus = $("bulkStatus");
const bulkSubmitBtn = $("bulkSubmitBtn");
const bulkList = $("bulkList");
const bulkProgressContainer = $("bulkProgressContainer");
const bulkProgressBar = $("bulkProgressBar");
const bulkProgressText = $("bulkProgressText");

bulkForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const raw = $("bulkUrls").value.trim();
  const urls = raw.split("\n").map((line) => line.trim()).filter(Boolean).slice(0, 20);

  if (!urls.length) {
    setBulkStatus("bulk.noLinks", null, "error");
    return;
  }

  const invalid = urls.find((url) => !validateSunoUrl(url));
  if (invalid) {
    setBulkStatus("bulk.invalid", { url: invalid }, "error");
    return;
  }

  const format = $("bulkFormat").value;
  bulkSubmitBtn.disabled = true;
  setBulkStatus("bulk.processing");
  bulkList.innerHTML = "";
  bulkProgressContainer.classList.remove("hidden");

  const results = [];
  let completed = 0;

  for (let i = 0; i < urls.length; i++) {
    const li = document.createElement("li");
    li.className = "bulk-track-item";
    const label = document.createElement("span");
    label.textContent = `${i + 1}. ${new URL(urls[i]).pathname}`;
    const state = document.createElement("span");
    state.className = "track-state";
    state.textContent = tr("bulk.waiting");
    li.append(label, state);
    bulkList.appendChild(li);
  }

  for (let i = 0; i < urls.length; i++) {
    const li = bulkList.children[i];
    const state = li.querySelector(".track-state");
    try {
      state.textContent = tr("bulk.loadingTrack");
      const song = await loadSong(urls[i]);
      const asset = song.assets[0];
      const blob = asset.blob || (await (await fetch(asset.downloadUrl)).blob());
      state.textContent = tr("bulk.converting");
      const { blob: outBlob, ext, fallback } = await convertAudio(blob, format, asset.extension, {
        contentId: song.contentId,
        serverAudio: song.serverAudio
      });
      results.push({
        name: `${String(i + 1).padStart(2, "0")} - ${safeFilename(song.title || "suno-song")}.${ext}`,
        blob: outBlob
      });
      state.textContent = fallback ? tr("bulk.original", { ext }) : tr("bulk.done");
      state.style.color = "#3fb950";
    } catch (err) {
      state.textContent = tr("bulk.error", { message: err.message });
      state.style.color = "#f85149";
    }
    completed++;
    bulkProgressBar.style.width = `${(completed / urls.length) * 100}%`;
    bulkProgressText.textContent = tr("bulk.progress", { done: completed, total: urls.length });
  }

  if (results.length) {
    setBulkStatus("bulk.zipBuilding", { done: results.length, total: urls.length }, "success");
    const zip = new JSZip();
    results.forEach((r) => zip.file(r.name, r.blob));
    const zipBlob = await zip.generateAsync({ type: "blob" });
    downloadBlob(zipBlob, "suno-downloader-2026.zip");
    setBulkStatus("bulk.zipDone", null, "success");
  } else {
    setBulkStatus("bulk.allFailed", null, "error");
  }

  bulkSubmitBtn.disabled = false;
});

// ============================================================
// Инициализация
// ============================================================
document.querySelectorAll(".lang-btn").forEach((btn) => {
  btn.addEventListener("click", () => setLang(btn.dataset.lang));
});

switchPlaylist("queue");
if (playerHistory.length) playerCard.classList.remove("hidden");
applyI18n();
