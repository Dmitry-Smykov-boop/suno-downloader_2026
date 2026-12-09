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
    "steps.three.desc": "По отдельности или всё сразу одним ZIP-архивом.",

    "library.save": "В библиотеку",
    "library.saved": "В библиотеке",
    "library.added": "Добавлено в библиотеку",
    "library.removed": "Удалено из библиотеки",
    "library.search": "Поиск по библиотеке",
    "library.favorites": "Избранное",
    "library.empty": "Библиотека пока пуста",
    "library.noResults": "Ничего не найдено",
    "library.cleared": "Библиотека очищена",
    "library.favOn": "Добавлено в избранное",
    "library.favOff": "Убрано из избранного",
    "player.library": "Библиотека",

    "studios.title": "Творческая мастерская",
    "studios.subtitle": "Обложка, обработка звука и клип — из загруженного трека",
    "studios.cover.title": "Cover Studio",
    "studios.cover.desc": "Редактор обложек: текст, размер, JPG/PNG",
    "studios.audio.title": "Audio Studio",
    "studios.audio.desc": "Обрезка, фейды, громкость и экспорт",
    "studios.video.title": "Music Video Studio",
    "studios.video.desc": "Клип из песни с обложкой и текстом",
    "studio.needSong": "Сначала загрузите песню во вкладке «Одна песня».",
    "studio.ready": "Готово",

    "cover.studio.title": "Редактор обложки",
    "cover.studio.lead": "Добавьте название и исполнителя, измените размер и сохраните готовую обложку.",
    "cover.preview": "Предпросмотр",
    "cover.songTitle": "Название песни",
    "cover.artist": "Исполнитель",
    "cover.size": "Размер",
    "cover.size.square3000": "1:1 · 3000×3000",
    "cover.size.square1000": "1:1 · 1000×1000",
    "cover.size.landscape": "16:9 · 1920×1080",
    "cover.size.story": "9:16 · 1080×1920",
    "cover.position": "Позиция текста",
    "cover.position.bottom": "Снизу",
    "cover.position.center": "По центру",
    "cover.position.top": "Сверху",
    "cover.darken": "Затемнение",
    "cover.upload": "Своя обложка",
    "cover.uploadHint": "JPG или PNG",
    "cover.saved": "Обложка сохранена: {format}",
    "cover.exportError": "Не удалось сохранить обложку: {message}",

    "audio.studio.title": "Обработка аудио",
    "audio.studio.lead": "Обрежьте трек, добавьте плавные фейды и сохраните WAV или MP3.",
    "audio.studio.loading": "Загружаем аудио…",
    "audio.studio.start": "Начало",
    "audio.studio.end": "Конец",
    "audio.studio.fadeIn": "Фейд-ин, с",
    "audio.studio.fadeOut": "Фейд-аут, с",
    "audio.studio.gain": "Громкость",
    "audio.studio.preview": "Прослушать",
    "audio.studio.previewing": "Прослушивание…",
    "audio.studio.decoding": "Декодируем аудио…",
    "audio.studio.processing": "Обрабатываем…",
    "audio.studio.ready": "Готово к экспорту",
    "audio.studio.done": "Сохранено: {format} · {size}",
    "audio.studio.error": "Не удалось обработать аудио: {message}",
    "audio.studio.tooShort": "Выберите диапазон длиннее 0,5 секунды.",
    "audio.studio.noAudio": "Не удалось декодировать аудио в браузере.",
    "audio.studio.previewError": "Не удалось воспроизвести результат.",

    "video.studio.title": "Клип из песни",
    "video.studio.lead": "Обложка, название и живая анимация — готовый клип можно сохранить в WebM.",
    "video.songTitle": "Название",
    "video.artist": "Исполнитель",
    "video.style": "Стиль",
    "video.style.bars": "Эквалайзер",
    "video.style.vinyl": "Винил",
    "video.style.waves": "Волны",
    "video.duration": "Длительность",
    "video.duration.full": "Полная",
    "video.lyrics": "Показывать текст песни",
    "video.preview": "Предпросмотр",
    "video.render": "Создать видео",
    "video.stop": "Остановить",
    "video.note": "Экспорт идёт в WebM (видео + звук) и занимает время, равное длительности ролика.",
    "video.studio.preparing": "Готовим запись…",
    "video.studio.recording": "Записываем видео… {time}",
    "video.studio.done": "Видео сохранено: {size}",
    "video.studio.error": "Не удалось создать видео: {message}",
    "video.studio.unsupported": "Браузер не поддерживает запись видео.",
    "video.studio.stopped": "Запись остановлена",
    "video.studio.previewing": "Предпросмотр — без записи",

    "zip.pro.eyebrow": "ZIP PRO",
    "zip.pro.title": "Полноценный архив",
    "zip.pro.lead": "Аудио, обложка, текст, видео и служебные файлы — в одной аккуратной папке.",
    "zip.pro.audio": "Формат аудио",
    "zip.pro.lyrics": "Формат текста",
    "zip.pro.metadataHint": "Название, автор, ссылка",
    "zip.pro.readmeHint": "Описание архива",
    "zip.pro.folder": "Папка с названием",
    "zip.pro.folderHint": "Всё внутри одной папки",
    "zip.pro.build": "Собрать ZIP PRO",
    "zip.pro.cancel": "Отмена",
    "zip.pro.preparing": "Готовим ZIP PRO…",
    "zip.pro.cover": "Добавляем обложку…",
    "zip.pro.video": "Добавляем видео…",
    "zip.pro.packing": "Упаковываем архив…",
    "zip.pro.done": "ZIP PRO готов · {size}",
    "zip.pro.error": "Не удалось собрать ZIP PRO: {message}",
    "zip.pro.nothing": "Выберите хотя бы один файл.",
    "zip.pro.added": "Добавлено в ZIP PRO: {count}",

    "download.retry": "Повторная попытка…",
    "download.failed": "Не удалось скачать файл: {message}",
    "download.saved": "Сохранено: {name} · {size}"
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
    "steps.three.desc": "One by one or everything at once in a ZIP archive.",

    "library.save": "Save to library",
    "library.saved": "In library",
    "library.added": "Added to the library",
    "library.removed": "Removed from the library",
    "library.search": "Search the library",
    "library.favorites": "Favorites",
    "library.empty": "Your library is empty",
    "library.noResults": "Nothing found",
    "library.cleared": "Library cleared",
    "library.favOn": "Added to favorites",
    "library.favOff": "Removed from favorites",
    "player.library": "Library",

    "studios.title": "Creative studio",
    "studios.subtitle": "Cover art, audio editing and a music video — from the loaded track",
    "studios.cover.title": "Cover Studio",
    "studios.cover.desc": "Cover editor: text, size, JPG/PNG",
    "studios.audio.title": "Audio Studio",
    "studios.audio.desc": "Trim, fades, gain and export",
    "studios.video.title": "Music Video Studio",
    "studios.video.desc": "A music video with cover and lyrics",
    "studio.needSong": "Load a song in the “Single song” tab first.",
    "studio.ready": "Done",

    "cover.studio.title": "Cover editor",
    "cover.studio.lead": "Add the title and artist, pick a size and save the finished cover.",
    "cover.preview": "Preview",
    "cover.songTitle": "Song title",
    "cover.artist": "Artist",
    "cover.size": "Size",
    "cover.size.square3000": "1:1 · 3000×3000",
    "cover.size.square1000": "1:1 · 1000×1000",
    "cover.size.landscape": "16:9 · 1920×1080",
    "cover.size.story": "9:16 · 1080×1920",
    "cover.position": "Text position",
    "cover.position.bottom": "Bottom",
    "cover.position.center": "Center",
    "cover.position.top": "Top",
    "cover.darken": "Darkening",
    "cover.upload": "Custom cover",
    "cover.uploadHint": "JPG or PNG",
    "cover.saved": "Cover saved: {format}",
    "cover.exportError": "Could not save the cover: {message}",

    "audio.studio.title": "Audio editing",
    "audio.studio.lead": "Trim the track, add smooth fades and export WAV or MP3.",
    "audio.studio.loading": "Loading audio…",
    "audio.studio.start": "Start",
    "audio.studio.end": "End",
    "audio.studio.fadeIn": "Fade in, s",
    "audio.studio.fadeOut": "Fade out, s",
    "audio.studio.gain": "Gain",
    "audio.studio.preview": "Preview",
    "audio.studio.previewing": "Playing…",
    "audio.studio.decoding": "Decoding audio…",
    "audio.studio.processing": "Processing…",
    "audio.studio.ready": "Ready to export",
    "audio.studio.done": "Saved: {format} · {size}",
    "audio.studio.error": "Could not process the audio: {message}",
    "audio.studio.tooShort": "Select a range longer than 0.5 seconds.",
    "audio.studio.noAudio": "Could not decode the audio in this browser.",
    "audio.studio.previewError": "Could not play the result.",

    "video.studio.title": "Song music video",
    "video.studio.lead": "Cover art, title and live animation — save the finished clip as WebM.",
    "video.songTitle": "Title",
    "video.artist": "Artist",
    "video.style": "Style",
    "video.style.bars": "Equalizer",
    "video.style.vinyl": "Vinyl",
    "video.style.waves": "Waves",
    "video.duration": "Duration",
    "video.duration.full": "Full",
    "video.lyrics": "Show song lyrics",
    "video.preview": "Preview",
    "video.render": "Create video",
    "video.stop": "Stop",
    "video.note": "Export is WebM (video + audio) and takes as long as the clip duration.",
    "video.studio.preparing": "Preparing the recording…",
    "video.studio.recording": "Recording video… {time}",
    "video.studio.done": "Video saved: {size}",
    "video.studio.error": "Could not create the video: {message}",
    "video.studio.unsupported": "This browser does not support video recording.",
    "video.studio.stopped": "Recording stopped",
    "video.studio.previewing": "Preview — not recording",

    "zip.pro.eyebrow": "ZIP PRO",
    "zip.pro.title": "The complete archive",
    "zip.pro.lead": "Audio, cover, lyrics, video and metadata — in one tidy folder.",
    "zip.pro.audio": "Audio format",
    "zip.pro.lyrics": "Lyrics format",
    "zip.pro.metadataHint": "Title, artist, source link",
    "zip.pro.readmeHint": "Archive description",
    "zip.pro.folder": "Folder with the title",
    "zip.pro.folderHint": "Everything inside one folder",
    "zip.pro.build": "Build ZIP PRO",
    "zip.pro.cancel": "Cancel",
    "zip.pro.preparing": "Preparing ZIP PRO…",
    "zip.pro.cover": "Adding cover art…",
    "zip.pro.video": "Adding video…",
    "zip.pro.packing": "Packing the archive…",
    "zip.pro.done": "ZIP PRO ready · {size}",
    "zip.pro.error": "Could not build ZIP PRO: {message}",
    "zip.pro.nothing": "Select at least one file.",
    "zip.pro.added": "Added to ZIP PRO: {count}",

    "download.retry": "Retrying…",
    "download.failed": "Could not download the file: {message}",
    "download.saved": "Saved: {name} · {size}"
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

const saveToLibraryBtn = $("saveToLibraryBtn");
const saveToLibraryLabel = $("saveToLibraryLabel");
const libraryCountEl = $("libraryCount");
const libraryTools = $("libraryTools");
const librarySearch = $("librarySearch");
const libraryFavBtn = $("libraryFavBtn");
const playerLibraryEl = $("playerLibrary");
const studioCards = Array.from(document.querySelectorAll(".studio-card"));

const zipProModal = $("zipProModal");
const zipProClose = $("zipProClose");
const zipProCancelBtn = $("zipProCancelBtn");
const zipProBuildBtn = $("zipProBuildBtn");
const zipProStatus = $("zipProStatus");
const zipProFormat = $("zipProFormat");
const zipProLyrics = $("zipProLyrics");
const zipProCover = $("zipProCover");
const zipProLyricsCheck = $("zipProLyricsCheck");
const zipProVideo = $("zipProVideo");
const zipProMetadata = $("zipProMetadata");
const zipProReadme = $("zipProReadme");
const zipProFolder = $("zipProFolder");
const zipProCoverHint = $("zipProCoverHint");
const zipProLyricsHint = $("zipProLyricsHint");
const zipProVideoHint = $("zipProVideoHint");

const coverStudioModal = $("coverStudioModal");
const coverStudioClose = $("coverStudioClose");
const coverCanvas = $("coverCanvas");
const coverTitleInput = $("coverTitleInput");
const coverArtistInput = $("coverArtistInput");
const coverSize = $("coverSize");
const coverPosition = $("coverPosition");
const coverOverlay = $("coverOverlay");
const coverUpload = $("coverUpload");
const coverDownloadJpg = $("coverDownloadJpg");
const coverDownloadPng = $("coverDownloadPng");
const coverStudioStatus = $("coverStudioStatus");

const audioStudioModal = $("audioStudioModal");
const audioStudioClose = $("audioStudioClose");
const audioStudioCover = $("audioStudioCover");
const audioStudioSongTitle = $("audioStudioSongTitle");
const audioStudioSongArtist = $("audioStudioSongArtist");
const audioStudioSongDuration = $("audioStudioSongDuration");
const audioWaveform = $("audioWaveform");
const audioWaveformLoading = $("audioWaveformLoading");
const trimStart = $("trimStart");
const trimEnd = $("trimEnd");
const trimStartLabel = $("trimStartLabel");
const trimEndLabel = $("trimEndLabel");
const audioFadeIn = $("audioFadeIn");
const audioFadeOut = $("audioFadeOut");
const audioGain = $("audioGain");
const audioGainLabel = $("audioGainLabel");
const audioPreviewBtn = $("audioPreviewBtn");
const audioWavBtn = $("audioWavBtn");
const audioMp3Btn = $("audioMp3Btn");
const audioStudioStatus = $("audioStudioStatus");
const audioStudioPreview = $("audioStudioPreview");

const videoStudioModal = $("videoStudioModal");
const videoStudioClose = $("videoStudioClose");
const videoCanvas = $("videoCanvas");
const videoTitleInput = $("videoTitleInput");
const videoArtistInput = $("videoArtistInput");
const videoStyle = $("videoStyle");
const videoDuration = $("videoDuration");
const videoLyricsCheck = $("videoLyricsCheck");
const videoPreviewBtn = $("videoPreviewBtn");
const videoRenderBtn = $("videoRenderBtn");
const videoStopBtn = $("videoStopBtn");
const videoStudioStatus = $("videoStudioStatus");
const videoStudioAudio = $("videoStudioAudio");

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

let library = [];
let libraryQuery = "";
let libraryFavOnly = false;

let zipProSong = null;
let zipProBusy = false;

let coverStudioSong = null;
let coverStudioImage = null;
let coverStudioUploadUrl = null;

let audioStudioSong = null;
let audioStudioBuffer = null;
let audioStudioProcessedBlob = null;
let audioStudioBusy = false;

let videoStudioSong = null;
let videoStudioImage = null;
let videoStudioFrame = 0;
let videoStudioRaf = 0;
let videoStudioAudioCtx = null;
let videoStudioRecorder = null;
let videoStudioChunks = [];
let videoStudioRecording = false;
let videoStudioStartedAt = 0;
let videoStudioStopTimer = 0;
let videoStudioPreviewing = false;

try {
  const savedLibrary = JSON.parse(localStorage.getItem("suno-library") || "[]");
  if (Array.isArray(savedLibrary)) {
    library = savedLibrary.filter((item) => item && item.id && item.url);
  }
} catch {
  library = [];
}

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
// Библиотека
// ============================================================
function libraryId(song) {
  return song.contentId || song.sourceUrl;
}

function saveLibrary() {
  try {
    localStorage.setItem("suno-library", JSON.stringify(library));
  } catch {
    /* ignore */
  }
}

function libraryHas(songOrId) {
  const id = typeof songOrId === "string" ? songOrId : libraryId(songOrId);
  return library.some((entry) => entry.id === id);
}

function songToLibraryEntry(song) {
  return {
    id: libraryId(song),
    title: song.title || tr("result.untitled"),
    artist: song.artist || song.sharerDisplayName || tr("result.unknownArtist"),
    image: song.image || "",
    duration: Number(song.duration) || 0,
    url: song.sourceUrl,
    favorite: false,
    addedAt: Date.now(),
  };
}

function addSongToLibrary(song) {
  if (!song) return;
  const id = libraryId(song);
  if (libraryHas(id)) {
    removeFromLibrary(id);
    return;
  }
  library.unshift(songToLibraryEntry(song));
  saveLibrary();
  renderLibrary();
  refreshLibraryButton();
  showToast(tr("library.added"));
}

function removeFromLibrary(id) {
  library = library.filter((entry) => entry.id !== id);
  saveLibrary();
  renderLibrary();
  refreshLibraryButton();
}

function toggleLibraryFavorite(id) {
  const entry = library.find((item) => item.id === id);
  if (!entry) return;
  entry.favorite = !entry.favorite;
  saveLibrary();
  renderLibrary();
  showToast(tr(entry.favorite ? "library.favOn" : "library.favOff"));
}

function refreshLibraryButton() {
  if (!saveToLibraryBtn || !saveToLibraryLabel) return;
  const saved = currentSingleResult ? libraryHas(currentSingleResult) : false;
  saveToLibraryBtn.classList.toggle("is-saved", saved);
  saveToLibraryBtn.setAttribute("aria-pressed", String(saved));
  saveToLibraryLabel.textContent = tr(saved ? "library.saved" : "library.save");
  const icon = saveToLibraryBtn.querySelector(".btn-icon");
  if (icon) icon.textContent = saved ? "★" : "☆";
}

// ============================================================
// Медиа и загрузки
// ============================================================
function proxiedMediaUrl(url) {
  if (!url) return "";
  try {
    const parsed = new URL(url, window.location.origin);
    if (parsed.pathname === "/api/media") return parsed.pathname + parsed.search;
    if (parsed.origin === window.location.origin) return parsed.href;
    return "/api/media?url=" + encodeURIComponent(parsed.href);
  } catch {
    return url;
  }
}

async function fetchBlobWithRetry(url, { attempts = 3, timeout = 25000 } = {}) {
  let lastError = null;
  for (let attempt = 0; attempt < attempts; attempt++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeout);
    try {
      const resp = await fetch(proxiedMediaUrl(url), { signal: controller.signal });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const blob = await resp.blob();
      if (!blob.size) throw new Error("empty file");
      return blob;
    } catch (err) {
      lastError = err;
      if (attempt < attempts - 1) {
        await new Promise((resolve) => setTimeout(resolve, 350 * (attempt + 1)));
      }
    } finally {
      clearTimeout(timer);
    }
  }
  throw lastError || new Error("download failed");
}

function loadImageViaProxy(url) {
  return new Promise((resolve, reject) => {
    if (!url) {
      reject(new Error("no image"));
      return;
    }
    const img = new Image();
    img.onload = () => resolve(img);
    img.onerror = () => reject(new Error("image load failed"));
    img.src = proxiedMediaUrl(url);
  });
}

function dataUrlToBlob(dataUrl) {
  const [head, body] = dataUrl.split(",");
  const mime = /data:([^;]+)/.exec(head)?.[1] || "application/octet-stream";
  const binary = atob(body);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return new Blob([bytes], { type: mime });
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
  renderLibrary();
  refreshLibraryButton();
  updatePlayerNow();

  if (zipProSong) updateZipProAvailability(zipProSong);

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

async function downloadExtra(kind) {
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
  const filename = `${safeFilename(song.title)} - ${label}.${ext}`;

  try {
    const blob = await fetchBlobWithRetry(asset.downloadUrl, { attempts: 3, timeout: 60000 });
    downloadBlob(blob, filename);
    showToast(tr("download.saved", { name: filename, size: humanSize(blob.size) }));
  } catch (err) {
    // Последняя попытка — отдать ссылку браузеру напрямую.
    const link = document.createElement("a");
    link.href = proxiedMediaUrl(asset.downloadUrl);
    link.download = filename;
    link.rel = "noopener";
    document.body.appendChild(link);
    link.click();
    link.remove();
    showToast(tr("download.failed", { message: err.message }), "error");
  }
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
    refreshLibraryButton();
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
  const rawBlob = asset.blob || (await fetchBlobWithRetry(asset.downloadUrl, { attempts: 3, timeout: 90000 }));
  const result = await convertAudio(rawBlob, format, asset.extension, {
    contentId: song.contentId,
    serverAudio: song.serverAudio
  });
  song.formatCache[format] = result;
  return result;
}

async function fetchAssetBlob(url) {
  return fetchBlobWithRetry(url, { attempts: 3, timeout: 60000 });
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

function playLibraryEntry(entry) {
  const liveIndex = queue.findIndex((track) => track.id === entry.id);
  if (liveIndex >= 0) {
    selectTrack(liveIndex, { autoplay: true });
    return;
  }
  document.querySelector('.tab-button[data-tab="single"]')?.click();
  $("singleUrl").value = entry.url;
  void loadSingleSong(entry.url, { autoplay: true });
}

function libraryItem(entry) {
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

  const like = document.createElement("button");
  like.type = "button";
  like.className = "player-item-like" + (entry.favorite ? " is-fav" : "");
  like.setAttribute("aria-label", tr(entry.favorite ? "library.favOff" : "library.favOn"));
  like.setAttribute("aria-pressed", String(!!entry.favorite));
  like.textContent = "★";
  like.addEventListener("click", (event) => {
    event.stopPropagation();
    toggleLibraryFavorite(entry.id);
  });

  const remove = document.createElement("button");
  remove.type = "button";
  remove.className = "player-item-remove";
  remove.setAttribute("aria-label", "×");
  remove.textContent = "×";
  remove.addEventListener("click", (event) => {
    event.stopPropagation();
    removeFromLibrary(entry.id);
    showToast(tr("library.removed"));
  });

  const play = () => playLibraryEntry(entry);
  li.append(cover, body, duration, like, remove);
  li.addEventListener("click", play);
  li.addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      play();
    }
  });

  return li;
}

function renderLibrary() {
  if (!playerLibraryEl) return;
  if (libraryCountEl) libraryCountEl.textContent = String(library.length);

  const query = libraryQuery.trim().toLowerCase();
  const filtered = library.filter((entry) => {
    if (libraryFavOnly && !entry.favorite) return false;
    if (!query) return true;
    return `${entry.title || ""} ${entry.artist || ""}`.toLowerCase().includes(query);
  });

  playerLibraryEl.innerHTML = "";

  if (!library.length) {
    const li = document.createElement("li");
    li.className = "player-empty";
    li.textContent = tr("library.empty");
    playerLibraryEl.appendChild(li);
    return;
  }

  if (!filtered.length) {
    const li = document.createElement("li");
    li.className = "player-empty";
    li.textContent = tr("library.noResults");
    playerLibraryEl.appendChild(li);
    return;
  }

  filtered.forEach((entry) => {
    playerLibraryEl.appendChild(libraryItem(entry));
  });
}

function switchPlaylist(name) {
  activePlaylist = name;
  playerTabs.forEach((tab) => tab.classList.toggle("active", tab.dataset.ptab === name));
  playerQueueEl.classList.toggle("hidden", name !== "queue");
  playerHistoryEl.classList.toggle("hidden", name !== "history");
  playerLibraryEl.classList.toggle("hidden", name !== "library");
  libraryTools.classList.toggle("hidden", name !== "library");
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
  } else if (activePlaylist === "history") {
    playerHistory = [];
    saveHistory();
    renderHistory();
    showToast(tr("player.clearedHistory"));
  } else {
    library = [];
    saveLibrary();
    renderLibrary();
    refreshLibraryButton();
    showToast(tr("library.cleared"));
  }
});

librarySearch.addEventListener("input", () => {
  libraryQuery = librarySearch.value;
  renderLibrary();
});

libraryFavBtn.addEventListener("click", () => {
  libraryFavOnly = !libraryFavOnly;
  libraryFavBtn.classList.toggle("is-active", libraryFavOnly);
  libraryFavBtn.setAttribute("aria-pressed", String(libraryFavOnly));
  renderLibrary();
});

saveToLibraryBtn.addEventListener("click", () => {
  if (currentSingleResult) addSongToLibrary(currentSingleResult);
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
if (playerHistory.length || library.length) playerCard.classList.remove("hidden");
applyI18n();


// ============================================================
// Studio tools: functional handlers (Cover / Audio / Music Video / ZIP PRO)
// ============================================================
function showStudioModal(modal) {
  if (!modal) return;
  modal.classList.remove("hidden");
  modal.setAttribute("aria-hidden", "false");
  document.body.classList.add("modal-open");
}
function hideStudioModal(modal) {
  if (!modal) return;
  modal.classList.add("hidden");
  modal.setAttribute("aria-hidden", "true");
  const anyOpen = [aboutModal, downloadModal, zipProModal, coverStudioModal, audioStudioModal, videoStudioModal]
    .some((el) => el && !el.classList.contains("hidden"));
  if (!anyOpen) document.body.classList.remove("modal-open");
}
function studioStatus(el, message, error = false) {
  if (!el) return;
  el.textContent = message || "";
  el.classList.toggle("error", !!error);
  el.classList.toggle("success", !!message && !error);
}
function studioSong() {
  return currentSingleResult || modalSong || null;
}
function studioImageUrl(song) {
  return song?.extras?.image?.downloadUrl || song?.image || "";
}
function loadImage(src) {
  return new Promise((resolve, reject) => {
    if (!src) return reject(new Error("У этой песни нет обложки."));
    const img = new Image();
    img.crossOrigin = "anonymous";
    img.onload = () => resolve(img);
    img.onerror = () => reject(new Error("Не удалось загрузить изображение обложки."));
    img.src = src;
  });
}
function coverDimensions() {
  const sizes = {
    square3000: [3000, 3000], square1000: [1000, 1000],
    landscape: [1920, 1080], story: [1080, 1920]
  };
  return sizes[coverSize.value] || sizes.square3000;
}
function drawCoverPreview() {
  if (!coverCanvas) return;
  const ctx = coverCanvas.getContext("2d");
  const w = coverCanvas.width, h = coverCanvas.height;
  ctx.clearRect(0, 0, w, h);
  if (coverStudioImage) {
    const scale = Math.max(w / coverStudioImage.width, h / coverStudioImage.height);
    const sw = w / scale, sh = h / scale;
    ctx.drawImage(coverStudioImage, (coverStudioImage.width-sw)/2, (coverStudioImage.height-sh)/2, sw, sh, 0, 0, w, h);
  } else {
    const g = ctx.createLinearGradient(0, 0, w, h);
    g.addColorStop(0, "#ff6a3d"); g.addColorStop(.52, "#7c5cff"); g.addColorStop(1, "#101426");
    ctx.fillStyle = g; ctx.fillRect(0, 0, w, h);
    for (let i=0;i<18;i++) {
      ctx.beginPath(); ctx.arc((i*97)%w, (i*151)%h, 18+(i%5)*13, 0, Math.PI*2);
      ctx.fillStyle = `rgba(255,255,255,${.025+(i%4)*.012})`; ctx.fill();
    }
  }
  const shade = Number(coverOverlay.value || 0)/100;
  const grad = ctx.createLinearGradient(0, 0, 0, h);
  grad.addColorStop(0, `rgba(0,0,0,${shade*.45})`);
  grad.addColorStop(1, `rgba(0,0,0,${shade})`);
  ctx.fillStyle = grad; ctx.fillRect(0,0,w,h);
  const title = coverTitleInput.value.trim();
  const artist = coverArtistInput.value.trim();
  const pos = coverPosition.value;
  const y = pos === "top" ? h*.19 : pos === "center" ? h*.55 : h*.78;
  ctx.textAlign = "center"; ctx.textBaseline = "middle";
  ctx.shadowColor = "rgba(0,0,0,.65)"; ctx.shadowBlur = 14;
  ctx.fillStyle = "#fff";
  ctx.font = `800 ${Math.round(w*.075)}px Arial`;
  const maxWidth = w*.84;
  const words = (title || "YOUR SONG").split(/\s+/);
  let lines=[], line="";
  for (const word of words) {
    const test = line ? `${line} ${word}` : word;
    if (ctx.measureText(test).width > maxWidth && line) { lines.push(line); line=word; } else line=test;
  }
  if (line) lines.push(line);
  const lineH = w*.09;
  lines.slice(0,3).forEach((v,i)=>ctx.fillText(v,w/2,y+i*lineH));
  ctx.shadowBlur = 5; ctx.font = `600 ${Math.round(w*.032)}px Arial`;
  if (artist) ctx.fillText(artist,w/2,y+Math.min(lines.length,3)*lineH+w*.045);
  ctx.shadowBlur = 0;
}
async function openCoverStudio() {
  const song = studioSong();
  if (!song) { showToast("Сначала загрузите песню.", "error"); return; }
  coverTitleInput.value = song.title || "";
  coverArtistInput.value = song.artist || song.sharerDisplayName || "";
  coverStudioImage = null;
  coverUpload.value = "";
  studioStatus(coverStudioStatus, "");
  try {
    await loadSingleExtras(song);
    const src = studioImageUrl(song);
    if (src) coverStudioImage = await loadImage(src);
  } catch (e) { console.warn("Cover Studio image:", e); }
  drawCoverPreview();
  showStudioModal(coverStudioModal);
}
function exportCover(type) {
  try {
    const [w,h] = coverDimensions();
    const out = document.createElement("canvas"); out.width=w; out.height=h;
    const ctx = out.getContext("2d");
    if (coverStudioImage) {
      const scale=Math.max(w/coverStudioImage.width,h/coverStudioImage.height);
      const sw=w/scale,sh=h/scale;
      ctx.drawImage(coverStudioImage,(coverStudioImage.width-sw)/2,(coverStudioImage.height-sh)/2,sw,sh,0,0,w,h);
    } else {
      const g=ctx.createLinearGradient(0,0,w,h);g.addColorStop(0,"#ff6a3d");g.addColorStop(.52,"#7c5cff");g.addColorStop(1,"#101426");ctx.fillStyle=g;ctx.fillRect(0,0,w,h);
    }
    const shade=Number(coverOverlay.value||0)/100,overlay=ctx.createLinearGradient(0,0,0,h);
    overlay.addColorStop(0,`rgba(0,0,0,${shade*.45})`);overlay.addColorStop(1,`rgba(0,0,0,${shade})`);ctx.fillStyle=overlay;ctx.fillRect(0,0,w,h);
    const title=coverTitleInput.value.trim(),artist=coverArtistInput.value.trim(),pos=coverPosition.value;
    const y=pos==="top"?h*.19:pos==="center"?h*.55:h*.78;ctx.textAlign="center";ctx.textBaseline="middle";ctx.fillStyle="#fff";ctx.shadowColor="rgba(0,0,0,.7)";ctx.shadowBlur=Math.max(8,w*.012);
    ctx.font=`800 ${Math.round(w*.075)}px Arial`;const max=w*.84;let lines=[],line="";
    for(const word of (title||"YOUR SONG").split(/\s+/)){const test=line?`${line} ${word}`:word;if(ctx.measureText(test).width>max&&line){lines.push(line);line=word;}else line=test;}if(line)lines.push(line);
    const lineH=w*.09;lines.slice(0,3).forEach((v,i)=>ctx.fillText(v,w/2,y+i*lineH));
    if(artist){ctx.font=`600 ${Math.round(w*.032)}px Arial`;ctx.fillText(artist,w/2,y+Math.min(lines.length,3)*lineH+w*.045,max);}
    ctx.shadowBlur=0;
    out.toBlob((blob) => {
      if (!blob) return studioStatus(coverStudioStatus,"Не удалось создать файл.",true);
      downloadBlob(blob, `${safeFilename(coverTitleInput.value || "cover")}.${type}`);
      studioStatus(coverStudioStatus, `Обложка сохранена: ${w}×${h} ${type.toUpperCase()}.`);
    }, type === "jpg" ? "image/jpeg" : "image/png", .94);
  } catch(e) { studioStatus(coverStudioStatus,e.message,true); }
}
coverTitleInput.addEventListener("input", drawCoverPreview);
coverArtistInput.addEventListener("input", drawCoverPreview);
coverSize.addEventListener("change", drawCoverPreview);
coverPosition.addEventListener("change", drawCoverPreview);
coverOverlay.addEventListener("input", drawCoverPreview);
coverUpload.addEventListener("change", async () => {
  const file=coverUpload.files?.[0]; if(!file) return;
  if (!file.type.startsWith("image/")) return studioStatus(coverStudioStatus,"Выберите изображение JPG или PNG.",true);
  try { coverStudioImage=await loadImage(URL.createObjectURL(file)); drawCoverPreview(); studioStatus(coverStudioStatus,"Своя обложка загружена."); }
  catch(e){studioStatus(coverStudioStatus,e.message,true);}
});
coverDownloadJpg.addEventListener("click",()=>exportCover("jpg"));
coverDownloadPng.addEventListener("click",()=>exportCover("png"));

// Audio Studio: decoded PCM editing with trim, gain and fades.
async function openAudioStudio() {
  const song=studioSong(); if(!song){showToast("Сначала загрузите песню.","error");return;}
  audioStudioSong=song; audioStudioBusy=true; audioStudioBuffer=null;
  audioStudioSongTitle.textContent=song.title||"Без названия";
  audioStudioSongArtist.textContent=song.artist||song.sharerDisplayName||"";
  audioStudioCover.src=studioImageUrl(song)||"";
  audioStudioSongDuration.textContent=formatDuration(song.duration);
  audioWaveformLoading.classList.remove("hidden"); studioStatus(audioStudioStatus,"Декодируем аудио…");
  showStudioModal(audioStudioModal);
  try {
    const a=song.assets?.[0]; const blob=a?.blob || await fetchBlobWithRetry(a.downloadUrl,{attempts:3,timeout:90000});
    const Ctx=window.AudioContext||window.webkitAudioContext; const ctx=new Ctx();
    audioStudioBuffer=await ctx.decodeAudioData(await blob.arrayBuffer()); await ctx.close();
    trimStart.value=0; trimEnd.value=1000; audioFadeIn.value=0; audioFadeOut.value=0; audioGain.value=100;
    audioGainLabel.textContent="100%"; updateAudioTrimLabels(); drawAudioWaveform();
    studioStatus(audioStudioStatus,"Аудио готово к обработке.");
  } catch(e){studioStatus(audioStudioStatus,`Не удалось открыть аудио: ${e.message}`,true);}
  finally{audioStudioBusy=false;audioWaveformLoading.classList.add("hidden");}
}
function selectedAudioRange(){
  if(!audioStudioBuffer)return [0,0];
  const d=audioStudioBuffer.duration;
  let start=d*Number(trimStart.value)/1000, end=d*Number(trimEnd.value)/1000;
  if(end-start<.15){end=Math.min(d,start+.15);start=Math.max(0,end-.15);}
  return [start,end];
}
function updateAudioTrimLabels(){
  if(!audioStudioBuffer)return;
  const [a,b]=selectedAudioRange(); trimStartLabel.textContent=formatDuration(a);trimEndLabel.textContent=formatDuration(b);
}
function drawAudioWaveform(){
  const c=audioWaveform,ctx=c.getContext("2d");ctx.clearRect(0,0,c.width,c.height);
  if(!audioStudioBuffer)return;
  const data=audioStudioBuffer.getChannelData(0), step=Math.max(1,Math.floor(data.length/c.width));
  ctx.strokeStyle="#ff7b72";ctx.lineWidth=1;ctx.beginPath();
  for(let x=0;x<c.width;x++){let peak=0;for(let j=0;j<step;j++)peak=Math.max(peak,Math.abs(data[x*step+j]||0));const y=peak*(c.height*.43);ctx.moveTo(x,c.height/2-y);ctx.lineTo(x,c.height/2+y);}
  ctx.stroke();
}
function renderProcessedAudio(){
  const src=audioStudioBuffer;if(!src)throw new Error("Сначала загрузите аудио.");
  const [start,end]=selectedAudioRange(),rate=src.sampleRate,from=Math.floor(start*rate),to=Math.floor(end*rate),length=Math.max(1,to-from);
  const channels=Math.min(src.numberOfChannels,2), out=new AudioBuffer({length,numberOfChannels:channels,sampleRate:rate});
  const fi=Math.max(0,Math.min(10,Number(audioFadeIn.value)||0)),fo=Math.max(0,Math.min(10,Number(audioFadeOut.value)||0)),gain=Number(audioGain.value)/100;
  for(let ch=0;ch<channels;ch++){
    const input=src.getChannelData(ch), output=out.getChannelData(ch);
    for(let i=0;i<length;i++){
      const t=i/rate;let fade=1;
      if(fi>0&&t<fi)fade=Math.min(fade,t/fi);
      const remain=(length-1-i)/rate;if(fo>0&&remain<fo)fade=Math.min(fade,remain/fo);
      output[i]=Math.max(-1,Math.min(1,input[from+i]*gain*fade));
    }
  }
  return out;
}
function audioBufferToWav(buffer){
  const channels=buffer.numberOfChannels,frames=buffer.length,rate=buffer.sampleRate;
  const dataSize=frames*channels*2,ab=new ArrayBuffer(44+dataSize),v=new DataView(ab);
  const write=(o,s)=>[...s].forEach((c,i)=>v.setUint8(o+i,c.charCodeAt(0)));
  write(0,"RIFF");v.setUint32(4,36+dataSize,true);write(8,"WAVE");write(12,"fmt ");v.setUint32(16,16,true);v.setUint16(20,1,true);v.setUint16(22,channels,true);v.setUint32(24,rate,true);v.setUint32(28,rate*channels*2,true);v.setUint16(32,channels*2,true);v.setUint16(34,16,true);write(36,"data");v.setUint32(40,dataSize,true);
  let offset=44;for(let i=0;i<frames;i++)for(let ch=0;ch<channels;ch++){const x=Math.max(-1,Math.min(1,buffer.getChannelData(ch)[i]));v.setInt16(offset,x<0?x*32768:x*32767,true);offset+=2;}
  return new Blob([ab],{type:"audio/wav"});
}
async function exportAudioStudio(format){
  if(audioStudioBusy||!audioStudioBuffer)return;
  audioStudioBusy=true;
  try{
    studioStatus(audioStudioStatus,"Обрабатываем аудио…");
    const b=renderProcessedAudio();let blob,ext;
    if(format==="wav"){blob=audioBufferToWav(b);ext="wav";}
    else{blob=await encodeMp3(b);ext="mp3";}
    downloadBlob(blob,`${safeFilename(audioStudioSong?.title||"audio")}-edited.${ext}`);
    studioStatus(audioStudioStatus,`Готово: ${humanSize(blob.size)}.`);
  }catch(e){studioStatus(audioStudioStatus,e.message,true);}
  finally{audioStudioBusy=false;}
}
[trimStart,trimEnd].forEach(el=>el.addEventListener("input",updateAudioTrimLabels));
audioGain.addEventListener("input",()=>audioGainLabel.textContent=`${audioGain.value}%`);
audioWavBtn.addEventListener("click",()=>exportAudioStudio("wav"));
audioMp3Btn.addEventListener("click",()=>exportAudioStudio("mp3"));
audioPreviewBtn.addEventListener("click",()=>{
  try{const b=audioBufferToWav(renderProcessedAudio());const u=URL.createObjectURL(b);audioStudioPreview.src=u;audioStudioPreview.classList.remove("hidden");audioStudioPreview.play().catch(()=>{});}
  catch(e){studioStatus(audioStudioStatus,e.message,true);}
});

// Music Video Studio: canvas animation + WebM recording using browser MediaRecorder.
async function openVideoStudio(){
  const song=studioSong();if(!song){showToast("Сначала загрузите песню.","error");return;}
  videoStudioSong=song;videoTitleInput.value=song.title||"";videoArtistInput.value=song.artist||song.sharerDisplayName||"";
  try{await loadSingleExtras(song);videoStudioImage=await loadImage(studioImageUrl(song));}catch(e){videoStudioImage=null;}
  showStudioModal(videoStudioModal);drawMusicVideoFrame(0);
}
function drawMusicVideoFrame(seconds){
  if(!videoCanvas)return;const c=videoCanvas,ctx=c.getContext("2d"),w=c.width,h=c.height;
  const g=ctx.createLinearGradient(0,0,w,h);g.addColorStop(0,"#17132f");g.addColorStop(.55,"#31204d");g.addColorStop(1,"#070b18");ctx.fillStyle=g;ctx.fillRect(0,0,w,h);
  if(videoStudioImage){const s=Math.max(w/videoStudioImage.width,h/videoStudioImage.height);const sw=w/s,sh=h/s;ctx.globalAlpha=.38;ctx.drawImage(videoStudioImage,(videoStudioImage.width-sw)/2,(videoStudioImage.height-sh)/2,sw,sh,0,0,w,h);ctx.globalAlpha=1;}
  ctx.fillStyle="rgba(0,0,0,.42)";ctx.fillRect(0,0,w,h);
  const style=videoStyle.value;
  if(style==="vinyl"){ctx.save();ctx.translate(w*.5,h*.43);ctx.rotate(seconds*.4);ctx.strokeStyle="rgba(255,255,255,.55)";for(let r=75;r<220;r+=18){ctx.beginPath();ctx.arc(0,0,r,0,Math.PI*2);ctx.stroke();}ctx.fillStyle="#d8b8ff";ctx.beginPath();ctx.arc(0,0,40,0,Math.PI*2);ctx.fill();ctx.restore();}
  else if(style==="waves"){ctx.strokeStyle="#ff8b76";ctx.lineWidth=5;for(let k=0;k<4;k++){ctx.beginPath();for(let x=0;x<=w;x+=8){const y=h*.43+Math.sin(x*.012+seconds*2+k)*25*(1+k*.35);if(x===0)ctx.moveTo(x,y);else ctx.lineTo(x,y);}ctx.stroke();}}
  else{for(let i=0;i<48;i++){const bh=35+Math.abs(Math.sin(seconds*2+i*.63))*170;ctx.fillStyle=`hsla(${(i*9+seconds*30)%360},85%,68%,.85)`;ctx.fillRect(w*.12+i*w*.76/48,h*.72-bh,w*.76/48-5,bh);}}
  ctx.textAlign="center";ctx.fillStyle="#fff";ctx.shadowColor="#000";ctx.shadowBlur=14;ctx.font="bold 54px Arial";ctx.fillText(videoTitleInput.value||"YOUR SONG",w/2,h*.84,w*.82);
  ctx.font="28px Arial";ctx.fillText(videoArtistInput.value||"",w/2,h*.91,w*.8);ctx.shadowBlur=0;
}
let videoPreviewRaf=0;
function startVideoPreview(){
  cancelAnimationFrame(videoPreviewRaf);const start=performance.now();
  const tick=now=>{drawMusicVideoFrame((now-start)/1000);videoPreviewRaf=requestAnimationFrame(tick);};videoPreviewRaf=requestAnimationFrame(tick);
}
videoPreviewBtn.addEventListener("click",startVideoPreview);
[videoTitleInput,videoArtistInput,videoStyle].forEach(el=>el.addEventListener("input",()=>drawMusicVideoFrame(0)));
videoRenderBtn.addEventListener("click",async()=>{
  if(!videoStudioSong||!window.MediaRecorder||!videoCanvas.captureStream)return studioStatus(videoStudioStatus,"Запись WebM не поддерживается этим браузером.",true);
  videoRenderBtn.disabled=true;videoStopBtn.classList.remove("hidden");studioStatus(videoStudioStatus,"Создаём видео… не закрывайте окно.");
  try{
    const audioAsset=videoStudioSong.assets?.[0];const audioBlob=audioAsset?.blob||await fetchBlobWithRetry(audioAsset.downloadUrl,{attempts:3,timeout:90000});
    const Ctx=window.AudioContext||window.webkitAudioContext;const ctx=new Ctx();const decoded=await ctx.decodeAudioData(await audioBlob.arrayBuffer());
    const source=ctx.createBufferSource();source.buffer=decoded;const dest=ctx.createMediaStreamDestination();source.connect(dest);
    const stream=videoCanvas.captureStream(30);dest.stream.getAudioTracks().forEach(t=>stream.addTrack(t));
    const mime=["video/webm;codecs=vp9,opus","video/webm;codecs=vp8,opus","video/webm"].find(t=>MediaRecorder.isTypeSupported(t))||"";
    const recorder=new MediaRecorder(stream,mime?{mimeType:mime}:undefined),chunks=[];
    videoStudioRecorder=recorder;
    recorder.ondataavailable=e=>{if(e.data.size)chunks.push(e.data);};
    const limit=videoDuration.value==="full"?decoded.duration:Math.min(decoded.duration,Number(videoDuration.value)||30);
    let elapsed=0;const start=performance.now();
    const draw=()=>{elapsed=(performance.now()-start)/1000;drawMusicVideoFrame(elapsed);if(elapsed<limit&&recorder.state==="recording")requestAnimationFrame(draw);};
    recorder.onstop=async()=>{try{const blob=new Blob(chunks,{type:"video/webm"});downloadBlob(blob,`${safeFilename(videoStudioSong.title||"music-video")}.webm`);studioStatus(videoStudioStatus,`Видео готово: ${humanSize(blob.size)}.`);}finally{stream.getTracks().forEach(t=>t.stop());await ctx.close();videoRenderBtn.disabled=false;videoStopBtn.classList.add("hidden");videoStudioRecorder=null;}};
    recorder.start(500);source.start();requestAnimationFrame(draw);setTimeout(()=>{if(recorder.state==="recording")recorder.stop();},limit*1000);
  }catch(e){studioStatus(videoStudioStatus,e.message,true);videoRenderBtn.disabled=false;videoStopBtn.classList.add("hidden");}
});
videoStopBtn.addEventListener("click",()=>{videoStudioRecorder?.stop?.();});
videoStudioClose.addEventListener("click",()=>{cancelAnimationFrame(videoPreviewRaf);if(videoStudioRecorder?.state==="recording")videoStudioRecorder.stop();hideStudioModal(videoStudioModal);});
coverStudioClose.addEventListener("click",()=>hideStudioModal(coverStudioModal));
audioStudioClose.addEventListener("click",()=>{audioStudioPreview.pause();hideStudioModal(audioStudioModal);});
studioCards.forEach(card=>card.addEventListener("click",()=>{
  const key=card.dataset.studio;
  if(key==="cover")void openCoverStudio();
  else if(key==="audio")void openAudioStudio();
  else if(key==="video")void openVideoStudio();
}));

// ZIP PRO collects all available assets plus optional metadata and README.
async function openZipPro(){
  zipProSong=studioSong();if(!zipProSong){showToast("Сначала загрузите песню.","error");return;}
  showStudioModal(zipProModal);studioStatus(zipProStatus,"Проверяем дополнительные файлы…");
  await loadSingleExtras(zipProSong);updateZipProAvailability(zipProSong);
  studioStatus(zipProStatus,"Выберите файлы и нажмите «Собрать ZIP PRO».");
}
function updateZipProAvailability(song){
  const ex=song?.extras||{};
  zipProCover.disabled=!ex.image;zipProLyricsCheck.disabled=!ex.lyrics;zipProVideo.disabled=!ex.video;
  zipProCoverHint.textContent=ex.image?"Доступна":"Нет файла";
  zipProLyricsHint.textContent=ex.lyrics?"Доступен":"Нет файла";
  zipProVideoHint.textContent=ex.video?"Доступно":"Нет файла";
}
async function buildZipPro(){
  const song=zipProSong;if(!song||zipProBusy)return;
  zipProBusy=true;zipProBuildBtn.disabled=true;
  try{
    await loadSingleExtras(song);const base=safeFilename(song.title||"suno-song");const zip=new JSZip();
    const folder=zipProFolder.checked?zip.folder(base):zip;
    studioStatus(zipProStatus,"Подготавливаем аудио…");
    const audio=await getAudioForFormat(song,zipProFormat.value);folder.file(`${base}.${audio.ext}`,audio.blob);
    if(zipProCover.checked&&song.extras?.image){studioStatus(zipProStatus,"Добавляем обложку…");const ex=song.extras.image;folder.file(`${base}-cover.${ex.extension||"jpg"}`,await fetchAssetBlob(ex.downloadUrl));}
    if(zipProLyricsCheck.checked&&song.extras?.lyrics){const l=buildLyricsFile(song,zipProLyrics.value);folder.file(`${base}-lyrics.${l.ext}`,l.blob);}
    if(zipProVideo.checked&&song.extras?.video){studioStatus(zipProStatus,"Добавляем видео…");const ex=song.extras.video;folder.file(`${base}-video.${ex.extension||"mp4"}`,await fetchAssetBlob(ex.downloadUrl));}
    if(zipProMetadata.checked)folder.file("metadata.json",JSON.stringify({title:song.title,artist:song.artist||song.sharerDisplayName||"",duration:song.duration,sourceUrl:song.sourceUrl,createdAt:new Date().toISOString()},null,2));
    if(zipProReadme.checked)folder.file("README.txt",`Suno Downloader ZIP PRO\n\nНазвание: ${song.title||""}\nИсполнитель: ${song.artist||song.sharerDisplayName||""}\nФормат аудио: ${zipProFormat.value.toUpperCase()}\n\nФайлы включены по выбору пользователя. Таймкоды LRC/SRT могут быть приблизительными.\n`);
    studioStatus(zipProStatus,"Упаковываем архив…");
    const blob=await zip.generateAsync({type:"blob",compression:"DEFLATE",compressionOptions:{level:5}});
    downloadBlob(blob,`${base}-PRO.zip`);studioStatus(zipProStatus,`ZIP PRO готов: ${humanSize(blob.size)}.`);
  }catch(e){studioStatus(zipProStatus,e.message,true);}
  finally{zipProBusy=false;zipProBuildBtn.disabled=false;}
}
zipProBuildBtn.addEventListener("click",buildZipPro);
zipProClose.addEventListener("click",()=>hideStudioModal(zipProModal));
zipProCancelBtn.addEventListener("click",()=>hideStudioModal(zipProModal));
modalZipBtn.removeEventListener?.("click",downloadZip);
modalZipBtn.addEventListener("click",()=>{closeDownloadModal();void openZipPro();});
