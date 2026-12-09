// Бэкенд для suno-downloader_2026
// Проксирует запросы к API downloadsuno.com и отдаёт готовый аудиофайл,
// чтобы обойти CORS в браузере. Готов к деплою на Render (Docker).

const express = require("express");
const cors = require("cors");
const axios = require("axios");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;
const HOST = "0.0.0.0";

// Render работает за обратным прокси
app.set("trust proxy", 1);

app.use(cors());
app.use(express.json({ limit: "50mb" }));
app.use(express.static(path.join(__dirname, "public")));

const API_ORIGIN = "https://api.downloadsuno.com";

// Проверка состояния для Render / Docker healthcheck
app.get("/healthz", (req, res) => {
  res.status(200).json({ ok: true, uptime: process.uptime() });
});

// Прокси: получить audio-source для ссылок /hook/...
app.get("/api/audio-source", async (req, res) => {
  try {
    const { url } = req.query;
    if (!url) {
      return res.status(400).json({ error: "url required" });
    }

    const response = await axios.get(
      `${API_ORIGIN}/api/audio-source?url=${encodeURIComponent(url)}`,
      {
        headers: {
          Accept: "application/json",
          "User-Agent":
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
        },
        timeout: 30000,
      }
    );

    res.json(response.data);
  } catch (err) {
    console.error("audio-source error:", err.message);
    const status = err.response ? err.response.status : 500;
    res.status(status).json({
      error: err.response?.data?.error || err.message || "Audio source request failed",
    });
  }
});

// Прокси: получить инфо о песне (аналог /api/song-info)
app.post("/api/song-info", async (req, res) => {
  try {
    const { url } = req.body;
    if (!url || typeof url !== "string") {
      return res.status(400).json({ error: "url required" });
    }

    // парсим страницу downloadsuno.com для получения контента (если нужно)
    // здесь уходим напрямую к их API
    const response = await axios.post(
      `${API_ORIGIN}/api/song-info`,
      { url },
      {
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          "User-Agent":
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
        },
        timeout: 30000,
      }
    );

    res.json(response.data);
  } catch (err) {
    console.error("song-info error:", err.message);
    const status = err.response ? err.response.status : 500;
    res.status(status).json({
      error: err.response?.data?.error || err.message || "Song info request failed",
    });
  }
});

// Прокси: получить права на аудио (аналог /api/rights)
app.post("/api/rights", async (req, res) => {
  try {
    const { content_params } = req.body;
    if (!content_params) {
      return res.status(400).json({ error: "content_params required" });
    }

    const response = await axios.post(
      `${API_ORIGIN}/api/rights`,
      { content_params },
      {
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          "User-Agent":
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
        },
        timeout: 30000,
      }
    );

    res.json(response.data);
  } catch (err) {
    console.error("rights error:", err.message);
    const status = err.response ? err.response.status : 500;
    res.status(status).json({
      error: err.response?.data?.error || err.message || "Rights request failed",
    });
  }
});

// Прокси: скачать аудиофайл (аналог /api/audio-file?content_id=...)
app.get("/api/audio-file", async (req, res) => {
  try {
    const { content_id } = req.query;
    if (!content_id) {
      return res.status(400).json({ error: "content_id required" });
    }

    const response = await axios.get(
      `${API_ORIGIN}/api/audio-file?content_id=${encodeURIComponent(content_id)}`,
      {
        responseType: "arraybuffer",
        headers: {
          Accept: "*/*",
          "User-Agent":
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
        },
        timeout: 60000,
      }
    );

    const contentType =
      response.headers["content-type"] || "application/octet-stream";
    res.set("Content-Type", contentType);
    res.set("Access-Control-Allow-Origin", "*");
    res.send(response.data);
  } catch (err) {
    console.error("audio-file error:", err.message);
    const status = err.response ? err.response.status : 500;
    res.status(status).json({
      error: err.response?.data?.error || err.message || "Audio file request failed",
    });
  }
});

// Прокси: медиа (обложки, видео) по подписанному token из /api/resolve
app.get("/api/media", async (req, res) => {
  try {
    const response = await axios.get(`${API_ORIGIN}${req.originalUrl}`, {
      responseType: "stream",
      timeout: 120000,
      maxContentLength: 500 * 1024 * 1024,
      maxBodyLength: 500 * 1024 * 1024,
      validateStatus: () => true,
      headers: {
        Accept: req.headers.accept || "*/*",
        "User-Agent":
          "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
        ...(req.headers.range ? { Range: req.headers.range } : {}),
      },
    });

    res.status(response.status);
    for (const header of [
      "content-type",
      "content-length",
      "cache-control",
      "content-range",
      "accept-ranges",
      "etag",
      "last-modified",
    ]) {
      const value = response.headers[header];
      if (value) res.set(header, value);
    }
    res.set("Access-Control-Allow-Origin", "*");

    response.data.on("error", (err) => {
      console.error("media stream error:", err.message);
      res.destroy(err);
    });
    response.data.pipe(res);
  } catch (err) {
    console.error("media error:", err.message);
    if (!res.headersSent) {
      res.status(err.response ? err.response.status : 502).json({
        error: err.response?.data?.error || err.message || "Media request failed",
      });
    } else {
      res.destroy();
    }
  }
});

// Прокси: prepared-audio (оригинал)
app.get("/api/prepared-audio", async (req, res) => {
  try {
    const { id, format } = req.query;
    if (!id) {
      return res.status(400).json({ error: "id required" });
    }

    const response = await axios.get(
      `${API_ORIGIN}/api/prepared-audio?id=${encodeURIComponent(id)}&format=${format || "original"}`,
      {
        responseType: "arraybuffer",
        headers: {
          Accept: "*/*",
          "User-Agent":
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
        },
        timeout: 60000,
      }
    );

    res.set("Content-Type", response.headers["content-type"] || "audio/mp4");
    res.set("Access-Control-Allow-Origin", "*");
    res.send(response.data);
  } catch (err) {
    console.error("prepared-audio error:", err.message);
    const status = err.response ? err.response.status : 500;
    res.status(status).json({
      error: err.response?.data?.error || err.message || "Prepared audio request failed",
    });
  }
});

// Прокси: resolve для пакетной загрузки
app.get("/api/resolve", async (req, res) => {
  try {
    const { url } = req.query;
    if (!url) {
      return res.status(400).json({ error: "url required" });
    }

    const response = await axios.get(`${API_ORIGIN}/api/resolve?url=${encodeURIComponent(url)}`, {
      headers: {
        Accept: "application/json",
        "User-Agent":
          "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
      },
      timeout: 30000,
    });

    res.json(response.data);
  } catch (err) {
    console.error("resolve error:", err.message);
    const status = err.response ? err.response.status : 500;
    res.status(status).json({
      error: err.response?.data?.error || err.message || "Resolve request failed",
    });
  }
});

// Статическая страница
app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

const server = app.listen(PORT, HOST, () => {
  console.log(`Suno downloader server running on http://${HOST}:${PORT}`);
});

// Корректное завершение при редеплое на Render
for (const signal of ["SIGINT", "SIGTERM"]) {
  process.on(signal, () => {
    console.log(`${signal} received, shutting down...`);
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(1), 10000).unref();
  });
}
