# Suno Downloader 2026

Веб-приложение для скачивания музыки из Suno по ссылке. Node.js/Express-бэкенд
проксирует запросы к `api.downloadsuno.com` и обходит CORS, фронтенд лежит в `public/`.

## Деплой на Render

### Вариант 1 — Blueprint (рекомендуется)

1. Загрузите проект в репозиторий GitHub/GitLab.
2. В Render откройте **New → Blueprint** и выберите репозиторий.
3. Render прочитает `render.yaml`, соберёт `Dockerfile` и запустит сервис.
4. После деплоя приложение будет доступно по адресу вида
   `https://suno-downloader-2026.onrender.com`.

### Вариант 2 — вручную

1. **New → Web Service** → подключите репозиторий.
2. Language/Runtime: **Docker**.
3. Dockerfile Path: `./Dockerfile`.
4. Health Check Path: `/healthz`.
5. Нажмите **Create Web Service**.

Render сам передаёт переменную `PORT`, `server.js` её слушает и биндится на `0.0.0.0`.

## Локальный запуск

Через Docker:

```bash
docker build -t suno-downloader .
docker run --rm -p 3000:3000 -e PORT=3000 suno-downloader
```

Без Docker:

```bash
npm ci
npm start
```

Приложение откроется на `http://localhost:3000`.

## Особенности бесплатного тарифа Render

- Сервис засыпает после ~15 минут без запросов и холодно стартует при следующем.
- Нет постоянного диска — приложению он и не нужен: файлы не сохраняются на сервере,
  аудио скачивается сразу в браузер.
- `api.downloadsuno.com` может ограничивать запросы с IP дата-центров. Если запросы
  начинают падать с 403/429, попробуйте платный инстанс с другим регионом.

## Эндпоинты бэкенда

| Метод | Путь | Назначение |
| --- | --- | --- |
| GET | `/healthz` | Проверка состояния (health check Render) |
| GET | `/api/audio-source?url=...` | Метаданные для ссылок `/hook/...` |
| POST | `/api/song-info` | Информация о песне |
| POST | `/api/rights` | Ключи для расшифровки аудио |
| GET | `/api/audio-file?content_id=...` | Зашифрованный аудиофайл |
| GET | `/api/prepared-audio?id=...&format=...` | Готовое аудио |
| GET | `/api/resolve?url=...` | Разрешение ссылки |
