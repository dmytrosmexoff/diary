# Дневник дня: магазин приложений для Umbrel

Этот репозиторий — сообщество-магазин для Umbrel OS с приложением «Дневник дня».

## Структура
- `umbrel-app-store.yml` — описание магазина
- `diary-umbrel/` — приложение (манифест, compose, иконка)
- `diary-umbrel/server/` — исходный код сервера и страница приложения
- `.github/workflows/build-image.yml` — сборка образа сервера и публикация в ghcr.io

## Как опубликовать
1. Замени `dmytrosmexoff` на свой логин GitHub во всех файлах (`umbrel-app.yml`, `docker-compose.yml`).
   В compose логин пиши маленькими буквами.
2. Загрузи репозиторий на GitHub.
3. Создай тег версии: `git tag v1.0.0 && git push --tags`. Workflow соберёт образ
   для amd64 и arm64 и опубликует его в ghcr.io.
4. В GitHub открой пакет `diary-umbrel-server` и сделай его публичным
   (Package settings → Change visibility → Public).

## Как установить в Umbrel
Umbrel → App Store → значок «...» → Community App Stores → вставить
`https://github.com/dmytrosmexoff/diary` → Add. Затем установить «Дневник дня».

## Первый запуск
Задать логин, основной пароль, запасной пароль, затем подключить 2FA в приложении-аутентификаторе.

## Важно
`APP_SECRET` берётся из `APP_SEED` Umbrel. Не меняй его после первой настройки.
