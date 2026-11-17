# Happwner для Linux (Arch / CachyOS)

Клиент **Happwner** для Linux со всеми возможностями Android-приложения и дополнительной поддержкой **скачивания JSON серверов**.

Включает в себя:
1. **Графическое GUI-приложение** (`happwner-gui`) — современный интерфейс на GTK4 + Libadwaita с поддержкой системных тем, быстрой вставкой, кнопкой **«Скачать JSON»**, генератором HWID и управлением службой Моста.
2. **Консольную CLI-утилиту** (`happwner` / `hpwnr`) — сверхбыструю утилиту на Rust для дешифровки, шифрования, конвертации, скачивания JSON и запуска фоновой службы Моста.

---

## Возможности

* 🔓 **Дешифровка ссылок**:
  * `happ://crypt`, `crypt2`, `crypt3`, `crypt4`, `crypt5` (включая новые salted+XOR и старые legacy форматы).
  * `v2raytun://crypt/` (ключи `crypt3`, `crypt4`, `key3`).
  * Ссылки-обертки: `happ://add/`, `v2raytun://import/`, `incy://add/`, `incy://import/` и встроенные в HTTP(S).
* 🔒 **Шифрование ссылок**: обратно в форматы `happ://crypt*` и `v2raytun://crypt/`.
* ⚡ **Запрос подписок**:
  * Подмена `X-HWID` при запросе подписки.
  * Выбор `User-Agent` (Happ/4.6.0, INCY/3.7.0, v2raytun/android, произвольный).
  * Автоматическая расшифровка AES-128-GCM ответа сервера (ключи `key01`–`key10`).
* 💾 **Скачивание и экспорт JSON серверов (Новая функция)**:
  * Кнопка **«Скачать JSON»** в GUI для сохранения чистого форматированного JSON в файл (`.json`).
  * Флаги CLI `--save-json <файл.json>` и аргумент `json` для вывода форматированного JSON в stdout.
  * Поддержка форматов: исходный Xray JSON, единый Sing-Box JSON, или чистый массив серверов (`outbounds`).
* 🔄 **Конвертация профилей**:
  * Xray JSON → URI-ссылки (`vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://`, `tuic://`).
  * Xray JSON → объединенный конфиг sing-box (`sb`).
  * Автоматическое декодирование Base64.
* 🌐 **Служба «Мост» (`http://127.0.0.1:8166`)**:
  * Встроенный легковесный локальный HTTP-прокси сервер.
  * Позволяет другим клиентам (NekoBox, Hiddify, v2rayNG, sing-box CLI) обновлять Happ-подписки в реальном времени.
  * Эндпоинты: `/url=...`, `/?url=...`, `/json?url=...`, `/status`.

---

## Быстрый запуск

### Запуск GUI:
```bash
happwner-gui
```
Или запустите **Happwner** из меню приложений вашей системы.

Для запуска GUI прямо из исходников, из корня проекта:
```bash
python3 linux/gui/app.py
```

Вставьте ссылку и нажмите **«Загрузить профили»** (или Enter в поле ссылки).
HWID и User-Agent доступны в раскрывающемся блоке **«Параметры запроса»**.
Выбранные серверы можно сохранить в JSON, скопировать или экспортировать для другого клиента.
В настройках доступны светлая, тёмная и системная темы оформления.

### Примеры CLI:

```bash
# 1. Расшифровать ссылку
happwner happ://crypt5/...

# 2. Скачать чистый JSON серверов в файл
happwner https://example.com/sub --save-json servers.json

# 3. Скачать JSON серверов с подменой HWID и User-Agent
happwner https://example.com/sub hwid 5bda297724e6aa39 ua happ --save-json servers.json

# 4. Вывести форматированный JSON в терминал
happwner https://example.com/sub json

# 5. Преобразовать подписку в URI-ссылки (vless://, vmess://...)
happwner https://example.com/sub uri

# 6. Преобразовать подписку в sing-box конфиг
happwner https://example.com/sub sb

# 7. Запустить службу Моста на 127.0.0.1:8166
happwner bridge
# или на другом порту:
happwner bridge 9000

# 8. Сгенерировать случайный HWID (16 hex)
happwner hwid-gen
```

---

## Установка в систему

Скрипт установки копирует бинарники в `~/.local/bin`, ярлык в `~/.local/share/applications` и иконку:
```bash
cd linux
./install.sh
```

### Сборка через PKGBUILD (Arch Linux / CachyOS):
```bash
cd linux
makepkg -si
```
