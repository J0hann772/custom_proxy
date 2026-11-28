# Архитектура и технический проект

## 1. Цели и нефункциональные требования

### Целевая платформа
- **Только Windows** (Windows 10 21H2+ / Windows 11, x64 и ARM64).

### Ключевые требования
1. **Защита от утечек (Fail-Closed):** ни один пакет и ни один DNS-запрос для защищённых приложений/доменов не должен уходить через физический интерфейс напрямую (`Direct`), включая моменты старта, перезапуска, смены сети (Wi-Fi <-> Ethernet) и «моргания» прокси/VPN.
2. **Заморозка при моргании (Connection Freeze):** при кратковременном обрыве upstream-сервера новые соединения не сбрасываются с ошибкой и не уходят напрямую, а удерживаются в очереди до восстановления туннеля (в пределах настраиваемого таймаута).
3. **Поддержка публичных, защищённых (логин/пароль) прокси и Happ-подобных VPN-ссылок:**
   - Публичные и авторизованные прокси (`SOCKS5`, `HTTP`, `HTTPS` с `user:pass` или без авторизации, форматы `proto://user:pass@host:port` и `host:port:user:pass`).
   - Современные протоколы (`VLESS Reality/XTLS`, `Shadowsocks`, `Trojan`, `WireGuard`, `Hysteria2`, `TUIC`) и **подписки по ссылке** (Base64/Clash/sing-box JSON, заголовки `Subscription-Userinfo`, `Profile-Title`, как в Happ).
   - Встроенная диагностика перед подключением: статус авторизации, задержка (ping), тест скорости (Mbps), выходной IP/страна/ASN (`Residential` vs `Datacenter`) и проверка доступности ИИ-сервисов.
4. **Proxifier-подобный UX + изоляция браузера:**
   - Таблица правил с приоритетами сверху вниз.
   - 3 способа указания приложений: из запущенных процессов, выбор файла/папки вручную, автопоиск по стандартным путям (включая Squirrel/Electron и MSIX/WindowsApps).
   - Опциональный запуск **изолированного профиля браузера** под выбранный прокси (с настраиваемой локалью/часовым поясом внутри профиля, без изменения системного времени и даты Windows).
   - Монитор активных соединений в реальном времени (процесс, хост, сработавшее правило, outbound, статус `ACTIVE` / `FROZEN` / `BLOCKED`, объём трафика).

---

## 2. Выбор технологического стека (ADR)

| Слой | Выбор | Обоснование |
| :--- | :--- | :--- |
| **Системный сервис (Data & Control Plane)** | **Go 1.23+** + встраиваемое ядро **`sing-box`** | `sing-box` даёт готовые, проверенные реализации VLESS/Reality, WireGuard, Hysteria2, Shadowsocks, SOCKS5, `Wintun`, `gVisor` netstack, FakeIP DNS и matching по процессам. На Go удобно работать с Win32 API (`WFP`, Toolhelp, Service Control Manager). |
| **Перехват трафика (L3)** | **`Wintun`** (драйвер WireGuard) | Подписанный Microsoft драйвер пользовательского TUN-интерфейса. Перехватывает весь TCP/UDP/QUIC/ICMP трафик приложений, включая те, что игнорируют системный прокси. |
| **Защита от утечек (Kernel Guard)** | **Windows Filtering Platform (`WFP`)** | Стандартный Win32 API (`FwpmEngineOpen0`, `FwpmFilterAdd0`), не требующий написания своего драйвера. Жёстко запрещает прямой egress-трафик с физических интерфейсов для целевых процессов и ИИ-подсетей. |
| **Десктопный UI** | **Wails v2/v3** (Go + React + TypeScript) | Единый стек на Go для сервиса и десктопной оболочки (не требует установки Rust). Использует системный WebView2 (~15–25 МБ бинарник), низкое потребление памяти, нативная работа с системным треем и диалогами Windows. |
| **IPC (UI <-> Service)** | **Named Pipe (`\\.\pipe\custom-proxy`)** + JSON-RPC / Protobuf | Безопасная локальная связь с проверкой ACL (доступ только локальному пользователю/админу), двусторонний поток для live-монитора соединений и событий заморозки. |

> **Почему сервис вынесен отдельно от UI:** управление `Wintun` и `WFP` требует привилегий `SYSTEM` / Администратора. Запуск ядра как Windows Service позволяет не показывать UAC-окно при каждом входе пользователя и сохраняет Kill-Switch активным, даже если окно UI закрыто в трей.

---

## 3. Общая схема архитектуры

```text
+------------------------------------------------------------------------+
|  User Session: Desktop UI (Wails: Go + React/TS + WebView2)            |
|  - Карточки AI-сервисов + таблица правил (Simple & Advanced режимы)    |
|  - Профили серверов (VLESS/WG/SOCKS5/HTTP) + 3 способа выбора прил.    |
|  - Live Connection Monitor (ACTIVE / FROZEN / BLOCKED)                 |
|  - Системный трей (индикация Connected / Reconnecting-Frozen / Error)  |
+-----------------------------------+------------------------------------+
                                    | Named Pipe (ACL)
+-----------------------------------v------------------------------------+
|  Windows Service: ai-proxy-svc (Go, LocalSystem)                       |
|                                                                        |
|  +-----------------------+   +--------------------------------------+  |
|  | App Discovery &       |   | Rule & Policy Compiler               |  |
|  | Process Watcher       |-->| (AI Packs + Process Rules + Priorities|  |
|  | (Running / Path / Std)|   +------------------+-------------------+  |
|  +-----------------------+                      |                      |
|                                                 v                      |
|  +-----------------------+   +--------------------------------------+  |
|  | Freeze & Health FSM   |<->| Routing Core (sing-box + Wintun)     |  |
|  | (Hold Queue + Probes) |   | - FakeIP / Remote DNS                |  |
|  +-----------+-----------+   | - Outbounds (Proxy A / Proxy B / Dir)|  |
|              |               +------------------+-------------------+  |
|              v                                  |                      |
|  +----------------------------------------------v-------------------+  |
|  | WFP Kernel Guard (Fail-Closed Kill Switch + IPv6/DoH/QUIC Guard) |  |
|  +------------------------------------------------------------------+  |
+------------------------------------------------------------------------+
```

---

## 4. Механизм перехвата, Kill-Switch и «заморозки» (Freeze Engine)

### 4.1. Слои защиты от утечек (WFP Kernel Guard)
При активации профиля сервис регистрирует через WFP отдельную sublayer с высоким весом и динамическую/постоянную сессию фильтров:
1. **Разрешающий фильтр для самого сервиса и туннеля:** трафик процесса `ai-proxy-svc.exe` к IP-адресам настроенных прокси/VPS серверов разрешён на физических интерфейсах.
2. **Блокировка прямого выхода для целевых приложений (Process-based Kill Switch):** для каждого процесса из правил с действием `Proxy` создаётся WFP-правило `BLOCK` на уровне `FWPM_LAYER_ALE_AUTH_CONNECT_V4` и `V6`, если выходной интерфейс **не равен** `Wintun` LUID.
3. **Блокировка прямого выхода для доменного режима (FakeIP + Full TUN + SNI):**
   - **Важно:** нельзя блокировать в WFP реальные IP-адреса Cloudflare/CDN на физических интерфейсах, т.к. на тех же IP работают тысячи обычных `Direct`-сайтов.
   - Вместо этого `Wintun` принимает трафик через `auto_route` (маршрутизируя `Direct` обратно через физический интерфейс), а для доменов ИИ используется **FakeIP (`198.18.0.0/15`)** + **TLS SNI Sniffing** (страховка на случай встроенного DoH в Chrome/Edge). В WFP на физических интерфейсах блокируется подсеть FakeIP (`198.18.0.0/15`), а не общие IP CDN.
4. **Безопасность WFP при сбое/удалении (анти-«кирпич»):**
   - Используются неперсистентные фильтры (переживают автоперезапуск службы `ai-proxy-svc`, но гарантированно сбрасываются после перезагрузки ПК, если служба отключена) + отдельная команда аварийного сброса `ai-proxy-svc.exe --reset-wfp`.
4. **IPv6, DoH/QUIC и STUN/WebRTC защита:**
   - Блокировка IPv6 для проксируемого трафика, если outbound поддерживает только IPv4.
   - Опциональная блокировка UDP/443 (QUIC) для браузеров по правилам, чтобы при работе через TCP-прокси браузер чисто откатывался на HTTPS over TCP без утечки UDP.
   - **Блокировка STUN / WebRTC утечек:** для защищаемых процессов и изолированного браузера блокируется прямой исходящий UDP-трафик к типовым STUN-портам (`3478`, `3479`, `5349`, `19302` и др.) на физических интерфейсах, чтобы реальный IP не просочился через WebRTC ICE.
   - Блокировка стороннего DNS (UDP/TCP 53) мимо `Wintun` для защищаемых процессов.

### 4.2. Конечный автомат заморозки (Freeze & Health FSM)

```text
  [CONNECTED] --(ошибка dial / таймаут health-probe)--> [DEGRADED / RECONNECTING]
       ^                                                          |
       | (probe OK: handshake + TLS ok)                           | (включение Hold Queue)
       |                                                          v
  [DRAINING_HOLD] <---(прокси восстановился)-------------- [FROZEN_HOLD]
                                                                  |
                                            (таймаут удержания > T_freeze)
                                                                  v
                                                        [TIMED_OUT_REJECT]
                                                    (отклонить, НЕ пускать Direct)
```

#### Что происходит на уровне соединений при моргании:
1. **Новые TCP-соединения и DNS-запросы (работает для любого типа прокси):**
   - Трафик перехватывается через `Wintun` -> `gVisor` netstack.
   - Перед вызовом `outbound.Dial()` роутер проверяет состояние целевого outbound в `Freeze FSM`.
   - Если outbound в состоянии `RECONNECTING` / `FROZEN_HOLD`:
     - Соединение **не получает `RST` сразу** и **не уходит в `Direct`**.
     - Запрос помещается в **Hold Queue** (привязана к конкретному outbound, с лимитом слотов и `hold_timeout`, по умолчанию `20–30 сек`).
     - UI и трей получают событие `FROZEN` со счётчиком удержанных соединений.
   - Как только фоновый реконнект + health-check (проверка рукопожатия до прокси-сервера) переходят в `CONNECTED`, очередь размораживается и соединения уходят через восстановленный туннель.
   - Если время `hold_timeout` истекло (прокси «умер» надолго), соединение корректно закрывается (`RST` / timeout) — **утечки в Direct не происходит никогда**.

2. **Уже установленные длинные потоки (стриминг ответов, WebSocket):**
   - **Для WireGuard / QUIC (Hysteria2, TUIC):** внутренний TCP-поток (приложение <-> сервер ИИ) сохраняется на уровне стека ОС и пережидает обрыв внешнего канала за счёт TCP-ретрансмитов, автоматически продолжая работу после восстановления туннеля.
   - **Для TCP-прокси (VLESS+TCP, SOCKS5, HTTP):** внешний сокет до VPS при обрыве связи сбрасывается удалённой стороной, поэтому разорванный стрим закрывается (без утечки), а **все последующие переподключения/ретраи приложения немедленно попадают в Hold Queue** до поднятия прокси.

---

## 5. Подсистема выбора и автообнаружения приложений (App Discovery)

Чтобы пользователь мог легко добавить любой клиент ИИ, браузер или IDE, реализуются **3 равноправных способа добавления** в UI и конфиге правила.

### Способ 1: Выбор из запущенных приложений (`Running Processes Picker`)
- Сервис (или привилегированный хелпер) перечисляет запущенные процессы через `CreateToolhelp32Snapshot` + `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` + `QueryFullProcessImageNameW`.
- Для каждого уникального пути `.exe` собираются:
  - Имя процесса (`cursor.exe`), полный путь, PID(ы), описание из FileVersionInfo (`ProductName`, `FileDescription`), иконка (извлекается через `SHGetFileInfoW` / `ExtractIconEx` и кэшируется для UI).
  - **Группировка мультипроцессных приложений:** браузеры (Chrome, Edge) и Electron-приложения (Claude Desktop, Cursor, Discord) создают по 10–30 процессов с одним `.exe`. В списке они группируются в одну строку с бейджем количества процессов (`14 процессов`).
  - **Флаг `Include Child Processes`:** опция для IDE и терминалов (например, если в правило добавлен `cursor.exe`, дочерние `node.exe`, `python.exe`, `uv.exe` или MCP-серверы, запущенные им, также наследуют правило маршрутизации через анализ `ParentProcessId` / ETW Process Start событий).

### Способ 2: Ручной выбор пути или шаблона (`File / Path Picker`)
Поддерживаются 4 типа матчеров пути (чтобы правила не ломались после автообновления программ):
1. `exact_path` — точный путь до файла (`C:\Tools\my-client\app.exe`).
2. `glob_path` — путь с маской (`C:\Users\*\AppData\Local\AnthropicClaude\app-*\claude.exe`).
3. `folder_recursive` — вся директория целиком (`C:\Users\Evgeniy\AppData\Local\Programs\cursor\**`).
4. `process_name` — только по имени файла (`claude.exe`), если путь не важен.

При выборе файла через стандартный диалог Windows UI автоматически проверяет: если путь содержит версионную папку (например, `app-0.7.9`) или имя профиля пользователя, интерфейс предлагает сохранить правило как **устойчивый шаблон** (`...\AnthropicClaude\app-*\claude.exe`), чтобы оно не сломалось на следующем апдейте.

### Способ 3: Автопоиск по стандартным путям (`App Discovery Registry`)
Встроенный каталог известных приложений (`catalog/apps.json`, обновляемый локально или через встроенный реестр) с несколькими стратегиями поиска на машине пользователя:

1. **Standard Paths & Env Expansion:** проверка типовых мест установки (`%LOCALAPPDATA%\Programs\...`, `%ProgramFiles%\...`, `%ProgramFiles(x86)%`, `%USERPROFILE%\...`).
2. **Squirrel / Electron Versioned Folders:** сканирование масок вида `%LOCALAPPDATA%\AnthropicClaude\app-*\claude.exe` с выбором актуального пути или сохранением glob-правила.
3. **MSIX / Microsoft Store (`WindowsApps`) Discovery:**
   - Например, **ChatGPT Desktop** часто ставится из Microsoft Store в `C:\Program Files\WindowsApps\OpenAI.ChatGPT-Desktop_*`, куда обычный пользовательский Проводник не пускает из-за ACL.
   - Наш `SYSTEM`-сервис опрашивает установленные пакеты (через WinRT `Windows.Management.Deployment.PackageManager` или PowerShell/API `GetAppxPackageInfo` / реестр `Packages`) по `PackageFamilyName` (например, `OpenAI.ChatGPT-Desktop_2p2nqsd0c76g0`) и сам находит точный путь к `ChatGPT.exe` (плюс привязывает правило к `PackageFamilyName` / glob-пути в `WindowsApps`, чтобы оно переживало обновления из Store).
4. **Windows Registry & Shortcuts Fallback:**
   - Поиск в `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\` и `Uninstall`.
   - Опциональный разбор `.lnk`-ярлыков в `%APPDATA%\Microsoft\Windows\Start Menu\Programs`.

#### Примеры преднастроенного каталога автопоиска:
- **Claude Desktop** (`%LOCALAPPDATA%\AnthropicClaude\app-*\claude.exe`, а также проверка Store-пакета `Claude_*`).
- **ChatGPT Desktop** (MSIX `OpenAI.ChatGPT-Desktop_*`, а также `%LOCALAPPDATA%\Programs\ChatGPT\ChatGPT.exe`).
- **Cursor** (`%LOCALAPPDATA%\Programs\cursor\Cursor.exe`).
- **Windsurf** (`%LOCALAPPDATA%\Programs\windsurf\Windsurf.exe`).
- **VS Code / Antigravity / Zed / JetBrains** (типовые пути в `%LOCALAPPDATA%\Programs\` и `%ProgramFiles%`).
- **Браузеры** (Chrome, Edge, Firefox, Brave, Opera, Arc, Comet) — для сценария «проксировать только ИИ-домены внутри выбранных браузеров» или «целый отдельный браузер завернуть в прокси».

---

## 6. Движок правил и AI Service Packs

Правила оцениваются **сверху вниз (first-match wins)**, как в Proxifier:

```jsonc
{
  "rules": [
    {
      "id": "rule-claude-web",
      "name": "Claude Web & API (в браузерах)",
      "enabled": true,
      "apps": { "mode": "preset_group", "preset_ids": ["browsers_all"] },
      "targets": { "ai_pack": "anthropic_claude" },
      "action": { "type": "proxy", "outbound_id": "us-residential-vless", "freeze_on_drop": true }
    },
    {
      "id": "rule-claude-desktop",
      "name": "Claude Desktop App",
      "enabled": true,
      "apps": {
        "mode": "discovered_or_glob",
        "patterns": ["%LOCALAPPDATA%\\AnthropicClaude\\app-*\\claude.exe"],
        "include_children": true
      },
      "targets": { "any": true },
      "action": { "type": "proxy", "outbound_id": "us-residential-vless", "freeze_on_drop": true }
    },
    {
      "id": "rule-chatgpt",
      "name": "OpenAI / ChatGPT",
      "enabled": true,
      "apps": { "mode": "any" },
      "targets": { "ai_pack": "openai_chatgpt" },
      "action": { "type": "proxy", "outbound_id": "nl-vps-wireguard", "freeze_on_drop": true }
    },
    {
      "id": "rule-default",
      "name": "Остальной трафик",
      "enabled": true,
      "apps": { "mode": "any" },
      "targets": { "any": true },
      "action": { "type": "direct" }
    }
  ]
}
```

### Принцип консистентности AI Service Packs
Каждый AI Pack объединяет не только главный домен, но и все связанные домены авторизации, CDN и телеметрии, чтобы не возникала ситуация «основной сайт через США, а OAuth/Cloudflare через РФ»:
- **`anthropic_claude`:** `claude.ai`, `anthropic.com`, `api.anthropic.com`, `console.anthropic.com`, `*.anthropic.com`, `*.claude.ai`, связанные challenge/auth домены (опционально `challenges.cloudflare.com` при включённом режиме строгой консистентности).
- **`openai_chatgpt`:** `chatgpt.com`, `openai.com`, `auth.openai.com`, `auth0.openai.com`, `oaistatic.com`, `oaiusercontent.com`, `sora.com`, `*.chatgpt.com`, `*.openai.com`.
- **`google_gemini`:** `gemini.google.com`, `aistudio.google.com`, `generativelanguage.googleapis.com`, `aisandbox-pa.googleapis.com`, `notebooklm.google.com`.

---

## 7. Импорт прокси/подписок (Happ-style), диагностика и защита от утечек

### 7.1. Подсистема прокси, авторизации и подписок
1. **Публичные и защищённые прокси:**
   - Ручное добавление и пакетный импорт `SOCKS5` / `HTTP` / `HTTPS` (без авторизации или с логином и паролем), включая форматы `host:port`, `host:port:user:pass` и URI `socks5://user:pass@host:port`.
   - Чёткое разделение ошибок при проверке: `Auth Failed (407 / SOCKS5 auth error)` vs `Connection Timeout` vs `TLS Error`.
2. **VPN-ссылки и подписки (как в Happ):**
   - Парсинг единичных ссылок (`vless://`, `vmess://`, `trojan://`, `ss://`, `hy2://`, `tuic://`, WireGuard `.conf`) из буфера обмена или QR-кода.
   - Поддержка **URL-подписок** (`https://...`, `sub://`, `happ://`) с разбором форматов Base64 URI list, Clash YAML и `sing-box` JSON.
   - Чтение метаданных подписки из HTTP-заголовков (`Subscription-Userinfo`: upload/download/total/expire, `Profile-Title`, `Profile-Update-Interval`) с автообновлением списка серверов.
3. **Безопасность секретов (DPAPI только в контексте службы):** шифрование/расшифровку через **Windows DPAPI** выполняет **исключительно служба `ai-proxy-svc` (`LocalSystem`)**, чтобы избежать ошибки несовместимости ключей `CurrentUser` vs `LocalSystem`. Конфиг хранится в `%ProgramData%\CustomProxy\` с ACL только для `SYSTEM` и `Administrators`, а UI получает только маскированные значения (`***`).

### 7.2. Диагностика и проверка выхода (Proxy & Exit Inspector)
Для любого добавленного прокси, VPN-сервера или узла подписки сервис выполняет диагностику в два уровня (чтобы не сжигать трафик подписки на 50+ узлах):
1. **Автоматический лёгкий тест (при импорте, до 10 параллельно):** TCP + TLS рукопожатие, проверка авторизации (`OK` / `Auth Failed 407`) и реальный `Ping / RTT` (мс).
2. **Глубокая проверка по кнопке (для выбранного узла или топ-N по пингу):**
   - **Куда ведёт IP (Exit Geo & IP Intelligence):** фактический выходной IPv4/IPv6, страна, город, провайдер/ASN и тип сети (`Residential / ISP` vs `Datacenter / Hosting`).
   - **AI Readiness Check:** проверка HTTP/TLS-доступности `claude.ai`, `chatgpt.com`, `gemini.google.com` (`Доступен` / `Cloudflare Challenge` / `403 Geo-Block`).
   - **Тест скорости (Speed Test):** замер входящей/исходящей скорости (Mbps) через выбранный прокси.

### 7.3. Защита от косвенных утечек и изолированный браузер
1. **Sticky Remote DNS / FakeIP:**
   - Для всех доменов из правил `Proxy` DNS-резолв идёт **строго через соответствующий outbound** (или выдаётся FakeIP из выделенного пула `198.18.0.0/15`, а реальный резолв происходит уже на выходном сервере).
   - Устраняет проблемы с Windows *Smart Multi-Homed Name Resolution* и утечкой EDNS Client Subnet.
2. **Изолированный профиль браузера (без смены времени/даты ОС):**
   - Опциональный лаунчер запускает отдельный профиль Chromium/Edge/Firefox (`--user-data-dir`, отключённый WebRTC, `--lang`), полностью завёрнутый в выбранный outbound, с возможностью переопределения часового пояса/локали **только внутри этого браузера**, не меняя системные дату и время Windows.
3. **Защита от локального сбоя:**
   - Режим **Strict Kill-Switch**: опция «Оставлять WFP-блокировку для выбранных ИИ-сервисов даже при остановке прокси», чтобы при случайном закрытии клиента браузер не слил авторизованную сессию с РФ IP.

---

## 8. Планируемая структура репозитория

```text
cuastom_proxy/
├── docs/
│   └── ARCHITECTURE.md          # Текущий документ архитектуры
├── service/                     # Windows Service на Go (LocalSystem)
│   ├── cmd/ai-proxy-svc/        # Точка входа, Windows SCM, установка/удаление службы
│   ├── internal/
│   │   ├── core/                # Обёртка над sing-box (Wintun, DNS/FakeIP, Outbounds)
│   │   ├── freeze/              # Health Probe, Reconnect FSM, Hold Queue
│   │   ├── wfp/                 # Windows Filtering Platform (Kill-Switch, IPv6/QUIC/STUN guard)
│   │   ├── inspector/           # Импорт подписок (Happ-style), DPAPI, Speed/Ping/Geo/AI-проверка
│   │   ├── discovery/           # 3-way App Discovery (Running, Path, Standard/MSIX/Squirrel)
│   │   ├── rules/               # Компилятор правил и AI Service Packs
│   │   └── ipc/                 # Named Pipe сервер и стриминг live-соединений
│   └── assets/
│       └── app_catalog.json     # Каталог стандартных путей и пакетов ИИ-приложений
└── ui/                          # Desktop UI (Wails: Go + React + TypeScript)
    ├── main.go                  # Инициализация Wails, трей, IPC-клиент к Named Pipe
    └── frontend/                # React + TS: AI Cards, Rules, App Picker, Proxies, Monitor
```

---

## 9. Поэтапный план реализации (Roadmap)

### Этап 1: Базовый каркас и Fail-Closed PoC
- Инициализировать Go-модуль в `service/` и подключить `sing-box` + `Wintun`.
- Реализовать запуск в режиме консольной отладки (Admin) и Windows Service.
- Реализовать базовый `wfp` Kill-Switch (запрет прямого выхода для тестового процесса и тестового домена).
- Проверить сценарий: принудительно оборвать upstream-прокси и убедиться, что ни один пакет не ушёл в `Direct`.

### Этап 2: Freeze Engine и App Discovery
- Реализовать `Freeze FSM` + `Hold Queue` для удержания новых TCP/DNS запросов на время переподключения.
- Реализовать модуль `discovery`:
  - список запущенных процессов с иконками и группировкой;
  - нормализацию путей с поддержкой wildcard/Squirrel;
  - автопоиск по стандартным путям, реестру и `WindowsApps` (MSIX).
- Поднять Named Pipe IPC и стриминг событий соединений.

### Этап 3: UI на Wails и пользовательские сценарии
- Собрать интерфейс на Wails (Go + React/TS):
  - экран **AI-сервисы** (быстрые карточки Claude, ChatGPT, Gemini, Cursor с привязкой к прокси);
  - экран **Прокси/Серверы и Подписки** (добавление публичных и `user:pass` прокси, вставка VPN-ссылок и подписок как в Happ, таблица задержек/скорости/IP/страны/ASN и статуса ИИ);
  - экран **Правила** (таблица с drag-and-drop приоритетами + модалка добавления приложения с 3 вкладками: *Запущенные* / *Указать файл* / *Автопоиск*);
  - экран **Монитор соединений** в стиле Proxifier с подсветкой `FROZEN`;
  - системный трей с быстрым переключением профилей и статусом.

---

Подробная спецификация экранов, гибридного браузерного роутинга и модели правил описана в [UX_AND_RULES.md](UX_AND_RULES.md).

### Этап 4: Харденинг и релиз
- Поддержка дочерних процессов (`include_children`) через ETW / Process Tree tracking.
- Блокировка STUN/WebRTC в `WFP Guard` и лаунчер **изолированного профиля браузера** (без смены системного времени и даты Windows).
- Автообновляемые AI Service Packs (`anthropic_claude`, `openai_chatgpt`, `google_gemini`).
- Установщик Windows (MSI / NSIS) с автоматической регистрацией службы `ai-proxy-svc`.

---

## 10. Известные хрупкие места и инженерные гарантии

1. **Встраивание Hold Queue в `sing-box` без форка ядра:**
   - Заморозка реализуется через кастомный `FreezeOutbound` (обёртка над `adapter.Outbound`), перехватывающий `DialContext` до вызова реального прокси. Таймауты DNS и Dial синхронизируются с `hold_timeout_sec` (25 сек), чтобы запросы не отваливались раньше разморозки.
2. **Совместимость `sing-box` с `Go 1.26.5`:**
   - `gVisor` в старых релизах `sing-box` чувствителен к новым версиям Go (`go:linkname`). На старте Этапа 1 обязательно проверяется сборка актуального `sing-box` с тегами `with_gvisor,with_quic,with_wireguard,with_utls,with_clash_api` (при необходимости фиксируется `toolchain` в `go.mod`).
3. **Конфликт со сторонними VPN-клиентами:**
   - При обнаружении другого активного TUN/TAP адаптера (WireGuard, AmneziaVPN, корпоративный VPN) в UI выводится предупреждение о возможном конфликте маршрутов `auto_route`.
4. **Дочерние процессы (`include_children`):**
   - `sing-box` матчит только непосредственный PID соединения; для наследования правил дочерними процессами (`cursor.exe -> node.exe`) в сервисе ведётся локальный кэш дерева процессов (`PID -> ParentPID -> RootApp`).
5. **Дистрибуция `wintun.dll`:**
   - Официальный подписанный `wintun.dll` (amd64/arm64) проверяется по SHA-256 и хранится в `%ProgramData%\CustomProxy\bin\` рядом со службой.
