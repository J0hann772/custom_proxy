<div align="center">
  <img src="docs/assets/logo-128.png" width="88" height="88" alt="CustomProxy Logo" />
  <h1>CustomProxy</h1>
  <p>
    <strong>Избирательный маршрутизатор трафика для ИИ-сервисов и приложений на Windows</strong><br />
    Proxifier-подход к правилам + ядро <code>sing-box</code> + Wintun TUN + WFP Kill-Switch + Connection Freeze
  </p>
  <p>
    <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11-0F172A?style=flat-square&logo=windows" alt="Windows 10/11" />
    <img src="https://img.shields.io/badge/Core-Go%20%2B%20sing--box-1E293B?style=flat-square&logo=go" alt="Go + sing-box" />
    <img src="https://img.shields.io/badge/UI-Wails%20v2%20%2B%20React-2563EB?style=flat-square&logo=react" alt="Wails v2 + React" />
    <img src="https://img.shields.io/badge/License-MIT-10B981?style=flat-square" alt="MIT License" />
  </p>
</div>

---

## Для чего это нужно

При работе с нейросетями (**Claude**, **ChatGPT**, **Google Gemini**, **Cursor**, **Antigravity 2.0**) обычный системный VPN создаёт две проблемы:
1. Весь остальной трафик (банки, локальные сервисы, игры, видеозвонки) начинает тормозить или блокироваться из-за зарубежного IP.
2. При кратковременном «моргании» прокси или VPN обычный клиент либо сбрасывает сессию, либо незаметно пускает запрос напрямую со своего реального IP — из-за чего аккаунт ИИ сразу получает бан или региональную ошибку.

**CustomProxy** решает обе задачи в одном исполняемом файле `CustomProxy.exe`:
- направляет в прокси **только выбранные AI-сервисы и нужные программы/браузеры**;
- всё остальное выпускает **напрямую (`Direct`)** на полной скорости канала;
- при обрыве прокси **замораживает новые подключения (`Freeze Engine`)** в очереди ожидания, а на уровне ядра Windows (**WFP Kill-Switch**) физически запрещает прямой выход без туннеля.

---

## Ключевые возможности

- **Fail-Closed Защита от утечек (WFP Kill-Switch):** фильтры Windows Filtering Platform на уровне ядра блокируют прямой egress-трафик в обход `Wintun` для защищённых приложений, `FakeIP`-подсети (`198.18.0.0/15`), стороннего DNS и `STUN/WebRTC` UDP-портов.
- **Заморозка соединений (Connection Freeze):** при «моргании» прокси новые TCP-подключения и DNS-запросы не уходят в `Direct` и не обрываются мгновенно, а ждут восстановления канала в Hold-очереди (по умолчанию `25 сек`).
- **AI Service Packs:** готовые наборы доменов и приложений с учётом auth/CDN/API-зависимостей (`Claude Web & Desktop`, `ChatGPT`, `Google Gemini & AI Studio`, `Cursor IDE`, `Antigravity 2.0`).
- **Proxifier-движок правил и 3 способа выбора приложений:**
  1. Выбор из списка запущенных процессов (с иконками `.exe`, группировкой браузеров и отслеживанием дочерних процессов).
  2. Ручной выбор файла `.exe`, папки или устойчивого glob-шаблона (`app-*\claude.exe`).
  3. Автосканирование ПК, включая UWP/MSIX-пакеты из `WindowsApps`.
- **Happ-подобный импорт и инспектор прокси:**
  - Поддержка `SOCKS5`, `HTTP`, `HTTPS` (`user:pass@host:port`, `host:port:user:pass`, поля ввода), `vless://`, `vmess://`, `trojan://`, `ss://`, `hy2://`, `tuic://`, `WireGuard .conf` и URL-подписок (`Base64` / `Clash` / `sing-box` / `happ://add/`).
  - Секреты шифруются локально через **Windows DPAPI**.
  - Тестер проверяет **выходной IP**, **страну/город**, **ISP/ASN и Reverse DNS**, честно отличает **Домашний (ISP)** и **Мобильный** IP от **Хостинга / Прокси**, измеряет **пинг**, **скорость (Мбит/с)** и **совместимость с Claude / ChatGPT / Gemini**.
- **Изолированный профиль браузера и журнал трафика:** запуск отдельного профиля браузера с нужной локалью без изменения системного времени Windows и live-монитор соединений (`ACTIVE` / `FROZEN` / `BLOCKED` / `DIRECT`).

---

## Как пользоваться

### 1. Первый запуск
1. Запустите `CustomProxy.exe`.
2. Если фоновая служба `CustomProxySvc` ещё не запущена, нажмите **«Запустить службу (UAC)»** — это нужно для создания виртуального интерфейса `Wintun` и установки правил `WFP` Kill-Switch.

### 2. Добавление прокси и проверка
Перейдите на вкладку **«Прокси и VPN»**. Доступны три способа добавления:
- **Поля** — классический ввод хоста, порта, протокола (`SOCKS5` / `HTTP` / `HTTPS`) и логина/пароля.
- **Строкой / URI / WG** — быстрая вставка одной строкой (`socks5://...`, `host:port:user:pass`, `vless://...`, конфиг WireGuard).
- **Подписка по ссылке** — загрузка списка серверов и квоты трафика из URL подписки.

#### Пример подключения IPv4-прокси
> Для стабильной работы браузеров и нейросетей используйте именно **IPv4 Прокси** (подходят страны без ограничений ИИ — например Нидерланды, Германия, США, Финляндия). При покупке в [PX6](https://px6.net/?r=1098949) можно применить партнёрский купон `HJw6qvddTU`.

1. Выберите тип **«IPv4 Прокси»** и нужную страну:

   <img src="ui/frontend/src/assets/guide/step1-ipv4.png" width="640" alt="Выбор IPv4 Прокси" />

2. Скопируйте строку **«Url»** (формата `socks5://логин:пароль@ip:порт` или `http://...`):

   <img src="ui/frontend/src/assets/guide/step2-url.png" width="640" alt="Копирование Url" />

3. Откройте вкладку **«Прокси и VPN» → «Строкой / URI / WG»**, вставьте URL и нажмите **«+ Добавить»**:

   <img src="ui/frontend/src/assets/guide/step3-paste.png" width="420" alt="Вставка в CustomProxy" />

4. Нажмите **«Тест»** напротив добавленного сервера, чтобы убедиться в работе авторизации, пинге, типе IP и доступности **Claude / ChatGPT / Gemini**.

### 3. Включение маршрутизации
1. На вкладке **«AI-сервисы»** включите нужные карточки (например, `Claude`, `ChatGPT`, `Gemini`, `Antigravity 2.0`) и выберите для каждой добавленный прокси.
2. При необходимости добавьте собственные правила для отдельных `.exe` или доменов на вкладке **«Правила»**.
3. Нажмите **«Включить»** в левой панели — в трее и статусной строке появится индикатор **«Защита активна»**.

---

## Иконки, логотип и структура проекта

| Путь | Назначение |
| :--- | :--- |
| [docs/assets/logo.svg](docs/assets/logo.svg) / [logo-128.png](docs/assets/logo-128.png) | Векторный и растровый логотип CustomProxy для документации |
| [ui/build/appicon.png](ui/build/appicon.png) | Мастер-иконка приложения Wails (`512×512` PNG) |
| [ui/build/windows/icon.ico](ui/build/windows/icon.ico) | Многоразмерная иконка `.exe` и системного трея (`16–256px`) |
| [ui/frontend/src/assets/logo.svg](ui/frontend/src/assets/logo.svg) / [favicon.svg](ui/frontend/public/favicon.svg) | Иконка в боковой панели интерфейса и WebView |
| [ui/frontend/src/assets/icons/](ui/frontend/src/assets/icons/) | Векторные иконки AI-сервисов (`Claude`, `ChatGPT`, `Gemini`, `Cursor`, `Antigravity`) |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Архитектура, схема WFP Kill-Switch и Freeze FSM |
| [docs/UX_AND_RULES.md](docs/UX_AND_RULES.md) | Спецификация экранов, гибридных браузеров и схемы конфигурации |
| [service/](service/) | Ядро на Go (`sing-box v1.14.6`, парсер, инспектор, WFP, служба) |
| [ui/](ui/) | Wails v2 оболочка + React/TypeScript UI (`lucide-react`) |

---

## Сборка из исходников и CLI службы

### Предварительные требования
- **Windows 10 21H2+ / Windows 11**
- **Go 1.26+**, **Node.js 20+**, **Wails CLI v2**, **GCC (MinGW-w64)**

### Команды сборки и тестов
```powershell
# 1. Запуск тестов Go-ядра
cd service
go test -count=1 -tags "with_gvisor,with_quic,with_wireguard,with_utls,with_clash_api" ./...

# 2. Сборка единого бинарника CustomProxy.exe
cd ..\ui
wails build -tags "with_gvisor,with_quic,with_wireguard,with_utls,with_clash_api"
# Результат: ui\build\bin\CustomProxy.exe
```

### Флаги командной строки `CustomProxy.exe`
- `CustomProxy.exe --minimized` — запуск сразу свёрнутым в системный трей
- `CustomProxy.exe --console` — запуск ядра в консоли (от имени Администратора) для отладки
- `CustomProxy.exe --install-and-start` — регистрация и запуск службы `CustomProxySvc`
- `CustomProxy.exe --reset-wfp` — аварийный сброс всех WFP-фильтров защиты от утечек
- `CustomProxy.exe --uninstall` — остановка и удаление службы Windows

---

## Лицензия

Проект распространяется под лицензией [MIT](LICENSE).
