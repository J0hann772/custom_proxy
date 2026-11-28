# Участие в разработке CustomProxy

Спасибо за интерес к проекту! Ниже описаны структура репозитория, локальный запуск тестов и правила оформления коммитов.

## Структура репозитория

```text
.
├── docs/                  # Архитектура, UX-спецификация и брендовые ассеты
│   └── assets/            # Логотип проекта (SVG / PNG)
├── service/               # Go-ядро (sing-box, Freeze Engine, WFP Kill-Switch, парсер, инспектор)
│   ├── assets/            # Встроенные AI Service Packs и каталог приложений
│   ├── cmd/ai-proxy-svc/  # CLI-обвязка Windows-службы
│   ├── internal/          # Модули конфигурации, правил, парсинга, WFP и Named Pipe IPC
│   └── pkg/daemon/        # Общий entrypoint для единого бинарника (UI + Windows Service)
└── ui/                    # Десктопная оболочка Wails v2 + React + TypeScript
    ├── build/             # Иконки приложения (appicon.png, windows/icon.ico) и манифест
    └── frontend/          # Интерфейс на React + Vite + Lucide Icons
```

## Требования к окружению

- **Windows 10 21H2+ / Windows 11** (x64 / ARM64)
- **Go 1.26+**
- **Node.js 20+** и **npm**
- **Wails CLI v2** (`go install github.com/wailsapp/wails/v2/cmd/wails@latest`)
- Компилятор C (MinGW-w64 / GCC) для cgo-зависимостей `sing-box`

## Тестирование и сборка

```powershell
# 1. Тесты Go-ядра
cd service
go test -count=1 -tags "with_gvisor,with_quic,with_wireguard,with_utls,with_clash_api" ./...

# 2. Проверка TypeScript и сборка фронтенда
cd ..\ui\frontend
npm.cmd run build

# 3. Сборка единого исполняемого файла CustomProxy.exe
cd ..
wails build -tags "with_gvisor,with_quic,with_wireguard,with_utls,with_clash_api"
```

## Соглашение по коммитам

Проект использует формат [Conventional Commits](https://www.conventionalcommits.org/):
- `feat(service): ...` — новая функциональность в ядре или правилах
- `feat(ui): ...` — изменения интерфейса или Wails-обвязки
- `fix(...): ...` — исправление ошибок
- `docs: ...` — документация, гайды, ассеты
- `chore: ...` — конфигурация сборки, зависимости, `.gitignore`
