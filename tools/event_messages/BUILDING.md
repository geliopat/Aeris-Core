# Message-ресурсы `AerisSvc` — сборка и регистрация

Артефакт: `aeris_svc.mc` (генератор `tools/gen_event_messages.py`,
первичный источник — `crates/aeris-service/src/eventlog.rs`).
Формат-строки — ПАСТОРАЙТ «%1»: прод-рантайм рендерит complete
предложения как инсерционные строки (редация-дисциплина), ресурс
чинит ТОЛЬКО UI-рендеринг Event Log (дефект 12-6a-3/12-6a-4:
«N/A» вместо текста).

## Сборка (инсталлятор — этап 15 / GUI-репо)

Бинарные message-DLL в репо НЕ кладутся (DEPENDENCY-POLICY:
бинарники не распространяются). SDK-инструментарий Windows (на
реальных машинах присутствует — фиксация 12-6a-3).

**Порядок проверен сквозным прогоном 31.12 (M-27)** на машине
аудита: Windows Kits `10.0.26100.0` (`C:\Program Files (x86)\
Windows Kits\10\bin\10.0.26100.0\x64\`) + VS BuildTools 2022
(MSVC 14.44.35207, `vcvars64.bat`):

1. `mc.exe -um -v aeris_svc.mc` → `aeris_svc.rc` + `MSG00409.bin`
   (бинарная таблица сообщений; 31.12: 11 сообщений, 192 байта).
   **MC НЕ поддерживает комментарии** (ни `%%`, ни `//` —
   проверено 31.12): пояснения живут в BUILDING.md; генератор
   `tools/gen_event_messages.py` с 31.12 (M-27) выдаёт валидный MC.
2. `rc.exe /nologo aeris_svc.rc` → `aeris_svc.res`
   (ресурс `1 11 "MSG00409.bin"`, LANGUAGE 0x9,0x1).
3. `link.exe /NOLOGO /DLL /NOENTRY /OUT:AerisSvcMessages.dll
   aeris_svc.res` (из среды `vcvars64.bat`) → message-DLL
   (артефакт инсталлятора, НЕ репозитория). `/NOENTRY` — ресурсная
   DLL без CRT-точки входа: загрузчик Event Log не инициализирует
   CRT в процессе-читателе; без `/NOENTRY` — LNK2001
   `_DllMainCRTStartup` (проверено 31.12).

Локальная сборка машины аудита (31.12):
`%LOCALAPPDATA%\Aeris\AerisSvcMessages.dll` (вне репо; промежуточные
артефакты — во временном каталоге).

## Регистрация (после установки message-DLL)

Ключ провайдера (эксперимент 12-6a-3: пустой ключ НЕдостаточен —
нужны `EventMessageFile` + отрисовка из DLL):

```
HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\AerisSvc
    EventMessageFile  REG_EXPAND_SZ  = "<каталог установки>\AerisSvcMessages.dll"
```

Эквивалент одной командой (от администратора; путь — каталог
установки message-DLL; для машины аудита 31.12 —
`%LOCALAPPDATA%\Aeris\`):

```
reg add "HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\AerisSvc" /v EventMessageFile /t REG_EXPAND_SZ /d "%LOCALAPPDATA%\Aeris\AerisSvcMessages.dll" /f
```

- **Состояние машины аудита (31.12, M-27):** ключ провайдера
  ОТСУТСТВУЕТ (ключ эксперимента 12-6a-3 не сохранился), служба
  `AerisSvc` НЕ установлена (SCM 1060), событий в логе нет —
  live-проверка рендеринга отложена до установки службы (этап 15 /
  M-29); регистрация — привилегированная операция (elevation).
- Источник службы — `AerisSvc` (D-62; регистрация рантаймом —
  `RegisterEventSourceW` на каждое событие, `eventlog.rs`).
- Регистрация — Privileged-операция инсталлятора (SCM/установка);
  рантайм ключ НЕ создаёт (границы 12-3c-i).
- После регистрации: перезапуск службы не требуется (рендеринг —
  на стороне читающего Event Log).

## Консистентность

- Генератор парсит ID из `eventlog.rs` (первичный источник);
- compile-время проверка в Rust: `aeris-service` юнит-тест
  `message_resources_cover_every_event_id` (каждый ID таблицы
  `render()` присутствует в `aeris_svc.mc`).
