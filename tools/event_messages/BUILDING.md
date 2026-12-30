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
реальных машинах присутствует — фиксация 12-6a-3):

1. `mc.exe -um -v aeris_svc.mc` → `aeris_svc.rc` + `aeris_svc.msg`
   (+ `aeris_svc.bin` — бинарная таблица сообщений).
2. `rc.exe /nologo aeris_svc.rc` → `aeris_svc.res`.
3. `link.exe /NOLOGO /DLL /OUT:AerisSvcMessages.dll aeris_svc.res`
   → message-DLL (артефакт инсталлятора, НЕ репозитория).

## Регистрация (после установки message-DLL)

Ключ провайдера (эксперимент 12-6a-3: пустой ключ НЕдостаточен —
нужны `EventMessageFile` + отрисовка из DLL):

```
HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\AerisSvc
    EventMessageFile  REG_EXPAND_SZ  = "<каталог установки>\AerisSvcMessages.dll"
```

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
