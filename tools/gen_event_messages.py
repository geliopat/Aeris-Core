# -*- coding: utf-8 -*-
"""Генератор `tools/gen_event_messages.py` (срез дистрибуции 12-18).

Артефакт message-ресурсов службы `AerisSvc` (решение владельца
29.12, TERRITORY дистрибуции): `.mc`-источник компилятора
сообщений (ID 1000-1010) — «КАК АРТЕФАКТ»: бинарные message-DLL в
репо НЕ кладутся (DEPENDENCY-POLICY: бинарники не распространяются);
инсталлятор (этап 15 / GUI-репо) компилирует `.mc` SDK-инструментами
(mc.exe/rc.exe/link — см. BUILDING.md) и регистрирует
`EventMessageFile` (дефект рендеринга UI-пути — 12-6a-3/12-6a-4).

Форма формат-строк — ПАСТОРАЙТ «%1» (решение по доказательствам):
прод-рантайм (`aeris-service::eventlog::render`) рендерит COMPLETE
предложения как инсерционные строки (редация-дисциплина: значения
вычисляются в Rust, в ресурс НЕ попадают); формат-строка «%1»
отрисовывает инсерционную строку как есть — UI-рендеринг чинится
БЕЗ изменения рантайма и живых гейтов (семантика
`Properties[0].Value` сохранена).

Консистентность ID — из ПЕРВИЧНОГО источника `eventlog.rs`
(разбор match-арм `render()`), плюс compile-время проверка в Rust
(`eventlog::tests::message_resources_cover_every_event_id`).

Вывод: `tools/event_messages/aeris_svc.mc` (CRLF — конвенция репо).
"""
from __future__ import annotations

import io
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
EVENTLOG = REPO / "crates" / "aeris-service" / "src" / "eventlog.rs"
OUT_DIR = REPO / "tools" / "event_messages"
OUT = OUT_DIR / "aeris_svc.mc"

# Match-арма render(): `Self::Variant { .. } => (` ... `1000,` ...
ARM = re.compile(
    r"Self::(\w+)(?:\s*\{[^}]*\})?\s*=>\s*\(\s*\n?\s*EVENTLOG_\w+,\s*\n?\s*(\d+),",
)


def parse_ids(source: str) -> list[tuple[str, int]]:
    """(вариант, ID) из первичного источника — в порядке появления."""
    found: list[tuple[str, int]] = []
    seen: set[int] = set()
    for match in ARM.finditer(source):
        variant, event_id = match.group(1), int(match.group(2))
        if event_id in seen:
            raise SystemExit(f"дубликат ID {event_id} в {EVENTLOG}")
        seen.add(event_id)
        found.append((variant, event_id))
    if not found:
        raise SystemExit(f"ни одного ID не разобрано в {EVENTLOG}")
    return sorted(found, key=lambda pair: pair[1])


def symbolic_name(variant: str) -> str:
    """AERIS_SVC_<UPPER_SNAKE> (детерминированная форма)."""
    snake = re.sub(r"(?<!^)(?=[A-Z])", "_", variant).upper()
    return f"AERIS_SVC_{snake}"


def render_mc(entries: list[tuple[str, int]]) -> str:
    # ASCII-only: `mc.exe` accepts a narrow code page — the artifact
    # carries no non-ASCII bytes (deterministic, toolchain-safe).
    lines = [
        "%% AerisSvc event message resources - GENERATED ARTIFACT.",
        "%% Source of truth: crates/aeris-service/src/eventlog.rs (render arms).",
        "%% Regenerate: python tools/gen_event_messages.py (BUILDING.md - build).",
        "%%",
        "%% Format strings are '%1' PASS-THROUGH: the runtime renders complete",
        "%% sentences as insertion strings (redaction discipline); the message",
        "%% resource only fixes the EventLog UI rendering (12-6a-3/12-6a-4).",
        "SeverityNames=(Success=0x0:STATUS_SEVERITY_SUCCESS",
        "               Informational=0x1:STATUS_SEVERITY_INFORMATIONAL",
        "               Warning=0x2:STATUS_SEVERITY_WARNING",
        "               Error=0x3:STATUS_SEVERITY_ERROR",
        "               )",
        "",
        "Language=English",
        ".",
        "",
    ]
    for variant, event_id in entries:
        lines += [
            f"MessageId={event_id}",
            f"SymbolicName={symbolic_name(variant)}",
            "Language=English",
            "%1",
            ".",
            "",
        ]
    return "\r\n".join(lines)


def main() -> int:
    source = io.open(EVENTLOG, encoding="utf-8", newline="").read()
    entries = parse_ids(source)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    io.open(OUT, "w", encoding="utf-8", newline="").write(render_mc(entries))
    ids = ", ".join(str(event_id) for _, event_id in entries)
    print(f"generated {OUT} ({len(entries)} IDs: {ids})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
