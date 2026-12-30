//! 12-20 — групповые фильтры членства (`filter`/`exclude-filter`).
//!
//! # Паритет
//!
//! Эталон (mihomo @ FlClashZ, `adapter/outboundgroup/parser.go:98-110`
//! и `groupbase.go:66-80`): строка фильтра разбирается по разделителю
//! backtick на регулярные выражения `regexp2.MustCompile`; членство —
//! имя ноды матчится КАЖДОМ регулярным выражением (при нескольких
//! совпавших выражениях имя добавляется в членство ПОЧТИ на каждое —
//! квирк паритета, срез 12-20 зеркалирует его явно). `(?i)` — флаг
//! регистронезависимости `regexp2`.
//!
//! # Границы (задокументированные дивергенции)
//!
//! - Грамматика регулярных выражений — RE2-подмножество
//!   `aeris_routing::geodata::Regex` (D-40), НЕ полный `regexp2`
//!   (.NET-семантика): конструкции вне подмножества — отказ
//!   (fail-closed), а не тихое расхождение.
//! - Inline-флаги: принимается ТОЛЬКО префикс `(?i)` (единственный
//!   флаг, значимый для матчинга имён; `(?m)/(?s)/(?x)/(?n)` и
//!   позиционные `(?i:...)` — отказ на компиляции остатка).
//!   Сам парсер движка `(?...)` по-прежнему отвергает — снятие
//!   флага ответственность этого маппера.
//! - Регистр: `(?i)` — одно-к-одному посимвольное свёртывание
//!   (ASCII + Unicode одно-к-одному); мультсимвольные развороты
//!   (`İ` и т.п.) — дивергенция, запинена в движке (regex.rs).
//! - Пустой сегмент (два последовательных разделителя): пустая
//!   регулярка матчит всё — паритет `regexp2` (пустой паттерн матчит
//!   любую строку) и `strings.Split`-семантику эталона.
//!
//! # Дисциплина
//!
//! Чистые данные: без I/O, без значений профиля в диагностике —
//! ошибки несут только путь поля (DIAGNOSTICS).

use aeris_routing::geodata::Regex;

/// Скомпилированный набор фильтров членства (по одному
/// скомпилированному выражению на backtick-сегмент).
#[derive(Debug, Clone)]
pub(crate) struct GroupFilter {
    /// Expression per backtick segment (порядок сегментов —
    /// документный: паритет обхода «нода × выражение»).
    regexes: Vec<Regex>,
}

impl GroupFilter {
    /// Whether `name` matches AT LEAST ONE expression (membership
    /// predicate для `exclude-filter`).
    pub(crate) fn matches(&self, name: &str) -> bool {
        self.regexes.iter().any(|regex| regex.is_match(name))
    }

    /// The compiled expressions in segment order (потребитель
    /// обходит их сам — паритет вложенного цикла parser.go:104-110:
    /// имя добавляется в членство на каждое совпавшее выражение).
    pub(crate) fn regexes(&self) -> &[Regex] {
        &self.regexes
    }
}

/// Parses one filter spec (срез 12-20). Empty spec reads as «нет
/// фильтра» (`None` — паритет страховки `Filter != ""` парсера:
/// include-all без фильтра добавляет ВСЕ ноды). На ошибке —
/// путь поля (значения профиля в диагностику НЕ попадают).
pub(crate) fn parse(spec: &str, path: &'static str) -> Result<Option<GroupFilter>, &'static str> {
    if spec.is_empty() {
        return Ok(None);
    }
    let mut regexes = Vec::new();
    for segment in spec.split('`') {
        let (case_insensitive, body) = strip_ci_prefix(segment);
        regexes.push(if case_insensitive {
            Regex::new_case_insensitive(body).map_err(|_| path)?
        } else {
            Regex::new(body).map_err(|_| path)?
        });
    }
    Ok(Some(GroupFilter { regexes }))
}

/// Splits the leading `(?i)` flag (единственная принимаемая
/// inline-формa; остальное `(?...)` уйдёт в компиляцию — движок
/// отвергнет его fail-closed).
fn strip_ci_prefix(segment: &str) -> (bool, &str) {
    match segment.strip_prefix("(?i)") {
        Some(rest) => (true, rest),
        None => (false, segment),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_spec_reads_as_no_filter() {
        // Паритет страховки парсера: пустая строка — НЕ фильтр
        // (include-all без фильтра добавляет все ноды).
        assert!(parse("", "p").expect("empty spec parses").is_none());
    }

    #[test]
    fn backtick_segments_compile_in_order() {
        let filter = parse("a`b", "p")
            .expect("parses")
            .expect("non-empty spec yields a filter");
        assert_eq!(filter.regexes().len(), 2);
        // Per-expression multiplicity (паритет-квирк parser.go:104-110)
        // rides the assembly walk over `regexes()`; the predicate here
        // is the existence form.
        assert!(filter.matches("a"));
        assert!(filter.matches("b"));
        assert!(!filter.matches("z"));
    }

    #[test]
    fn ci_prefix_strips_and_folds() {
        let filter = parse("(?i)(мос)", "p").expect("parses").expect("filter");
        // Owner-profile form: «🇷🇺 Москва» / «🇷🇺 Москва 2» match.
        assert!(filter.matches("🇷🇺 Москва"));
        assert!(filter.matches("🇷🇺 МОСКВА"));
        assert!(!filter.matches("🇵🇱 Гданьск"));
    }

    #[test]
    fn empty_segment_matches_everything() {
        // `a``b` — пустой сегмент: пустая регулярка матчит всё
        // (паритет regexp2/strings.Split эталона).
        let filter = parse("a``", "p").expect("parses").expect("filter");
        assert!(filter.matches("anything"));
    }

    #[test]
    fn malformed_patterns_fail_closed_with_the_path_only() {
        // Значение профиля в ошибку НЕ попадает — только путь.
        assert_eq!(
            parse("(?im)x", "proxy-groups[].filter").unwrap_err(),
            "proxy-groups[].filter"
        );
        assert_eq!(
            parse("(unclosed", "proxy-groups[].exclude-filter").unwrap_err(),
            "proxy-groups[].exclude-filter"
        );
    }
}
