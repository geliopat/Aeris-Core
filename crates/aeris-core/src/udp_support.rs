//! 12-45 P8 — `udp_support`: индекс UDP-способности имён адаптеров
//! (паритет mihomo `tunnel.go:691-694` — `UDP && !SupportUDP()` →
//! адаптер ПРОПУСКАЕТСЯ на разборе правил, разбор ПРОДОЛЖАЕТСЯ
//! СЛЕДУЮЩИМ правилом — НЕ отказ сессии).
//!
//! # Семантика эталона (mihomo @ af0c8cd6)
//!
//! - **Нода** (`base.go:106-108`): `SupportUDP = b.udp` — нодный
//!   `udp`-флаг (строгий bool; Aeris консумирует его P1-слоем —
//!   [`aeris_connect::NodeSpec`] `udp`);
//! - **Группы** (общий ключ `disable-udp` —
//!   `outboundgroup/parser.go:36`):
//!   - `Selector` (`selector.go:42-48`): `disableUDP → false`, иначе
//!     `selectedProxy().SupportUDP()`;
//!   - `URLTest` (`urltest.go:152-157`): `disableUDP → false`, иначе
//!     `fast().SupportUDP()`;
//!   - `Fallback` (`fallback.go:66-73`): `disableUDP → false`, иначе
//!     `findAliveProxy().SupportUDP()`;
//!   - `LoadBalance` (`loadbalance.go:158-160`): `!disableUDP` —
//!     ЧЛЕНЫ НЕ консумируются (точная асимметрия эталона);
//! - **Builtin-спеллинги** DIRECT/REJECT несут `UDP: true`
//!   (`direct.go:90/106/118`, `reject.go:52/62/73`) — пропуск по
//!   гейту для них недостижим (проверка — ВЫЗЫВАЮЩЕЙ стороной ДО
//!   индекса: карта ROUTE-02 приоритетна — `tun_pipeline::
//!   is_reserved_spelling`).
//!
//! # Статическая модель (документированные аппроксимации)
//!
//! Индекс строится НА АССЕМБЛЕ (сборка сессии) — эталон консумирует
//! ВЫБОР члена группы в МОМЕНТ разбора (runtime-состояние). Аэрис-
//! форма:
//!
//! - представитель Select/URLTest/Fallback — `fixed`-пин
//!   (`default-selected`) либо ПЕРВЫЙ член (обычная начальная
//!   выборка эталона); runtime-переключение выбора индекс НЕ
//!   пересчитывает;
//! - вложенность — рекурсия с защитой от циклов: член-группа
//!   консумируется рекурсивно; ЦИКЛ — fail-closed `false`
//!   (прецедент `resolve_route_target_inner`: эталон отказывает цикл
//!   на загрузке, рантайм-страж держит детерминизм);
//! - НЕИЗВЕСТНОЕ имя (отложенная нода, builtin-член группы,
//!   расхождение имён) → `true` — гейт НЕ вмешивается в поведение,
//!   существовавшее до среза (честная инертность, дисциплина 12-14);
//! - WG-ноги (`wg_nodes`) ВХОДЯТ в индекс с 12-47A (P7-A1): нодный
//!   `udp`-ключ WG-шаблона консумируется спекой Aeris
//!   (`wireguard.go:361` — `UDP: option.UDP`; грамматика —
//!   weak-bool гейта `aeris-config` protocol.rs:410-423;
//!   absent/null → false — Go zero-value, дефолт-инъекции `true` в
//!   эталоне НЕТ, `parser.go:19-23`);
//! - DNS-диал-путь эталона (`dns_dialer.go:113/175` — тот же гейт) —
//!   граница «DNS собственный lifecycle» (AGENTS §2): консумпция —
//!   кандидат отдельного трека; роутер DNS-эндпоинтов потребляет
//!   инертную форму (пустой индекс);
//! - хот-своп провайдер-снимка (`swap_routing`) индекс НЕ
//!   пересобирает: снимок меняет цепь/группы, формы способностей
//!   остаются ассемблевые (устаревшая запись → неизвестное имя →
//!   `true` — поведение прежнее; пересборка — кандидат отдельного
//!   трека).
//!
//! # Consumption
//!
//! Индекс — материал предиката приёмника
//! [`RuleChain::first_match_with_accept`](aeris_routing) через
//! [`route_target_with`](crate::tun_pipeline::route_target_with)
//! (прямой путь пайплайна).

use std::collections::BTreeMap;

use aeris_routing::{GroupKind, GroupSpec};

/// Статическая форма UDP-способности одной группы (срез 12-45).
#[derive(Debug, Clone)]
struct GroupCapability {
    /// Тип группы — асимметрия LoadBalance решает по нему.
    kind: GroupKind,
    /// Нодный `disable-udp` (паритет parser.go:36).
    disable_udp: bool,
    /// Представитель выборки: `fixed`-пин либо первый член
    /// (документированная аппроксимация — модульный док).
    representative: Option<String>,
}

/// Индекс UDP-способности имён адаптеров (срез 12-45 P8 — паритет
/// `tunnel.go:691-694`). Пустая форма ([`UdpSupportIndex::new`]) —
/// ВСЕ имена поддерживаются (инертный гейт — дисциплина 12-14).
#[derive(Debug, Clone, Default)]
pub struct UdpSupportIndex {
    /// Нодный `udp`-флаг (имя → способность).
    nodes: BTreeMap<String, bool>,
    /// Группа (имя → статическая форма способности).
    groups: BTreeMap<String, GroupCapability>,
}

impl UdpSupportIndex {
    /// Пустой индекс — гейт инертен (все имена поддерживаются).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Сборка индекса (срез 12-45): спецификации групп (материал
    /// `AssembledRouting::group_specs` — тип/`disable-udp`/члены/пин)
    /// и пары «имя ноды → `udp`-флаг» (успешно сложенные ноды из
    /// `compose_nodes`; WG-ноги — с 12-47A P7-A1; отложенные записи в
    /// индекс НЕ входят — документированная аппроксимация модульного
    /// дока).
    pub fn build(specs: &[GroupSpec], nodes: impl IntoIterator<Item = (String, bool)>) -> Self {
        let mut index = Self {
            nodes: nodes.into_iter().collect(),
            groups: BTreeMap::new(),
        };
        for spec in specs {
            index.groups.insert(
                spec.name.clone(),
                GroupCapability {
                    kind: spec.kind,
                    disable_udp: spec.disable_udp,
                    representative: spec.fixed.clone().or_else(|| spec.members.first().cloned()),
                },
            );
        }
        index
    }

    /// UDP-способность имени (срез 12-45): группы → рекурсия по
    /// типам; ноды → флаг; НЕИЗВЕСТНОЕ имя → `true` (гейт не
    /// вмешивается — документированная инертность). Порядок
    /// просмотра — как у резолва маршрута (`resolve_route_target_
    /// inner`: группа приоритетна над нодным именем).
    #[must_use]
    pub fn supports(&self, name: &str) -> bool {
        let mut visited: Vec<String> = Vec::new();
        self.supports_inner(name, &mut visited)
    }

    fn supports_inner(&self, name: &str, visited: &mut Vec<String>) -> bool {
        // Цикл вложенности — fail-closed (прецедент
        // `resolve_route_target_inner`: эталон отказывает цикл на
        // загрузке; рантайм-страж — детерминированный отказ).
        if visited.iter().any(|seen| seen == name) {
            return false;
        }
        if let Some(group) = self.groups.get(name) {
            visited.push(name.to_owned());
            let outcome = self.group_supports(group, visited);
            visited.pop();
            return outcome;
        }
        if let Some(udp) = self.nodes.get(name) {
            return *udp;
        }
        // Неизвестное имя (отложенная нода, builtin-член,
        // расхождение имён) — гейт НЕ вмешивается (модульный док).
        true
    }

    /// Способность группы (срез 12-45 — точная асимметрия эталона):
    /// LoadBalance — `!disable_udp` БЕЗ рекурсии (loadbalance.go:
    /// 158-160); Select/URLTest/Fallback — `!disable_udp` И
    /// представитель-член способен (аппроксимация выбора — модульный
    /// док).
    fn group_supports(&self, group: &GroupCapability, visited: &mut Vec<String>) -> bool {
        if group.kind == GroupKind::LoadBalance {
            // Точная асимметрия: члены НЕ консумируются.
            return !group.disable_udp;
        }
        if group.disable_udp {
            return false;
        }
        match &group.representative {
            // Пустая спецификация — компилятор групп гейтит
            // непустоту членов; защитная инертность.
            None => true,
            Some(member) => self.supports_inner(member, visited),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(name: &str, udp: bool) -> (String, bool) {
        (name.to_owned(), udp)
    }

    fn members(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    #[test]
    fn empty_index_admits_everything() {
        let index = UdpSupportIndex::new();
        assert!(index.supports("anything"));
        assert!(index.supports(""));
    }

    #[test]
    fn node_flags_ride_the_index() {
        let index = UdpSupportIndex::build(&[], [node("udp-node", true), node("tcp-only", false)]);
        assert!(index.supports("udp-node"));
        assert!(!index.supports("tcp-only"));
        // Неизвестное имя — инертность гейта.
        assert!(index.supports("deferred-node"));
    }

    #[test]
    fn disable_udp_gates_every_kind() {
        for kind in [
            GroupKind::Select,
            GroupKind::UrlTest,
            GroupKind::Fallback,
            GroupKind::LoadBalance,
        ] {
            // Явный флаг: ANY тип — false (даже с UDP-членом).
            let specs = [GroupSpec::new("g", kind, members(&["udp-node"])).with_disable_udp(true)];
            let index = UdpSupportIndex::build(&specs, [node("udp-node", true)]);
            assert!(!index.supports("g"), "{kind:?} с явным флагом");
        }
    }

    #[test]
    fn member_kinds_consult_the_representative() {
        for kind in [GroupKind::Select, GroupKind::UrlTest, GroupKind::Fallback] {
            // TCP-представитель → false.
            let specs = [GroupSpec::new("g", kind, members(&["tcp-node"]))];
            let index = UdpSupportIndex::build(&specs, [node("tcp-node", false)]);
            assert!(!index.supports("g"), "{kind:?} с TCP-представителем");
            // UDP-представитель → true.
            let index = UdpSupportIndex::build(&specs, [node("tcp-node", true)]);
            assert!(index.supports("g"), "{kind:?} с UDP-представителем");
        }
    }

    #[test]
    fn load_balance_does_not_consume_members() {
        // Точная асимметрия эталона (loadbalance.go:158-160): члены
        // НЕ консумируются — все TCP-члены, но !disable_udp → true.
        let specs = [GroupSpec::new(
            "lb",
            GroupKind::LoadBalance,
            members(&["tcp-a", "tcp-b"]),
        )];
        let index = UdpSupportIndex::build(&specs, [node("tcp-a", false), node("tcp-b", false)]);
        assert!(index.supports("lb"));
    }

    #[test]
    fn select_uses_the_fixed_pin_or_the_first_member() {
        let nodes = [node("tcp-a", false), node("udp-b", true)];
        // Пин: первый член TCP, пин — UDP-нода → true.
        let specs = [
            GroupSpec::new("s", GroupKind::Select, members(&["tcp-a", "udp-b"]))
                .with_fixed("udp-b"),
        ];
        let index = UdpSupportIndex::build(&specs, nodes.iter().cloned());
        assert!(index.supports("s"));
        // Без пина: ПЕРВЫЙ член (обычная начальная выборка).
        let specs = [GroupSpec::new(
            "s",
            GroupKind::Select,
            members(&["tcp-a", "udp-b"]),
        )];
        let index = UdpSupportIndex::build(&specs, nodes.iter().cloned());
        assert!(!index.supports("s"));
    }

    #[test]
    fn nested_groups_recurse() {
        // outer (select) → inner (url-test) → UDP-нода → true.
        let nodes = [node("udp-node", true), node("tcp-node", false)];
        let outer = GroupSpec::new("outer", GroupKind::Select, members(&["inner"]));
        let inner_udp = GroupSpec::new("inner", GroupKind::UrlTest, members(&["udp-node"]));
        let index = UdpSupportIndex::build(&[outer.clone(), inner_udp], nodes.iter().cloned());
        assert!(index.supports("outer"));
        // inner — TCP-нода: и outer, и inner — false.
        let inner_tcp = GroupSpec::new("inner", GroupKind::UrlTest, members(&["tcp-node"]));
        let index = UdpSupportIndex::build(&[outer, inner_tcp], nodes.iter().cloned());
        assert!(!index.supports("outer"));
        assert!(!index.supports("inner"));
    }

    #[test]
    fn membership_cycle_fails_closed() {
        // a → b → a: цикл — fail-closed (прецедент резолва).
        let a = GroupSpec::new("a", GroupKind::Select, members(&["b"]));
        let b = GroupSpec::new("b", GroupKind::Select, members(&["a"]));
        let index = UdpSupportIndex::build(&[a, b], []);
        assert!(!index.supports("a"));
        assert!(!index.supports("b"));
        // Самоссылка — тот же fail-closed.
        let self_ref = GroupSpec::new("s", GroupKind::Select, members(&["s"]));
        let index = UdpSupportIndex::build(&[self_ref], []);
        assert!(!index.supports("s"));
    }

    #[test]
    fn unknown_members_stay_admitted() {
        // Член-группа с UNKNOWN-именем (builtin DIRECT в эталонной
        // вселенной) — инертность: true.
        let g = GroupSpec::new("g", GroupKind::Select, members(&["DIRECT"]));
        let index = UdpSupportIndex::build(&[g], []);
        assert!(index.supports("g"));
    }

    #[test]
    fn group_name_wins_over_node_name() {
        // Порядок просмотра — как у резолва: группа приоритетна.
        let specs = [GroupSpec::new(
            "dup",
            GroupKind::Select,
            members(&["tcp-node"]),
        )];
        let index = UdpSupportIndex::build(&specs, [node("dup", true), node("tcp-node", false)]);
        // «dup» — группа с TCP-представителем → false (не нодный флаг).
        assert!(!index.supports("dup"));
    }
}
