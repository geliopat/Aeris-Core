//! Процесс-глобальная диал-политика (12-43c N2/F — решения владельца
//! 30.12 «оба a» и 31.12 N6 консумпция).
//!
//! # Charter
//!
//! Зеркало процесс-глобальных сеттеров эталона `hub/executor/
//! executor.go:394-421` (`updateGeneral`): `dialer.SetTcpConcurrent`
//! + `dialer.DefaultInterface.Store`. Политика живёт в
//! процесс-глобальном держателе; диал-сайты читают её на каждый коннект.
//!
//! - `tcp_concurrent` — гонка ВСЕХ адресов резолва (паритет mihomo
//!   `component/dialer/dialer.go` `parallelDialContext`: первый успех
//!   побеждает, проигравшие закрываются). Дефолт эталона — ВЫКЛ
//!   (`config.go:504` — горячий путь; решение владельца 30.12 принято
//!   осознанно);
//! - `default_interface` — верхнеуровневый `interface-name`
//!   (паритет `dialer.go:106/163`: нодный диал БЕЗ собственного
//!   `interface-name` берёт глобальный; пустая строка ИЕРТИЧНА —
//!   эталонная консумпция проверяет `!= ""`).
//!
//! # Границы
//!
//! `tcp-concurrent` покрывает TCP-поверхность диал-сайтов;
//! UDP/QUIC-сайты (tuic/hysteria2/WG) — SERIAL + документированный
//! разрыв: у `aeris-tuic`/`aeris-hysteria2` нет шва dial/handshake —
//! гонка слитых QUIC-хендшейков исказила бы семантику (кандидат
//! P-queue: шов dial-handshake).
//!
//! # Wiring
//!
//! Сеттеры вызываются из `run_session` (aeris-core) из аксессоров
//! документа — один раз на сессию, до первого диала (порядок эталона:
//! `updateGeneral` до инсталляции адаптеров).

/// Процесс-глобальная диал-политика (12-43c N2/F).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DialPolicy {
    /// `tcp-concurrent` (эталонный дефолт: `false` — `config.go:504`).
    pub tcp_concurrent: bool,
    /// Верхнеуровневый `interface-name` (эталонный дефолт: `""` —
    /// нулевая строка RawConfig; пустая = ИЕРТИЧНА: эталонная
    /// консумпция `!= ""`, `dialer.go:106/163`).
    pub default_interface: String,
}

/// Процесс-глобальный держатель политики (зеркало атомиков эталона
/// `dialer.go`: `tcpConcurrent`/`DefaultInterface`).
static POLICY: std::sync::RwLock<DialPolicy> = std::sync::RwLock::new(DialPolicy {
    tcp_concurrent: false,
    default_interface: String::new(),
});

/// Set the process-global dial policy (зеркало `updateGeneral` —
/// `run_session` сеттит из аксессоров документа до первого диала).
pub fn set_dial_policy(tcp_concurrent: bool, default_interface: &str) {
    // The write swaps the whole struct — poisoning cannot leave a
    // partial value; the stale policy rides (atomic-store shape).
    *POLICY.write().unwrap_or_else(|error| error.into_inner()) = DialPolicy {
        tcp_concurrent,
        default_interface: default_interface.to_owned(),
    };
}

/// The process-global `tcp-concurrent` flag (дефолт: `false` —
/// выключено, паритет `config.go:504`).
pub fn tcp_concurrent() -> bool {
    POLICY
        .read()
        .unwrap_or_else(|error| error.into_inner())
        .tcp_concurrent
}

/// The process-global top-level `interface-name` (дефолт: `""` —
/// ИЕРТИЧЕН: пустая строка не фолбечется — паритет `dialer.go:106`).
pub fn default_interface() -> String {
    POLICY
        .read()
        .unwrap_or_else(|error| error.into_inner())
        .default_interface
        .clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Держатель + F-фолбэк эффективного имени (12-43c N2/F).
    /// ЕДИНСТВЕННЫЙ тест, трогающий глобальный держатель крейта
    /// (параллельные тесты читают политику только через ЯВНЫЕ
    /// параметры — гонок на глобалле нет).
    #[test]
    fn dial_policy_holder_and_effective_interface_fallback() {
        // Дефолты паритета.
        let policy = DialPolicy::default();
        assert!(!policy.tcp_concurrent);
        assert!(policy.default_interface.is_empty());
        assert!(!tcp_concurrent());
        assert!(default_interface().is_empty());

        // Запись/чтение держателя.
        set_dial_policy(true, "Ethernet");
        assert!(tcp_concurrent());
        assert_eq!(default_interface(), "Ethernet");

        // F-фолбэк эффективного имени (crate::basic_dial):
        // нодный ключ ПРИОРИТЕТЕН над глобальным.
        let node = crate::basic_dial::DialOptions {
            interface_name: Some("Node".to_owned()),
            ..Default::default()
        };
        let empty = crate::basic_dial::DialOptions::default();
        assert_eq!(
            crate::basic_dial::effective_interface_name(&node).as_deref(),
            Some("Node"),
            "нодный ключ приоритетен над глобальным"
        );
        // Глобальный активен, нодного нет → глобальный фолбэк.
        assert_eq!(
            crate::basic_dial::effective_interface_name(&empty).as_deref(),
            Some("Ethernet")
        );
        assert!(empty.requires_raw_dial());
        // Глобальный пуст → нодный приоритет.
        set_dial_policy(false, "");
        assert_eq!(
            crate::basic_dial::effective_interface_name(&node).as_deref(),
            Some("Node")
        );
        assert!(node.requires_raw_dial());
        // Ни нодного, ни глобального → ИЕРТИЧНО (паритет «ключей нет»).
        assert_eq!(crate::basic_dial::effective_interface_name(&empty), None);
        assert!(!empty.requires_raw_dial());

        // Реставрация дефолта (соседние тесты не должны зависеть).
        set_dial_policy(false, "");
        assert!(!tcp_concurrent());
        assert!(default_interface().is_empty());
    }
}
