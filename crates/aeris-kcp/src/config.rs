//! mKCP конфигурация — семантика нулевых значений и производных окон
//! оркл `transport/mkcp/config.go` @ `af0c8cd6` (чистая комната).
//!
//! YAML-ключи (`mkcp-opts`, носитель vmess — `adapter/outbound/vmess.go`
//! `MKCPOptions`): `mtu`, `tti`, `uplink-capacity`, `downlink-capacity`,
//! `congestion`, `write-buffer`, `read-buffer`, `seed`, `header`.
//!
//! Арифметика окон повторяет Go **точнно**, включая целочисленное
//! деление и переполнение `u32` (оркл: `uplinkCapacity * 1024 * 1024`
//! переполняется на значениях > 4095 МБ/с — паритет сохранён через
//! `wrapping_mul`; валидация отклоняет только конфиги, ломающие оркл
//! паникой/зависанием — см. [`MkcpConfig::validate`]).

use crate::Error;

/// mKCP-параметры соединения (Mihomo `mkcp.Config`).
///
/// Нулевые/пустые значения имеют оркл-дефолты (методы `*_v`);
/// `Default` = «всё из дефолтов» (все поля — нулевые/пустые).
#[derive(Clone, Debug, Default)]
pub struct MkcpConfig {
    /// MTU датаграммы (0 → 1350).
    pub mtu: u32,
    /// Интервал передачи, мс (0 → 50).
    pub tti: u32,
    /// Пропускная способность аплинка, МБ/с (0 → 5).
    pub uplink_capacity: u32,
    /// Пропускная способность даунлинка, МБ/с (0 → 20).
    pub downlink_capacity: u32,
    /// Включить контрольный окна (оркл `Congestion` — ограничение cwnd
    /// `controlWindow` + корректировка по потерям).
    pub congestion: bool,
    /// Буфер отправки, байт (0 → 2 МиБ).
    pub write_buffer: u32,
    /// Буфер приёма, байт (0 → 2 МиБ).
    pub read_buffer: u32,
    /// Seed шифрования (пусто → simpleAuth; иначе AES-128-GCM,
    /// ключ = `sha256(seed)[:16]`). Секрет — не логировать.
    pub seed: String,
    /// Имя заголовка-маскировки (`none/noop/""` → нет; `srtp`, `utp`,
    /// `wechat-video`/`wechat`, `dtls`, `wireguard`).
    pub header: String,
}

impl MkcpConfig {
    /// MTU с дефолтом (оркл `config.go mtu()`).
    pub fn mtu_v(&self) -> u32 {
        if self.mtu == 0 { 1350 } else { self.mtu }
    }

    /// TTI с дефолтом, мс (оркл `config.go tti()`).
    pub fn tti_v(&self) -> u32 {
        if self.tti == 0 { 50 } else { self.tti }
    }

    /// Uplink capacity с дефолтом, МБ/с (оркл `config.go uplinkCapacity()`).
    pub fn uplink_v(&self) -> u32 {
        if self.uplink_capacity == 0 {
            5
        } else {
            self.uplink_capacity
        }
    }

    /// Downlink capacity с дефолтом, МБ/с (оркл `config.go downlinkCapacity()`).
    pub fn downlink_v(&self) -> u32 {
        if self.downlink_capacity == 0 {
            20
        } else {
            self.downlink_capacity
        }
    }

    /// Write buffer с дефолтом, байт (оркл `config.go writeBuffer()`).
    pub fn write_buffer_v(&self) -> u32 {
        if self.write_buffer == 0 {
            2 * 1024 * 1024
        } else {
            self.write_buffer
        }
    }

    /// Read buffer с дефолтом, байт (оркл `config.go readBuffer()`).
    pub fn read_buffer_v(&self) -> u32 {
        if self.read_buffer == 0 {
            2 * 1024 * 1024
        } else {
            self.read_buffer
        }
    }

    /// Очередь отправки (сегментов): `writeBuffer / mtu` (оркл
    /// `config.go sendingBufferSize()`).
    pub fn sending_buffer_size(&self) -> u32 {
        self.write_buffer_v() / self.mtu_v()
    }

    /// Очередь приёма (сегментов): `readBuffer / mtu` (оркл
    /// `config.go receivingBufferSize()`; в оркл `conn.go` не
    /// используется — окно приёма ограничивает [`Self::receiving_in_flight_size`]).
    pub fn receiving_buffer_size(&self) -> u32 {
        self.read_buffer_v() / self.mtu_v()
    }

    /// Окно отправки (сегментов): `up*1MiB / mtu / (1000/tti)`, мин 8
    /// (оркл `config.go sendingInFlightSize()`; целочисленное деление Go,
    /// включая переполнение произведения — паритет через `wrapping_mul`).
    pub fn sending_in_flight_size(&self) -> u32 {
        let size = self
            .uplink_v()
            .wrapping_mul(1024 * 1024)
            .wrapping_div(self.mtu_v())
            .wrapping_div(1000 / self.tti_v());
        size.max(8)
    }

    /// Окно приёма (сегментов): аналог по downlink (оркл
    /// `config.go receivingInFlightSize()`).
    pub fn receiving_in_flight_size(&self) -> u32 {
        let size = self
            .downlink_v()
            .wrapping_mul(1024 * 1024)
            .wrapping_div(self.mtu_v())
            .wrapping_div(1000 / self.tti_v());
        size.max(8)
    }

    /// Fail-closed валидация инвариантов (защита в глубину: слой
    /// `aeris-config`/`aeris-connect` валидирует форму и диапазоны; здесь
    /// — только значения, при которых оркл-семантика паникует или
    /// зависает):
    ///
    /// * `tti` 1..=1000 — оркл вычисляет `1000 / tti`: при `tti > 1000`
    ///   деление на 0 → паника Go-рантайма (Aeris отклоняет; Xray-сервер
    ///   валидирует 10..=1000);
    /// * `mtu` 21..=65535 — wire-длина payload это u16 (оркл при
    ///   `mss > 65535` тишь трюнирует поле длины → порча wire); Xray
    ///   валидирует `mtu >= 21`;
    /// * `write_buffer >= mtu` и `read_buffer >= mtu` — при нулевой
    ///   ёмкости очереди оркл `Write` блокируется навсегда (дедлайнов у
    ///   mKCP-сессии нет).
    pub fn validate(&self) -> Result<(), Error> {
        let tti = self.tti_v();
        if !(1..=1000).contains(&tti) {
            return Err(Error::InvalidConfig("mkcp-opts.tti"));
        }
        let mtu = self.mtu_v();
        if !(21..=65535).contains(&mtu) {
            return Err(Error::InvalidConfig("mkcp-opts.mtu"));
        }
        if self.write_buffer_v() < mtu {
            return Err(Error::InvalidConfig("mkcp-opts.write-buffer"));
        }
        if self.read_buffer_v() < mtu {
            return Err(Error::InvalidConfig("mkcp-opts.read-buffer"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_oracle() {
        let cfg = MkcpConfig::default();
        assert_eq!(cfg.mtu_v(), 1350);
        assert_eq!(cfg.tti_v(), 50);
        assert_eq!(cfg.uplink_v(), 5);
        assert_eq!(cfg.downlink_v(), 20);
        assert_eq!(cfg.write_buffer_v(), 2 * 1024 * 1024);
        assert_eq!(cfg.read_buffer_v(), 2 * 1024 * 1024);
        // Оркл: 5*1MiB / 1350 / (1000/50=20) = 5242880/1350/20 = 3883/20 = 194.
        assert_eq!(cfg.sending_in_flight_size(), 194);
        // 20*1MiB / 1350 / 20 = 20971520/1350/20 = 15534/20 = 776.
        assert_eq!(cfg.receiving_in_flight_size(), 776);
        assert_eq!(cfg.sending_buffer_size(), 2 * 1024 * 1024 / 1350);
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn window_minimum_is_eight() {
        // Оркл: size < 8 → 8.
        let cfg = MkcpConfig {
            mtu: 65535,
            tti: 1000,
            uplink_capacity: 1,
            downlink_capacity: 1,
            ..Default::default()
        };
        // 1*1MiB / 65535 / (1000/1000=1) = 1048576/65535 = 16 → >= 8.
        assert_eq!(cfg.sending_in_flight_size(), 16);
        let cfg = MkcpConfig {
            mtu: 65535,
            tti: 1000,
            uplink_capacity: 1,
            downlink_capacity: 1,
            write_buffer: 65535,
            read_buffer: 65535,
            ..Default::default()
        };
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn validate_rejects_oracle_breaking_values() {
        // tti > 1000 → оркл делит на 0 (1000/tti == 0) → паника.
        let cfg = MkcpConfig {
            tti: 1001,
            ..Default::default()
        };
        assert!(matches!(
            cfg.validate(),
            Err(Error::InvalidConfig("mkcp-opts.tti"))
        ));
        // mtu < 21 (Xray-гейт) и mtu > 65535 (u16 wire-длина).
        let cfg = MkcpConfig {
            mtu: 20,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
        let cfg = MkcpConfig {
            mtu: 65536,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
        // write-buffer < mtu → нулевая очередь → вечная блокировка Write.
        let cfg = MkcpConfig {
            mtu: 1350,
            write_buffer: 1000,
            ..Default::default()
        };
        assert!(matches!(
            cfg.validate(),
            Err(Error::InvalidConfig("mkcp-opts.write-buffer"))
        ));
        // read-buffer < mtu — симметричная ветка гарда (оркестратор:
        // пропуск агента батча, закрыт замером покрытия).
        let cfg = MkcpConfig {
            mtu: 1350,
            read_buffer: 1000,
            ..Default::default()
        };
        assert!(matches!(
            cfg.validate(),
            Err(Error::InvalidConfig("mkcp-opts.read-buffer"))
        ));
    }
}
