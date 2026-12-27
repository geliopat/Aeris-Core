//! Escalation model (watchdog shape) — DPI-04 (stage 10, slice
//! 10f-2b, decision D8).
//!
//! Clean room (D-26/D-40): an independent transcription of the
//! pinned requirement surface and the reference watchdog shapes —
//! no upstream code is copied.
//!
//! ## Requirement facts
//!
//! 1. ARCHITECTURE:81 — наблюдение/авто-эскалация опциональна
//!    (включение — собственность вызывающей стороны; крейт даёт
//!    механизм);
//! 2. D8 (журнал «10f — ПЛАН»): эскалация только по
//!    YouTube/Discord-доказательствам (voice-артефакт исключён),
//!    probe-cycle-lock;
//! 3. D4: применение остаётся явным — решение эскалации это
//!    форма-предложение; исполняет его core-мост (10g).
//!
//! ## Reference parity facts (zapret2-gui@78bc61e, watchdog.ts +
//! useWatchdog.ts)
//!
//! 1. Каденция тика: кламп 5..=120 минут, дефолт 15
//!    (`Math.min(120, Math.max(5, intervalMinutes))`);
//! 2. Стрик: деградация должна повториться на 2 ПОСЛЕДОВАТЕЛЬНЫХ
//!    тиках, прежде чем эскалация запустится («one blip never
//!    restarts the engine»); чистый тик сбрасывает счётчик;
//!    пропущенный тик (движок не работает, ручной цикл открыт,
//!    отчёт в полёте, ошибка проверки) НЕ увеличивает и НЕ
//!    сбрасывает стрик;
//! 3. Стрик сбрасывается при каждой смене стратегии (по любой
//!    причине) и при каждом перевзводе (выключить/включить/смена
//!    каденции) — «a stale streak can never escalate on a single
//!    fresh tick»;
//! 4. Доказательство деградации: сервисы YouTube/Discord со
//!    статусом Degraded или Blocked («checking» ничего не
//!    доказывает — «a mid-flight report proves nothing either
//!    way»); voice-проба никогда не считается (HTTPS regions
//!    эндпоинт читает Degraded при реально работающем UDP-голосе);
//! 5. Победитель цикла: пригоден = движок реально работал +
//!    положительный YouTube/Discord-подсчёт; ранжирование —
//!    подсчёт по убыванию, средний пинг по возрастанию
//!    («a candidate that fixes nothing is not a win»);
//! 6. Базовая линия: если текущая стратегия сама пробовалась в
//!    этом цикле (движок работал), её свежий подсчёт заменяет
//!    подсчёт триггер-отчёта — «a recovered present cannot lose
//!    to an equal candidate»; эскалация только при СТРОГОМ
//!    превосходстве (`<= currentScore` — no-op);
//! 7. Ревалидация перед применением: всё ещё включено, движок
//!    ещё работает, та же стратегия, на которой сработал
//!    триггер, ручной цикл всё ещё закрыт — «a user switch, stop,
//!    or disable during the cycle wins over the watchdog»;
//! 8. Probe-cycle lock: ручной цикл и цикл эскалации
//!    взаимно исключают («each probe restarts the engine; two
//!    loops would attribute results to the wrong strategy»);
//!    захватывается синхронно до первого ожидания — кто
//!    захватил первым, тот и работает, вторая сторона
//!    отступает.
//!
//! ## Divergences (documented, D-36 discipline)
//!
//! 1. **Синхронная машина состояний с инъецированными входами.**
//!    Gui читает живые UI/движковые состояния (React refs, флаги
//!    модалок, опрос суперайзера); крейт — чистые функции над
//!    снимками, которые даёт вызывающая сторона. Core-мост (10g)
//!    сопоставляет реальное состояние и владеет асинхронным
//!    расписанием.
//! 2. **Нет оркестрации цикла.** Headless-цикл gui (предпроверка
//!    состояния, перезапуск движка на кандидата, восстановление
//!    с повтором, аборт при сбое восстановления) — жизненный
//!    цикл движка, собственность core-моста. Крейт даёт
//!    решающие примитивы: стрик, вердикт, победитель, сравнение
//!    с базовой линией, лок, гейт ревалидации.
//! 3. **Диапазон подсчёта масштабируется набором целей.** Gui
//!    суммирует два слитых сервиса (0..4); Aeris считает цели
//!    D-16 раздельно (0..6 без voice) — отображение идентично,
//!    масштабируется только диапазон (дивергенция-2 автоподбора).
//! 4. **Нет уведомлений/тостов.** Пользовательские поверхности —
//!    GUI (10g); крейт возвращает решения, не сообщения.

use std::sync::atomic::{AtomicBool, Ordering};

use crate::autoselect::FinalResult;
use crate::probe::{ProbeKind, ProbeRecord, ProbeStatus, ProbeTarget};

// ---------------------------------------------------------------------------
// cadence (parity: tick interval rules)
// ---------------------------------------------------------------------------

/// Дефолтная каденция тика, минуты — паритет дефолта 15
/// (useWatchdog.ts).
pub const TICK_INTERVAL_DEFAULT_MINUTES: u64 = 15;

/// Границы клампа каденции, минуты — паритет
/// `Math.min(120, Math.max(5, intervalMinutes))`.
pub const TICK_INTERVAL_MIN_MINUTES: u64 = 5;
pub const TICK_INTERVAL_MAX_MINUTES: u64 = 120;

/// Порог последовательной деградации — паритет «деградация
/// должна повториться на 2 последовательных тиках»
/// (`failuresRef < 2` — ранний возврат).
pub const ESCALATION_STREAK_THRESHOLD: u32 = 2;

/// За клампировать каденцию вызывающей стороны в границы
/// паритета (5..=120 минут).
pub fn clamp_tick_interval(minutes: u64) -> u64 {
    minutes.clamp(TICK_INTERVAL_MIN_MINUTES, TICK_INTERVAL_MAX_MINUTES)
}

/// puede ли тик выполняться (паритет гейтов `tickOnce`): движок
/// должен работать и ручной цикл не должен быть открыт.
///
/// Флаги «движок работает» и «ручной цикл открыт» — инъецированные
/// факты вызывающей стороны (дивергенция 1): core-мост (10g)
/// сопоставляет их реальным состояниям движка и модалкам.
/// (Гейт «эскалация уже идёт» — собственность оркестрации цикла,
/// дивергенция 2; здесь не моделируется.)
pub fn can_tick(engine_running: bool, manual_cycle_open: bool) -> bool {
    engine_running && !manual_cycle_open
}

// ---------------------------------------------------------------------------
// light check verdict (parity: degradedServices + the checking skip)
// ---------------------------------------------------------------------------

/// Наблюдение тика (форма вердикта лёгкой проверки):
/// доказательство деградации, чистое здоровье или «ничего не
/// доказано».
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TickObservation {
    /// Доказательство деградации: посчитанные сервисы со статусом
    /// Degraded или Blocked (паритет `degradedServices`).
    Degraded(Vec<ProbeTarget>),
    /// Чистое здоровье: ни один посчитанный сервис не деградирован.
    Healthy,
    /// Отчёт в полёте («checking») ничего не доказывает: тик
    /// пропускается, стрик НЕ растёт и НЕ сбрасывается (паритет:
    /// «a mid-flight report proves nothing either way»).
    Indeterminate,
}

/// Считается ли запись доказательством деградации: HTTPS-класс,
/// DiscordVoice ИСКЛЮЧЁН (D8 — voice-артефакт никогда не решает;
/// паритет-причина: HTTPS regions эндпоинт читает Degraded при
/// реально работающем UDP-голосе).
fn counts_for_degradation(record: &ProbeRecord) -> bool {
    record.kind == ProbeKind::Https && record.target != ProbeTarget::DiscordVoice
}

/// Классифицировать лёгкую проверку (паритет `degradedServices` +
/// пропуск «checking»): любой посчитанный статус Checking →
/// [`TickObservation::Indeterminate`]; любой посчитанный
/// Degraded/Blocked → [`TickObservation::Degraded`] (со списком
/// целей); иначе [`TickObservation::Healthy`].
///
/// QUIC/UDP-записи никогда не дают доказательство деградации
/// (решение D7 — сепарация родов проб).
pub fn light_check_verdict(records: &[ProbeRecord]) -> TickObservation {
    let counted: Vec<&ProbeRecord> = records
        .iter()
        .filter(|r| counts_for_degradation(r))
        .collect();
    if counted.iter().any(|r| r.status == ProbeStatus::Checking) {
        return TickObservation::Indeterminate;
    }
    let bad: Vec<ProbeTarget> = counted
        .iter()
        .filter(|r| matches!(r.status, ProbeStatus::Degraded | ProbeStatus::Blocked))
        .map(|r| r.target.clone())
        .collect();
    if bad.is_empty() {
        TickObservation::Healthy
    } else {
        TickObservation::Degraded(bad)
    }
}

// ---------------------------------------------------------------------------
// streak state machine (parity: failuresRef rules)
// ---------------------------------------------------------------------------

/// Итог одного наблюдения стрика (паритет потока `tickOnce`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StreakStep {
    /// Пропуск: наблюдение ничего не доказывает — стрик не растёт
    /// и не сбрасывается (паритет: «skipped, not counted»).
    Skipped,
    /// Продолжать наблюдение (стрик ниже порога; чистый тик
    /// сбросил счётчик).
    Continue,
    /// Порог сработал: эскалация запускается, стрик сбрасывается
    /// (паритет: `failures = 0` перед `escalate`).
    Escalate,
}

/// Стрик последовательной деградации (паритет `failuresRef`).
///
/// Правила сброса (паритет): каждая смена стратегии (по любой
/// причине) и каждый перевзвод (выключить/включить/смена каденции)
/// начинают с нуля — «a new strategy starts with a clean slate»,
/// «a stale streak can never escalate on a single fresh tick».
#[derive(Clone, Debug)]
pub struct EscalationStreak {
    consecutive: u32,
    strategy: Option<String>,
}

impl EscalationStreak {
    /// Свежий стрик для указанной активной стратегии (паритет:
    /// перевзвод начинается с нуля).
    pub fn new(strategy: Option<String>) -> Self {
        Self {
            consecutive: 0,
            strategy,
        }
    }

    /// Стратегия, к которой привязан стрик.
    pub fn strategy(&self) -> Option<&str> {
        self.strategy.as_deref()
    }

    /// Текущий счётчик последовательной деградации.
    pub fn consecutive(&self) -> u32 {
        self.consecutive
    }

    /// Наблюдение одного тика (паритет потока `tickOnce`):
    /// неопределенное — пропуск; чистое — сброс; деградация —
    /// рост и срабатывание на пороге (после срабатывания стрик
    /// сбрасывается — паритет: счётчик обнуляется до запуска
    /// эскалации, устойчивая деградация после завершённого цикла
    /// начинает считать заново).
    pub fn observe(&mut self, observation: &TickObservation) -> StreakStep {
        match observation {
            TickObservation::Indeterminate => StreakStep::Skipped,
            TickObservation::Healthy => {
                self.consecutive = 0;
                StreakStep::Continue
            }
            TickObservation::Degraded(_) => {
                self.consecutive += 1;
                if self.consecutive >= ESCALATION_STREAK_THRESHOLD {
                    self.consecutive = 0;
                    StreakStep::Escalate
                } else {
                    StreakStep::Continue
                }
            }
        }
    }

    /// Заметить смену стратегии (по любой причине): стрик
    /// сбрасывается — «a new strategy starts with a clean slate»
    /// (паритет эффекта `lastStrategyRef`). При совпадении
    /// стратегии — no-op (счётчик не трогается).
    pub fn note_strategy_change(&mut self, new_strategy: Option<String>) {
        if new_strategy != self.strategy {
            self.strategy = new_strategy;
            self.consecutive = 0;
        }
    }

    /// Заметить перевзвод (выключить/включить/смена каденции):
    /// свежий стрик (паритет эффекта каденции: `failures = 0`
    /// при каждом переподключении таймера).
    pub fn note_rearm(&mut self) {
        self.consecutive = 0;
    }
}

// ---------------------------------------------------------------------------
// probe-cycle lock (parity: the module-level cycle flag)
// ---------------------------------------------------------------------------

/// Probe-cycle lock (паритет флагов `probeCycleRunning` /
/// `autoTuneModalOpen`): ручной цикл автоподбора и цикл эскалации
/// взаимно исключают — каждая проба перезапускает движок, два
/// переплетённых цикла приписали бы результаты чужой стратегии.
///
/// Захватывается синхронно до первого ожидания (паритет
/// «claimed synchronously before the first await»): кто захватил
/// первым — тот и работает, вторая сторона отступает.
#[derive(Debug, Default)]
pub struct ProbeCycleLock {
    held: AtomicBool,
}

impl ProbeCycleLock {
    /// Захватить лок; `false`, когда уже захвачен (вызывающая
    /// сторона отступает — паритет проверок модалки/движка).
    pub fn try_acquire(&self) -> bool {
        !self.held.swap(true, Ordering::AcqRel)
    }

    /// Освободить лок (паритет: освобождение в finally-блоке
    /// цикла).
    pub fn release(&self) {
        self.held.store(false, Ordering::Release);
    }

    /// Захвачен ли лок прямо сейчас (паритет
    /// `isProbeCycleRunning`).
    pub fn is_held(&self) -> bool {
        self.held.load(Ordering::Acquire)
    }
}

// ---------------------------------------------------------------------------
// cycle winner + escalation decision (parity: pickWinner + escalate)
// ---------------------------------------------------------------------------

/// Выбрать победителя цикла эскалации (паритет `pickWinner`):
/// пригоден = движок реально работал + положительный
/// YouTube/Discord-подсчёт («a candidate that fixes nothing is
/// not a win»); ранжирование — подсчёт по убыванию, средний пинг
/// по возрастанию (отсутствующий пинг — последний). Voice никогда
/// не ранжируется (D8).
pub fn pick_watchdog_winner(finals: &[FinalResult]) -> Option<&FinalResult> {
    let mut usable: Vec<&FinalResult> = finals
        .iter()
        .filter(|r| r.engine_ran && r.error.is_none() && r.escalation_subscore() > 0)
        .collect();
    usable.sort_by(|a, b| {
        b.escalation_subscore()
            .cmp(&a.escalation_subscore())
            .then_with(|| {
                a.average_ping_ms
                    .unwrap_or(u64::MAX)
                    .cmp(&b.average_ping_ms.unwrap_or(u64::MAX))
            })
    });
    usable.first().copied()
}

/// Решение эскалации (паритет гейта применения потока
/// `escalate` — D4: применение остаётся явным, исполняет его
/// core-мост 10g).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EscalationDecision {
    /// Применить победителя: подсчёт СТРОГО больше базовой
    /// линии.
    Apply {
        /// Id победителя-кандидата.
        winner_id: String,
        /// Базовая линия, которую победил подсчёт (свежий счёт
        /// текущей стратегии или счёт триггер-отчёта).
        baseline: u32,
        /// Подсчёт победителя.
        winner_score: u32,
    },
    /// Без изменений: нет пригодного победителя, победитель —
    /// это сама текущая стратегия, или подсчёт НЕ строго больше
    /// базовой линии (паритет: `<= currentScore` — ранний
    /// возврат).
    NoChange,
}

/// Решить, побеждает ли победитель цикла текущее состояние
/// (паритет базовой линии потока `escalate`): если текущая
/// стратегия сама пробовалась в этом цикле (движок работал), её
/// свежий подсчёт заменяет подсчёт триггер-отчёта, минутом
/// давности — «a recovered present cannot lose to an equal
/// candidate». Провалившаяся проба текущей стратегии не
/// пригодна как базовая линия: откат к счёту триггера.
///
/// Эскалация только при СТРОГОМ превосходстве (паритет:
/// `probeYtDiscScore(winner) <= currentScore` — no-op).
pub fn decide_escalation(
    finals: &[FinalResult],
    current_id: &str,
    trigger_subscore: u32,
) -> EscalationDecision {
    let Some(winner) = pick_watchdog_winner(finals) else {
        return EscalationDecision::NoChange;
    };
    if winner.candidate_id == current_id {
        return EscalationDecision::NoChange;
    }
    // Базовая линия: свежий проба текущей стратегии или триггер.
    let fresh_current = finals
        .iter()
        .find(|r| r.candidate_id == current_id && r.engine_ran && r.error.is_none());
    let baseline = match fresh_current {
        Some(record) => record.escalation_subscore(),
        None => trigger_subscore,
    };
    let winner_score = winner.escalation_subscore();
    if winner_score <= baseline {
        return EscalationDecision::NoChange;
    }
    EscalationDecision::Apply {
        winner_id: winner.candidate_id.clone(),
        baseline,
        winner_score,
    }
}

// ---------------------------------------------------------------------------
// pre-apply revalidation (parity: the post-cycle re-check)
// ---------------------------------------------------------------------------

/// Снимок для ревалидации перед применением (паритет входов,
/// которые хук перечитывает после цикла: «a cycle takes
/// minutes»).
#[derive(Clone, Debug)]
pub struct PreApplySnapshot {
    /// Watchdog ещё включён.
    pub enabled: bool,
    /// Движок ещё работает.
    pub engine_running: bool,
    /// Стратегия, активная сейчас (триггер сработал на
    /// конкретной — `trigger_id`).
    pub active_strategy: Option<String>,
    /// Ручной цикл открылся во время цикла эскалации (паритет
    /// флагов модалок).
    pub manual_cycle_open: bool,
}

/// Ревалидировать перед применением (паритет гейта потока
/// `escalate`): всё ещё включено, движок ещё работает, та же
/// стратегия, на которой сработал триггер, ручной цикл всё ещё
/// закрыт. «A user switch, stop, or disable during the cycle
/// wins over the watchdog, unconditionally.»
pub fn revalidate(snapshot: &PreApplySnapshot, trigger_id: &str) -> bool {
    snapshot.enabled
        && snapshot.engine_running
        && snapshot.active_strategy.as_deref() == Some(trigger_id)
        && !snapshot.manual_cycle_open
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::{ProbeMetrics, ProbeRecord};

    /// Запись лёгкой проверки (HTTPS-класс, нулевые метрики).
    fn rec(target: ProbeTarget, status: ProbeStatus) -> ProbeRecord {
        ProbeRecord {
            target,
            kind: ProbeKind::Https,
            status,
            metrics: ProbeMetrics::default(),
            detail: None,
            observed_at_ns: 0,
        }
    }

    /// QUIC-запись (сепарация родов — D7).
    fn quic_rec(target: ProbeTarget, status: ProbeStatus) -> ProbeRecord {
        ProbeRecord {
            kind: ProbeKind::Quic,
            ..rec(target, status)
        }
    }

    /// FinalResult с подсчитанными записями (цель → статус) и
    /// средним пингом.
    fn final_result(
        id: &str,
        entries: &[(ProbeTarget, ProbeStatus)],
        average_ping_ms: Option<u64>,
    ) -> FinalResult {
        let records: Vec<ProbeRecord> = entries.iter().map(|(t, s)| rec(t.clone(), *s)).collect();
        let score: u32 = records
            .iter()
            .map(|r| match r.status {
                ProbeStatus::Operational => 2,
                ProbeStatus::Degraded => 1,
                ProbeStatus::Blocked | ProbeStatus::Checking => 0,
            })
            .sum();
        FinalResult {
            candidate_id: id.to_owned(),
            records,
            score,
            average_ping_ms,
            engine_ran: true,
            error: None,
        }
    }

    /// Полный набор: все четыре цели D-16 с одним статусом.
    fn uniform(status: ProbeStatus) -> Vec<(ProbeTarget, ProbeStatus)> {
        vec![
            (ProbeTarget::YouTube, status),
            (ProbeTarget::GoogleVideo, status),
            (ProbeTarget::DiscordGateway, status),
            (ProbeTarget::DiscordVoice, status),
        ]
    }

    // -- cadence (parity: tick interval rules) -----------------------------

    #[test]
    fn interval_clamp_parity() {
        assert_eq!(TICK_INTERVAL_DEFAULT_MINUTES, 15);
        // нижняя граница: 3 → 5, ровно 5 → 5
        assert_eq!(clamp_tick_interval(0), 5);
        assert_eq!(clamp_tick_interval(3), TICK_INTERVAL_MIN_MINUTES);
        assert_eq!(clamp_tick_interval(5), 5);
        // дефолт проходит без изменений
        assert_eq!(clamp_tick_interval(15), 15);
        // верхняя граница: 120 → 120, 500 → 120
        assert_eq!(clamp_tick_interval(120), TICK_INTERVAL_MAX_MINUTES);
        assert_eq!(clamp_tick_interval(500), 120);
    }

    #[test]
    fn can_tick_guards() {
        // паритет: тик только при работающем движке и закрытом
        // ручном цикле
        assert!(can_tick(true, false));
        assert!(!can_tick(false, false));
        assert!(!can_tick(true, true));
        assert!(!can_tick(false, true));
    }

    // -- light check verdict (parity: degradedServices + checking skip) ----

    #[test]
    fn verdict_healthy_when_counted_services_clean() {
        let records = vec![
            rec(ProbeTarget::YouTube, ProbeStatus::Operational),
            rec(ProbeTarget::GoogleVideo, ProbeStatus::Operational),
            rec(ProbeTarget::DiscordGateway, ProbeStatus::Operational),
            rec(ProbeTarget::DiscordVoice, ProbeStatus::Operational),
        ];
        assert_eq!(light_check_verdict(&records), TickObservation::Healthy);
    }

    #[test]
    fn verdict_degraded_lists_counted_bad_services() {
        let records = vec![
            rec(ProbeTarget::YouTube, ProbeStatus::Blocked),
            rec(ProbeTarget::GoogleVideo, ProbeStatus::Operational),
            rec(ProbeTarget::DiscordGateway, ProbeStatus::Degraded),
            rec(ProbeTarget::DiscordVoice, ProbeStatus::Operational),
        ];
        assert_eq!(
            light_check_verdict(&records),
            TickObservation::Degraded(vec![ProbeTarget::YouTube, ProbeTarget::DiscordGateway])
        );
    }

    #[test]
    fn verdict_voice_never_counts_d8() {
        // паритет-причина: voice HTTPS-эндпоинт читает Degraded
        // при реально работающем UDP-голосе — доказательством
        // деградации быть не может (D8)
        let records = vec![
            rec(ProbeTarget::YouTube, ProbeStatus::Operational),
            rec(ProbeTarget::GoogleVideo, ProbeStatus::Operational),
            rec(ProbeTarget::DiscordGateway, ProbeStatus::Operational),
            rec(ProbeTarget::DiscordVoice, ProbeStatus::Blocked),
        ];
        assert_eq!(light_check_verdict(&records), TickObservation::Healthy);
    }

    #[test]
    fn verdict_quic_records_never_count_d7() {
        // сепарация родов (D7): QUIC-блокировка не доказывает
        // деградацию HTTPS-сервисов
        let records = vec![
            rec(ProbeTarget::YouTube, ProbeStatus::Operational),
            rec(ProbeTarget::GoogleVideo, ProbeStatus::Operational),
            rec(ProbeTarget::DiscordGateway, ProbeStatus::Operational),
            rec(ProbeTarget::DiscordVoice, ProbeStatus::Operational),
            quic_rec(ProbeTarget::YouTube, ProbeStatus::Blocked),
        ];
        assert_eq!(light_check_verdict(&records), TickObservation::Healthy);
    }

    #[test]
    fn verdict_checking_is_indeterminate_not_reset() {
        // паритет: отчёт в полёте ничего не доказывает — тик
        // пропускается (стрик не растёт и не сбрасывается)
        let records = vec![
            rec(ProbeTarget::YouTube, ProbeStatus::Checking),
            rec(ProbeTarget::GoogleVideo, ProbeStatus::Operational),
            rec(ProbeTarget::DiscordGateway, ProbeStatus::Blocked),
        ];
        assert_eq!(
            light_check_verdict(&records),
            TickObservation::Indeterminate
        );
    }

    // -- streak state machine (parity: failuresRef rules) ------------------

    #[test]
    fn streak_fires_on_two_consecutive_degraded_ticks() {
        // паритет: «degradation must repeat on 2 consecutive
        // ticks» — один блип не перезапускает движок
        let mut streak = EscalationStreak::new(Some("s1".to_owned()));
        let degraded = TickObservation::Degraded(vec![ProbeTarget::YouTube]);

        assert_eq!(streak.observe(&degraded), StreakStep::Continue);
        assert_eq!(streak.consecutive(), 1);
        // второй последовательный тик — срабатывание + сброс
        assert_eq!(streak.observe(&degraded), StreakStep::Escalate);
        assert_eq!(streak.consecutive(), 0);
    }

    #[test]
    fn streak_healthy_resets_count() {
        let mut streak = EscalationStreak::new(Some("s1".to_owned()));
        let degraded = TickObservation::Degraded(vec![ProbeTarget::YouTube]);
        assert_eq!(streak.observe(&degraded), StreakStep::Continue);
        assert_eq!(streak.consecutive(), 1);
        // чистый тик сбрасывает счётчик
        assert_eq!(
            streak.observe(&TickObservation::Healthy),
            StreakStep::Continue
        );
        assert_eq!(streak.consecutive(), 0);
    }

    #[test]
    fn streak_indeterminate_neither_grows_nor_resets() {
        let mut streak = EscalationStreak::new(Some("s1".to_owned()));
        let degraded = TickObservation::Degraded(vec![ProbeTarget::YouTube]);
        assert_eq!(streak.observe(&degraded), StreakStep::Continue);
        // пропуск: ни роста, ни сброса (паритет «skipped, not
        // counted»)
        assert_eq!(
            streak.observe(&TickObservation::Indeterminate),
            StreakStep::Skipped
        );
        assert_eq!(streak.consecutive(), 1);
        // следующий реальный тик деградации — срабатывание
        // (пропуск не разрывает последовательность)
        assert_eq!(streak.observe(&degraded), StreakStep::Escalate);
    }

    #[test]
    fn streak_resets_on_strategy_change_and_rearm() {
        let mut streak = EscalationStreak::new(Some("s1".to_owned()));
        let degraded = TickObservation::Degraded(vec![ProbeTarget::YouTube]);
        assert_eq!(streak.observe(&degraded), StreakStep::Continue);
        assert_eq!(streak.consecutive(), 1);

        // смена стратегии (любая причина) — чистый лист
        streak.note_strategy_change(Some("s2".to_owned()));
        assert_eq!(streak.consecutive(), 0);
        assert_eq!(streak.strategy(), Some("s2"));

        // та же стратегия — no-op (счётчик не трогается)
        assert_eq!(streak.observe(&degraded), StreakStep::Continue);
        streak.note_strategy_change(Some("s2".to_owned()));
        assert_eq!(streak.consecutive(), 1);

        // перевзвод (выключить/включить/смена каденции) — ноль
        streak.note_rearm();
        assert_eq!(streak.consecutive(), 0);
    }

    // -- probe-cycle lock (parity: mutual exclusion) -----------------------

    #[test]
    fn cycle_lock_mutual_exclusion() {
        let lock = ProbeCycleLock::default();
        assert!(!lock.is_held());
        // первый захват — работает
        assert!(lock.try_acquire());
        assert!(lock.is_held());
        // вторая сторона отступает (паритет: модалка/движок
        // видят занятый лок и не запускаются)
        assert!(!lock.try_acquire());
        // освобождение (паритет: finally-блок цикла)
        lock.release();
        assert!(!lock.is_held());
        // повторный захват
        assert!(lock.try_acquire());
    }

    // -- watchdog winner + decision (parity: pickWinner + escalate) --------

    #[test]
    fn watchdog_winner_requires_positive_subscore_and_engine() {
        // «a candidate that fixes nothing is not a win»: нулевой
        // подсчёт не пригоден
        let zero = final_result("zero", &uniform(ProbeStatus::Blocked), Some(10));
        assert_eq!(pick_watchdog_winner(&[zero]), None);

        // пригодный: подсчёт > 0
        let good = final_result("good", &uniform(ProbeStatus::Degraded), Some(20));
        let results = [good];
        let winner = pick_watchdog_winner(&results).expect("usable");
        assert_eq!(winner.candidate_id, "good");
    }

    #[test]
    fn watchdog_winner_ranks_subscore_then_ping() {
        // c1: подсчёт 4 (YouTube+Gateway operational, остальное
        // заблокировано), медленный; c2: подсчёт 4, быстрый;
        // c3: подсчёт 2.
        let c1_entries = [
            (ProbeTarget::YouTube, ProbeStatus::Operational),
            (ProbeTarget::GoogleVideo, ProbeStatus::Blocked),
            (ProbeTarget::DiscordGateway, ProbeStatus::Operational),
            (ProbeTarget::DiscordVoice, ProbeStatus::Blocked),
        ];
        let c1 = final_result("c1", &c1_entries, Some(300));
        let c2 = final_result("c2", &c1_entries, Some(100));
        let c3 = final_result(
            "c3",
            &[
                (ProbeTarget::YouTube, ProbeStatus::Operational),
                (ProbeTarget::GoogleVideo, ProbeStatus::Blocked),
                (ProbeTarget::DiscordGateway, ProbeStatus::Blocked),
                (ProbeTarget::DiscordVoice, ProbeStatus::Blocked),
            ],
            Some(50),
        );
        // порядок входа НЕ решает: ранжирование — подсчёт, пинг
        let results = [c3, c1, c2];
        let winner = pick_watchdog_winner(&results).expect("winner");
        // c1/c2 делят подсчёт 4 → побеждает пинг (100 < 300)
        assert_eq!(winner.candidate_id, "c2");
    }

    #[test]
    fn watchdog_winner_voice_never_ranks_d8() {
        // паритет: «voice is deliberately not ranked: the voice
        // probe ... must not outrank a candidate that fixed
        // YouTube and Discord»
        let fixed = final_result(
            "fixed",
            &[
                (ProbeTarget::YouTube, ProbeStatus::Operational),
                (ProbeTarget::GoogleVideo, ProbeStatus::Operational),
                (ProbeTarget::DiscordGateway, ProbeStatus::Operational),
                (ProbeTarget::DiscordVoice, ProbeStatus::Blocked),
            ],
            Some(100),
        );
        // подсчёт «fixed» = 6 (голос исключён из подсчёта
        // эскалации) — победитель, несмотря на заблокированный
        // голос
        assert_eq!(fixed.escalation_subscore(), 6);
        let results = [fixed];
        let winner = pick_watchdog_winner(&results).expect("winner");
        assert_eq!(winner.candidate_id, "fixed");
    }

    #[test]
    fn escalation_requires_strict_win_over_baseline() {
        let finals = vec![
            // текущая «cur»: подсчёт 2
            final_result(
                "cur",
                &[
                    (ProbeTarget::YouTube, ProbeStatus::Operational),
                    (ProbeTarget::GoogleVideo, ProbeStatus::Blocked),
                    (ProbeTarget::DiscordGateway, ProbeStatus::Blocked),
                    (ProbeTarget::DiscordVoice, ProbeStatus::Blocked),
                ],
                Some(100),
            ),
            // «better»: подсчёт 4
            final_result(
                "better",
                &[
                    (ProbeTarget::YouTube, ProbeStatus::Operational),
                    (ProbeTarget::GoogleVideo, ProbeStatus::Operational),
                    (ProbeTarget::DiscordGateway, ProbeStatus::Operational),
                    (ProbeTarget::DiscordVoice, ProbeStatus::Blocked),
                ],
                Some(100),
            ),
        ];
        // базовая линия — триггер (текущая НЕ пробовалась в
        // этом прогоне: вызывающая сторона передаёт счёт
        // триггер-отчёта отдельно). «better» = 3 цели × 2 = 6
        // (voice исключён — D8)
        let decision = decide_escalation(&finals, "other", 2);
        assert_eq!(
            decision,
            EscalationDecision::Apply {
                winner_id: "better".to_owned(),
                baseline: 2,
                winner_score: 6,
            }
        );

        // равенство базовой линии — NO CHANGE (паритет
        // `<= currentScore`)
        let equal = decide_escalation(&finals, "other", 6);
        assert_eq!(equal, EscalationDecision::NoChange);

        // победитель — сама текущая стратегия — NO CHANGE
        let same = decide_escalation(&finals, "better", 2);
        assert_eq!(same, EscalationDecision::NoChange);
    }

    #[test]
    fn escalation_fresh_current_baseline_recovers_present() {
        // паритет: «a recovered present cannot lose to an equal
        // candidate» — текущая стратегия пробовалась в цикле,
        // её СВЕЖИЙ подсчёт заменяет минута-давний счёт
        // триггера.
        let recovered_current = final_result("cur", &uniform(ProbeStatus::Operational), Some(100));
        // подсчёт восстановленной текущей = 6 (3 цели × 2,
        // voice исключён — D8)
        assert_eq!(recovered_current.escalation_subscore(), 6);
        // «equal» — такой же полный результат, но НИЖЕ по пингу
        // → ранжирование даёт победу ему; решение должно
        // сравнить победителя со СВЕЖЕЙ базовой линией текущей
        // (а не с минута-давним триггером)
        let equal = final_result("equal", &uniform(ProbeStatus::Operational), Some(90));
        // триггер-счёт старый (деградация во время тика): 0 —
        // НО свежая базовая линия 6 отменяет эскалацию
        // («a recovered present cannot lose to an equal
        // candidate»)
        let decision = decide_escalation(&[recovered_current, equal], "cur", 0);
        assert_eq!(decision, EscalationDecision::NoChange);
    }

    #[test]
    fn escalation_failed_current_probe_falls_back_to_trigger() {
        // провалившаяся проба текущей (движок не работал) не
        // пригодна как базовая линия — откат к счёту триггера
        let mut dead_current = final_result("cur", &uniform(ProbeStatus::Operational), Some(100));
        dead_current.engine_ran = false;
        dead_current.error = Some("engine failed".to_owned());
        let better = final_result("better", &uniform(ProbeStatus::Degraded), Some(100));
        // подсчёт «better» = 3 цели × 1 (Degraded) = 3;
        // триггер-линия 2 → эскалация (мёртвая проба текущей
        // НЕ даёт базовую линию 6)
        let decision = decide_escalation(&[dead_current, better], "cur", 2);
        assert_eq!(
            decision,
            EscalationDecision::Apply {
                winner_id: "better".to_owned(),
                baseline: 2,
                winner_score: 3,
            }
        );
    }

    #[test]
    fn no_finals_is_no_change() {
        // честная форма: цикл не дал результатов — эскалации нет
        assert_eq!(
            decide_escalation(&[], "cur", 6),
            EscalationDecision::NoChange
        );
    }

    // -- revalidation gate (parity: the post-cycle re-check) ----------------

    #[test]
    fn revalidation_gate_parity() {
        let ok = PreApplySnapshot {
            enabled: true,
            engine_running: true,
            active_strategy: Some("s1".to_owned()),
            manual_cycle_open: false,
        };
        assert!(revalidate(&ok, "s1"));

        // выключили во время цикла — пользователь побеждает
        let mut disabled = ok.clone();
        disabled.enabled = false;
        assert!(!revalidate(&disabled, "s1"));

        // движок остановили — пользователь побеждает
        let mut stopped = ok.clone();
        stopped.engine_running = false;
        assert!(!revalidate(&stopped, "s1"));

        // смена стратегии во время цикла — пользователь
        // побеждает (триггер сработал на s1, активна s2)
        let mut switched = ok.clone();
        switched.active_strategy = Some("s2".to_owned());
        assert!(!revalidate(&switched, "s1"));

        // ручной цикл открылся во время цикла — отмена
        let mut modal = ok.clone();
        modal.manual_cycle_open = true;
        assert!(!revalidate(&modal, "s1"));

        // стратегия пропала (остановлена) — триггер не
        // подтверждён
        let mut none_active = ok;
        none_active.active_strategy = None;
        assert!(!revalidate(&none_active, "s1"));
    }

    // -- композиция: тик → стрик → решение ----------------------------------

    #[test]
    fn composed_tick_to_decision_flow() {
        // полный поток паритета: два последовательных тика
        // деградации → эскалация → цикл дал победителя →
        // строгое превосходство → решение применить
        let mut streak = EscalationStreak::new(Some("cur".to_owned()));
        let degraded = TickObservation::Degraded(vec![ProbeTarget::YouTube]);
        assert_eq!(streak.observe(&degraded), StreakStep::Continue);
        assert_eq!(streak.observe(&degraded), StreakStep::Escalate);

        // цикл завершён: «cur» пробовалась в цикле (свежий
        // подсчёт 2 — одна operacional-цель без voice),
        // «better» — 6 (три цели × 2)
        let finals = vec![
            final_result(
                "cur",
                &[
                    (ProbeTarget::YouTube, ProbeStatus::Operational),
                    (ProbeTarget::GoogleVideo, ProbeStatus::Blocked),
                    (ProbeTarget::DiscordGateway, ProbeStatus::Blocked),
                    (ProbeTarget::DiscordVoice, ProbeStatus::Blocked),
                ],
                Some(100),
            ),
            final_result(
                "better",
                &[
                    (ProbeTarget::YouTube, ProbeStatus::Operational),
                    (ProbeTarget::GoogleVideo, ProbeStatus::Operational),
                    (ProbeTarget::DiscordGateway, ProbeStatus::Operational),
                    (ProbeTarget::DiscordVoice, ProbeStatus::Blocked),
                ],
                Some(100),
            ),
        ];
        // триггер-отчёт деградировал: счёт 0 — НО «cur»
        // пробовалась в цикле, её свежий подсчёт 2 заменяет
        // триггерную базовую линию (паритет baseline);
        // победитель «better» (6) строго превосходит → применить
        let decision = decide_escalation(&finals, "cur", 0);
        assert_eq!(
            decision,
            EscalationDecision::Apply {
                winner_id: "better".to_owned(),
                baseline: 2,
                winner_score: 6,
            }
        );

        // ревалидация: ничего не изменилось — применить можно
        let snapshot = PreApplySnapshot {
            enabled: true,
            engine_running: true,
            active_strategy: Some("cur".to_owned()),
            manual_cycle_open: false,
        };
        assert!(revalidate(&snapshot, "cur"));
    }
}
