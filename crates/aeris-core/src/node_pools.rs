//! Общий реестр пер-нодовых XMUX-пулов (паритет-фоллоу-аут 5б —
//! хвост 2; решения владельца 01.01: узел 5 — (а) полный паритет
//! (ОДИН пул на ноду-идентичность для ВСЕХ потребителей), узел 6 —
//! (i) реестр у ВЫЗЫВАЮЩИХ (aeris-connect остаётся пул-агностичным —
//! пул параметром)).
//!
//! ## Семантика эталона (mihomo `af0c8cd6`)
//!
//! Пул создаётся НА OUTBOUND-INSTANCE (`NewClient` @ `vless.go:923`)
//! и разделяется ВСЕМИ потребителями этого outbound: каждый `Dial*` →
//! `getTransport` → тот же `ReuseManager` (@ `client.go:278/:334-341`).
//! sing-mux (`singmux.go:94-110`): mux-клиент оборачивает underlying
//! PROXY ADAPTER — underlying-диалы идут ЧЕРЕЗ underlying-outbound →
//! его пул РАЗДЕЛЯЕТСЯ. Фетч/диагностика — АНАЛОГА В ЭТАЛОНЕ НЕТ
//! (Aeris-специфичные фичи): решение владельца 01.01 (узел 5 — (а)
//! полный паритет) —
//! потребители РАВНЫ (зонд/фетч консумируют бюджет переиспользования
//! рабочего пула — принятое следствие паритета).
//!
//! ## Ключ идентичности
//!
//! Имя ноды (прокси) в композиции: `compose_nodes` отклоняет дубли
//! имён — имя уникально (прецедент реестра 4а `VlessTunDialer`:
//! «два ОДИНАКОВЫХ outbound = два РАЗНЫХ пула» — ключевание по
//! имени ноды).
//!
//! ## Дисциплина гонки (прецедент 4а — `VlessTunDialer::xhttp_pool_for`)
//!
//! Лок НЕ держится через точки ожидания (сборка асинхронна — ECH-
//! резолв может диалиться); `or_insert` сохраняет ПЕРВЫЙ пул
//! (проигравший дропается — `XhttpPool::drop` закрывает записи).
//!
//! ## Жизненный цикл
//!
//! Один экземпляр НА ГЕНЕРАЦИЮ снимка ([`RuntimeHost`](crate::
//! runtime_host::RuntimeHost) — [`AppliedSnapshot`]): generations-
//! смена (ReCreate) — новый реестр; старые пулы закрываются, когда
//! ПОСЛЕДНЕЕ поколение потребителей дропит свой `Arc` («удаление
//! ноды — закрытие пула» — через существующую ReCreate-дисциплину;
//! отдельная инвалидация не требуется: построивший пул держит Arc
//! реестра своей генерации).
//!
//! ## Потребители (полный паритет — узел 5, вариант (а))
//!
//! - TUN-мост ([`VlessTunDialer`](crate::tun_bridge::VlessTunDialer)
//!   — main + router ОДНА генерация = ОДИН реестр);
//! - underlying-фабрика + carrier-сессия sing-mux (шов
//!   [`SmuxDialer`](aeris_connect::SmuxDialer) — пул параметром);
//! - фетч ([`CompositionFetchDialer`](crate::fetch_dialer::
//!   CompositionFetchDialer) — обе ветки);
//! - диагностика (зонд `run_connect` — реестр ТОГО ЖЕ типа,
//!   пер-процессный экземпляр).

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard};

use aeris_config::ConfigDocument;
use aeris_connect::XhttpPool;

/// Применённая генерация снимка: документ + ОБЩИЙ реестр пулов
/// (ОДИН `Arc` — TUN- и провайдер-направления консумируют один
/// экземпляр генерации: «НЕ раздельные реестры» — решение владельца
/// 01.01, узел 6и).
#[derive(Clone)]
pub struct AppliedSnapshot {
    /// Применённый документ (снимок-генерация).
    pub document: Arc<ConfigDocument>,
    /// Общий реестр пер-нодовых пулов генерации.
    pub pools: Arc<NodePoolRegistry>,
}

/// Общий реестр пер-нодовых XMUX-пулов (паритет-фоллоу-аут 5б):
/// ОДИН пул на ноду-идентичность (ключ — имя ноды) для всех
/// потребителей генерации (док модуля — раздел «Потребители» и
/// дисциплина гонки).
pub struct NodePoolRegistry {
    pools: Mutex<HashMap<String, Arc<XhttpPool>>>,
}

impl Default for NodePoolRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl NodePoolRegistry {
    /// Пустой реестр (ленивая сборка — при первом потребителе ноды).
    #[must_use]
    pub fn new() -> Self {
        Self {
            pools: Mutex::new(HashMap::new()),
        }
    }

    /// Кэшированный пул ключа (`None` — не построен; постройка —
    /// [`Self::get_or_build`]).
    ///
    /// # Errors
    /// Отравление реестра.
    pub fn get(&self, key: &str) -> io::Result<Option<Arc<XhttpPool>>> {
        Ok(self.lock()?.get(key).map(Arc::clone))
    }

    /// Вставка построенного пула с дисциплиной гонки 4а: второй
    /// вставивший сохраняет ПЕРВЫЙ (проигравший дропается здесь —
    /// `XhttpPool::drop` закрывает записи).
    ///
    /// # Errors
    /// Отравление реестра.
    pub fn insert_or_get(&self, key: String, built: Arc<XhttpPool>) -> io::Result<Arc<XhttpPool>> {
        Ok(Arc::clone(self.lock()?.entry(key).or_insert(built)))
    }

    /// Ленивая сборка «ключ → пул»: кэш → построение ВНЕ лока
    /// (асинхронная future-фабрика: контексты РАЗНЫЕ — pump-поток
    /// TUN-моста гонит `block_on`, рантайм владельца фетч — `await`;
    /// ECH-резолв может диалиться) → вставка с дисциплиной
    /// [`Self::insert_or_get`].
    ///
    /// `None` из фабрики — пул не запрошен (`xhttp-opts.reuse-
    /// settings` не активен — гейт вызывающей стороны; защитная
    /// ветка инварианта разбора).
    ///
    /// # Errors
    /// Отказ фабрики построения (контекст вызывающей стороны —
    /// текст ошибки проксируется в `io::Error`); отравление реестра.
    pub async fn get_or_build<F, Fut, E>(
        &self,
        key: &str,
        build: F,
    ) -> io::Result<Option<Arc<XhttpPool>>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<Option<Arc<XhttpPool>>, E>>,
        E: std::fmt::Display,
    {
        if let Some(pool) = self.get(key)? {
            return Ok(Some(pool));
        }
        let built = build()
            .await
            .map_err(|err| io::Error::other(err.to_string()))?;
        let Some(built) = built else {
            return Ok(None);
        };
        Ok(Some(self.insert_or_get(key.to_owned(), built)?))
    }

    fn lock(&self) -> io::Result<MutexGuard<'_, HashMap<String, Arc<XhttpPool>>>> {
        self.pools
            .lock()
            .map_err(|_| io::Error::other("the node pool registry is poisoned"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aeris_connect::{ConnectError, PoolMaker, XmuxSettings};
    use aeris_xhttp::range::Range;

    /// Тестовые настройки пула (неограниченные формы — дефолт
    /// паритета `ParseRange(field, "0")`).
    fn settings() -> XmuxSettings {
        XmuxSettings {
            max_concurrency: Range { from: 0, to: 0 },
            max_connections: Range { from: 0, to: 0 },
            c_max_reuse_times: Range { from: 0, to: 0 },
            h_max_request_times: Range { from: 0, to: 0 },
            h_max_reusable_secs: Range { from: 0, to: 0 },
            h_keep_alive_period: 0,
        }
    }

    /// Фабрика-заглушка: пул строится, но запись НЕ консумируется
    /// (тесты реестра проверяют идентичность/дисциплину вставки —
    /// сетевая установка сессии не выполняется; фабрика вызова не
    /// получает).
    fn maker() -> PoolMaker {
        Arc::new(|| {
            Err(ConnectError::Unsupported(
                "registry test maker — не консумируется",
            ))
        })
    }

    fn pool() -> Arc<XhttpPool> {
        Arc::new(XhttpPool::new(&settings(), maker(), None).expect("pool"))
    }

    #[test]
    fn miss_then_insert_get_roundtrip() {
        let registry = NodePoolRegistry::new();
        assert!(
            registry.get("a").expect("get").is_none(),
            "чистый реестр — промах"
        );
        let built = pool();
        let first = registry
            .insert_or_get("a".to_owned(), Arc::clone(&built))
            .expect("insert");
        assert!(Arc::ptr_eq(&first, &built), "вставка — первый");
        let cached = registry.get("a").expect("get").expect("кэш");
        assert!(
            Arc::ptr_eq(&cached, &built),
            "та же нога = тот же пул (ОДИН экземпляр)"
        );
    }

    #[test]
    fn different_names_are_different_pools() {
        // Ключевание по имени ноды (прецедент 4а): разные имена =
        // разные пулы (два ОДИНАКОВЫХ outbound эталона = два пула).
        let registry = NodePoolRegistry::new();
        let a = registry
            .insert_or_get("a".to_owned(), pool())
            .expect("insert a");
        let b = registry
            .insert_or_get("b".to_owned(), pool())
            .expect("insert b");
        assert!(!Arc::ptr_eq(&a, &b), "разные имена = разные пулы");
        assert!(Arc::ptr_eq(
            &registry.get("a").expect("get").expect("a"),
            &a
        ));
        assert!(Arc::ptr_eq(
            &registry.get("b").expect("get").expect("b"),
            &b
        ));
    }

    #[test]
    fn insert_race_keeps_the_first() {
        // Дисциплина гонки 4а: второй вставивший сохраняет ПЕРВЫЙ
        // (проигравший дропается — пулы РАЗНЫЕ, реестр держит первый).
        let registry = NodePoolRegistry::new();
        let first = pool();
        let second = pool();
        assert!(!Arc::ptr_eq(&first, &second), "построенные — разные");
        let winner = registry
            .insert_or_get("a".to_owned(), Arc::clone(&first))
            .expect("first insert");
        assert!(Arc::ptr_eq(&winner, &first));
        let kept = registry
            .insert_or_get("a".to_owned(), Arc::clone(&second))
            .expect("second insert");
        assert!(
            Arc::ptr_eq(&kept, &first),
            "or_insert сохраняет ПЕРВЫЙ (проигравший — дропается)"
        );
    }

    #[tokio::test]
    async fn get_or_build_builds_once_and_caches() {
        // Ленивая сборка: промах → фабрика ВНЕ лока → кэш; второй
        // вызов — фабрика НЕ вызывается (счётчик).
        let registry = NodePoolRegistry::new();
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let first = registry
            .get_or_build("a", move || {
                let counter = Arc::clone(&counter);
                async move {
                    counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Ok::<_, ConnectError>(Some(pool()))
                }
            })
            .await
            .expect("build")
            .expect("пул построен");
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        // Второй вызов — кэш (фабрика НЕ вызывается).
        let counter2 = Arc::clone(&calls);
        let second = registry
            .get_or_build("a", move || {
                let counter = Arc::clone(&counter2);
                async move {
                    counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Ok::<_, ConnectError>(Some(pool()))
                }
            })
            .await
            .expect("cached get")
            .expect("пул кэширован");
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "кэш — фабрика не вызывается"
        );
        assert!(Arc::ptr_eq(&first, &second), "тот же экземпляр");
    }

    #[tokio::test]
    async fn get_or_build_none_is_not_cached() {
        // `None` из фабрики (пул не запрошен) — НЕ кэшируется
        // (защитная ветка инварианта разбора: следующий вызов
        // снова зовёт фабрику).
        let registry = NodePoolRegistry::new();
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        for _ in 0..2 {
            let counter = Arc::clone(&calls);
            let outcome = registry
                .get_or_build("a", move || {
                    let counter = Arc::clone(&counter);
                    async move {
                        counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        Ok::<_, ConnectError>(None)
                    }
                })
                .await
                .expect("не-отказ");
            assert!(outcome.is_none(), "пул не запрошен — None");
        }
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "None не кэшируется — фабрика зовётся"
        );
        assert!(registry.get("a").expect("get").is_none());
    }

    #[tokio::test]
    async fn get_or_build_error_propagates() {
        // Отказ фабрики — честный прокидывание текста (контекст
        // вызывающей стороны — ECH-резолв/разбор; реестр дженерик
        // по `E: Display` — тип отказа контекста не связывает).
        let registry = NodePoolRegistry::new();
        // `expect_err` не применим: `Ok`-тип (`Option<Arc<XhttpPool>>`)
        // без `Debug` — честный `match`.
        let outcome = registry
            .get_or_build("a", || async {
                Err::<Option<Arc<XhttpPool>>, String>("ECH-резолв отказ".to_owned())
            })
            .await;
        let err = match outcome {
            Err(err) => err,
            Ok(_) => panic!("отказ фабрики — прокидывается"),
        };
        assert!(
            err.to_string().contains("ECH-резолв отказ"),
            "текст отказа проксирован: {err}"
        );
        assert!(registry.get("a").expect("get").is_none(), "промах остался");
    }

    #[test]
    fn snapshot_carries_document_and_shared_registry() {
        // AppliedSnapshot — ОДИН Arc реестра на generations-
        // потребителя (TUN + провайдер — одна генерация).
        let document = Arc::new(
            ConfigDocument::parse("mode: rule\nmixed-port: 7890\n".to_owned())
                .expect("валидный документ"),
        );
        let pools = Arc::new(NodePoolRegistry::new());
        let snapshot = AppliedSnapshot {
            document: Arc::clone(&document),
            pools: Arc::clone(&pools),
        };
        // Клон сунка — тот же экземпляр реестра.
        let twin = snapshot.clone();
        assert!(Arc::ptr_eq(&snapshot.pools, &twin.pools));
        assert!(Arc::ptr_eq(&snapshot.document, &twin.document));
    }
}
