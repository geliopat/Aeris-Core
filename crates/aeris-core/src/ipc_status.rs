//! Stage 12 (slice 12-1b) — the `CoreRoot` → IPC runtime-status mapping.
//!
//! [`CoreRootStatus`] adapts the lifecycle composition root
//! ([`CoreRoot`](crate::core_root::CoreRoot)) to the value-free
//! [`RuntimeStatus`](aeris_ipc::runtime::RuntimeStatus) seam of
//! `aeris-ipc`: `status.get` reports the real per-module states through
//! it. The root stays the composition point — this module only renders
//! its snapshot into the contract wire form (IPC-CONTRACT §8).
//!
//! # Shape
//!
//! The host process owns the root behind one shared handle
//! (`Arc<Mutex<CoreRoot>>` — the core_root doc precedent: «the stage-12
//! service dispatch may hold the root behind a shared handle»). The
//! status read takes the same handle for a brief snapshot: operations
//! serialize through the root mutex (ARCHITECTURE §1 «операции
//! сериализуются»), the read order never nests the other way around, so
//! a concurrent `status.get` and lifecycle operation cannot deadlock.
//! The mutex poison recovers (the zapret_runtime/state-machine
//! precedent: the states are the truth, never the lock).
//!
//! # Boundaries (honest, not silently missing)
//!
//! - `transport`/`tun` stay [`Unavailable`](aeris_ipc::runtime::
//!   RuntimeModuleState::Unavailable): their runtime wiring is the
//!   stage-3 slice (the subscribe()/power bridges, the device layer);
//!   the snapshot reports what the root actually owns.
//! - `service_hosted` stays `false`: the hosted-service ownership of
//!   the runtime loops is slice 12-3 (SYS-01).

use crate::core_root::{CoreRoot, ModuleState};
use aeris_ipc::runtime::{RuntimeModuleState, RuntimeModules, RuntimeStatus};
use std::sync::{Arc, Mutex};

/// The shared-handle status source over [`CoreRoot`].
pub struct CoreRootStatus {
    /// The host-side shared handle (the same shape the dispatch holds).
    root: Arc<Mutex<CoreRoot>>,
}

impl CoreRootStatus {
    /// Wraps the host-side shared handle.
    #[must_use]
    pub fn new(root: Arc<Mutex<CoreRoot>>) -> Self {
        Self { root }
    }

    /// The shared handle (the host keeps its own clone for operations).
    #[must_use]
    pub fn handle(&self) -> &Arc<Mutex<CoreRoot>> {
        &self.root
    }
}

impl RuntimeStatus for CoreRootStatus {
    fn modules(&self) -> RuntimeModules {
        // Poison recovery (the core_root lock_ops precedent): a
        // panicking operation must not strand the status surface — the
        // module state machines are the truth, never the lock.
        let root = self
            .root
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let states = root.states();
        RuntimeModules {
            vpn: map_state(states.vpn),
            // The transport/tun runtime wiring is the stage-3 slice:
            // honest `unavailable` until the loops land.
            transport: RuntimeModuleState::Unavailable,
            dns: map_state(states.dns),
            dpi: map_state(states.dpi),
            tun: RuntimeModuleState::Unavailable,
        }
    }

    fn service_hosted(&self) -> bool {
        // Slice 12-3: the hosted service owns the runtime loops.
        false
    }
}

/// The root snapshot → contract wire mapping (`None` — the module is
/// not installed → the honest `unavailable`).
fn map_state(state: Option<ModuleState>) -> RuntimeModuleState {
    match state {
        None => RuntimeModuleState::Unavailable,
        Some(ModuleState::Stopped) => RuntimeModuleState::Stopped,
        Some(ModuleState::Starting) => RuntimeModuleState::Starting,
        Some(ModuleState::Running) => RuntimeModuleState::Running,
        Some(ModuleState::Stopping) => RuntimeModuleState::Stopping,
        Some(ModuleState::Failed) => RuntimeModuleState::Failed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core_root::{
        DpiModule, DpiStartInputs, DpiStartReport, SkeletonDnsModule, VpnModule, VpnStartInputs,
    };
    use crate::tun_session::SessionReport;

    /// A recording fake with a settable state (the D-54 seam discipline:
    /// the tests never touch the OS).
    struct FakeVpn {
        state: ModuleState,
    }

    impl VpnModule for FakeVpn {
        fn start(
            &mut self,
            _inputs: VpnStartInputs,
        ) -> Result<crate::core_root::VpnStartReport, String> {
            self.state = ModuleState::Running;
            Ok(crate::core_root::VpnStartReport::default())
        }
        fn stop(&mut self) -> Result<SessionReport, String> {
            self.state = ModuleState::Stopped;
            Ok(SessionReport::default())
        }
        fn state(&self) -> ModuleState {
            self.state
        }
    }

    struct FakeDpi {
        state: ModuleState,
    }

    impl DpiModule for FakeDpi {
        fn start(&mut self, _inputs: DpiStartInputs) -> Result<DpiStartReport, String> {
            self.state = ModuleState::Running;
            Ok(DpiStartReport::default())
        }
        fn stop(&mut self) -> Result<(), String> {
            self.state = ModuleState::Stopping;
            Ok(())
        }
        fn join(&mut self) -> Result<(), String> {
            self.state = ModuleState::Stopped;
            Ok(())
        }
        fn state(&self) -> ModuleState {
            self.state
        }
    }

    fn root_status(root: CoreRoot) -> CoreRootStatus {
        CoreRootStatus::new(Arc::new(Mutex::new(root)))
    }

    #[test]
    fn absent_modules_report_unavailable() {
        let status = root_status(CoreRoot::new(None, None, None));
        let modules = status.modules();
        assert_eq!(modules.vpn, RuntimeModuleState::Unavailable);
        assert_eq!(modules.transport, RuntimeModuleState::Unavailable);
        assert_eq!(modules.dns, RuntimeModuleState::Unavailable);
        assert_eq!(modules.dpi, RuntimeModuleState::Unavailable);
        assert_eq!(modules.tun, RuntimeModuleState::Unavailable);
        assert!(!status.service_hosted());
    }

    #[test]
    fn installed_modules_report_their_states() {
        let root = CoreRoot::new(
            Some(Box::new(FakeVpn {
                state: ModuleState::Running,
            })),
            Some(Box::new(FakeDpi {
                state: ModuleState::Failed,
            })),
            Some(Box::new(SkeletonDnsModule::new())),
        );
        let modules = root_status(root).modules();
        assert_eq!(modules.vpn, RuntimeModuleState::Running);
        assert_eq!(modules.dpi, RuntimeModuleState::Failed);
        // The skeleton DNS module starts stopped (its lifecycle is the
        // root's to drive — the mapping only renders it).
        assert_eq!(modules.dns, RuntimeModuleState::Stopped);
        // The stage-3 surfaces stay honest until their wiring lands.
        assert_eq!(modules.transport, RuntimeModuleState::Unavailable);
        assert_eq!(modules.tun, RuntimeModuleState::Unavailable);
    }

    #[test]
    fn state_transients_map_one_to_one() {
        let root = CoreRoot::new(
            Some(Box::new(FakeVpn {
                state: ModuleState::Stopping,
            })),
            None,
            None,
        );
        assert_eq!(
            root_status(root).modules().vpn,
            RuntimeModuleState::Stopping
        );
        let root = CoreRoot::new(
            Some(Box::new(FakeVpn {
                state: ModuleState::Starting,
            })),
            None,
            None,
        );
        assert_eq!(
            root_status(root).modules().vpn,
            RuntimeModuleState::Starting
        );
    }

    #[test]
    fn poisoned_lock_still_reports_the_states() {
        let root = Arc::new(Mutex::new(CoreRoot::new(
            Some(Box::new(FakeVpn {
                state: ModuleState::Running,
            })),
            None,
            None,
        )));
        // Poison the handle (the state machine stays consistent — the
        // zapret_runtime precedent: never strand the surface).
        let _ = std::panic::catch_unwind(|| {
            let _guard = root.lock().expect("lock");
            panic!("poison the lock");
        });
        let status = CoreRootStatus::new(Arc::clone(&root));
        assert_eq!(status.modules().vpn, RuntimeModuleState::Running);
    }
}
