//! AUD-T6-03: граница зависшего handshake (контракт §6 — «клиент … не
//! рвёт соединение автоматически, кроме зависшего handshake (5 с)»).
//! Сценарий находки: принятое соединение без ответа на Hello — CLI
//! (включая `doctor`) мог ждать без ограничения. Репродукция аудита:
//! тестовый pipe задержал `HelloOk` на 5300 мс.

#![cfg(windows)]

use aeris_ipc::client::{ClientOptions, IpcClient};
use aeris_ipc::contract::ErrorCode;
use aeris_ipc::winpipe::{accept_connection, create_server_pipe, test_api_dacl_sddl};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

fn unique_pipe_name() -> String {
    format!(
        r"\\.\pipe\aeris.ipc.test.hndshake.{}.{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0)
    )
}

#[test]
fn hung_handshake_times_out_honestly() {
    // Сценарий находки: сервер ПРИНЯЛ соединение, но на Hello НЕ
    // ОТВЕЧАЕТ (удержание 5300 мс — репродукция аудита). Ожидание
    // клиента ограничено: честный `ErrorCode::Timeout` на границе
    // контракта (5 с) — CLI/`doctor` не висят без ограничения.
    let name = unique_pipe_name();
    let name_for_server = name.clone();
    let server = std::thread::spawn(move || {
        let pipe = Arc::new(
            create_server_pipe(&name_for_server, &test_api_dacl_sddl(), 1).expect("create pipe"),
        );
        let shutdown = AtomicBool::new(false);
        accept_connection(&pipe, &shutdown).expect("accept");
        // Удерживаем соединение БЕЗ ответа на Hello.
        std::thread::sleep(Duration::from_millis(5300));
        // Hello-кадр поглощаем (клиент к этому моменту уже отключился
        // по дедлайну — чтение может честно ошибиться).
        let _ = pipe.read_frame();
    });
    let start = Instant::now();
    let error = IpcClient::connect(&name, &ClientOptions::default())
        .expect_err("the hung handshake must time out");
    let elapsed = start.elapsed();
    assert_eq!(error.code, ErrorCode::Timeout, "{}", error.message);
    assert!(
        elapsed >= Duration::from_secs(5),
        "граница — контрактные 5 с: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(9),
        "ожидание ограничено (дедлайн 5 с + поллинг): {elapsed:?}"
    );
    server.join().expect("server thread");
}
