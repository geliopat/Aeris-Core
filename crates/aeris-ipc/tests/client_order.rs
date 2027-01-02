//! AUD-T6-01: сплит-API (`begin_invoke` + `await_result`) при нескольких
//! запросах в полёте — ответы могут идти в ЛЮБОМ порядке (контракт §5
//! «Ответы могут идти в любом порядке»; штатный сервер создаёт поток на
//! запрос, порядок не гарантирован). Репродукция находки: локальный
//! тестовый named pipe отправил ответы `[2,1]`, ожидание `[1,2]` —
//! старый клиент отбрасывал ответ B, пришедший раньше, и последующее
//! ожидание B оставалось в блокирующем чтении до закрытия канала.

#![cfg(windows)]

use aeris_ipc::client::{ClientOptions, IpcClient};
use aeris_ipc::codec;
use aeris_ipc::contract::{
    CONTRACT_VERSION, Capability, ClientKind, HelloOk, RunMode, ServerIdentity, ServerMessage,
};
use aeris_ipc::winpipe::{ReadOutcome, accept_connection, create_server_pipe, test_api_dacl_sddl};
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

fn unique_pipe_name() -> String {
    format!(
        r"\\.\pipe\aeris.ipc.test.order.{}.{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0)
    )
}

fn hello_ok_frame() -> Vec<u8> {
    codec::encode_frame(&ServerMessage::HelloOk(HelloOk {
        contract_version: CONTRACT_VERSION,
        server: ServerIdentity {
            kind: ClientKind::Service,
            version: "0.1.0-test".to_owned(),
            core_version: "0.1.0-test".to_owned(),
            mode: RunMode::Standalone,
            instance_id: "order-test".to_owned(),
        },
        granted_capabilities: vec![Capability::Read],
        streams: vec![],
    }))
    .expect("HelloOk encodes")
}

/// «Сырой» сервер поверх локального named pipe: хендшейк, два Invoke-
/// кадра, затем кадры ответа В ЗАДАННОМ ПОРЯДКЕ (репродукция:
/// `[2,1]` при ожидании `[1,2]`). `trailing` — дополнительные кадры
/// ПЕРЕД ответами (сквозной `Pong`/`Event` для классов перехвата).
fn raw_server(
    pipe_name: &str,
    trailing: Vec<ServerMessage>,
    results: Vec<(u64, Value)>,
) -> std::thread::JoinHandle<()> {
    let name = pipe_name.to_owned();
    std::thread::spawn(move || {
        let pipe =
            Arc::new(create_server_pipe(&name, &test_api_dacl_sddl(), 1).expect("create pipe"));
        let shutdown = AtomicBool::new(false);
        accept_connection(&pipe, &shutdown).expect("accept");
        // Hello-кадр — поглощаем (форму не проверяем: сырой сервер).
        assert!(
            matches!(pipe.read_frame(), ReadOutcome::Frame(_)),
            "Hello frame expected"
        );
        pipe.write_frame(&hello_ok_frame()).expect("HelloOk");
        // Два Invoke-кадра — поглощаем.
        for _ in 0..2 {
            assert!(
                matches!(pipe.read_frame(), ReadOutcome::Frame(_)),
                "Invoke frames expected"
            );
        }
        // Сквозные кадры (перехват-классы) — в заданном порядке.
        for message in &trailing {
            let frame = codec::encode_frame(message).expect("trailing encodes");
            pipe.write_frame(&frame).expect("write trailing");
        }
        // Ответы — В ЗАДАННОМ ПОРЯДКЕ.
        for (correlation_id, value) in &results {
            let frame =
                codec::encode_frame(&ServerMessage::result_ok(*correlation_id, value.clone()))
                    .expect("result encodes");
            pipe.write_frame(&frame).expect("write result");
        }
        // Соединение держим открытым, пока клиент дочитает.
        std::thread::sleep(Duration::from_millis(300));
    })
}

fn test_client(pipe_name: &str) -> IpcClient {
    IpcClient::connect(pipe_name, &ClientOptions::default()).expect("handshake completes")
}

#[test]
fn split_api_out_of_order_responses_are_buffered_not_discarded() {
    // Репродукция находки: pipe отправил ответы [2,1], ожидание [1,2].
    let name = unique_pipe_name();
    let server = raw_server(&name, vec![], vec![(2, json!("B")), (1, json!("A"))]);
    let mut client = test_client(&name);
    let a = client
        .begin_invoke("method.a", json!({}))
        .expect("invoke A");
    let b = client
        .begin_invoke("method.b", json!({}))
        .expect("invoke B");
    assert_eq!((a, b), (1, 2), "correlation ids — счётчик клиента");
    // Ожидание A: ответ B пришёл раньше — буферизован, не отброшен.
    assert_eq!(client.await_result(a).expect("result A"), json!("A"));
    // Ожидание B: из буфера — блокирующее чтение не требуется.
    // (До фикса здесь было блокирующее чтение до закрытия канала.)
    assert_eq!(client.await_result(b).expect("result B"), json!("B"));
    server.join().expect("server thread");
}

#[test]
fn interleaved_events_still_reach_the_event_buffer() {
    // Существующая дисциплина сохранена: `Event` — в event_buffer;
    // чужой ответ — в pending_responses; свой — возвращается.
    let name = unique_pipe_name();
    let event = ServerMessage::Event {
        stream: "status".to_owned(),
        seq: 1,
        payload: json!({ "state": "test" }),
    };
    let server = raw_server(&name, vec![event], vec![(2, json!("B")), (1, json!("A"))]);
    let mut client = test_client(&name);
    let a = client
        .begin_invoke("method.a", json!({}))
        .expect("invoke A");
    let _b = client
        .begin_invoke("method.b", json!({}))
        .expect("invoke B");
    assert_eq!(client.await_result(a).expect("result A"), json!("A"));
    let drained = client.drain_events();
    assert_eq!(drained.len(), 1, "событие дошло до буфера событий");
    server.join().expect("server thread");
}

#[test]
fn stray_pong_is_buffered_and_its_own_waiter_survives() {
    // Класс перехвата: `Pong` вне ожидания — буферизуется; свой
    // ожидающий `ping` находит СВОЙ `Pong` (чужой остаётся в буфере).
    let name = unique_pipe_name();
    let name_for_server = name.clone();
    let server = std::thread::spawn(move || {
        let pipe = Arc::new(
            create_server_pipe(&name_for_server, &test_api_dacl_sddl(), 1).expect("create pipe"),
        );
        let shutdown = AtomicBool::new(false);
        accept_connection(&pipe, &shutdown).expect("accept");
        assert!(matches!(pipe.read_frame(), ReadOutcome::Frame(_)));
        pipe.write_frame(&hello_ok_frame()).expect("HelloOk");
        // Invoke A.
        assert!(matches!(pipe.read_frame(), ReadOutcome::Frame(_)));
        // Сквозной Pong (чужой) + ответ A.
        let stray = codec::encode_frame(&ServerMessage::Pong { correlation_id: 99 })
            .expect("stray encodes");
        pipe.write_frame(&stray).expect("write stray pong");
        let result =
            codec::encode_frame(&ServerMessage::result_ok(1, json!("A"))).expect("result encodes");
        pipe.write_frame(&result).expect("write result A");
        // Ping-кадр клиента (отправится после ожидания A).
        assert!(matches!(pipe.read_frame(), ReadOutcome::Frame(_)));
        let pong =
            codec::encode_frame(&ServerMessage::Pong { correlation_id: 2 }).expect("pong encodes");
        pipe.write_frame(&pong).expect("write pong");
        std::thread::sleep(Duration::from_millis(300));
    });
    let mut client = test_client(&name);
    let a = client
        .begin_invoke("method.a", json!({}))
        .expect("invoke A");
    // Ожидание A: сквозной Pong(99) буферизован, ответ A возвращён.
    assert_eq!(client.await_result(a).expect("result A"), json!("A"));
    // Свой ping находит СВОЙ Pong(2) — не путает с буферизованным.
    client.ping().expect("ping completes");
    server.join().expect("server thread");
}
