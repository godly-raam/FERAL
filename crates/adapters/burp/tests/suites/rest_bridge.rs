use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::mpsc;
use std::time::Duration;

use harness_adapters_burp::BurpTool;
use harness_core::tool::{SecurityTool, ToolError, ToolTask, VulnClass};

#[tokio::test]
async fn pulls_proxy_history_from_a_loopback_bridge() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = listener.local_addr().expect("addr");
    let (requests, captured) = mpsc::channel();

    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let mut buffer = [0u8; 4096];
        let read = stream.read(&mut buffer).unwrap_or(0);
        requests
            .send(String::from_utf8_lossy(&buffer[..read]).to_string())
            .ok();

        let body = r#"[{"id":1,"url":"http://127.0.0.1:3000/api/orders/1","method":"GET","status":200,"mime_type":"JSON","response_length":512,"has_response":true,"request_length":80,"notes":""}]"#;
        let response = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes()).ok();
    });

    let tool = BurpTool::new().with_base_url(format!("http://{address}"));
    let output = tool
        .invoke(ToolTask::new(
            "http://127.0.0.1:3000",
            VulnClass::Recon,
            "burp history",
        ))
        .await
        .expect("invoke");

    assert_eq!(output.findings.len(), 1);
    assert_eq!(
        output.findings[0].location,
        "http://127.0.0.1:3000/api/orders/1"
    );
    assert!(output.findings[0].evidence.contains("GET -> 200 JSON"));

    let request = captured
        .recv_timeout(Duration::from_secs(5))
        .expect("request");
    assert!(request.starts_with("GET /api/proxy/history?"));
    assert!(request.contains("host=127.0.0.1"));
    assert!(request.contains("limit=200"));
}

#[tokio::test]
async fn unreachable_bridge_is_reported_as_unavailable() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = listener.local_addr().expect("addr");
    drop(listener);

    let tool = BurpTool::new().with_base_url(format!("http://{address}"));
    let err = tool
        .invoke(ToolTask::new(
            "http://127.0.0.1:3000",
            VulnClass::Recon,
            "burp history",
        ))
        .await
        .expect_err("must fail");

    assert!(matches!(err, ToolError::Unavailable(_)));
    assert!(err.to_string().contains("reburp"));
}
