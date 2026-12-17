use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{RwLock, Semaphore};
use tracing::{info, warn};

use crate::state::FeederStatus;

const MAX_CONCURRENT_HTTP: usize = 32;
const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_REQUEST_BYTES: usize = 4096;

pub async fn spawn_http_server(
    listen: SocketAddr,
    status: Arc<RwLock<FeederStatus>>,
) -> Result<SocketAddr, std::io::Error> {
    let listener = TcpListener::bind(listen).await?;
    let bound = listener.local_addr()?;
    info!(addr = %bound, "HTTP status server bound");

    let limiter = Arc::new(Semaphore::new(MAX_CONCURRENT_HTTP));
    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let Ok(permit) = Arc::clone(&limiter).try_acquire_owned() else {
                        warn!("HTTP status server saturated; rejecting connection");
                        continue;
                    };
                    let st = Arc::clone(&status);
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Err(err) = handle_conn(stream, st).await {
                            warn!(%err, "HTTP status connection error");
                        }
                    });
                },
                Err(err) => {
                    warn!(%err, "HTTP accept error");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                },
            }
        }
    });

    Ok(bound)
}

async fn read_request_line(stream: &mut TcpStream) -> Result<Option<String>, std::io::Error> {
    let mut buf = Vec::with_capacity(256);
    let mut chunk = [0u8; 256];
    let deadline = tokio::time::Instant::now() + HTTP_IO_TIMEOUT;

    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "HTTP request read timeout"));
        }
        let n = tokio::time::timeout(remaining, stream.read(&mut chunk))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "HTTP request read timeout"))??;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let line = String::from_utf8_lossy(&buf[..pos])
                .trim_end_matches('\r')
                .to_string();
            return Ok(Some(line));
        }
        if buf.len() >= MAX_REQUEST_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP request line too long",
            ));
        }
    }

    let line = String::from_utf8_lossy(&buf).trim_end_matches('\r').to_string();
    Ok(Some(line))
}

async fn handle_conn(mut stream: TcpStream, status: Arc<RwLock<FeederStatus>>) -> Result<(), std::io::Error> {
    let Some(req_line) = read_request_line(&mut stream).await? else {
        return Ok(());
    };
    let raw_target = req_line.split_whitespace().nth(1).unwrap_or("/");
    let path = raw_target.split('?').next().unwrap_or("/");

    let (code, content_type, body) = match path {
        "/healthz" => ("200 OK", "text/plain", b"ok\n".to_vec()),
        "/status" => {
            let snap = status.read().await.clone();
            let json = serde_json::to_vec_pretty(&snap).unwrap_or_else(|_| b"{}".to_vec());
            ("200 OK", "application/json", json)
        },
        _ => ("404 Not Found", "text/plain", b"not found\n".to_vec()),
    };

    let header = format!(
        "HTTP/1.1 {code}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    tokio::time::timeout(HTTP_IO_TIMEOUT, async {
        stream.write_all(header.as_bytes()).await?;
        stream.write_all(&body).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "HTTP response write timeout"))?
}
