use axum::{
    extract::{
        ws::{Message, WebSocket},
        Path, State, WebSocketUpgrade,
    },
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::{
    api::routes::AppState,
    types::{ErrorResponse, LiveEvent},
};

pub async fn live(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    websocket: WebSocketUpgrade,
) -> Response {
    let Some((receiver, finished)) = state.subscribe(id).await else {
        return (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "job tidak ditemukan".to_owned(),
            }),
        )
            .into_response();
    };

    websocket
        .on_upgrade(move |socket| forward_events(socket, receiver, finished))
        .into_response()
}

async fn forward_events(
    mut socket: WebSocket,
    mut receiver: broadcast::Receiver<LiveEvent>,
    mut finished: bool,
) {
    loop {
        let event = if finished {
            // A late subscriber still needs a terminal signal. Findings and
            // progress are available through REST, rather than event replay.
            LiveEvent::JobCompleted
        } else {
            tokio::select! {
                incoming = socket.recv() => {
                    match incoming {
                        Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                        // Reading also drives the protocol's ping/pong handling.
                        Some(Ok(_)) => continue,
                    }
                }
                event = receiver.recv() => match event {
                    Ok(event) => event,
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                },
            }
        };
        finished = matches!(event, LiveEvent::JobCompleted);
        let Ok(payload) = serde_json::to_string(&event) else {
            break;
        };
        // A stalled client must not hold the forwarding task indefinitely.
        if !matches!(
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                socket.send(Message::Text(payload.into())),
            )
            .await,
            Ok(Ok(()))
        ) {
            break;
        }
        if finished {
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                socket.send(Message::Close(None)),
            )
            .await;
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::Duration};

    use axum::{routing::get, Router};
    use futures_util::StreamExt;
    use tokio::{net::TcpListener, sync::Notify, task::JoinHandle};
    use tokio_tungstenite::tungstenite::Message as ClientMessage;

    use super::*;

    async fn server(
        finished: bool,
    ) -> (
        String,
        broadcast::Sender<LiveEvent>,
        Arc<Notify>,
        JoinHandle<()>,
    ) {
        let (events, _) = broadcast::channel(16);
        let sender = events.clone();
        let done = Arc::new(Notify::new());
        let completed = done.clone();
        let app = Router::new().route(
            "/live",
            get(move |ws: WebSocketUpgrade| {
                let receiver = sender.subscribe();
                let completed = completed.clone();
                async move {
                    ws.on_upgrade(move |socket| async move {
                        forward_events(socket, receiver, finished).await;
                        completed.notify_one();
                    })
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (format!("ws://{address}/live"), events, done, task)
    }

    #[tokio::test]
    async fn releases_subscription_when_idle_client_disconnects() {
        let (url, events, done, task) = server(false).await;
        let (mut socket, _) = tokio_tungstenite::connect_async(url).await.unwrap();
        assert_eq!(events.receiver_count(), 1);
        socket.close(None).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), done.notified())
            .await
            .unwrap();
        assert_eq!(events.receiver_count(), 0);
        task.abort();
    }

    #[tokio::test]
    async fn closes_connection_after_terminal_event() {
        let (url, events, done, task) = server(false).await;
        let (mut socket, _) = tokio_tungstenite::connect_async(url).await.unwrap();
        events.send(LiveEvent::JobCompleted).unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            let ClientMessage::Text(payload) = socket.next().await.unwrap().unwrap() else {
                panic!("expected event")
            };
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&payload).unwrap()["event"],
                "job_completed"
            );
            assert!(matches!(
                socket.next().await.unwrap().unwrap(),
                ClientMessage::Close(_)
            ));
            done.notified().await;
        })
        .await
        .unwrap();
        assert_eq!(events.receiver_count(), 0);
        task.abort();
    }

    #[tokio::test]
    async fn late_subscriber_gets_terminal_event_without_new_broadcast() {
        let (url, _events, done, task) = server(true).await;
        let (mut socket, _) = tokio_tungstenite::connect_async(url).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            let ClientMessage::Text(payload) = socket.next().await.unwrap().unwrap() else {
                panic!("expected event")
            };
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&payload).unwrap()["event"],
                "job_completed"
            );
            assert!(matches!(
                socket.next().await.unwrap().unwrap(),
                ClientMessage::Close(_)
            ));
            done.notified().await;
        })
        .await
        .unwrap();
        task.abort();
    }
}
