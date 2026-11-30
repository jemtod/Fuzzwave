use axum::{
    extract::{ws::WebSocket, Path, State, WebSocketUpgrade},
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
    let Some(receiver) = state.subscribe(id).await else {
        return (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "job tidak ditemukan".to_owned(),
            }),
        )
            .into_response();
    };

    websocket
        .on_upgrade(move |socket| forward_events(socket, receiver))
        .into_response()
}

async fn forward_events(mut socket: WebSocket, mut receiver: broadcast::Receiver<LiveEvent>) {
    loop {
        let event = match receiver.recv().await {
            Ok(event) => event,
            Err(broadcast::error::RecvError::Lagged(_)) => continue,
            Err(broadcast::error::RecvError::Closed) => break,
        };
        let Ok(payload) = serde_json::to_string(&event) else {
            break;
        };

        if socket
            .send(axum::extract::ws::Message::Text(payload.into()))
            .await
            .is_err()
        {
            break;
        }
    }
}
