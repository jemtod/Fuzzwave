pub mod routes;
pub mod ws;

use axum::Router;

pub use routes::AppState;

pub fn router() -> Router {
    routes::router(AppState::new())
}
