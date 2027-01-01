use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    routing::get,
};

use crate::app::{
    api::AppState,
    dispatcher::parse_proxy_id,
};

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(proxy_quality))
        .route("/{id}", get(proxy_quality_history))
}

async fn proxy_quality(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.statistics_manager().proxy_quality_report().await)
}

async fn proxy_quality_history(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let Some(proxy) = parse_proxy_id(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match state
        .statistics_manager()
        .proxy_quality_history(&proxy)
        .await
    {
        Some(history) => Json(history).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}
