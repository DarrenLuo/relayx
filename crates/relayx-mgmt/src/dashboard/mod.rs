//! Embedded compiled Web Dashboard assets (`GET /`, `/assets/app.js`, `/assets/app.css`).
//!
//! Built from the React 19 + TypeScript + Vite + Tailwind CSS v4 workspace in `dashboard/`
//! and embedded at compile time via `include_str!` so the single `relayx` binary requires
//! zero external frontend files or Node runtime at runtime.

use axum::http::{header, StatusCode};
use axum::response::IntoResponse;

const INDEX_HTML: &str = include_str!("dist/index.html");
const APP_JS: &str = include_str!("dist/assets/app.js");
const APP_CSS: &str = include_str!("dist/assets/app.css");

/// Serve the Web Dashboard HTML entrypoint (`GET /`, `/index.html`, `/dashboard`).
pub async fn serve_dashboard() -> impl IntoResponse {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        INDEX_HTML,
    )
}

/// Serve the compiled Web Dashboard JavaScript bundle (`GET /assets/app.js`).
pub async fn serve_app_js() -> impl IntoResponse {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=300"),
        ],
        APP_JS,
    )
}

/// Serve the compiled Web Dashboard CSS stylesheet (`GET /assets/app.css`).
pub async fn serve_app_css() -> impl IntoResponse {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=300"),
        ],
        APP_CSS,
    )
}
