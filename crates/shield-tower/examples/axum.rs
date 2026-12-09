//! Axum placement example for the path-denylist middleware.
//!
//! Preferred pattern: wrap the **entire** `Router` with
//! `ShieldLayer::default().layer(router)` so every request is evaluated
//! before Axum route matching. `Router::layer` attaches middleware after
//! Axum selects a route or fallback.
//!
//! Run: `cargo run --example axum --package towershield`

use axum::{Router, routing::get};
use http::StatusCode;
use tower::Layer;
use tower::ServiceExt;
use towershield::ShieldLayer;

#[tokio::main]
async fn main() {
    // 1. Build your application router.
    let router: Router = Router::new()
        .route("/", get(|| async { "Hello, world!" }))
        .route("/api/v1/users", get(|| async { "[]" }));

    // 2. ── Preferred: wrap the COMPLETE Router ───────────────────────────
    //
    //    ShieldLayer::default().layer(router) produces a Tower service
    //    that evaluates every incoming request before Axum routing starts.
    //
    //    `/.env`, `/.git/config`, `/wp-login.php`, etc. are rejected here
    //    and NEVER reach the Axum router or application handlers.
    let app = ShieldLayer::default().layer(router.clone());

    // Demonstrate that scanner probes are blocked:
    let blocked = app
        .clone()
        .oneshot(
            http::Request::get("/.env")
                .body(http_body_util::Empty::<bytes::Bytes>::new())
                .unwrap(),
        )
        .await
        .unwrap();
    println!("/.env status: {} (expected 404)", blocked.status());
    assert_eq!(blocked.status(), StatusCode::NOT_FOUND);

    // Normal paths are forwarded unchanged:
    let allowed = app
        .oneshot(
            http::Request::get("/api/v1/users")
                .body(http_body_util::Empty::<bytes::Bytes>::new())
                .unwrap(),
        )
        .await
        .unwrap();
    println!("/api/v1/users status: {} (expected 200)", allowed.status());
    assert_eq!(allowed.status(), StatusCode::OK);

    // 3. ── To serve with axum::serve ─────────────────────────────────────
    //
    //    let protected = ShieldLayer::default().layer(router.into_service::<axum::body::Body>());
    //    axum::serve(listener, axum::ServiceExt::into_make_service(protected)).await.unwrap();

    println!("All assertions passed.");
}
