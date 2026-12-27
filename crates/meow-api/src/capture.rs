//! The recorder is per tunnel. A session ID on mutations and reads prevents a
//! stale dashboard from clearing or displaying a newer recording.
use crate::routes::{msg_err, AppState};
use axum::{
    extract::{Path, State},
    http::{header, StatusCode},
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use meow_common::capture::{Archive, Options};
use std::sync::Arc;
use uuid::Uuid;

type Controller = State<Arc<AppState>>;

pub(crate) fn router(has_secret: bool) -> Router<Arc<AppState>> {
    if !has_secret {
        let denied = || async {
            msg_err(
                StatusCode::FORBIDDEN,
                "set a controller secret to use HTTP Capture",
            )
        };
        return Router::new()
            .route("/capture", axum::routing::any(denied))
            .route("/capture/{*path}", axum::routing::any(denied));
    }
    Router::new()
        .route("/capture", get(current).post(start))
        .route("/capture/{id}/stop", post(stop))
        .route("/capture/{id}/save", post(save))
        .route("/capture/{id}", axum::routing::delete(clear))
        .route("/capture/{id}/{index}", get(detail))
        .route("/capture/saved", get(saved))
        .route("/capture/saved/{id}", get(session).delete(remove))
        .route("/capture/saved/{id}/{index}", get(saved_detail))
        .layer(middleware::map_response(
            |mut response: Response| async move {
                response
                    .headers_mut()
                    .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
                response
            },
        ))
}

fn missing() -> Response {
    msg_err(StatusCode::NOT_FOUND, "capture session or entry not found")
}

async fn current(State(state): Controller) -> Response {
    Json(state.tunnel.inner().capture.overview()).into_response()
}

async fn start(State(state): Controller, Json(options): Json<Options>) -> Response {
    match state.tunnel.inner().capture.start(options) {
        Ok(view) => Json(view).into_response(),
        Err(error) => msg_err(StatusCode::BAD_REQUEST, error),
    }
}

async fn stop(State(state): Controller, Path(id): Path<Uuid>) -> Response {
    match state.tunnel.inner().capture.stop(id) {
        Some(view) => Json(view).into_response(),
        None => missing(),
    }
}

async fn clear(State(state): Controller, Path(id): Path<Uuid>) -> Response {
    if state.tunnel.inner().capture.clear(id) {
        StatusCode::NO_CONTENT.into_response()
    } else {
        missing()
    }
}

async fn detail(State(state): Controller, Path((id, index)): Path<(Uuid, usize)>) -> Response {
    match state.tunnel.inner().capture.record(id, index) {
        Some(record) => Json(record).into_response(),
        None => missing(),
    }
}

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

// List, detail and delete must not create an archive. Serialize access so
// concurrent saves and deletions have a defined transaction order.
async fn archive(
    if_absent: Option<Response>,
    action: impl FnOnce(&mut Archive) -> Result<Response> + Send + 'static,
) -> Response {
    static LANE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let guard = LANE.lock().await;
    let result = tokio::task::spawn_blocking(move || {
        let _guard = guard;
        let dir = meow_common::resolved_home_dir().join("capture");
        if let Some(response) = if_absent {
            if !Archive::exists(&dir)? {
                return Ok(response);
            }
        }
        action(&mut Archive::open(&dir)?)
    })
    .await;
    match result {
        Ok(Ok(response)) => response,
        _ => msg_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "capture archive operation failed",
        ),
    }
}

async fn save(State(state): Controller, Path(id): Path<Uuid>) -> Response {
    let capture = state.tunnel.inner().capture.clone();
    match capture.overview().filter(|s| s.id == id) {
        None => return missing(),
        Some(s) if s.stopped.is_none() => {
            return msg_err(StatusCode::CONFLICT, "stop capture before saving")
        }
        _ => {}
    }
    let ui = state.external_ui.as_ref().map(|ui| ui.root.clone());
    archive(None, move |db| {
        if let Some(root) = ui {
            let dir = meow_common::resolved_home_dir()
                .join("capture")
                .canonicalize()?;
            if root.try_exists()? && dir.starts_with(root.canonicalize()?) {
                return Err("capture archive overlaps external-ui".into());
            }
        }
        db.save(&capture, id)?;
        Ok(StatusCode::NO_CONTENT.into_response())
    })
    .await
}

async fn saved() -> Response {
    archive(Some(Json(serde_json::json!([])).into_response()), |db| {
        Ok(Json(db.list()?).into_response())
    })
    .await
}

async fn session(Path(id): Path<Uuid>) -> Response {
    read(id, None).await
}

async fn saved_detail(Path((id, index)): Path<(Uuid, usize)>) -> Response {
    read(id, Some(index)).await
}

async fn read(id: Uuid, index: Option<usize>) -> Response {
    archive(Some(missing()), move |db| {
        Ok(match db.get(id, index)? {
            None => missing(),
            Some(data) => ([(header::CONTENT_TYPE, "application/json")], data).into_response(),
        })
    })
    .await
}

async fn remove(Path(id): Path<Uuid>) -> Response {
    archive(Some(missing()), move |db| {
        Ok(if db.delete(id)? {
            StatusCode::NO_CONTENT.into_response()
        } else {
            missing()
        })
    })
    .await
}
