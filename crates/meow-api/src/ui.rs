use axum::response::Html;

#[cfg(feature = "ui-i18n")]
use axum::{
    extract::Path,
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
};

const UI_HTML: &str = include_str!(concat!(env!("OUT_DIR"), "/index.html"));

#[cfg(feature = "ui-i18n")]
const LOCALES_JSON: &str = concat!(
    "[",
    r#"{"code":"en","label":"English","dir":"ltr"},"#,
    r#"{"code":"zh-CN","label":"简体中文","dir":"ltr"},"#,
    r#"{"code":"zh-TW","label":"繁體中文","dir":"ltr"},"#,
    r#"{"code":"ru","label":"Русский","dir":"ltr"},"#,
    r#"{"code":"fa","label":"فارسی","dir":"rtl"},"#,
    r#"{"code":"ar","label":"العربية","dir":"rtl"},"#,
    r#"{"code":"vi","label":"Tiếng Việt","dir":"ltr"},"#,
    r#"{"code":"tr","label":"Türkçe","dir":"ltr"},"#,
    r#"{"code":"my","label":"မြန်မာ","dir":"ltr"}"#,
    "]"
);

pub async fn serve_ui() -> Html<&'static str> {
    Html(UI_HTML)
}

#[cfg(feature = "ui-i18n")]
pub async fn serve_i18n(Path(file): Path<String>) -> Response {
    serve_i18n_file(&file)
}

#[cfg(feature = "ui-i18n")]
pub fn serve_i18n_file(file: &str) -> Response {
    let body: Option<&'static str> = match file {
        "locales.json" => Some(LOCALES_JSON),
        "zh-CN.json" => Some(include_str!("../static/i18n/zh-CN.json")),
        "zh-TW.json" => Some(include_str!("../static/i18n/zh-TW.json")),
        "ru.json" => Some(include_str!("../static/i18n/ru.json")),
        "fa.json" => Some(include_str!("../static/i18n/fa.json")),
        "ar.json" => Some(include_str!("../static/i18n/ar.json")),
        "vi.json" => Some(include_str!("../static/i18n/vi.json")),
        "tr.json" => Some(include_str!("../static/i18n/tr.json")),
        "my.json" => Some(include_str!("../static/i18n/my.json")),
        _ => None,
    };

    match body {
        Some(json) => (
            [
                (
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json; charset=utf-8"),
                ),
                (header::CACHE_CONTROL, HeaderValue::from_static("no-cache")),
            ],
            json,
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}
