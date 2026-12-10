use crate::contract::ErrorResponse;
use axum::{Json, http::StatusCode, response::IntoResponse};
use std::collections::HashMap;

#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct AppError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    retry_after_seconds: Option<u64>,
}

impl AppError {
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "guard.request_invalid", message)
    }

    pub fn unsupported_media_type() -> Self {
        Self::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "guard.content_type_invalid",
            "Content-Type must be application/json",
        )
    }

    pub fn payload_too_large() -> Self {
        Self::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "guard.request_too_large",
            "Request body exceeds the size limit",
        )
    }

    pub fn unauthorized(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, code, message)
    }

    pub fn forbidden(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, code, message)
    }

    pub fn not_found(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, code, message)
    }

    pub fn conflict(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, code, message)
    }

    pub fn unavailable(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, code, message)
    }

    pub fn rate_limited(retry_after_seconds: u64) -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            code: "guard.rate_limited",
            message: "Management request rate limit exceeded".to_owned(),
            retry_after_seconds: Some(retry_after_seconds.max(1)),
        }
    }

    pub fn internal(_error: impl std::fmt::Display) -> Self {
        eprintln!("Praxis LLM Guard internal operation failed");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "guard.internal",
            "Guard could not complete the request",
        )
    }

    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            retry_after_seconds: None,
        }
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> axum::response::Response {
        let retry_after_seconds = self.retry_after_seconds;
        let mut response = (
            self.status,
            Json(ErrorResponse {
                code: self.code.to_owned(),
                message: self.message,
                request_id: String::new(),
                params: HashMap::new(),
            }),
        )
            .into_response();
        if let Some(seconds) = retry_after_seconds
            && let Ok(value) = seconds.to_string().parse()
        {
            response.headers_mut().insert("retry-after", value);
        }
        response
    }
}

pub type AppResult<T> = std::result::Result<T, AppError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internal_error_never_reflects_provider_or_token_content() {
        let secret = "provider rejected sk-live-sensitive-token";
        let error = AppError::internal(secret);
        assert_eq!(error.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(error.code, "guard.internal");
        assert_eq!(error.message, "Guard could not complete the request");
        assert!(!error.to_string().contains(secret));
        assert!(!error.message.contains("sk-live-sensitive-token"));
    }
}
