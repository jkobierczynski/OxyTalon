/// Error categories that every interface maps the same way
/// (CLI exit code, gRPC status, MCP error).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    Internal,
    InvalidArgument,
    NotFound,
    OutOfScope,
    PermissionDenied,
    Conflict,
}

impl ErrorCode {
    /// CLI exit code. 2 is left to clap for usage errors.
    pub fn exit_code(self) -> i32 {
        match self {
            ErrorCode::Internal | ErrorCode::Conflict | ErrorCode::PermissionDenied => 1,
            ErrorCode::InvalidArgument => 2,
            ErrorCode::NotFound => 3,
            ErrorCode::OutOfScope => 4,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ErrorCode::Internal => "internal",
            ErrorCode::InvalidArgument => "invalid_argument",
            ErrorCode::NotFound => "not_found",
            ErrorCode::OutOfScope => "out_of_scope",
            ErrorCode::PermissionDenied => "permission_denied",
            ErrorCode::Conflict => "conflict",
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct Error {
    pub code: ErrorCode,
    pub message: String,
}

impl Error {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Internal, message)
    }
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidArgument, message)
    }
    pub fn out_of_scope(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::OutOfScope, message)
    }
}
