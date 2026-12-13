use std::fmt;

#[derive(Clone, Copy, Debug)]
pub enum ErrorKind {
    InvalidArgument,
    ConfigInvalid,
    FailedPrecondition,
    BindFailed,
    NotFound,
    Conflict,
    Network,
    Unsupported,
    SystemProxy,
    Internal,
}

#[derive(Debug, Clone)]
pub struct Error {
    pub kind: ErrorKind,
    pub message: String,
}

impl Error {
    pub fn new(message: impl Into<String>) -> Self {
        Self::with_kind(ErrorKind::InvalidArgument, message)
    }

    pub fn with_kind(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    pub fn as_kind(mut self, kind: ErrorKind) -> Self {
        self.kind = kind;
        self
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(value: std::io::Error) -> Self {
        Self::with_kind(ErrorKind::Network, value.to_string())
    }
}

impl From<serde_saphyr::Error> for Error {
    fn from(value: serde_saphyr::Error) -> Self {
        // YAML parsers can include the source value in error messages.
        let where_ = value
            .location()
            .map(|p| format!("（第 {} 行，第 {} 列）", p.line(), p.column()));
        Self::with_kind(
            ErrorKind::ConfigInvalid,
            format!("YAML 语法无效或复杂度超限{}", where_.unwrap_or_default()),
        )
    }
}

pub type Result<T> = std::result::Result<T, Error>;

#[macro_export]
macro_rules! bail {
    ($($arg:tt)*) => {
        return Err($crate::Error::new(format!($($arg)*)))
    };
}
