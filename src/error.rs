use std::io;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum TailscaleError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("Invalid key: {0}")]
    InvalidKey(String),
    #[error("Crypto error: {0}")]
    Crypto(String),
    #[error("DERP protocol error: {0}")]
    Derp(String),
    #[error("STUN error: {0}")]
    Stun(String),
    #[error("Disco error: {0}")]
    Disco(String),
    #[error("Control protocol error: {0}")]
    Control(String),
    #[error("PeerAPI / Taildrop error: {0}")]
    PeerApi(String),
}

impl From<TailscaleError> for io::Error {
    fn from(err: TailscaleError) -> Self {
        match err {
            TailscaleError::Io(e) => e,
            other => io::Error::other(other.to_string()),
        }
    }
}
