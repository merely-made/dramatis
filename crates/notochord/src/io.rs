use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::chain::RevocationLedger;
use crate::facts::SessionFacts;
use crate::handshake::{
    AdmittedSession, HandshakeError, SessionHello, SessionReply, admit, respond,
};
use crate::policy::LocalNetworkPolicy;
use crate::types::{DenyReason, HandshakeLimits, SessionDecision};

#[derive(Debug, thiserror::Error)]
pub enum IoHandshakeError {
    #[error("handshake transport failed: {0}")]
    Transport(#[from] std::io::Error),
    #[error(transparent)]
    Frame(#[from] HandshakeError),
}

#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("frame transport failed: {0}")]
    Transport(#[from] std::io::Error),
    #[error("frame of {len} bytes exceeds the {max} byte bound")]
    TooLarge { len: u64, max: u32 },
}

impl From<FrameError> for IoHandshakeError {
    fn from(error: FrameError) -> Self {
        match error {
            FrameError::Transport(io) => IoHandshakeError::Transport(io),
            FrameError::TooLarge { .. } => IoHandshakeError::Frame(HandshakeError::TooLarge),
        }
    }
}

pub async fn write_frame<S>(
    stream: &mut S,
    payload: &[u8],
    max_bytes: u32,
) -> Result<(), FrameError>
where
    S: AsyncWrite + Unpin,
{
    let len = u32::try_from(payload.len()).map_err(|_| FrameError::TooLarge {
        len: payload.len() as u64,
        max: max_bytes,
    })?;
    if len > max_bytes {
        return Err(FrameError::TooLarge {
            len: u64::from(len),
            max: max_bytes,
        });
    }
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(payload).await?;
    stream.flush().await?;
    Ok(())
}

pub async fn read_frame<S>(stream: &mut S, max_bytes: u32) -> Result<Vec<u8>, FrameError>
where
    S: AsyncRead + Unpin,
{
    let mut length = [0u8; 4];
    stream.read_exact(&mut length).await?;
    read_body(stream, u32::from_be_bytes(length), max_bytes).await
}

pub async fn read_frame_or_eof<S>(
    stream: &mut S,
    max_bytes: u32,
) -> Result<Option<Vec<u8>>, FrameError>
where
    S: AsyncRead + Unpin,
{
    let mut length = [0u8; 4];
    match stream.read_exact(&mut length).await {
        Ok(_) => {},
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    read_body(stream, u32::from_be_bytes(length), max_bytes)
        .await
        .map(Some)
}

async fn read_body<S>(stream: &mut S, length: u32, max_bytes: u32) -> Result<Vec<u8>, FrameError>
where
    S: AsyncRead + Unpin,
{
    if length > max_bytes {
        return Err(FrameError::TooLarge {
            len: u64::from(length),
            max: max_bytes,
        });
    }
    let mut payload = vec![0u8; length as usize];
    stream.read_exact(&mut payload).await?;
    Ok(payload)
}

pub async fn accept_session<S>(
    stream: &mut S,
    policy: &LocalNetworkPolicy,
    ledger: &RevocationLedger,
    facts: &SessionFacts,
    now_ms: u64,
    active_sessions: u32,
) -> Result<SessionDecision, IoHandshakeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let limits = policy.limits.clamped();
    let hello = read_frame(stream, limits.max_hello_bytes).await?;
    let (reply, decision) = respond(policy, ledger, &hello, facts, now_ms, active_sessions);
    write_frame(stream, &reply, limits.max_reply_bytes).await?;
    if !decision.is_accept() {
        finish_refusal(stream).await;
    }
    Ok(decision)
}

async fn finish_refusal<S>(stream: &mut S)
where
    S: AsyncWrite + Unpin,
{
    let _ = stream.shutdown().await;
}

pub async fn admit_session<S>(
    mut stream: S,
    policy: &LocalNetworkPolicy,
    ledger: &RevocationLedger,
    facts: &SessionFacts,
    now_ms: u64,
    active_sessions: u32,
) -> Result<Result<AdmittedSession<S>, DenyReason>, IoHandshakeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let limits = policy.limits.clamped();
    let hello = read_frame(&mut stream, limits.max_hello_bytes).await?;
    let (reply, outcome) = admit(policy, ledger, &hello, facts, now_ms, active_sessions);
    write_frame(&mut stream, &reply, limits.max_reply_bytes).await?;
    match outcome {
        Ok(principal) => {
            let claims = SessionHello::decode(&hello, &limits)?.claims();
            Ok(Ok(AdmittedSession {
                stream,
                principal,
                claims,
                facts: facts.clone(),
                limits,
            }))
        },
        Err(reason) => {
            finish_refusal(&mut stream).await;
            Ok(Err(reason))
        },
    }
}

pub async fn initiate_session<S>(
    stream: &mut S,
    hello: &SessionHello,
    limits: &HandshakeLimits,
) -> Result<SessionReply, IoHandshakeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let limits = limits.clamped();
    let bytes = hello.encode(&limits)?;
    write_frame(stream, &bytes, limits.max_hello_bytes).await?;
    let reply = read_frame(stream, limits.max_reply_bytes).await?;
    Ok(SessionReply::decode(&reply, &limits)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_write_past_the_bound_is_refused_rather_than_truncated() {
        let mut sink = Vec::new();
        let error = write_frame(&mut sink, &[0u8; 64], 32)
            .await
            .expect_err("a frame over the bound must not go out");
        assert!(matches!(error, FrameError::TooLarge { len: 64, max: 32 }));
        assert!(sink.is_empty(), "nothing may be written before the refusal");
    }

    #[tokio::test]
    async fn a_clean_end_of_stream_is_completion_for_a_service_and_failure_for_a_handshake() {
        let mut framed = Vec::new();
        write_frame(&mut framed, b"one", 1024).await.unwrap();

        let mut cursor = std::io::Cursor::new(framed.clone());
        assert_eq!(
            read_frame_or_eof(&mut cursor, 1024)
                .await
                .unwrap()
                .as_deref(),
            Some(&b"one"[..])
        );
        assert_eq!(
            read_frame_or_eof(&mut cursor, 1024).await.unwrap(),
            None,
            "the peer having nothing more to say ends a session normally"
        );

        let mut empty = std::io::Cursor::new(Vec::new());
        assert!(
            read_frame(&mut empty, 1024).await.is_err(),
            "a handshake that stops mid-exchange is a failure, not a goodbye"
        );
    }

    #[tokio::test]
    async fn a_truncated_frame_is_an_error_not_a_clean_end() {
        let mut framed = Vec::new();
        write_frame(&mut framed, b"payload", 1024).await.unwrap();
        framed.truncate(framed.len() - 3);

        let mut cursor = std::io::Cursor::new(framed);
        assert!(
            read_frame_or_eof(&mut cursor, 1024).await.is_err(),
            "a body cut short is a truncated frame, not a finished session"
        );
    }

    #[tokio::test]
    async fn an_oversized_frame_is_refused_before_its_body_is_allocated() {
        let mut framed = Vec::new();
        framed.extend_from_slice(&u32::to_be_bytes(1_000_000));
        let mut cursor = std::io::Cursor::new(framed);
        assert!(matches!(
            read_frame(&mut cursor, 64).await,
            Err(FrameError::TooLarge {
                len: 1_000_000,
                max: 64
            })
        ));
    }
}
