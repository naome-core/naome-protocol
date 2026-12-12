use super::{EmbeddedMedia, Embedder, EmbeddingInput, MediaInput};
use crate::{payload::media_type, wire::Id};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, BufWriter, Read, Write},
    path::Path,
    process::{Child, Command, Stdio},
    sync::mpsc::{Receiver, SyncSender, sync_channel},
    thread,
    time::{Duration, Instant},
};

const DIMENSIONS: usize = 768;
const MAX_RESPONSE_BYTES: u64 = 4 * 1024 * 1024;
const WORKER_TIMEOUT: Duration = Duration::from_secs(180);
// A media request can encode multiple video segments, audio ranges, or PDF pages on CPU.
const MEDIA_TIMEOUT: Duration = Duration::from_secs(600);

/// An offline EmbeddingGemma 2 worker using explicitly installed model files.
/// It keeps the encoders warm for the lifetime of this handle.
pub struct EmbeddingGemma {
    child: Child,
    input: Option<SyncSender<Value>>,
    responses: Receiver<Result<Value>>,
    model: Id,
}

impl EmbeddingGemma {
    pub fn open(directory: &Path, python: &Path) -> Result<Self> {
        let directory = directory
            .canonicalize()
            .context("locate local EmbeddingGemma 2 weights")?;
        ensure!(
            directory.is_dir(),
            "expected a local EmbeddingGemma 2 model directory"
        );
        let child = Command::new(python)
            .args([
                "-I",
                "-X",
                "utf8",
                "-u",
                "-c",
                include_str!("gemma_worker.py"),
            ])
            .arg(directory)
            .env("HF_HUB_OFFLINE", "1")
            .env("TRANSFORMERS_OFFLINE", "1")
            .env("HF_HUB_DISABLE_TELEMETRY", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .context("start the local EmbeddingGemma 2 Python worker")?;
        Self::connect(child)
    }

    fn connect(mut child: Child) -> Result<Self> {
        let mut input = BufWriter::new(child.stdin.take().context("worker stdin unavailable")?);
        let mut output = BufReader::new(child.stdout.take().context("worker stdout unavailable")?);
        let (requests, incoming) = sync_channel(1);
        let (send, responses) = sync_channel(1);
        thread::spawn(move || {
            // Read the greeting first. Each subsequent request has one write and one response.
            if send.send(read_response(&mut output)).is_err() {
                return;
            }
            for request in incoming {
                let result = (|| {
                    serde_json::to_writer(&mut input, &request)?;
                    input.write_all(b"\n")?;
                    input.flush()?;
                    read_response(&mut output)
                })();
                let finished = result.is_err();
                if send.send(result).is_err() || finished {
                    break;
                }
            }
        });
        let mut worker = Self {
            child,
            input: Some(requests),
            responses,
            model: Id::blob(&[]),
        };
        let hello: Value = worker.response(WORKER_TIMEOUT)?;
        let fingerprint = hello["fingerprint"]
            .as_str()
            .context("missing EmbeddingGemma 2 fingerprint")?;
        let fingerprint = hex::decode(fingerprint)?;
        ensure!(
            fingerprint.len() == 32,
            "invalid EmbeddingGemma 2 fingerprint"
        );
        ensure!(
            hello["dimensions"].as_u64() == Some(DIMENSIONS as u64),
            "unexpected EmbeddingGemma 2 dimensions"
        );
        worker.model =
            Id::blob(&[fingerprint.as_slice(), include_bytes!("gemma_worker.py")].concat());
        Ok(worker)
    }

    #[cfg(feature = "cli")]
    pub(crate) fn is_available(&self) -> bool {
        self.input.is_some()
    }

    fn invalidate(&mut self) {
        self.input.take();
        let _ = self.child.kill();
    }

    fn response<T: DeserializeOwned>(&mut self, timeout: Duration) -> Result<T> {
        let value = match self.responses.recv_timeout(timeout) {
            Ok(Ok(value)) => value,
            Ok(Err(error)) => {
                self.invalidate();
                return Err(error);
            }
            Err(error) => {
                self.invalidate();
                return Err(error).context("EmbeddingGemma 2 worker timed out or closed");
            }
        };
        if let Some(error) = value.get("error").and_then(Value::as_str) {
            bail!("EmbeddingGemma 2 worker: {error}");
        }
        match serde_json::from_value(value) {
            Ok(response) => Ok(response),
            Err(error) => {
                self.invalidate();
                Err(error.into())
            }
        }
    }

    fn request<T: DeserializeOwned>(&mut self, request: Value, timeout: Duration) -> Result<T> {
        let input = self.input.as_ref().context("worker input closed")?;
        if input.try_send(request).is_err() {
            self.invalidate();
            bail!("worker input unavailable");
        }
        self.response(timeout)
    }
}

fn read_response(mut output: impl BufRead) -> Result<Value> {
    let mut line = String::new();
    let bytes = (&mut output)
        .take(MAX_RESPONSE_BYTES)
        .read_line(&mut line)?;
    ensure!(
        bytes != 0 && line.ends_with('\n'),
        "EmbeddingGemma 2 worker closed or exceeded its response budget"
    );
    serde_json::from_str(&line).context("invalid EmbeddingGemma 2 worker response")
}

impl Drop for EmbeddingGemma {
    fn drop(&mut self) {
        self.input.take();
        let deadline = Instant::now() + Duration::from_secs(1);
        while Instant::now() < deadline {
            match self.child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) => thread::sleep(Duration::from_millis(20)),
                Err(_) => break,
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Embedder for EmbeddingGemma {
    fn id(&self) -> Id {
        self.model
    }

    fn dimensions(&self) -> usize {
        DIMENSIONS
    }

    fn minimum_similarity(&self) -> f32 {
        0.595
    }

    fn embed(&mut self, input: EmbeddingInput, text: &[&str]) -> Result<Vec<Vec<f32>>> {
        let prompt = match input {
            EmbeddingInput::Query => "SearchQuery",
            EmbeddingInput::Passage => "Document",
        };
        self.request(
            json!({"kind": "text", "prompt": prompt, "text": text}),
            WORKER_TIMEOUT,
        )
    }

    fn embed_media(
        &mut self,
        _input: EmbeddingInput,
        input: MediaInput<'_>,
    ) -> Result<EmbeddedMedia> {
        self.request(
            json!({
                "kind": "media",
                "media_type": media_type(input.media_type),
                "data": STANDARD.encode(input.bytes),
            }),
            MEDIA_TIMEOUT,
        )
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn request_deadline_includes_delivery_to_a_busy_worker() -> Result<()> {
        // A request-level error leaves the session usable. The worker then stays busy.
        let script = r#"
            printf '{"dimensions":768,"fingerprint":"%064d"}\n' 0
            IFS= read -r request && printf '{"error":"unsupported input"}\n'
            IFS= read -r request && printf '%s\n' "$request"
            exec sleep 10
        "#;
        let child = Command::new("sh")
            .args(["-c", script])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut worker = EmbeddingGemma::connect(child)?;
        let error = worker
            .request::<Value>(json!("first"), WORKER_TIMEOUT)
            .unwrap_err();
        assert!(error.to_string().contains("unsupported input"), "{error:#}");
        let echoed: String = worker.request(json!("second"), WORKER_TIMEOUT)?;
        assert_eq!(echoed, "second");

        let error = worker
            .request::<Value>(json!("x".repeat(2 << 20)), Duration::from_millis(100))
            .unwrap_err();
        assert!(error.to_string().contains("timed out"), "{error:#}");
        assert!(worker.input.is_none());
        Ok(())
    }
}
