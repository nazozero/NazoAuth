//! One session owns command ordering. WAL I/O stays off Tokio workers.
use fred::prelude::{FromValue, Value};
use nazo_state::DurableStore;
use nazo_state_server::{EmbeddedCommands, resp_codec::RespVersion};
use redis_protocol::resp2::{decode::decode_bytes, types::BytesFrame};
use std::{path::PathBuf, time::Duration};
use tokio::sync::{mpsc, oneshot};

use crate::{Error, ErrorKind};

struct Request {
    name: &'static str,
    args: Vec<Value>,
    reply: oneshot::Sender<Result<Value, Error>>,
}

#[derive(Clone)]
pub(crate) struct Embedded {
    queue: mpsc::Sender<Request>,
    timeout: Duration,
}

fn unavailable() -> Error {
    Error::embedded(ErrorKind::Unavailable)
}

impl Embedded {
    pub(crate) async fn open(path: PathBuf, timeout: Duration) -> Result<Self, Error> {
        let (queue, mut requests) = mpsc::channel::<Request>(256);
        let (ready, started) = oneshot::channel();
        std::thread::Builder::new()
            .name("nazo-state".into())
            .spawn(move || {
                let Ok(store) = DurableStore::open(path) else {
                    return;
                };
                let runtime = EmbeddedCommands::sync(&store);
                let mut session = runtime.connect(RespVersion::Resp2);
                if ready.send(()).is_err() {
                    return;
                }
                while let Some(request) = requests.blocking_recv() {
                    if request.reply.is_closed() {
                        continue;
                    }
                    let result = request.execute(&mut session);
                    let _ = request.reply.send(result);
                }
            })
            .map_err(|_| unavailable())?;
        started.await.map_err(|_| unavailable())?;
        Ok(Self { queue, timeout })
    }

    pub(crate) async fn run<R: FromValue>(
        &self,
        name: &'static str,
        args: Vec<Value>,
    ) -> Result<R, Error> {
        let (reply, result) = oneshot::channel();
        self.queue
            .try_send(Request { name, args, reply })
            .map_err(|_| unavailable())?;
        let response = tokio::time::timeout(self.timeout, result)
            .await
            .map_err(|_| Error::embedded(ErrorKind::Timeout))?
            .map_err(|_| unavailable())??;
        response.convert().map_err(Error::from_fred)
    }
}

impl Request {
    fn execute(
        &self,
        session: &mut nazo_state_server::EmbeddedConnection<'_, '_>,
    ) -> Result<Value, Error> {
        let mut argv = Vec::with_capacity(self.args.len() + 1);
        argv.push(self.name.as_bytes());
        for arg in &self.args {
            argv.push(
                arg.as_bytes()
                    .ok_or_else(|| Error::protocol("invalid command argument"))?,
            );
        }
        let bytes = session.command(&argv).map_err(|_| unavailable())?;
        let len = bytes.len();
        match decode_bytes(&bytes.into()) {
            Ok(Some((frame, used))) if used == len => value(frame),
            _ => Err(Error::protocol("invalid embedded RESP reply")),
        }
    }
}

fn value(frame: BytesFrame) -> Result<Value, Error> {
    Ok(match frame {
        BytesFrame::SimpleString(bytes) | BytesFrame::BulkString(bytes) => Value::Bytes(bytes),
        BytesFrame::Integer(n) => Value::Integer(n),
        BytesFrame::Array(items) => {
            Value::Array(items.into_iter().map(value).collect::<Result<_, _>>()?)
        }
        BytesFrame::Null => Value::Null,
        BytesFrame::Error(_) => return Err(Error::protocol("embedded command rejected")),
    })
}
