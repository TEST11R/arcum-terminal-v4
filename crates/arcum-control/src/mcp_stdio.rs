//! Local MCP stdio: one inherited tenant session and two read-only Directory tools.

use std::io::{self, BufRead, Write};

use arcum_domain::{authorize, Panel};
use arcum_store::{Directory, Record, StoreError, CLASS_SERVER};
use serde_json::{json, Map, Value};
use uuid::Uuid;

use crate::api::{session_principal, SessionFault};

const VERSION: &str = "2025-11-25";
const MAX_FRAME: usize = 16 * 1024;
const MAX_ID_LEN: usize = 256;
const MAX_SERVERS: u16 = 64;

#[derive(Default, PartialEq, Eq)]
enum Phase {
    #[default]
    New,
    AwaitInitialized,
    Ready,
}

enum Frame {
    Line,
    End,
    Invalid,
}

fn read_frame(input: &mut impl BufRead, frame: &mut Vec<u8>) -> io::Result<Frame> {
    frame.clear();
    loop {
        let bytes = input.fill_buf()?;
        if bytes.is_empty() {
            return Ok(if frame.is_empty() {
                Frame::End
            } else {
                Frame::Invalid
            });
        }
        let end = bytes.iter().position(|b| *b == b'\n');
        let len = end.unwrap_or(bytes.len());
        if len > MAX_FRAME - frame.len() {
            return Ok(Frame::Invalid);
        }
        frame.extend_from_slice(&bytes[..len]);
        input.consume(len + usize::from(end.is_some()));
        if end.is_some() {
            return Ok(Frame::Line);
        }
    }
}

/// Serve a single local MCP connection. Does not launch a listener or mutate the Directory.
pub fn serve_stdio(
    store: &Directory,
    token: &str,
    input: impl BufRead,
    output: impl Write,
) -> io::Result<()> {
    serve(input, output, |name, arguments| {
        tool_call(store, token, name, arguments)
    })
}

fn serve(
    mut input: impl BufRead,
    mut output: impl Write,
    mut call: impl FnMut(&str, Option<&Value>) -> Result<Value, RpcError>,
) -> io::Result<()> {
    let mut frame = Vec::with_capacity(MAX_FRAME);
    let mut phase = Phase::New;
    loop {
        let (reply, close) = match read_frame(&mut input, &mut frame)? {
            Frame::End => return Ok(()),
            Frame::Invalid => (
                Some(RpcError::new(-32700, "Invalid frame").reply(Value::Null)),
                true,
            ),
            Frame::Line => match serde_json::from_slice(&frame) {
                Ok(message) => (dispatch(message, &mut phase, &mut call), false),
                Err(_) => (
                    Some(RpcError::new(-32700, "Parse error").reply(Value::Null)),
                    false,
                ),
            },
        };
        if let Some(reply) = reply {
            serde_json::to_writer(&mut output, &reply)?;
            output.write_all(b"\n")?;
            output.flush()?;
        }
        if close {
            return Ok(());
        }
    }
}

struct RpcError {
    code: i64,
    message: &'static str,
}

impl RpcError {
    const fn new(code: i64, message: &'static str) -> Self {
        Self { code, message }
    }
    fn reply(self, id: Value) -> Value {
        json!({"jsonrpc":"2.0","id":id,"error":{"code":self.code,"message":self.message}})
    }
}

const INVALID: RpcError = RpcError::new(-32600, "Invalid request");
const PARAMS: RpcError = RpcError::new(-32602, "Invalid parameters");

fn dispatch(
    message: Value,
    phase: &mut Phase,
    call: &mut impl FnMut(&str, Option<&Value>) -> Result<Value, RpcError>,
) -> Option<Value> {
    let Some(req) = message.as_object() else {
        return Some(INVALID.reply(Value::Null));
    };
    let id = req.get("id");
    let valid_id = id.is_none_or(|value| {
        value.is_i64()
            || value.is_u64()
            || value.as_str().is_some_and(|text| text.len() <= MAX_ID_LEN)
    });
    let method = req.get("method").and_then(Value::as_str);
    if !valid_id || req.get("jsonrpc").and_then(Value::as_str) != Some("2.0") || method.is_none() {
        return Some(INVALID.reply(Value::Null));
    }
    let method = method.unwrap();
    let params = req.get("params");
    let Some(id) = id.cloned() else {
        if method == "notifications/initialized"
            && *phase == Phase::AwaitInitialized
            && empty_params(params)
        {
            *phase = Phase::Ready;
        }
        return None;
    };

    let result = match method {
        "initialize" if *phase == Phase::New => {
            if params.and_then(Value::as_object).is_some_and(|params| {
                params
                    .get("protocolVersion")
                    .and_then(Value::as_str)
                    .is_some_and(|v| !v.is_empty())
                    && params.get("capabilities").is_some_and(Value::is_object)
                    && params
                        .get("clientInfo")
                        .and_then(Value::as_object)
                        .is_some_and(|info| {
                            ["name", "version"].iter().all(|k| {
                                info.get(*k)
                                    .and_then(Value::as_str)
                                    .is_some_and(|v| !v.is_empty())
                            })
                        })
            }) {
                *phase = Phase::AwaitInitialized;
                Ok(json!({
                    "protocolVersion": VERSION,
                    "capabilities": {"tools": {"listChanged": false}},
                    "serverInfo": {"name": "arcum-terminal", "version": env!("CARGO_PKG_VERSION")}
                }))
            } else {
                Err(PARAMS)
            }
        }
        "initialize" => Err(INVALID),
        "ping" if empty_params(params) => Ok(json!({})),
        "ping" => Err(PARAMS),
        _ if *phase != Phase::Ready => Err(RpcError::new(-32002, "Server not initialized")),
        "tools/list" if empty_params(params) => Ok(json!({"tools": tools()})),
        "tools/list" => Err(PARAMS),
        "tools/call" => parse_call(params).and_then(|(name, args)| call(name, args)),
        _ => Err(RpcError::new(-32601, "Method not found")),
    };
    Some(match result {
        Ok(value) => json!({"jsonrpc":"2.0","id":id,"result":value}),
        Err(error) => error.reply(id),
    })
}

fn empty_params(params: Option<&Value>) -> bool {
    params.is_none_or(|value| {
        value.as_object().is_some_and(|map| {
            map.iter()
                .all(|(key, val)| key == "_meta" && val.is_object())
        })
    })
}

fn parse_call(params: Option<&Value>) -> Result<(&str, Option<&Value>), RpcError> {
    let params = params.and_then(Value::as_object).ok_or(PARAMS)?;
    if !params.iter().all(|(key, value)| match key.as_str() {
        "name" => value.is_string(),
        "arguments" | "_meta" => value.is_object(),
        _ => false,
    }) {
        return Err(PARAMS);
    }
    Ok((
        params.get("name").and_then(Value::as_str).ok_or(PARAMS)?,
        params.get("arguments"),
    ))
}

fn tools() -> Value {
    json!([
        {
            "name":"list_servers",
            "description":"List registered servers in the current tenant. Refuses inventories exceeding 64 records; no partial list.",
            "inputSchema":{"type":"object","properties":{},"additionalProperties":false},
            "annotations":{"readOnlyHint":true,"openWorldHint":false}
        },
        {
            "name":"get_server_status",
            "description":"Read one current-tenant server's registration status, not live reachability.",
            "inputSchema":{"type":"object","properties":{"server_id":{"type":"string","format":"uuid"}},"required":["server_id"],"additionalProperties":false},
            "annotations":{"readOnlyHint":true,"openWorldHint":false}
        }
    ])
}

enum Query {
    List,
    Status(Uuid),
}

fn query(name: &str, arguments: Option<&Value>) -> Result<Query, RpcError> {
    let args = arguments.and_then(Value::as_object);
    match name {
        "list_servers" if arguments.is_none() || args.is_some_and(Map::is_empty) => Ok(Query::List),
        "list_servers" => Err(PARAMS),
        "get_server_status" => {
            let id = args
                .filter(|map| map.len() == 1)
                .and_then(|map| map.get("server_id"))
                .and_then(Value::as_str)
                .and_then(|text| Uuid::parse_str(text).ok())
                .ok_or(PARAMS)?;
            Ok(Query::Status(id))
        }
        _ => Err(RpcError::new(-32602, "Unknown tool")),
    }
}

fn tool_call(
    store: &Directory,
    token: &str,
    name: &str,
    arguments: Option<&Value>,
) -> Result<Value, RpcError> {
    let query = query(name, arguments)?;
    let actor = match session_principal(store, token) {
        Ok(actor) => actor,
        Err(SessionFault::Unauthorized) => return Ok(tool_error("Unauthorized")),
        Err(SessionFault::Unavailable) => return Ok(tool_error("Directory unavailable")),
    };
    let Some(tenant) = actor.tenant_id.filter(|id| !id.is_nil()) else {
        return Ok(tool_error("Unauthorized"));
    };
    if authorize(&actor, Panel::Operations, tenant, false).is_err() {
        return Ok(tool_error("Unauthorized"));
    }
    Ok(match query {
        Query::List => match store.list_capped(tenant, CLASS_SERVER, MAX_SERVERS) {
            Ok(rows) => {
                tool_result(json!({"servers": rows.iter().map(server).collect::<Vec<_>>()}))
            }
            Err(StoreError::Limit) => tool_error("Server list exceeds the supported bound"),
            Err(_) => tool_error("Directory unavailable"),
        },
        Query::Status(id) => match store.get(CLASS_SERVER, id, Some(tenant)) {
            Ok(Some(row)) => tool_result(server(&row)),
            Ok(None) | Err(StoreError::Denied | StoreError::Missing) => {
                tool_error("Server not found")
            }
            Err(_) => tool_error("Directory unavailable"),
        },
    })
}

fn server(record: &Record) -> Value {
    json!({
        "id": record.id,
        "name": record.body.get("name").and_then(Value::as_str),
        "registration_status": if record.body.get("revoked").and_then(Value::as_bool) == Some(false) {
            "registered"
        } else {
            "revoked"
        },
    })
}

fn tool_result(value: Value) -> Value {
    json!({
        "content": [{"type": "text", "text": value.to_string()}],
        "structuredContent": value,
        "isError": false
    })
}

fn tool_error(message: &str) -> Value {
    json!({"content":[{"type":"text","text":message}],"isError":true})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_and_read_only_tool_shape() {
        let input = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":0,\"method\":\"ping\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"older\",\"capabilities\":{},\"clientInfo\":{\"name\":\"test\",\"version\":\"1\"}}}\n",
            "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"list_servers\"}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"write_path\"}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{\"name\":\"list_servers\",\"arguments\":{\"tenant\":\"elsewhere\"}}}\n",
        );
        let mut output = Vec::new();
        serve(input.as_bytes(), &mut output, |name, args| {
            match query(name, args)? {
                Query::List => Ok(tool_result(json!({"servers":[]}))),
                Query::Status(_) => unreachable!(),
            }
        })
        .unwrap();
        let output = String::from_utf8(output).unwrap();
        let rows = output
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(rows.len(), 7);
        assert_eq!(rows[0]["result"], json!({}));
        assert_eq!(rows[1]["error"]["code"], -32002);
        assert_eq!(rows[2]["result"]["protocolVersion"], VERSION);
        assert_eq!(rows[3]["id"], 3);
        assert_eq!(rows[3]["result"]["tools"][1]["name"], "get_server_status");
        assert_eq!(rows[4]["result"]["structuredContent"]["servers"], json!([]));
        assert_eq!(rows[5]["error"]["code"], -32602);
        assert_eq!(rows[6]["error"]["code"], -32602);
    }

    #[test]
    fn bounded_framing_stops_after_an_oversized_record() {
        let mut input = b"{\n".to_vec();
        input.extend(std::iter::repeat_n(b' ', MAX_FRAME + 1));
        input.extend_from_slice(b"\n{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n");
        let mut output = Vec::new();
        serve(
            io::BufReader::with_capacity(7, input.as_slice()),
            &mut output,
            |_, _| unreachable!(),
        )
        .unwrap();
        let output = String::from_utf8(output).unwrap();
        let lines = output.lines().collect::<Vec<_>>();
        assert_eq!(lines.len(), 2);
        for line in lines {
            assert_eq!(
                serde_json::from_str::<Value>(line).unwrap()["error"]["code"],
                -32700
            );
        }
    }
}
