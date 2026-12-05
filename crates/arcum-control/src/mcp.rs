use serde_json::{json, Value};

/// Organization MCP. Platform administration is not exposed here.
pub fn mcp_call(method: &str, has_tenant_credential: bool, server_known: bool) -> Value {
    if !has_tenant_credential {
        return json!({"error": {"code": -32001, "message": "tenant credential required"}});
    }
    match method {
        "list_servers" => {
            json!({"result": {"servers": if server_known { json!([{"status": "enrolled"}]) } else { json!([]) }}})
        }
        "get_server_status" => {
            if server_known {
                json!({"result": {"status": "enrolled"}})
            } else {
                json!({"error": {"code": -32004, "message": "server not in tenant"}})
            }
        }
        _ => json!({"error": {"code": -32601, "message": "method not offered"}}),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_stays_inside_the_tenant_credential() {
        assert!(mcp_call("list_servers", false, true)["error"]["code"]
            .as_i64()
            .is_some());
        assert_eq!(mcp_call("tools/call", true, true)["error"]["code"], -32601);
        assert_eq!(
            mcp_call("get_server_status", true, false)["error"]["code"],
            -32004
        );
        assert_eq!(
            mcp_call("list_servers", true, true)["result"]["servers"][0]["status"],
            "enrolled"
        );
    }
}
