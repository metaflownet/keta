use crate::transport::HttpClient;

pub(super) struct JsonRpc<'a> {
    endpoint: String,
    http: &'a HttpClient,
}

impl<'a> JsonRpc<'a> {
    pub(super) fn new(base_url: &str, http: &'a HttpClient) -> Self {
        Self {
            endpoint: format!("{}/api/eth-rpc", base_url.trim_end_matches('/')),
            http,
        }
    }

    pub(super) fn call(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let response = self.http.post_json(&self.endpoint, body, method)?;

        if let Some(error) = response.get("error") {
            return Err(format!("{method} JSON-RPC error: {error}"));
        }
        response
            .get("result")
            .cloned()
            .ok_or_else(|| format!("{method} response did not contain a result"))
    }
}
