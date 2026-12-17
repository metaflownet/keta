use crate::transport::HttpClient;

pub(super) struct HistoryClient<'a> {
    base_url: String,
    http: &'a HttpClient,
}

impl<'a> HistoryClient<'a> {
    pub(super) fn new(base_url: &str, http: &'a HttpClient) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            http,
        }
    }

    pub(super) fn outgoing_transaction_hashes(&self, address: &str) -> Result<Vec<String>, String> {
        let url = format!(
            "{}/api/v2/addresses/{address}/transactions?filter=from",
            self.base_url
        );
        let history = self.http.get_json(&url, "transaction history API")?;
        let items = history
            .get("items")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| "history API response did not contain a transaction list".to_string())?;

        Ok(items
            .iter()
            .filter_map(|item| item.get("hash").and_then(serde_json::Value::as_str))
            .map(str::to_string)
            .collect())
    }
}
