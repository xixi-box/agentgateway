use std::time::{Duration, Instant};

use agentgateway::http::Response;
use agentgateway::proxy::request_builder::RequestBuilder;
use http::{Method, StatusCode};
use http_body_util::BodyExt;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde_json::{Value, json};

use crate::common::gateway::AgentGateway;

#[tokio::test]
async fn hybrid_resources_reload_and_survive_restart() -> anyhow::Result<()> {
	let dir = tempfile::tempdir()?;
	let database_url = format!("sqlite://{}", dir.path().join("config.db").display());
	let config = hybrid_config(&database_url);
	let traffic_gateway_port = unused_port()?;

	let gateway = AgentGateway::new(config.clone()).await?;
	let response = gateway
		.send_request_json_method(
			Method::PUT,
			"http://localhost/api/config/resources/llm.policy/notAPolicy",
			json!({"value": {}}),
		)
		.await;
	anyhow::ensure!(
		response.status() == StatusCode::UNPROCESSABLE_ENTITY,
		"unknown policy should be rejected by local config validation: {}",
		response.status()
	);
	put_model(&gateway, "db-model").await?;
	put_cors_policy(&gateway).await?;
	put_traffic_gateway(&gateway, traffic_gateway_port).await?;
	put_traffic_route(&gateway).await?;
	wait_for_models(&gateway, &["db-model"]).await?;
	wait_for_traffic_route(&gateway).await?;
	gateway.shutdown().await;

	let gateway = AgentGateway::new(config).await?;
	assert_resource(&gateway, "db-model").await?;
	assert_cors_policy(&gateway).await?;
	assert_traffic_gateway(&gateway).await?;
	wait_for_models(&gateway, &["db-model"]).await?;
	wait_for_traffic_route(&gateway).await?;

	put_model(&gateway, "renamed-model").await?;
	assert_resource(&gateway, "renamed-model").await?;
	wait_for_models(&gateway, &["renamed-model"]).await?;

	let response = gateway
		.send_request(
			Method::DELETE,
			"http://localhost/api/config/resources/llm.model/model-e2e",
		)
		.await;
	assert_eq!(response.status(), StatusCode::OK);
	wait_for_models(&gateway, &[]).await?;

	Ok(())
}

#[tokio::test]
async fn hybrid_virtual_key_authenticates_custom_route() -> anyhow::Result<()> {
	let dir = tempfile::tempdir()?;
	let database_url = format!("sqlite://{}", dir.path().join("config.db").display());
	let config = hybrid_config(&database_url)
		+ r#"  policies:
    apiKey:
      mode: strict
      keys:
      - key: llm-file-key
"#;
	let gateway = AgentGateway::new(config).await?;

	let response = gateway
		.send_request_json_method(
			Method::PUT,
			"http://localhost/api/config/resources/llm.apiKey",
			json!({"resources": [{"value": {
				"key": "virtual-key",
				"metadata": {"user": "virtual-user"}
			}}]}),
		)
		.await;
	assert_eq!(response.status(), StatusCode::OK);
	let body: Value = serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
	let key_id = body["resources"][0]["id"].as_str().expect("created key ID");

	let mut route = json!({
		"name": "key-route",
		"gateways": ["default"],
		"matches": [{"path": {"exact": "/key-route"}}],
		"policies": {
			"apiKey": {"mode": "strict", "keys": [{"key": "route-file-key"}]},
			"directResponse": {"status": 200, "bodyExpression": "coalesce(apiKey.user, 'static')"}
		}
	});
	let response = gateway
		.send_request_json_method(
			Method::PUT,
			"http://localhost/api/config/resources/traffic.route",
			json!({"resources": [{"value": route}]}),
		)
		.await;
	assert_eq!(response.status(), StatusCode::OK);
	assert_eq!(
		wait_for_key_status(&gateway, "/v1/models", "virtual-key", StatusCode::OK)
			.await?
			.status(),
		StatusCode::OK
	);
	assert_eq!(
		wait_for_key_status(&gateway, "/key-route", "route-file-key", StatusCode::OK)
			.await?
			.status(),
		StatusCode::OK
	);
	assert_eq!(
		request_with_key(&gateway, "/key-route", "virtual-key")
			.await?
			.status(),
		StatusCode::UNAUTHORIZED
	);

	route["policies"]["apiKey"]["source"] = json!("llm");
	let update = gateway
		.send_request_json_method(
			Method::PUT,
			"http://localhost/api/config/resources/traffic.route/key-route",
			json!({"value": route}),
		)
		.await;
	let response = if update.status() == StatusCode::OK {
		wait_for_key_status(&gateway, "/key-route", "virtual-key", StatusCode::OK).await?
	} else {
		request_with_key(&gateway, "/key-route", "virtual-key").await?
	};
	let status = response.status();
	let body = response.into_body().collect().await?.to_bytes();
	assert_eq!(
		status,
		StatusCode::OK,
		"the LLM virtual key must authenticate on the opted-in route: {}",
		String::from_utf8_lossy(&body)
	);
	assert_eq!(update.status(), StatusCode::OK);
	assert_eq!(body, "virtual-user");
	for (key, expected) in [
		("route-file-key", StatusCode::OK),
		("llm-file-key", StatusCode::OK),
		("wrong-key", StatusCode::UNAUTHORIZED),
	] {
		assert_eq!(
			request_with_key(&gateway, "/key-route", key)
				.await?
				.status(),
			expected
		);
	}

	let response = gateway
		.send_request(
			Method::DELETE,
			&format!("http://localhost/api/config/resources/llm.apiKey/{key_id}"),
		)
		.await;
	assert_eq!(response.status(), StatusCode::OK);
	for path in ["/key-route", "/v1/models"] {
		assert_eq!(
			wait_for_key_status(&gateway, path, "virtual-key", StatusCode::UNAUTHORIZED)
				.await?
				.status(),
			StatusCode::UNAUTHORIZED
		);
	}
	Ok(())
}

async fn request_with_key(
	gateway: &AgentGateway,
	path: &str,
	key: &str,
) -> anyhow::Result<Response> {
	Ok(
		RequestBuilder::new(
			Method::GET,
			&format!("http://localhost:{}{path}", gateway.port()),
		)
		.header("authorization", format!("Bearer {key}"))
		.send(Client::builder(TokioExecutor::new()).build_http())
		.await?,
	)
}

async fn wait_for_key_status(
	gateway: &AgentGateway,
	path: &str,
	key: &str,
	expected: StatusCode,
) -> anyhow::Result<Response> {
	let deadline = Instant::now() + Duration::from_secs(5);
	loop {
		let response = request_with_key(gateway, path, key).await?;
		if response.status() == expected || Instant::now() >= deadline {
			return Ok(response);
		}
		tokio::time::sleep(Duration::from_millis(25)).await;
	}
}

fn unused_port() -> anyhow::Result<u16> {
	let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
	Ok(listener.local_addr()?.port())
}

async fn put_traffic_gateway(gateway: &AgentGateway, port: u16) -> anyhow::Result<()> {
	let response = gateway
		.send_request_json_method(
			Method::PUT,
			"http://localhost/api/config/resources/traffic.gateway",
			json!({
				"resources": [{
					"value": {
						"name": "database",
						"port": port
					}
				}]
			}),
		)
		.await;
	let status = response.status();
	let body = response.into_body().collect().await?.to_bytes();
	anyhow::ensure!(
		status == StatusCode::OK,
		"traffic gateway upsert failed ({status}): {}",
		String::from_utf8_lossy(&body)
	);
	Ok(())
}

async fn assert_traffic_gateway(gateway: &AgentGateway) -> anyhow::Result<()> {
	let response = gateway
		.send_request(
			Method::GET,
			"http://localhost/api/config/resources/traffic.gateway",
		)
		.await;
	anyhow::ensure!(
		response.status() == StatusCode::OK,
		"traffic gateway resource list failed: {}",
		response.status()
	);
	let body = response.into_body().collect().await?.to_bytes();
	let value: Value = serde_json::from_slice(&body)?;
	anyhow::ensure!(
		value["resources"].as_array().is_some_and(|resources| {
			resources.iter().any(|resource| {
				resource["source"] == "database"
					&& resource["id"] == "database"
					&& resource["value"]["name"] == "database"
			})
		}),
		"persisted traffic gateway did not match: {value}"
	);
	Ok(())
}

async fn put_traffic_route(gateway: &AgentGateway) -> anyhow::Result<()> {
	let response = gateway
		.send_request_json_method(
			Method::PUT,
			"http://localhost/api/config/resources/traffic.route",
			json!({
				"resources": [{
					"value": {
						"name": "db-route",
						"gateways": ["default"],
						"matches": [{"path": {"exact": "/db-route"}}],
						"policies": {
							"directResponse": {
								"body": "database route",
								"status": 200
							}
						}
					}
				}]
			}),
		)
		.await;
	let status = response.status();
	let body = response.into_body().collect().await?.to_bytes();
	anyhow::ensure!(
		status == StatusCode::OK,
		"traffic route upsert failed ({status}): {}",
		String::from_utf8_lossy(&body)
	);
	Ok(())
}

async fn wait_for_traffic_route(gateway: &AgentGateway) -> anyhow::Result<()> {
	let deadline = Instant::now() + Duration::from_secs(5);
	loop {
		let response = gateway
			.send_request(Method::GET, "http://localhost/db-route")
			.await;
		if response.status() == StatusCode::OK {
			let body = response.into_body().collect().await?.to_bytes();
			if body == "database route" {
				return Ok(());
			}
		}
		if Instant::now() >= deadline {
			anyhow::bail!("timed out waiting for DB-backed traffic route");
		}
		tokio::time::sleep(Duration::from_millis(25)).await;
	}
}

async fn put_cors_policy(gateway: &AgentGateway) -> anyhow::Result<()> {
	let response = gateway
		.send_request_json_method(
			Method::PUT,
			"http://localhost/api/config/resources/llm.policy/cors",
			json!({
				"value": {
					"allowOrigins": ["https://example.com"],
					"allowMethods": ["POST"],
					"allowHeaders": ["*"]
				}
			}),
		)
		.await;
	let status = response.status();
	let body = response.into_body().collect().await?.to_bytes();
	anyhow::ensure!(
		status == StatusCode::OK,
		"policy upsert failed ({status}): {}",
		String::from_utf8_lossy(&body)
	);
	Ok(())
}

async fn assert_cors_policy(gateway: &AgentGateway) -> anyhow::Result<()> {
	let response = gateway
		.send_request(
			Method::GET,
			"http://localhost/api/config/resources/llm.policy",
		)
		.await;
	anyhow::ensure!(
		response.status() == StatusCode::OK,
		"policy resource list failed: {}",
		response.status()
	);
	let body = response.into_body().collect().await?.to_bytes();
	let value: Value = serde_json::from_slice(&body)?;
	anyhow::ensure!(
		value["resources"].as_array().is_some_and(|resources| {
			resources.len() == 1
				&& resources[0]["id"] == "cors"
				&& resources[0]["value"]["allowOrigins"][0] == "https://example.com"
		}),
		"persisted CORS policy did not match: {value}"
	);
	Ok(())
}

fn hybrid_config(database_url: &str) -> String {
	format!(
		r#"
config:
  database:
    url: {database_url}
  storage:
    mode: hybrid
gateways:
  default:
    port: $PORT
ui:
  gateways: default
llm:
  gateways: default
  models: []
"#,
	)
}

async fn put_model(gateway: &AgentGateway, name: &str) -> anyhow::Result<()> {
	let response = gateway
		.send_request_json_method(
			Method::PUT,
			"http://localhost/api/config/resources/llm.model",
			json!({
				"resources": [{
					"value": {
						"id": "model-e2e",
						"name": name,
						"provider": "ollama",
						"params": {"model": "llama3"}
					}
				}]
			}),
		)
		.await;
	let status = response.status();
	let body = response.into_body().collect().await?.to_bytes();
	anyhow::ensure!(
		status == StatusCode::OK,
		"model upsert failed ({status}): {}",
		String::from_utf8_lossy(&body)
	);
	Ok(())
}

async fn assert_resource(gateway: &AgentGateway, expected_name: &str) -> anyhow::Result<()> {
	let response = gateway
		.send_request(
			Method::GET,
			"http://localhost/api/config/resources/llm.model",
		)
		.await;
	anyhow::ensure!(
		response.status() == StatusCode::OK,
		"resource list failed: {}",
		response.status()
	);
	let body = response.into_body().collect().await?.to_bytes();
	let value: Value = serde_json::from_slice(&body)?;
	anyhow::ensure!(
		value["resources"].as_array().is_some_and(|resources| {
			resources.len() == 1
				&& resources[0]["id"] == "model-e2e"
				&& resources[0]["value"]["name"] == expected_name
		}),
		"persisted resource did not match model-e2e/{expected_name}: {value}"
	);
	Ok(())
}

async fn wait_for_models(gateway: &AgentGateway, expected: &[&str]) -> anyhow::Result<()> {
	let deadline = Instant::now() + Duration::from_secs(5);
	loop {
		let response = gateway
			.send_request(Method::GET, "http://localhost/v1/models")
			.await;
		if response.status() == StatusCode::OK {
			let body = response.into_body().collect().await?.to_bytes();
			let value: Value = serde_json::from_slice(&body)?;
			let models = value["data"]
				.as_array()
				.into_iter()
				.flatten()
				.filter_map(|model| model["id"].as_str())
				.collect::<Vec<_>>();
			if models == expected {
				return Ok(());
			}
		}
		if Instant::now() >= deadline {
			anyhow::bail!("timed out waiting for models {expected:?}");
		}
		tokio::time::sleep(Duration::from_millis(50)).await;
	}
}
