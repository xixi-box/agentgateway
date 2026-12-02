# Schemas

This folder contains JSON schemas for various parts of the project.

## CEL

The schema for the CEL expressions used in the rules.
See the [CEL documentation](https://agentgateway.dev/docs/standalone/latest/reference/cel/) for more details.

* [Overview](./cel.md)
* [JSON Schema](./cel.json)

## Configuration File

The schema for the configuration file (passed with `--file` to agentgateway).

* [Overview](./config.md)
* [JSON Schema](./config.json)

For a custom HTTP route to accept the keys from `llm.policies.apiKey`, set
`source: llm` on the route's API key policy. This includes virtual keys managed
through the UI or admin API in hybrid storage. The route sets its own mode and
credential location and can list additional keys.

```yaml
routes:
- name: status
  gateways: [default]
  matches:
  - path:
      exact: /status
  policies:
    apiKey:
      source: llm
      mode: strict
      keys: []
    directResponse:
      status: 200
      body: OK
```

## Metrics

* [Prometheus metrics](./metrics.md)
