# Forward auth

`eg-agent` can answer an HTTP gateway's per-request authorization calls: the gateway asks
`GET /authz/<policy>` with the client address in a header, the agent answers `200` or `403` from
the allowlist it syncs from EntryGuard. Nothing is written to the gateway, so routes that are
created dynamically are covered too.

Full guide: https://docs.entryguard.io/agent/forward-auth

Files here:

- `config.yml`: agent configuration with forward auth enabled
- `kubernetes.yaml`: Deployment (2 replicas), Service and ConfigMap
- `nginx.conf`: `auth_request` snippet
- `apisix-plugin.json`: `forward-auth` plugin configuration

Recipes for ingress-nginx, Traefik, Envoy, Envoy Gateway, Istio, Caddy and HAProxy are in the
guide. Envoy-based gateways append the request path to the URL, so the agent also answers
`/authz/<policy>/...` (0.8.1 and newer).

The client address header is the security boundary: the gateway must set it to the address it
accepted the connection from and never pass through what the client sent. The agent uses the
last entry of the header named in `client_ip_header`.
