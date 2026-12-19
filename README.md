# Hydra → OpenFGA Token Hook Adapter

A small, generic Rust service that translates Ory Hydra's `oauth2.token_hook` webhook into
OpenFGA authorization queries and returns enriched token claims.

OpenFGA stays the source of truth for authorization. This service is a stateless protocol bridge:
it does not store policy or tuples, it only evaluates configured OpenFGA `check` and
`list_objects` queries for a token request and merges the results into the claims Hydra will issue.

```text
Hydra token endpoint
  → POST /token-hook
  → adapter extracts subject + existing extra claims
  → configured OpenFGA check / list_objects queries
  → adapter returns preserved claim maps + configured claim updates
```

## Why this exists

Hydra's `oauth2.token_hook` protocol is not a generic authorization-decision webhook:

- The request contains the OAuth2 session, including the subject and existing extra claims:
  `session.id_token.subject`, `session.id_token.id_token_claims.ext`, and `session.extra`.
- A `200` response replaces both extra-claim maps, so the hook must echo back the existing
  `id_token` and `access_token` extra claims and merge new claims into them.
- A `204` response leaves the session untouched.
- Any other response fails token issuance (fail-closed).

Heimdall can evaluate OpenFGA and is the preferred long-term home for this feature, but its
current decision pipeline cannot directly express Hydra's response semantics (arbitrary JSON body
with echo/merge, conditional `204`/`200`, shared-secret body-principal auth). The plan is to start
with this standalone adapter, and migrate the functionality into Heimdall if its maintainers
accept that feature upstream. Once Heimdall supports Hydra token hooks natively, this adapter can
be retired.

## Features

- Generic YAML-configured rules matched by OAuth2 client ID, grant type, and subject presence.
- OpenFGA `check` and `list_objects` queries with Jinja2 (MiniJinja, strict undefined) templates
  for `user`, `relation`, `object`, and `object_type`.
- Claim expressions: literals, query results, `if`/`else` on check results, `concat`, `remove`,
  and `strip_type` for list objects.
- Preserves all existing ID-token and access-token extra claims; returns `204` when nothing
  changes.
- Fail-closed on OpenFGA errors, timeouts, template errors, and malformed config.
- Config hot-reload when the YAML file changes; invalid reloads keep the last valid config.
- Optional shared-secret authentication between Hydra and the adapter.
- `/healthz` and `/readyz` endpoints.
- Stateless, low-footprint distroless image. No persistence.

## Configuration

See [`config.example.yaml`](config.example.yaml). The complete schema:

```yaml
server:
  bind: "0.0.0.0:8080"          # listen address
  path: "/token-hook"           # hook endpoint path
  request_timeout: 5s           # max time for evaluation (ms/s/m suffixes)
  body_limit_bytes: 1048576
  auth:                         # optional
    header: "Authorization"     # header name Hydra sends
    scheme: "Bearer"            # optional; value is "<scheme> <token>"
    token_file: /var/run/hydra-token-hook-auth/token

openfga:
  api_url: "http://openfga.openfga-system.svc.cluster.local:8080"
  store_id_file: /var/run/openfga-ids/store_id
  authorization_model_id_file: /var/run/openfga-ids/model_id  # optional
  timeout: 2s
  api_token_file: /var/run/openfga/api-token                 # optional

rules:
  - name: platform-admin-groups
    match:                      # all specified filters must match
      client_ids: ["sparkyfitness"]
      grant_types: ["authorization_code", "refresh_token"]
      require_subject: true
    queries:
      platform_admin:
        type: check
        user: "user:{{ subject }}"
        relation: "admin"
        object: "platform:home"
    claims:
      id_token:
        groups:
          kind: if
          query: platform_admin
          then: ["platform-admins"]
          else: []
      access_token: {}
```

### Query types

`check`:

```yaml
queries:
  platform_admin:
    type: check
    user: "user:{{ subject }}"
    relation: "admin"
    object: "platform:home"
```

`list_objects`:

```yaml
queries:
  accessible_projects:
    type: list_objects
    user: "user:{{ subject }}"
    relation: "can_view"
    object_type: "project"
```

Template variables available in query fields:

- `subject` — `session.id_token.subject`
- `client_id` — OAuth2 client ID
- `grant_types`, `scopes`, `audiences`
- `request` — the raw `request` object from Hydra
- `id_token_claims`, `access_token_claims` — original extra claim maps

### Claim expressions

- Plain YAML value: literal claim value, e.g. `groups: ["admins"]`.
- `{kind: literal, value: ...}`: explicit literal.
- `{kind: query, name: <query>, transform: strip_type}`: use a query result. `strip_type` removes
  the OpenFGA type prefix (`document:roadmap` → `roadmap`) and is valid for `list_objects`.
- `{kind: if, query: <check query>, then: <claim>, else: <claim>}`: choose by a `check` result.
- `{kind: concat, values: [<claim>, ...]}`: concatenate arrays/scalars into an array.
- `{kind: remove}`: remove an existing claim key.

Multiple rules are applied in order. A rule that does not match is skipped.

### Config reload

The adapter checks the config file's metadata before each request and reloads it if it changed.
If the new file is invalid, an error is logged and the last valid configuration stays active.
`server.bind` and `server.path` cannot be changed without a restart.

## Endpoints

- `POST /token-hook` — Hydra `oauth2.token_hook` endpoint.
- `GET /healthz` — liveness, always `200` when the process is running.
- `GET /readyz` — readiness; verifies OpenFGA state/token files are readable.

## Building and running

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo build --release
./target/release/hydra-openfga-token-hook-adapter --config config.example.yaml
```

Container image:

```bash
docker build -t hydra-openfga-token-hook-adapter .
docker run --rm -p 8080:8080 \
  -v "$PWD/config.example.yaml:/etc/hydra-token-hook/config.yaml:ro" \
  hydra-openfga-token-hook-adapter
```

Images are published on `main` and tags to:

```text
ghcr.io/nico151999/hydra-openfga-token-hook-adapter
```

## Wiring it into Hydra

Point Hydra's `oauth2.token_hook` at the adapter, e.g. in the Hydra Helm values:

```yaml
hydra:
  config:
    oauth2:
      token_hook:
        url: http://hydra-token-hook.heimdall-system.svc.cluster.local:8080/token-hook
        auth:
          type: api_key
          config:
            name: Authorization
            value: Bearer <shared-secret>
```

Hydra's `api_key` hook auth sends the configured value verbatim, so include the scheme prefix in
`value` if the adapter expects one.

Recommended rollout order:

1. Build and publish the adapter image.
2. Deploy the adapter with the Hydra hook still disabled; verify `/readyz` and a manual hook
   request for an admin and a non-admin.
3. Enable `oauth2.token_hook` in Hydra.
4. Verify issued ID tokens carry the expected `groups` claim while existing claims are preserved.
5. Configure consumers (e.g. SparkyFitness `oidc.adminGroup`) to use the group claim and remove
   legacy admin email configuration.
6. Verify admin and non-admin logins, token refresh, revocation after removing an OpenFGA tuple,
   and fail-closed behavior when the adapter or OpenFGA is unavailable.

Rollback: disable the Hydra token hook and revert consumer config in reverse order.

## License

Apache-2.0
