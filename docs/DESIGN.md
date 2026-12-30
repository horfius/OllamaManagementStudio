# Ollama Management Studio: v1 design

Manage Ollama on many machines from one place, and put real authentication in front of port 11434.

```
 browser ──HTTPS──▶ ManagementServer ──EST──▶ Ultimate CA Manager
                      ▲   ▲      SQLite
        API key → JWT │   │ outbound WSS (commands, status, CSRs)
 application ─────────┘   │
      │                AgentService ──loopback──▶ Ollama :11434
      └──HTTPS + JWT──────▶
```

## Projects

| Path | Purpose |
|---|---|
| `ManagementServer/` | Blazor Interactive Server UI, token API, agent hub, EF Core SQLite |
| `AgentService/` | TLS reverse proxy, Ollama lifecycle, outbound link to the server |
| `Shared/` | Wire contracts, model-name rules, EST client, certificate trust |
| `Client/` | NuGet library for applications: agent discovery and tokens. Shares no code with the server, only the JSON format |
| `tests/` | Unit and in-process integration tests, one end-to-end test with both programs, and `DockerStack`, which runs both images together |

## Decisions

1. **Agents dial out.** An agent holds a SignalR WebSocket to `/hubs/agent`. The server never connects to an agent, so NAT is fine. Applications do connect to agents directly.
2. **One JWT, one agent.** ES256, 15 minutes, `aud = oms-agent:{agentId}`. A compromised agent cannot replay a token elsewhere. Agents verify with the server's JWKS, cached on disk.
3. **Two ways to call an agent.** Exchange the API key for a JWT, or send the API key straight to the agent as the bearer token. In the second case the agent performs the exchange. This exists because most Ollama and OpenAI clients accept only a fixed token.
4. **Certificates only through the server.** The agent creates its key and CSR; the server checks that every requested name is assigned to that agent, then enrolls with the CA over EST. UCM has one EST password for the whole system, so it must not be spread across agents. Agents never contact the CA.
5. **HTTPS only.** Neither service opens a plaintext listener, and neither redirects. On first run the server uses a temporary self-signed certificate and logs its fingerprint and a one-time setup code.
6. **Roles.** `Admin` can do everything. A `User` gets grants: agent + models (`*` or a list) + optionally "can manage" (pull and delete models, start and stop the selected model). An API key can only narrow its owner's access.
7. **Fail closed.** Unlisted Ollama routes return 404. If the server is down, existing JWTs work until they expire and no new ones are issued.

8. **Start and stop act on a model, not on the service.** Starting a model selects it, loads it and keeps it loaded, also after Ollama or the agent restarts. Starting another one replaces it; stopping unloads it. Ollama still loads other permitted models on demand when an application asks for them.
9. **The agent keeps the Ollama service up.** It probes the service every 10 seconds. When the service is down, the agent tries to start it, first at once and then with growing pauses of up to 5 minutes, and reports the service's own error output to the management server.
10. **Containers.** The server runs on Microsoft's chiseled Ubuntu image: no shell, no package manager, non-root. The agent is built on the official `ollama/ollama` image and runs `ollama serve` as its child, so Ollama listens only on loopback inside the container and nothing can go around the agent.

## Secrets

| Secret | Storage |
|---|---|
| Password | PBKDF2-HMAC-SHA512, 300,000 iterations, 32-byte salt, over HMAC-SHA512(pepper, password) |
| Pepper, API-key HMAC key | Separate files in the secrets directory, never in the database |
| API key | `oms_{id}_{256-bit secret}`; only a keyed hash is stored |
| JWT signing key, server TLS key, EST password | Database, encrypted with ASP.NET Data Protection |
| Agent identity key, agent TLS key | Agent data directory; never leave the agent |

PBKDF2 is used rather than Argon2id because .NET has no built-in Argon2 and this avoids third-party cryptography. The hash format is versioned, so it can change at next sign-in. Losing the pepper invalidates every password, so back the secrets directory up separately from the database.

## Agent API

| Scope | Routes |
|---|---|
| `infer` | `POST /api/{generate,chat,embed,embeddings}`, `POST /v1/{chat/completions,completions,embeddings,responses,messages}` |
| `infer` (filtered to permitted models) | `GET /api/tags`, `/api/ps`, `/api/version`, `/v1/models`, `/v1/models/{model}`; `POST /api/show` |
| `models` | `POST /api/pull`, `DELETE /api/delete`; with access to all models also `create`, `copy`, `push`, `blobs` |
| `control` | `GET /ollama/health`, `GET /ollama/service`, `GET /ollama/model`, `PUT /ollama/model`, `PUT /ollama/model/start`, `PUT /ollama/model/stop` |

The two `PUT` routes that name a model take `{"model": "llama3.2:3b"}`. `start` without a body starts the model that is already selected. They answer 200 when done, 202 while the model is loading or unloading, 404 if nothing is selected or the model is not installed, and 409 if someone else changed the selection at the same moment. Errors are always `{"error": "..."}`.

JSON bodies are parsed, rejected if they contain ambiguous duplicate keys, and re-serialized with the canonical model name before forwarding, so a restriction cannot be bypassed by a parser difference.

## Enrollment

1. An admin creates an agent with the names clients will use. The server returns a one-time token (1 hour) and the SHA-256 fingerprint of its trust anchor.
2. The agent downloads the anchor from `/api/v1/ca`, checks the fingerprint, and from then on validates chain and hostname. There is no "accept any certificate" option.
3. It registers a P-256 public key. Later sign-ins use 60-second assertions signed by that key, so certificate expiry never locks an agent out of management.

## Deferred

SSO and MFA, load balancing between agents, inference relayed through the server, quotas and billing, chat UI, high availability, vault/HSM storage.
