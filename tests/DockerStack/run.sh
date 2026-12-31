#!/usr/bin/env bash
# Runs both real images on a private network with a throwaway CA. Uses only containers, volumes and networks named omst-*.
# Needs: both images built, .NET SDK, Python, curl. No model is downloaded and no real CA is contacted.
set -u
export MSYS_NO_PATHCONV=1
here=$(cd "$(dirname "$0")" && pwd); work=$(mktemp -d); failed=0
native() { command -v cygpath >/dev/null && cygpath -m "$1" || echo "$1"; }
server=${SERVER_IMAGE:-ollama-management-studio/server}; agent=${AGENT_IMAGE:-ollama-management-studio/agent}
hardened="--init --cap-drop ALL --security-opt no-new-privileges"

cleanup() {
  docker rm -fv omst-ca omst-server omst-agent omst-probe omst-fresh >/dev/null 2>&1
  docker volume rm omst-data omst-certs omst-agent omst-models omst-fresh omst-badcerts >/dev/null 2>&1
  docker network rm omst >/dev/null 2>&1
  rm -rf "$work"
}
trap cleanup EXIT
cleanup; mkdir -p "$work"; chmod 755 "$work" # the containers read it as other users

check() { if [ "$2" = "$3" ]; then echo "ok    $1"; else echo "FAIL  $1: expected '$2', got '$3'"; failed=1; fi; }
until_ok() { # description, seconds, command...
  local what=$1 end=$((SECONDS + $2)); shift 2
  until "$@" >/dev/null 2>&1; do
    if [ $SECONDS -ge $end ]; then echo "FAIL  timed out: $what"; failed=1; return 1; fi; sleep 1
  done; echo "ok    $what"
}
value() { docker logs omst-ca 2>/dev/null | tr -d '\r' | sed -n "s/^$1=//p"; }

dotnet publish "$(native "$here")" -c Release -o "$(native "$work/stack")" >/dev/null || exit 1
python "$(native "$here/tiny_gguf.py")" "$(native "$work/tiny.gguf")" || exit 1
docker network create omst >/dev/null

echo "== Seed the server's volumes, using the server image itself"
docker run -d --name omst-ca --network omst --network-alias ca --add-host ca:127.0.0.1 --entrypoint dotnet \
  -v omst-data:/data -v omst-certs:/certs -v "$(native "$work/stack"):/t:ro" "$server" /t/DockerStack.dll >/dev/null
seeded() { [ "$(value READY)" = 1 ]; }
until_ok "seeded" 60 seeded || { docker logs omst-ca; exit 1; }
value ROOT | base64 -d > "$work/root.pem"

echo "== Server"
docker run -d --name omst-server --network omst --network-alias server --read-only --tmpfs /tmp $hardened -p 127.0.0.1::7443 \
  -v omst-data:/data -v omst-certs:/certs:ro "$server" >/dev/null
sport=$(docker port omst-server 7443 | sed 's/.*://')
https() { curl -s --ssl-no-revoke --cacert "$(native "$work/root.pem")" "$@"; }
code() { https -o /dev/null -w '%{http_code}' "$@"; }
until_ok "answers with the certificate from /certs" 30 https -f "https://localhost:$sport/healthz" || { docker logs omst-server; exit 1; }
check "sign-in page" 200 "$(code "https://localhost:$sport/login")"
for file in _framework/blazor.web.js app.js app.css; do check "$file" 200 "$(code "https://localhost:$sport/$file")"; done
check "plain HTTP gets no reply" 000 "$(curl -s -m 5 -o /dev/null -w '%{http_code}' "http://localhost:$sport/")"
check "runs as non-root" 1654 "$(docker inspect -f '{{.Config.User}}' omst-server)"
check "has no shell" 127 "$(docker exec omst-server sh -c true >/dev/null 2>&1; echo $?)"
check "health check command" 0 "$(docker exec omst-server dotnet ManagementServer.dll healthcheck >/dev/null 2>&1; echo $?)"

echo "== First start with empty volumes, and with an unusable certificate folder"
fresh() { docker run -d --name omst-fresh --read-only --tmpfs /tmp $hardened -v omst-fresh:/data "$@" "$server" >/dev/null; }
healthy() { docker exec omst-fresh dotnet ManagementServer.dll healthcheck; }
fresh; until_ok "starts from nothing" 30 healthy || docker logs omst-fresh
check "prints a setup code" 1 "$(docker logs omst-fresh 2>&1 | grep -c 'one-time setup code')"
docker rm -f omst-fresh >/dev/null
docker run --rm -v omst-badcerts:/certs --user 0 --entrypoint /bin/bash "$agent" -c 'echo x > /certs/tls.crt; echo x > /certs/tls.key; chmod 600 /certs/tls.key'
fresh -v omst-badcerts:/certs:ro; until_ok "an unreadable certificate does not stop the server" 30 healthy || docker logs omst-fresh
docker rm -f omst-fresh >/dev/null

echo "== Agent"
docker run -d --name omst-agent --network omst --network-alias agent $hardened -p 127.0.0.1::11443 \
  -v omst-agent:/var/lib/oms-agent -v omst-models:/root/.ollama -v "$(native "$work"):/work:ro" \
  -e Agent__ServerUrl=https://server:7443 -e "Agent__JoinToken=$(value TOKEN)" -e "Agent__ServerFingerprint=$(value FINGERPRINT)" "$agent" >/dev/null
aport=$(docker port omst-agent 11443 | sed 's/.*://')
admin="Authorization: Bearer $(value ADMIN_KEY)"; user="Authorization: Bearer $(value USER_KEY)"
base="https://localhost:$aport"
until_ok "joined, got a certificate from the CA, accepts an API key" 60 https -f "$base/api/tags" -H "$admin" || { docker logs omst-agent; exit 1; }
until_ok "started Ollama" 60 https -f "$base/ollama/health" -H "$admin" || exit 1
check "health check command" 0 "$(docker exec omst-agent /opt/oms-agent/AgentService healthcheck >/dev/null 2>&1; echo $?)"
listed() { curl -sk "https://localhost:$sport/api/v1/agents" -H "$admin" | grep -q '"status":"online"'; }
until_ok "key lists the online agent" 30 listed
check "no key" 401 "$(code "$base/api/tags")"
docker run --rm --name omst-probe --network omst --entrypoint /bin/bash "$agent" -c 'exec 3<>/dev/tcp/agent/11434' >/dev/null 2>&1
check "Ollama is unreachable from another container" 1 $?

echo "== Model start and stop"
docker exec omst-agent /bin/bash -c 'cd /tmp && echo "FROM /work/tiny.gguf" > Modelfile && ollama create tiny -f Modelfile' >/dev/null 2>&1
check "test model created" 0 $?
model='{"model":"tiny"}'
check "restricted key cannot start a model" 403 "$(code -X PUT "$base/ollama/model/start" -H "$user" -H 'Content-Type: application/json' -d "$model")"
started=$(code -m 90 -X PUT "$base/ollama/model/start" -H "$admin" -H "Content-Type: application/json" -d "$model")
check "start accepted" yes "$([ "$started" = 200 ] || [ "$started" = 202 ] && echo yes || echo "$started")"
loaded() { https "$base/api/ps" -H "$admin" | grep -q '"tiny'; }
until_ok "loaded" 60 loaded
sizes() { curl -sk "https://localhost:$sport/api/v1/agents" -H "$admin" | grep -qE '"name":"tiny:latest"[^}]*"context_length":[0-9]+,"loaded_context_length":[0-9]+'; }
until_ok "reports its context sizes" 60 sizes
check "inference through the agent" 200 "$(code -m 60 "$base/api/generate" -H "$admin" -d '{"model":"tiny","prompt":"a","stream":false,"options":{"num_predict":4}}')"
check "OpenAI-compatible inference" 200 "$(code -m 60 "$base/v1/completions" -H "$admin" -H 'Content-Type: application/json' -d '{"model":"tiny","prompt":"a","max_tokens":4}')"
check "model outside the user's grant" 403 "$(code "$base/api/generate" -H "$user" -d '{"model":"tiny","prompt":"a"}')"

echo "== Recovery"
docker exec omst-agent /bin/bash -c 'for p in /proc/[0-9]*; do tr "\0" " " < $p/cmdline 2>/dev/null | grep -q "^[^ ]*ollama serve" && kill -9 ${p#/proc/}; done' >/dev/null 2>&1
down() { ! https -f "$base/ollama/health" -H "$admin"; }
until_ok "reports that Ollama died" 40 down
until_ok "Ollama restarted by the agent" 60 https -f "$base/ollama/health" -H "$admin"
until_ok "started model loaded again" 60 loaded
stopped=$(code -m 60 -X PUT "$base/ollama/model/stop" -H "$admin")
check "stop accepted" yes "$([ "$stopped" = 200 ] || [ "$stopped" = 202 ] && echo yes || echo "$stopped")"
unloaded() { ! loaded; }
until_ok "unloaded" 30 unloaded

echo "== Restart"
docker restart omst-server omst-agent >/dev/null
sport=$(docker port omst-server 7443 | sed 's/.*://'); aport=$(docker port omst-agent 11443 | sed 's/.*://'); base="https://localhost:$aport"
until_ok "both work again with their volumes" 60 https -f "$base/api/tags" -H "$admin"
start=$SECONDS; docker stop omst-agent >/dev/null; check "agent stops cleanly" yes "$([ $((SECONDS - start)) -lt 10 ] && echo yes || echo no)"
check "no secrets in the logs" 0 "$( { docker logs omst-server; docker logs omst-agent; } 2>&1 | grep -cE "$(value TOKEN)|$(value ADMIN_KEY)")"

echo "== Roll back"
command_on_data() { docker run --rm --read-only --tmpfs /tmp $hardened -v omst-data:/data -v omst-certs:/certs:ro "$server" "$@" 2>&1; }
check "lists the copy" 1 "$(command_on_data rollback | grep -c -- '-manual.db')"
check "refuses while the server runs" 1 "$(command_on_data rollback latest | grep -c 'in use by a running server')"
docker stop omst-server >/dev/null
check "rolls back" 1 "$(command_on_data rollback latest | grep -c 'The database is now the one from')"
docker start omst-server >/dev/null; sport=$(docker port omst-server 7443 | sed 's/.*://')
until_ok "starts with the older database" 30 https -f "https://localhost:$sport/api/v1/agents" -H "$admin"
check "resets the only administrator" 1 "$(docker exec omst-server dotnet ManagementServer.dll reset-admin | grep -c 'Sign in as admin')"

[ $failed = 0 ] && echo "PASSED" || { echo "FAILED"; echo "--- agent log"; docker logs omst-agent 2>&1 | tail -60; }
exit $failed
