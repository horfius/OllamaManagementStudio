# Ollama Management Studio

Manage Ollama on many machines from one place, with accounts, API keys and TLS in front of port 11434.
The reasoning behind the design is in [docs/DESIGN.md](docs/DESIGN.md).

## Start the server

With Docker, from this folder:

```
docker compose up -d --build server
docker compose logs server
```

| Mount | Purpose |
|---|---|
| `/data` | Database, and its keys under `/data/secrets`. Required to keep anything |
| `/certs` | Optional, can be read-only: `tls.crt` (with its chain) and `tls.key`, or `server.pfx` with an optional `server.pfx.password`. Changed files are picked up within a minute |

Compose keeps these in `.data/db` and `.data/oms-certs` next to `compose.yaml` (git ignores `.data`); set `OMS_DATA` and `OMS_CERTS` to use other folders. The container runs as user 1654, so on Linux run `chown 1654:1654` on both folders. Without a certificate in `/certs`, upload one in the web UI.

Without Docker, publish it and run it from the published folder (as root or a service account on Linux, because its data goes to `/var/lib/oms-server`):

```
dotnet publish ManagementServer -c Release -o publish/server
cd publish/server
dotnet ManagementServer.dll
```

Set `Server__DataDirectory` to keep the data somewhere else. Then:

1. Open `https://<host>:7443`. The first start uses a temporary self-signed certificate; compare its fingerprint with the one in the server log.
2. Enter the one-time setup code from the log and create the administrator.
3. Under **Certificates**, upload the server's permanent certificate (PFX, or PEM with key). Include the chain.
4. On the same page, connect Ultimate CA Manager so agents can get certificates.

The server never answers plain HTTP.

If you run the container read-only without compose, add `--tmpfs /tmp`. Docker Desktop shows all outside clients to the containers as one address, so request limits per address apply to everyone together there.

## Prepare Ultimate CA Manager

1. Under Enrollment > EST, turn EST on and set a username and password.
2. Add a label, for example `ollama-agents`, that maps to the issuing CA you want.
3. If the CA enforces unique subjects, turn that off for this CA. Agents renew with a new key under the same name.
4. Enter the UCM address, label, username and password in the studio, with UCM's root certificate if this machine doesn't already trust it.

## Join an agent

The agent image is based on the official Ollama image and includes Ollama, so a machine needs only Docker.

### With Docker Compose

This works on the server's machine and on any other:

1. On the agent's machine, get this repository: `git clone` it, or copy the folder without `.data` and `.env`.
2. In the web UI, choose **Agents > Join agent**. Enter a name, and the DNS names or addresses applications will use for this machine. The port is the one applications will connect to.
3. Put the lines it shows in a file called `.env` next to `compose.yaml`:

   ```
   OMS_SERVER_URL=https://studio.lan:7443
   OMS_JOIN_TOKEN=...
   OMS_SERVER_FINGERPRINT=...
   OMS_AGENT_PORT=11443
   ```

   The agent must be able to reach that address from inside its container, so `localhost` does not work, not even on the server's own machine. The server's certificate must cover the name.
4. For an NVIDIA GPU, install NVIDIA's container toolkit and remove the `#` before `gpus: all` in `compose.yaml`.
5. Build and start it:

   ```
   docker compose up -d --build agent
   docker compose logs -f agent
   ```

6. The join page ticks off each step until the certificate is issued. Then open the agent there, pull a model and start it.

The token works once and for an hour. After that the line does nothing and can stay. To join again, for example after `.data/agent` was lost, open the agent, choose **New join command** and replace the lines.

Everything is kept in `.data/agent` (identity and certificate) and `.data/models`. To use models you already have, stop the old Ollama and copy its `models` folder into `.data/models`. On Linux, also run `sudo chown -R 0:0 .data/models .data/agent` if you created these folders yourself.

`docker compose up -d` without a name starts only the server. To make it include the agent, add `COMPOSE_PROFILES=agent` to `.env`.

### With Docker alone

Build the image on the machine (or push it to your own registry):

```
docker build -f AgentService/Dockerfile -t ollama-management-studio/agent .
```

Then choose **Agents > Join agent** and run the command it shows. Models are kept in the volume `ollama`, as in Ollama's own instructions, so models you already have there are kept; stop the old Ollama container first. The container runs as root but without root's right to override file permissions, so if you mount a host folder instead, run `chown -R 0:0` on it. For an NVIDIA GPU add `--gpus all`; for AMD build with `--build-arg OLLAMA_TAG=<version>-rocm` and pass `/dev/kfd` and `/dev/dri`.

### Without Docker

Publish the agent, run the join command in the published folder, and then start `AgentService`:

```
dotnet publish AgentService -c Release -o publish/agent
```

Outside Docker, block port 11434 from the network: Ollama has no authentication, so anyone who reaches it bypasses the agent. Inside the agent container only the agent can reach it.

Run `join` under the account that will run the agent, because its data directory is private to that account.

In all cases, the agent gets its TLS certificate through the management server and never contacts the CA itself.

## Models and the Ollama service

**Start** on a model selects it, loads it and keeps it loaded, also after a restart. Starting another model replaces it, and **Stop** unloads it. Ollama still loads other permitted models on demand when an application asks for them.

For the started model, the agent ignores `keep_alive`. It also ignores options that decide where the model runs, such as `num_gpu` and `num_thread`, unless the key has the `control` permission. Requests can be up to 32 MB.

The agent checks Ollama every 10 seconds. If it is down, the agent starts it again, and the management server shows the reason it failed. `Ollama__HostMode` tells the agent how Ollama is run:

| Mode | How the agent starts Ollama |
|---|---|
| `Process` (default, also in the container) | Runs `ollama serve` itself. An Ollama that is already running is used as it is |
| `Systemd` | `ollama.service`; a non-root agent needs a polkit rule for that unit |
| `WindowsService` | The service named in `Ollama__ServiceName` |
| `External` | Not at all; it only reports the status |

## Call an agent

Create a key under **Account**. Most clients only need a base URL and that key:

```
curl https://gpu-box-1.lan:11443/v1/chat/completions -H "Authorization: Bearer $OMS_API_KEY" \
  -H "Content-Type: application/json" -d '{"model":"llama3.2:3b","messages":[{"role":"user","content":"Hello"}]}'
```

To keep the key away from the agent, exchange it for a 15-minute token that works on one agent:

```
curl -X POST https://studio.lan:7443/api/v1/token -H "Authorization: Bearer $OMS_API_KEY" \
  -H "Content-Type: application/json" -d '{"agent":"gpu-box-1"}'
```

### Find agents by tag

On an agent's page, an administrator can give it tags such as `chat` or `coding` that say what it is for. Tags don't restrict access. Applications search by them with an API key:

```
curl https://studio.lan:7443/api/v1/tags -H "Authorization: Bearer $OMS_API_KEY"
curl "https://studio.lan:7443/api/v1/agents?tag=chat&tag=vision" -H "Authorization: Bearer $OMS_API_KEY"
```

The first lists the tags in use on the agents that key can use, the second the agents that have all the given tags. For each model, `context_length` is the most tokens it supports and `loaded_context_length` what it has room for now, or null if it isn't loaded.

### From .NET

The [client library](Client/README.md) finds agents and handles tokens, with or without dependency injection. It uses `GET /api/v1/agents`, which takes an API key like the token endpoint and lists the agents, permissions and models that key can use.

To publish it as a NuGet package, set the environment variable `NUGET_API_KEY` if the feed needs a key, then run:

```
dotnet build Client -t:PublishPackage -c Release -p:PackageSource=https://api.nuget.org/v3/index.json
```

`PackageSource` can also be a folder. `dotnet pack Client -c Release` only creates the package, in `publish/packages`.

## Recover the administrator password

If you are the only administrator and have lost your password, run this on the server while it is running:

```
docker compose exec server dotnet ManagementServer.dll reset-admin
```

Without Docker, run `ManagementServer reset-admin` with the server's settings, under the account that runs the server. It prints a temporary password, ends your sessions, and is recorded in the audit log. It refuses while another active administrator exists, because they can reset your password under **Users**.

## Choose a theme

The pages follow the light or dark setting of your device. To always use one of them, choose it under **Account** > **Appearance**. The choice is saved with your account, so it applies in every browser you sign in with.

## Status and alarms

**Status** lists what needs attention: agents that are offline or can't run Ollama, disks that are running out of space, failed backups, a certificate about to expire, and a database that can't be written to. The number of alarms is shown in the menu. Alarms are also written to the server's log when they start and end (`docker compose logs server`), so a log monitor can notify you.

An agent finds the models folder by itself, except when Ollama runs as a Windows service or is managed by something else. In those cases, set `Ollama__ModelsDirectory`.

If the server's disk is full, API keys keep working, but nobody can sign in until there is space again.

## Back up

The server copies its database every day and before every upgrade, and keeps the 7 latest copies. Change this under **Backups**, where you can also make a copy at any time. The copies are in `backups` in the data directory (`/data` in Docker); set `Server__BackupDirectory` to put them on another disk.

Two things to do yourself:

- **Copy the `secrets` folder** from the data directory to a separate, safe place, and again every three months, because the server adds a new key about that often. Without it no backup can be used. Anyone who has both can read every stored secret, so don't keep them together. On Windows, `secrets` only works under the account that ran the server.
- **Copy the backups to another machine**, since these don't survive a broken disk. Don't copy `studio.db` itself while the server runs; the result would be incomplete.

An agent's data directory contains its private keys, so treat copies of it as secret. It needs no backup: join the agent again instead.

### Roll back

```
docker compose stop server
docker compose run --rm server rollback
docker compose run --rm server rollback latest
docker compose start server
```

Without a name, `rollback` lists the copies. The current database is copied first, so a rollback can be undone. Everyone has to sign in again. API keys revoked in the meantime stay revoked, but users you deleted and old passwords come back.

To go back to an older version of the server, roll back to the copy made before the upgrade. An older version refuses to start with a newer database.

## Develop

`dotnet test OllamaManagementStudio.slnx`. `tests/DockerStack/run.sh` tests both images together, with a throwaway CA. `dotnet run --project ManagementServer` uses the Development profile, which keeps its data in `ManagementServer/.data/` (ignored by git) rather than in the location above.

Package versions are in `Directory.Packages.props`.

## Release

GitHub Actions builds and tests every push to `main` and every pull request, on Linux and Windows, and runs both images together. To release, tag a commit that is on `main` on GitHub. A tag on any other commit stops with an error and publishes nothing.

```
git tag v1.2.3
git push origin v1.2.3
```

If the tests pass, that publishes:

- both images for amd64 and arm64, as `ghcr.io/<owner>/<repository>/server` and `/agent`, tagged `1.2.3` and `latest`
- a GitHub release with the server and agent programs for Windows and Linux, the NuGet package and checksums
- the NuGet package on nuget.org, once you have set that up (below)

A tag with a suffix, such as `v1.3.0-beta.1`, makes a pre-release and leaves `latest` alone. Everything has the same version, and it comes from the tag. After a tag, local builds are called `1.2.4-dev.0.N`. Docker builds don't see the git history, so pass the version yourself: `docker build --build-arg VERSION=1.2.3 ...`.

To use the published images with Compose, pull them and name them in `.env`, for example `OMS_AGENT_IMAGE=ghcr.io/<owner>/<repository>/agent:1.2.3`. Then leave out `--build`. New packages on ghcr.io are private until you change that in the package's settings on GitHub.

For nuget.org, no key is stored on GitHub. On nuget.org, add a trusted publishing policy for this repository with the workflow `release.yml` and the environment `nuget`. Then set the repository variable `NUGET_USER` on GitHub to your nuget.org user name.
