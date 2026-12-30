# syntax=docker/dockerfile:1
# Build from the repository root: docker build -f AgentService/Dockerfile -t ollama-management-studio/agent .
# For AMD GPUs add: --build-arg OLLAMA_TAG=<version>-rocm

ARG OLLAMA_TAG=0.40.26

FROM --platform=$BUILDPLATFORM mcr.microsoft.com/dotnet/sdk:10.0-noble AS build
ARG TARGETARCH
WORKDIR /src
COPY Directory.Build.props Directory.Packages.props ./
COPY Shared/Shared.csproj Shared/
COPY AgentService/AgentService.csproj AgentService/
RUN dotnet restore AgentService -a $TARGETARCH
COPY Shared/ Shared/
COPY AgentService/ AgentService/
# Self-contained, because the Ollama image has no .NET runtime
ARG VERSION=0.0.0-dev
RUN dotnet publish AgentService -c Release -p:Version=$VERSION -a $TARGETARCH --self-contained -o /out/app \
 && mkdir -m 700 /out/data

FROM ollama/ollama:${OLLAMA_TAG}
COPY --from=build /out/app /opt/oms-agent
COPY --from=build /out/data /var/lib/oms-agent

# The base image makes Ollama listen on every interface. Here only the agent may reach it.
ENV OLLAMA_HOST=127.0.0.1:11434 \
    OLLAMA_NO_CLOUD=1 \
    Agent__DataDirectory=/var/lib/oms-agent \
    DOTNET_EnableDiagnostics=0

# /var/lib/oms-agent: the agent's identity and certificate. /root/.ollama: models, as in the base image.
VOLUME ["/var/lib/oms-agent", "/root/.ollama"]
EXPOSE 11443
WORKDIR /opt/oms-agent
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s CMD ["/opt/oms-agent/AgentService", "healthcheck"]
# The agent starts "ollama serve" itself, watches it and restarts it
ENTRYPOINT ["/opt/oms-agent/AgentService"]
CMD []
