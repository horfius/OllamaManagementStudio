# syntax=docker/dockerfile:1
# Build from the repository root: docker build -f ManagementServer/Dockerfile -t ollama-management-studio/server .

FROM --platform=$BUILDPLATFORM mcr.microsoft.com/dotnet/sdk:10.0-noble AS build
ARG TARGETARCH
WORKDIR /src
COPY Directory.Build.props Directory.Packages.props ./
COPY Shared/Shared.csproj Shared/
COPY ManagementServer/ManagementServer.csproj ManagementServer/
RUN dotnet restore ManagementServer -a $TARGETARCH
COPY Shared/ Shared/
COPY ManagementServer/ ManagementServer/
ARG VERSION=0.0.0-dev
RUN dotnet publish ManagementServer -c Release -p:Version=$VERSION -a $TARGETARCH --no-restore --no-self-contained -o /out/app \
 && mkdir -m 700 /out/data && mkdir -m 755 /out/certs

# Ubuntu 24.04 LTS reduced to what .NET needs: no shell, no package manager, runs as user 1654.
# "extra" adds ICU, without which accented characters in passwords would hash differently than on Windows.
FROM mcr.microsoft.com/dotnet/aspnet:10.0-noble-chiseled-extra
WORKDIR /app
COPY --from=build /out/app .
COPY --from=build --chown=1654:1654 /out/data /data
COPY --from=build --chown=1654:1654 /out/certs /certs

# The diagnostics socket would need a writable /tmp
ENV Server__DataDirectory=/data \
    Server__CertificateDirectory=/certs \
    DOTNET_EnableDiagnostics=0

# /data: database and secrets. /certs (optional, read-only is fine): tls.crt and tls.key, or server.pfx.
VOLUME ["/data", "/certs"]
EXPOSE 7443
USER 1654
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s CMD ["dotnet", "ManagementServer.dll", "healthcheck"]
ENTRYPOINT ["dotnet", "ManagementServer.dll"]
