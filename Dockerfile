# Bases fijadas por digest del índice, válido para amd64 y arm64.
FROM ghcr.io/astral-sh/uv:0.12.8@sha256:d1cbaeadc234fe19c0d93daabcf5e98738cd93c6d1dd4918ef6aa30735feb23a AS uv

FROM python:3.14.11-slim-trixie@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0 AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_PROJECT_ENVIRONMENT=/opt/kronmcp \
    UV_PYTHON=/usr/local/bin/python \
    UV_PYTHON_DOWNLOADS=never \
    UV_LINK_MODE=copy \
    UV_COMPILE_BYTECODE=1 \
    UV_NO_CACHE=1
WORKDIR /src
COPY pyproject.toml uv.lock ./
COPY packages/kronmcp-connector/pyproject.toml packages/kronmcp-connector/
RUN uv sync --locked --no-default-groups --no-install-workspace
COPY . .
RUN uv sync --locked --no-default-groups --no-editable
# Sin ella, con un «docker build» corriente, no hay nada que comprobar.
ARG VERSION=unknown
RUN test "$VERSION" = unknown || test "kronmcp $VERSION" = "$(/opt/kronmcp/bin/kronmcp --version)"

FROM python:3.14.11-slim-trixie@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0
# En producción no se instala nada: sin pip hay menos que vigilar.
RUN python -m pip uninstall --yes --quiet --root-user-action=ignore pip \
    && groupadd --gid 10001 kronmcp \
    && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin kronmcp \
    && install --directory --owner=10001 --group=10001 --mode=0700 /data
COPY --from=build /opt/kronmcp /opt/kronmcp
ENV PATH=/opt/kronmcp/bin:/usr/local/bin:/usr/bin:/bin \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    KRONMCP_DATA_DIR=/data \
    KRONMCP_HOST=0.0.0.0
ARG VERSION=unknown
ARG REVISION=unknown
ARG CREATED=1970-01-01T00:00:00Z
LABEL org.opencontainers.image.title="KronMCP" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.description="Gateway MCP autohospedable" \
      org.opencontainers.image.vendor="BLANDSKRON" \
      org.opencontainers.image.source="https://github.com/Blandskron/KronMCP" \
      org.opencontainers.image.version="$VERSION" \
      org.opencontainers.image.revision="$REVISION" \
      org.opencontainers.image.created="$CREATED"
USER 10001:10001
VOLUME /data
EXPOSE 8090
# Aquí se monta la carpeta con kronmcp.toml, y desde aquí lo buscan las órdenes.
WORKDIR /kronmcp
# «-P»: la carpeta montada no puede poner su propio «config» en lugar del nuestro.
HEALTHCHECK --interval=10s --timeout=5s --retries=3 --start-period=60s --start-interval=1s \
    CMD ["python", "-P", "-m", "config.probe"]
ENTRYPOINT ["kronmcp"]
CMD ["serve"]
