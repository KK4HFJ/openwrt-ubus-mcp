FROM python:3.13-slim

# MCP Registry ownership label (must match "name" in server.json)
LABEL io.modelcontextprotocol.server.name="io.github.KK4HFJ/openwrt-ubus-mcp" \
      org.opencontainers.image.title="openwrt-ubus-mcp" \
      org.opencontainers.image.description="MCP server for OpenWrt over ubus: no SSH, router-enforced ACL, and changes that roll back on their own if they break access." \
      org.opencontainers.image.source="https://github.com/KK4HFJ/openwrt-ubus-mcp" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install . && useradd --system --no-create-home --uid 10001 mcp

USER mcp
ENV MCP_TRANSPORT=http MCP_HTTP_PORT=8765
EXPOSE 8765
ENTRYPOINT ["openwrt-ubus-mcp"]
