FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install . && useradd --system --no-create-home --uid 10001 mcp

USER mcp
ENV MCP_TRANSPORT=http MCP_HTTP_PORT=8765
EXPOSE 8765
ENTRYPOINT ["openwrt-ubus-mcp"]
