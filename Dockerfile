FROM python:3.11-slim-bookworm
WORKDIR /app
COPY pyproject.toml README.md ./
COPY reviewgate_collector ./reviewgate_collector
RUN pip install --no-cache-dir .
# Scope: Linux container supports MCP tool discovery (JSON-RPC initialize / tools/list) only.
# Full Mach-O binary inspection (otool, nm, strings) and live xcrun simctl simulator audits
# require local macOS with a full Xcode installation and iOS Simulator runtimes.
ENTRYPOINT ["reviewgate", "mcp"]
