# Local Vigilo MCP

The API image includes a `stdio` MCP server for inspecting and guiding Vigilo
runs. It opens no network listener. The host running your MCP client needs access
to the Docker daemon that runs Vigilo. A companion container can be built and
started without replacing the running API:

```sh
docker compose -f deploy/docker-compose.full.yml -f deploy/docker-compose.mcp.yml \
  --profile mcp up -d --build --no-deps mcp
```

## Connect

Find the MCP container name with `docker ps --format '{{.Names}}'`. With the full
Compose deployment it is commonly `deploy-mcp-1`. Configure your MCP client with:

```json
{
  "mcpServers": {
    "vigilo": {
      "command": "docker",
      "args": ["exec", "-i", "deploy-mcp-1", "python", "-m", "src.vigilo_mcp"]
    }
  }
}
```

Use `-i` to keep the protocol stream open; do not allocate a TTY. A client that
supports only a direct command can run `docker exec -i deploy-mcp-1 python -m
src.vigilo_mcp`. The server writes MCP messages to stdout and diagnostics to
stderr.

By default, the server uses `VIGILO_FIRST_ADMIN_EMAIL` from the API container,
or selects the sole active administrator when that setting is absent. To use a
different account, set `VIGILO_MCP_USER_EMAIL` explicitly:

```json
{
  "command": "docker",
  "args": ["exec", "-i", "-e", "VIGILO_MCP_USER_EMAIL=analyst@example.com",
           "deploy-mcp-1", "python", "-m", "src.vigilo_mcp"]
}
```

Docker access to this container is privileged: it has the database connection
and signing secret. Only give Docker access to people who may administer this
Vigilo installation. The MCP process mints a short-lived token in memory for
the selected user and calls the existing public API through the internal Compose
network. Vigilo's owner/admin checks, run scope and hint limits still apply.
The MCP process reads work orders from the database only after the API confirms
that the selected user may view the run.

## Run workflow

Start with `list_analyses`, `list_greybox_targets` or `list_greybox_runs`, then
`diagnose_greybox_run`. The diagnosis includes status and coverage, recent
activity and errors, active work orders, and open hints. Use `list_run_events`
with `after_seq` to poll a running scan or `before_seq` to examine history;
`get_run_event` retrieves structured details for one event. Use
`list_work_orders`, `get_exploration_node`, `list_run_traffic` and
`get_traffic_exchange` to trace an action to its HTTP evidence. Exchange bodies
are omitted by default and capped when requested.

`add_run_hint` uses the same scoped, rate-limited hint API as the web UI. The
planner decides how to use a hint and records its response; inspect it with
`list_run_hints`. Starting a greybox scan or whitebox job, resuming a scan and
cancelling a scan require an explicit `confirm=true` argument. The server does not expose arbitrary tool
execution, direct database writes or target scope changes.

The first version gives whitebox runs a cross-mode listing and a status detail
tool (`get_whitebox_run`). The detailed events, work orders, traffic and hints
tools apply to greybox runs, where Vigilo already stores those structures.

The companion container uses the same Dockerfile as the API image without the
browser layer. A newly built API image also includes the server, so it can run
through `docker exec -i` directly if the API container has been recreated from
that image.
