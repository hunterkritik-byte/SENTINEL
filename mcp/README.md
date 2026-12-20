# SENTINEL MCP server

This is a read-only Model Context Protocol interface to the configured SENTINEL API.

## Tools

- `sentinel_list_projects`
- `sentinel_list_findings`
- `sentinel_list_detections`
- `sentinel_event_timeline`

The server does not expose generic HTTP fetch, SQL, filesystem writes, shell execution, scanners, credential testing, or arbitrary command execution. Tool arguments cannot override the API origin or bearer token. Responses are capped at 512 KiB and requests time out after five seconds.

## Configuration

```sh
export SENTINEL_API_URL=http://127.0.0.1:8080
export SENTINEL_API_TOKEN=your-read-only-viewer-token
npm install
npm run check
npm run build
npm start
```

Remote API origins are blocked by default. Only enable `SENTINEL_MCP_ALLOW_REMOTE_API=true` when connecting to a trusted private SENTINEL deployment over a protected channel. Do not place tokens in source control or client arguments.

This MCP server is a read-only prototype. The API token should have the viewer role. It cannot approve work or initiate an assessment.
