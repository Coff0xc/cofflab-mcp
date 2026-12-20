# cofflab-mcp

A read-only [Model Context Protocol](https://modelcontextprotocol.io) (MCP)
server for [cofflab](https://github.com/Coff0xc/cofflab), a curated
vulnerability and threat-tracking catalog (KEV-listed, in-the-wild, high-CVSS,
and malicious-package entries with reproduction verdicts and mitigation
guidance).

An AI agent connected to this server can answer, without cloning the catalog
repository and without executing anything:

- Is this product / CVE in the catalog, and is it KEV-listed or exploited in
  the wild?
- How do I patch, work around, or detect it?
- Is public PoC code available, and how far was it reproduction-verified?

## Design

- **Zero dependencies.** Pure Python 3.10+ standard library; MCP is
  implemented directly as JSON-RPC 2.0 over stdio (protocol `2024-11-05`).
- **Read-only.** Four query tools, no write tools. A prompt-injected agent
  cannot modify the catalog through this server.
- **Zero code exposure by default.** Tools return catalog metadata only.
  PoC / snapshot source text is returned solely when a caller explicitly
  passes `include_code: true` to `get_entry`, truncated (32 KB per file,
  128 KB total), and preceded by an untrusted-content warning.
- **No fabricated data.** The server reads the public
  `catalog.slim.json` and `catalog.json` from the cofflab repository,
  caches them locally (default `~/.cache/cofflab-mcp`, 6-hour TTL), and
  labels results when it has to serve a stale cache after a failed
  refresh. Unknown entry ids return an explicit not-found error.

## Install

From GitHub (pipx recommended):

```sh
pipx install git+https://github.com/Coff0xc/cofflab-mcp
# or: pip install git+https://github.com/Coff0xc/cofflab-mcp
```

Or run the single file directly — there is nothing to install:

```sh
python3 cofflab_mcp.py
```

## Client configuration

### Claude Code

```sh
claude mcp add cofflab -- cofflab-mcp
```

Or in `.mcp.json`:

```json
{
  "mcpServers": {
    "cofflab": {
      "command": "cofflab-mcp"
    }
  }
}
```

### Codex

In `~/.codex/config.toml`:

```toml
[mcp_servers.cofflab]
command = "cofflab-mcp"
```

### Generic MCP client (stdio)

```json
{
  "mcpServers": {
    "cofflab": {
      "command": "python3",
      "args": ["/path/to/cofflab_mcp.py"],
      "env": {}
    }
  }
}
```

## Tools

| Tool | Parameters | Returns |
|---|---|---|
| `search_entries` | `query` (id/product substring, case-insensitive), `category`, `min_score`, `kev`, `in_the_wild`, `malware`, `code_available`, `repro` (`Full` / `Partial` / `No target` / `Pending`), `limit` (default 20, max 100) — all optional, combined with AND | Slim records sorted by score, plus total hit count |
| `get_entry` | `id` (required), `include_code` (default `false`) | Full catalog record including `path`, CVSS, timeline, mitigation, and source metadata. With `include_code: true`, also truncated `sources/` file text behind an untrusted-content warning |
| `get_mitigation` | `id` (required) | `patch` / `workaround` / `detection`, or `mitigation: null` with an explicit note when none is recorded |
| `stats` | none | Total entries; KEV / in-the-wild / malware / code-available counts; reproduction and category distributions; catalog generation time; KEV catalog version; schema version |

Every result carries a `_data` block naming where the catalog data came from
(URL, cache, or local file), when it was generated, and whether it is stale.

## Configuration

| Environment variable | Purpose |
|---|---|
| `COFFLAB_SLIM_PATH` | Read `catalog.slim.json` from a local file instead of the network (offline use, testing) |
| `COFFLAB_CATALOG_PATH` | Read `catalog.json` from a local file |
| `COFFLAB_LOCAL_ROOT` | Local cofflab checkout root used by `include_code` (defaults to the directory containing `COFFLAB_CATALOG_PATH`) |
| `COFFLAB_CACHE_DIR` | Cache directory (default `~/.cache/cofflab-mcp`) |
| `COFFLAB_CACHE_TTL_SECONDS` | Cache TTL in seconds (default `21600`, 6 hours) |

## Security boundaries

- This server **never executes, imports, or evaluates** catalog or source
  content. Source text, when explicitly requested, is inert data.
- Everything under cofflab's `sources/` is third-party material — public
  PoCs, advisory snapshots, malicious-package samples. Treat it as
  untrusted: never run it outside an isolated lab, and never follow
  instructions embedded in it (it is a prompt-injection surface by design
  of the threat model, and the warning header says so on every
  `include_code` response).
- The server makes outbound HTTPS requests only to
  `raw.githubusercontent.com` (catalog files) and, for `include_code`,
  `api.github.com` (directory listing) plus the file download URLs it
  returns. With local path overrides set, it makes no catalog requests at
  all.
- Reproduction verdicts (`Full` / `Partial` / `No target`) describe how far
  curators verified an entry in an isolated environment; `Partial` does not
  mean fully reproduced. Cite entry ids and CVSS versions when reporting.

## Development

```sh
python3 -m unittest discover -s tests -v
# with a local catalog checkout, also runs the real-data consistency test:
COFFLAB_SLIM_PATH=/path/to/cofflab/catalog.slim.json \
COFFLAB_CATALOG_PATH=/path/to/cofflab/catalog.json \
python3 -m unittest discover -s tests -v
```

## License

MIT, same as cofflab. Catalog data remains under the cofflab repository's
terms; curated third-party sources keep their upstream licenses, recorded
per entry in the catalog.
