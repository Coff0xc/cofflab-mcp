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
- Which entries affect this product or package ecosystem (PyPI, npm, ...)?
- What was added, KEV-listed, or first seen exploited since my last sync?
- How do I patch, work around, or detect it?
- Is public PoC code available, and how far was it reproduction-verified?

## Design

- **Zero dependencies.** Pure Python 3.10+ standard library; MCP is
  implemented directly as JSON-RPC 2.0 over stdio (protocol `2024-11-05`).
- **Read-only.** Five query tools, no write tools. A prompt-injected agent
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
| `search_entries` | `query` (id/product substring, case-insensitive), `product` (fuzzy product/package match, see below), `ecosystem` (PURL-derived, see below), `category`, `min_score`, `kev`, `in_the_wild`, `malware`, `code_available`, `repro` (`Full` / `Partial` / `No target` / `Pending`), `limit` (default 20, max 100) — all optional, combined with AND | Slim records sorted by score, each with a derived `ecosystems` list, plus total hit count |
| `get_entry` | `id` (required), `include_code` (default `false`) | Full catalog record including `path`, CVSS, timeline, mitigation, and source metadata. With `include_code: true`, also truncated `sources/` file text behind an untrusted-content warning |
| `get_mitigation` | `id` (required) | `patch` / `workaround` / `detection`, or `mitigation: null` with an explicit note when none is recorded |
| `get_updates_since` | `date` (required, `YYYY-MM-DD`, inclusive), `kinds` (event kinds, see below), `limit` (default 100, max 500), `offset` (default 0) | Entries with a dated catalog event on/after `date`, newest event first, each with its `events` list and metadata only; plus `total` and `counts_by_kind` for paging |
| `stats` | none | Total entries; KEV / in-the-wild / malware / code-available counts; reproduction, category, and ecosystem distributions; catalog generation time; KEV catalog version; schema version |

Every result carries a `_data` block naming where the catalog data came from
(URL, cache, or local file), when it was generated, and whether it is stale.

### Product and ecosystem search

`product` is a fuzzy match: case-insensitive substring against the product
name and the package names inside the entry's PURLs, with `-`, `_`, `.`, and
spaces treated as equivalent, so `widget_server`, `Widget Server`, and
`widget-server` all match each other. Scoped npm names work too
(`@acme/widget-client`).

`ecosystem` is derived from PURL type prefixes: `pkg:pypi/...` is `pypi`,
`pkg:npm/...` is `npm`, and likewise `gem`, `cargo`, `golang`, etc. The
`pkg:` prefix is optional and aliases are accepted (`python` → `pypi`,
`go` → `golang`, `ruby` → `gem`, `rust` → `cargo`, `node` → `npm`). An
ecosystem that does not occur in the catalog returns an error listing the
ecosystems present, instead of a silently empty result. Entries without a
PURL belong to no ecosystem.

```json
{"name": "search_entries",
 "arguments": {"product": "mcp-server", "ecosystem": "pypi"}}
{"name": "search_entries",
 "arguments": {"ecosystem": "npm", "malware": true, "limit": 50}}
```

### Incremental sync with `get_updates_since`

cofflab does not publish a delta feed yet, so updates are derived from the
dated fields already in `catalog.json`. An entry is returned when one of
these events falls on or after `date` (inclusive, day-granular):

| Kind | Derived from |
|---|---|
| `added` | `timeline.ingested` (falls back to `collected`) |
| `disclosed` | `timeline.disclosed` |
| `kev_added` | `timeline.kev_added` |
| `wild_first_reported` | `timeline.wild_first_reported` |
| `patch_available` | `timeline.patch_available` |
| `updated` | `updated` later than `collected` — **opt-in only**, excluded by default because catalog regeneration bulk-touches the `updated` field (over a thousand entries can share one date), which would flood a sync with non-changes |

```json
{"name": "get_updates_since", "arguments": {"date": "2026-12-20"}}
{"name": "get_updates_since",
 "arguments": {"date": "2026-12-20", "kinds": ["added", "kev_added"],
               "limit": 500, "offset": 0}}
```

Limits of the derivation, stated in every response: removed or withdrawn
entries are invisible (there is no tombstone field), and field-level
changes without a dated timeline event (for example a reproduction verdict
flip) only surface if you opt into `kinds: ["updated"]`, with the
bulk-touch noise that comes with it. Because dates are day-granular and
the boundary is inclusive, syncing from your last sync date re-returns
that day's entries; deduplicate by `id`. If cofflab later publishes a real
delta feed, this tool will switch to it without changing its signature.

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
