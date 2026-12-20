"""Unit tests for cofflab-mcp (standard-library unittest only).

Synthetic fixtures cover the four tools, not-found handling, parameter
validation, and the include_code warning/truncation path. When
COFFLAB_SLIM_PATH / COFFLAB_CATALOG_PATH point at a real catalog checkout,
an additional consistency test checks that combined-flag search results
match direct filtering of the slim index.
"""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import cofflab_mcp
from cofflab_mcp import CatalogData, McpServer, ToolError


def slim_item(entry_id, product, score, **over):
    item = {
        "id": entry_id, "product": product, "score_max": score,
        "cvss_version": "3.1", "category": "web", "kev": False,
        "in_the_wild": False, "malware": False, "code_available": False,
        "repro": "Partial", "path": f"entries/2026/000000/{entry_id}",
        "collected": "2026-01-01",
    }
    item.update(over)
    return item


def catalog_item(entry_id, product, **over):
    item = {
        "id": entry_id,
        "product": {"en": product, "zh-TW": product},
        "score": "3.1 9.8 (test)", "affected": "x", "fixed": "y",
        "category": "web", "cvss": [], "cwe": [], "demonstrated": [],
        "public_rce": False, "review_executed": True, "repro": "Partial",
        "verified": True, "kev": False, "in_the_wild": False,
        "malware": False, "code_available": False, "epss": None,
        "tags": [], "collected": "2026-01-01",
        "path": f"entries/2026/000000/{entry_id}",
        "mitigation": None, "updated": "2026-01-02", "timeline": {},
        "sources": [{"id": "test-src", "upstream": "https://example.invalid",
                     "license": "MIT"}],
    }
    item.update(over)
    return item


class FixtureCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        slim = {
            "schema_version": "1.3", "generated": "2026-01-03T00:00:00Z",
            "kev_catalog_version": "2026.01.01", "entries": 3,
            "items": [
                slim_item("CVE-2026-0001", "Widget Server", 9.8, kev=True,
                          in_the_wild=True, code_available=True, repro="Full"),
                slim_item("CVE-2026-0002", "widget client", 7.5, malware=True,
                          category="runtime", repro="No target"),
                slim_item("GHSA-aaaa-bbbb-cccc", "Gadget", 9.0, kev=True),
            ],
        }
        catalog = {
            "schema_version": "1.3", "generated": "2026-01-03T00:00:00Z",
            "kev_catalog_version": "2026.01.01", "entries": 3,
            "items": [
                catalog_item("CVE-2026-0001", "Widget Server", kev=True,
                             in_the_wild=True, code_available=True,
                             repro="Full",
                             mitigation={"patch": "upgrade",
                                         "workaround": "disable",
                                         "detection": "watch logs"}),
                catalog_item("CVE-2026-0002", "widget client", malware=True,
                             category="runtime", repro="No target"),
                catalog_item("GHSA-aaaa-bbbb-cccc", "Gadget", kev=True),
            ],
        }
        (root / "catalog.slim.json").write_text(json.dumps(slim))
        (root / "catalog.json").write_text(json.dumps(catalog))
        src = root / "entries/2026/000000/CVE-2026-0001/sources/test-src"
        src.mkdir(parents=True)
        (src / "note.txt").write_text("synthetic fixture text, not real code\n")
        (src / "big.txt").write_text("x" * (cofflab_mcp.MAX_CODE_FILE_BYTES + 10))
        self._env = dict(os.environ)
        os.environ["COFFLAB_SLIM_PATH"] = str(root / "catalog.slim.json")
        os.environ["COFFLAB_CATALOG_PATH"] = str(root / "catalog.json")
        self.data = CatalogData()

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self._env)
        self.tmp.cleanup()


class SearchTests(FixtureCase):
    def test_query_case_insensitive(self):
        out = cofflab_mcp.tool_search_entries(self.data, {"query": "WIDGET"})
        self.assertEqual(out["total"], 2)

    def test_combined_flags(self):
        out = cofflab_mcp.tool_search_entries(
            self.data, {"kev": True, "in_the_wild": True,
                        "code_available": True})
        self.assertEqual([r["id"] for r in out["results"]], ["CVE-2026-0001"])

    def test_min_score_and_limit(self):
        out = cofflab_mcp.tool_search_entries(
            self.data, {"min_score": 9.0, "limit": 1})
        self.assertEqual(out["total"], 2)
        self.assertEqual(out["returned"], 1)
        self.assertEqual(out["results"][0]["id"], "CVE-2026-0001")

    def test_validation_errors(self):
        for args in ({"limit": 0}, {"limit": 101}, {"limit": "5"},
                     {"min_score": 11}, {"kev": "yes"},
                     {"category": "nope"}, {"repro": "nope"},
                     {"bogus": 1}):
            with self.assertRaises(ToolError, msg=str(args)):
                cofflab_mcp.tool_search_entries(self.data, args)


class EntryTests(FixtureCase):
    def test_get_entry_no_code_by_default(self):
        out = cofflab_mcp.tool_get_entry(self.data, {"id": "CVE-2026-0001"})
        self.assertEqual(out["entry"]["id"], "CVE-2026-0001")
        self.assertNotIn("code", out)
        self.assertNotIn("warning", out)

    def test_get_entry_include_code_warns_and_truncates(self):
        out = cofflab_mcp.tool_get_entry(
            self.data, {"id": "CVE-2026-0001", "include_code": True})
        self.assertEqual(next(iter(out)), "warning")
        self.assertIn("untrusted", out["warning"])
        files = {f["path"].rsplit("/", 1)[-1]: f for f in out["code"]["files"]}
        self.assertFalse(files["note.txt"]["truncated"])
        self.assertTrue(files["big.txt"]["truncated"])
        self.assertLessEqual(
            len(files["big.txt"]["content"].encode()),
            cofflab_mcp.MAX_CODE_FILE_BYTES)

    def test_not_found(self):
        with self.assertRaises(ToolError) as ctx:
            cofflab_mcp.tool_get_entry(self.data, {"id": "CVE-2026-9999"})
        self.assertIn("not found", str(ctx.exception))

    def test_missing_id(self):
        with self.assertRaises(ToolError):
            cofflab_mcp.tool_get_entry(self.data, {})


class MitigationTests(FixtureCase):
    def test_present(self):
        out = cofflab_mcp.tool_get_mitigation(self.data, {"id": "CVE-2026-0001"})
        self.assertEqual(out["mitigation"]["patch"], "upgrade")

    def test_absent_is_explicit_null(self):
        out = cofflab_mcp.tool_get_mitigation(self.data, {"id": "CVE-2026-0002"})
        self.assertIsNone(out["mitigation"])
        self.assertIn("No mitigation", out["note"])

    def test_not_found(self):
        with self.assertRaises(ToolError):
            cofflab_mcp.tool_get_mitigation(self.data, {"id": "CVE-2026-9999"})


class StatsTests(FixtureCase):
    def test_stats(self):
        out = cofflab_mcp.tool_stats(self.data, {})
        self.assertEqual(out["total_entries"], 3)
        self.assertEqual(out["kev"], 2)
        self.assertEqual(out["in_the_wild"], 1)
        self.assertEqual(out["malware"], 1)
        self.assertEqual(out["code_available"], 1)
        self.assertEqual(out["repro_distribution"]["Full"], 1)
        self.assertEqual(out["kev_catalog_version"], "2026.01.01")
        self.assertEqual(out["schema_version"], "1.3")


class ProtocolTests(FixtureCase):
    def setUp(self):
        super().setUp()
        self.server = McpServer(self.data)

    def call(self, method, params=None, msg_id=1):
        return self.server.handle(
            {"jsonrpc": "2.0", "id": msg_id, "method": method,
             "params": params or {}})

    def test_initialize_and_tools_list(self):
        init = self.call("initialize", {"protocolVersion": "2024-11-05"})
        self.assertEqual(init["result"]["protocolVersion"], "2024-11-05")
        self.assertEqual(init["result"]["serverInfo"]["name"], "cofflab-mcp")
        tools = self.call("tools/list")
        names = [t["name"] for t in tools["result"]["tools"]]
        self.assertEqual(names, ["search_entries", "get_entry",
                                 "get_mitigation", "stats"])

    def test_notification_gets_no_reply(self):
        self.assertIsNone(self.server.handle(
            {"jsonrpc": "2.0", "method": "notifications/initialized"}))

    def test_ping_and_unknown_method(self):
        self.assertEqual(self.call("ping")["result"], {})
        err = self.call("nope/method")
        self.assertEqual(err["error"]["code"], -32601)

    def test_tool_call_and_tool_error(self):
        ok = self.call("tools/call", {"name": "stats", "arguments": {}})
        self.assertFalse(ok["result"]["isError"])
        payload = json.loads(ok["result"]["content"][0]["text"])
        self.assertEqual(payload["total_entries"], 3)

        bad = self.call("tools/call", {"name": "get_entry",
                                       "arguments": {"id": "CVE-2026-9999"}})
        self.assertTrue(bad["result"]["isError"])
        self.assertIn("not found", bad["result"]["content"][0]["text"])

        unknown = self.call("tools/call", {"name": "delete_everything",
                                           "arguments": {}})
        self.assertEqual(unknown["error"]["code"], -32602)


@unittest.skipUnless(
    os.environ.get("COFFLAB_SLIM_PATH") and os.environ.get("COFFLAB_CATALOG_PATH")
    and Path(os.environ["COFFLAB_SLIM_PATH"]).exists(),
    "real catalog paths not provided")
class RealCatalogConsistencyTests(unittest.TestCase):
    """Combined-flag search must match direct filtering of the slim index."""

    def test_kev_wild_code_consistency(self):
        slim = json.loads(Path(os.environ["COFFLAB_SLIM_PATH"]).read_text())
        expected = [i["id"] for i in slim["items"]
                    if i.get("kev") and i.get("in_the_wild")
                    and i.get("code_available")]
        data = CatalogData()
        out = cofflab_mcp.tool_search_entries(
            data, {"kev": True, "in_the_wild": True,
                   "code_available": True, "limit": 100})
        self.assertEqual(out["total"], len(expected))
        self.assertEqual({r["id"] for r in out["results"]},
                         set(expected[:100]) if len(expected) > 100
                         else set(expected))


if __name__ == "__main__":
    unittest.main()
