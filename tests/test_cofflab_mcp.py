"""Unit tests for cofflab-mcp (standard-library unittest only).

Synthetic fixtures cover the five tools (including product/ecosystem
search and get_updates_since), not-found handling, parameter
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
        "collected": "2026-01-01", "purl": None,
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
        "purl": None,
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
                          in_the_wild=True, code_available=True, repro="Full",
                          purl=["pkg:pypi/widget-server@1.0.0"]),
                slim_item("CVE-2026-0002", "widget client", 7.5, malware=True,
                          category="runtime", repro="No target",
                          collected="2026-01-02",
                          purl=["pkg:npm/%40acme/widget-client@2.0.0"]),
                slim_item("GHSA-aaaa-bbbb-cccc", "Gadget", 9.0, kev=True,
                          collected="2025-12-20"),
            ],
        }
        catalog = {
            "schema_version": "1.3", "generated": "2026-01-03T00:00:00Z",
            "kev_catalog_version": "2026.01.01", "entries": 3,
            "items": [
                catalog_item("CVE-2026-0001", "Widget Server", kev=True,
                             in_the_wild=True, code_available=True,
                             repro="Full",
                             purl=["pkg:pypi/widget-server@1.0.0"],
                             cvss=[{"version": "3.1", "score": 9.8,
                                    "vector": "CVSS:3.1/AV:N",
                                    "source": "test"}],
                             collected="2026-01-01", updated="2026-01-02",
                             timeline={"disclosed": "2025-12-01",
                                       "ingested": "2026-01-01",
                                       "kev_added": "2026-01-02",
                                       "wild_first_reported": "2026-01-02",
                                       "patch_available": None,
                                       "kev_due": "2026-01-23"},
                             mitigation={"patch": "upgrade",
                                         "workaround": "disable",
                                         "detection": "watch logs"}),
                catalog_item("CVE-2026-0002", "widget client", malware=True,
                             category="runtime", repro="No target",
                             purl=["pkg:npm/%40acme/widget-client@2.0.0"],
                             collected="2026-01-02", updated="2026-01-02",
                             timeline={"disclosed": "2026-01-02",
                                       "ingested": "2026-01-02",
                                       "kev_added": None,
                                       "wild_first_reported": None,
                                       "patch_available": None,
                                       "kev_due": None}),
                catalog_item("GHSA-aaaa-bbbb-cccc", "Gadget", kev=True,
                             collected="2025-12-20", updated="2026-01-03",
                             timeline={"disclosed": "2025-12-15",
                                       "ingested": "2025-12-20",
                                       "kev_added": "2026-01-03",
                                       "wild_first_reported": None,
                                       "patch_available": "2026-01-03",
                                       "kev_due": "2026-01-24"}),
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


class ProductEcosystemSearchTests(FixtureCase):
    def test_product_fuzzy_separator_equivalence(self):
        for product in ("widget_server", "Widget Server", "widget.server",
                        "WIDGET-SERVER"):
            out = cofflab_mcp.tool_search_entries(self.data,
                                                  {"product": product})
            self.assertEqual([r["id"] for r in out["results"]],
                             ["CVE-2026-0001"], msg=product)

    def test_product_matches_purl_package_name(self):
        # Scoped npm name, URL-encoded in the PURL, version stripped.
        out = cofflab_mcp.tool_search_entries(
            self.data, {"product": "@acme/widget-client"})
        self.assertEqual([r["id"] for r in out["results"]], ["CVE-2026-0002"])
        out = cofflab_mcp.tool_search_entries(self.data, {"product": "widget"})
        self.assertEqual(out["total"], 2)

    def test_ecosystem_filter_and_normalization(self):
        for eco in ("pypi", "PyPI", "pkg:pypi", "python"):
            out = cofflab_mcp.tool_search_entries(self.data,
                                                  {"ecosystem": eco})
            self.assertEqual([r["id"] for r in out["results"]],
                             ["CVE-2026-0001"], msg=eco)
            self.assertEqual(out["results"][0]["ecosystems"], ["pypi"])
        out = cofflab_mcp.tool_search_entries(self.data, {"ecosystem": "npm"})
        self.assertEqual([r["id"] for r in out["results"]], ["CVE-2026-0002"])

    def test_product_and_ecosystem_combine_with_and(self):
        out = cofflab_mcp.tool_search_entries(
            self.data, {"product": "widget", "ecosystem": "npm"})
        self.assertEqual([r["id"] for r in out["results"]], ["CVE-2026-0002"])
        out = cofflab_mcp.tool_search_entries(
            self.data, {"product": "gadget", "ecosystem": "npm"})
        self.assertEqual(out["total"], 0)

    def test_unknown_ecosystem_lists_known(self):
        with self.assertRaises(ToolError) as ctx:
            cofflab_mcp.tool_search_entries(self.data, {"ecosystem": "maven"})
        self.assertIn("npm, pypi", str(ctx.exception))

    def test_results_carry_ecosystems_without_mutating_index(self):
        out = cofflab_mcp.tool_search_entries(self.data, {})
        by_id = {r["id"]: r for r in out["results"]}
        self.assertEqual(by_id["GHSA-aaaa-bbbb-cccc"]["ecosystems"], [])
        self.data.ensure_loaded()
        self.assertNotIn("ecosystems", self.data.slim_items[0])


class UpdatesSinceTests(FixtureCase):
    def test_inclusive_boundary_and_event_derivation(self):
        out = cofflab_mcp.tool_get_updates_since(self.data,
                                                 {"date": "2026-01-02"})
        self.assertTrue(out["inclusive"])
        # 0002 added+disclosed on 01-02, 0001 kev/wild on 01-02,
        # GHSA kev/patch on 01-03. Newest event first.
        self.assertEqual([r["id"] for r in out["results"]],
                         ["GHSA-aaaa-bbbb-cccc", "CVE-2026-0001",
                          "CVE-2026-0002"])
        self.assertEqual(out["total"], 3)
        self.assertEqual(out["counts_by_kind"], {
            "added": 1, "disclosed": 1, "kev_added": 2,
            "wild_first_reported": 1, "patch_available": 1})
        gadget = out["results"][0]
        self.assertEqual(gadget["events"], [
            {"kind": "kev_added", "date": "2026-01-03"},
            {"kind": "patch_available", "date": "2026-01-03"}])
        self.assertIn("delta feed", out["note"])

    def test_added_only(self):
        out = cofflab_mcp.tool_get_updates_since(
            self.data, {"date": "2026-01-01", "kinds": ["added"]})
        self.assertEqual([r["id"] for r in out["results"]],
                         ["CVE-2026-0002", "CVE-2026-0001"])

    def test_updated_excluded_by_default_opt_in_via_kinds(self):
        out = cofflab_mcp.tool_get_updates_since(self.data,
                                                 {"date": "2026-01-03"})
        self.assertEqual([r["id"] for r in out["results"]],
                         ["GHSA-aaaa-bbbb-cccc"])
        self.assertNotIn("updated", out["kinds"])
        out = cofflab_mcp.tool_get_updates_since(
            self.data, {"date": "2026-01-01", "kinds": ["updated"]})
        # 0002 was updated on its collection day: not an update event.
        self.assertEqual({r["id"] for r in out["results"]},
                         {"CVE-2026-0001", "GHSA-aaaa-bbbb-cccc"})

    def test_paging_and_future_date(self):
        page1 = cofflab_mcp.tool_get_updates_since(
            self.data, {"date": "2025-01-01", "limit": 2})
        page2 = cofflab_mcp.tool_get_updates_since(
            self.data, {"date": "2025-01-01", "limit": 2, "offset": 2})
        self.assertEqual(page1["total"], 3)
        self.assertEqual(len(page1["results"]), 2)
        self.assertEqual(len(page2["results"]), 1)
        ids = [r["id"] for r in page1["results"] + page2["results"]]
        self.assertEqual(len(set(ids)), 3)
        future = cofflab_mcp.tool_get_updates_since(
            self.data, {"date": "2999-01-01"})
        self.assertEqual(future["total"], 0)
        self.assertEqual(future["results"], [])

    def test_metadata_only_and_ecosystems(self):
        out = cofflab_mcp.tool_get_updates_since(
            self.data, {"date": "2026-01-01", "kinds": ["added"]})
        record = {r["id"]: r for r in out["results"]}["CVE-2026-0001"]
        self.assertEqual(record["product"], "Widget Server")
        self.assertEqual(record["score_max"], 9.8)
        self.assertEqual(record["ecosystems"], ["pypi"])
        self.assertNotIn("sources", record)
        self.assertNotIn("code", record)

    def test_validation_errors(self):
        for args in ({}, {"date": "2026/01/01"}, {"date": "2026-02-30"},
                     {"date": "2026-01-01", "kinds": ["bogus"]},
                     {"date": "2026-01-01", "kinds": []},
                     {"date": "2026-01-01", "kinds": "added"},
                     {"date": "2026-01-01", "limit": 0},
                     {"date": "2026-01-01", "limit": 501},
                     {"date": "2026-01-01", "offset": -1},
                     {"date": "2026-01-01", "bogus": 1}):
            with self.assertRaises(ToolError, msg=str(args)):
                cofflab_mcp.tool_get_updates_since(self.data, args)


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
        self.assertEqual(out["ecosystem_distribution"],
                         {"npm": 1, "pypi": 1})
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
                                 "get_mitigation", "get_updates_since",
                                 "stats", "get_evidence"])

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

    def test_ecosystem_consistency(self):
        slim = json.loads(Path(os.environ["COFFLAB_SLIM_PATH"]).read_text())
        for eco in ("pypi", "npm"):
            expected = [i["id"] for i in slim["items"]
                        if any(isinstance(p, str)
                               and p.startswith(f"pkg:{eco}/")
                               for p in i.get("purl") or [])]
            out = cofflab_mcp.tool_search_entries(
                CatalogData(), {"ecosystem": eco, "limit": 100})
            self.assertEqual(out["total"], len(expected), msg=eco)
            self.assertTrue(all(eco in r["ecosystems"]
                                for r in out["results"]), msg=eco)

    def test_updates_added_consistency(self):
        catalog = json.loads(
            Path(os.environ["COFFLAB_CATALOG_PATH"]).read_text())
        since = max(i["collected"] for i in catalog["items"])
        expected = {i["id"] for i in catalog["items"]
                    if ((i.get("timeline") or {}).get("ingested")
                        or i["collected"]) >= since}
        out = cofflab_mcp.tool_get_updates_since(
            CatalogData(), {"date": since, "kinds": ["added"],
                            "limit": 500})
        self.assertEqual(out["total"], len(expected))
        self.assertEqual({r["id"] for r in out["results"]},
                         expected if len(expected) <= 500
                         else {r["id"] for r in out["results"]})


if __name__ == "__main__":
    unittest.main()

class EvidenceTests(unittest.TestCase):
    def test_get_evidence_no_overinference(self):
        import json as _json
        pilot = {"pilot_version": "evidence-v0.1", "events": [],
                 "entries": [{"entry_id": "CVE-1", "catalog_labels": {"repro": "Full", "fix_status": "patched"}, "gap_labels": []}],
                 "records": [{"evidence_id": "ev1", "entry_id": "CVE-1", "claim_type": "lab_observation", "outcome": "observed"},
                             {"evidence_id": "ev2", "entry_id": "CVE-1", "claim_type": "vendor_fix_claim", "outcome": "fix_available"}]}
        orig = cofflab_mcp.CatalogData._fetch_url
        cofflab_mcp.CatalogData._fetch_url = staticmethod(lambda url: _json.dumps(pilot).encode())
        try:
            out = cofflab_mcp.tool_get_evidence(None, {"id": "CVE-1"})
        finally:
            cofflab_mcp.CatalogData._fetch_url = orig
        self.assertEqual(out["wild_exploitation"], "insufficient_evidence")
        self.assertEqual(out["fix_effective"], "insufficient_evidence")

class ExecutionSeparationTests(unittest.TestCase):
    def test_full_not_executed_fixture_separate(self):
        import json as _json
        pilot = {"pilot_version": "evidence-v0.1", "events": [], "entries": [],
                 "records": [],
                 "execution_separation": [{
                     "entry_id": "CVE-2026-132165",
                     "catalog_label": {"repro": "Full"},
                     "execution_record": {"review_executed": False},
                     "fixture_status": {"env_ref": "drupal-core",
                                        "status": "inconclusive",
                                        "executed": False}}]}
        orig = cofflab_mcp.CatalogData._fetch_url
        cofflab_mcp.CatalogData._fetch_url = staticmethod(lambda url: _json.dumps(pilot).encode())
        try:
            out = cofflab_mcp.tool_get_evidence(None, {"id": "CVE-2026-132165"})
        finally:
            cofflab_mcp.CatalogData._fetch_url = orig
        self.assertEqual(out["catalog_label"]["repro"], "Full")
        self.assertIs(out["execution_record"]["review_executed"], False)
        self.assertEqual(out["fixture_status"]["status"], "inconclusive")
        self.assertNotIn("verified", out)

class EvidenceQueryRuleTests(unittest.TestCase):
    """Same reading rules / reason codes as the JSON slice checker."""

    def _pilot(self, records, events=None):
        return {"pilot_version": "evidence-v0.1",
                "data_revision": "evidence-v0.1-r2-2026-12-22",
                "catalog_snapshot": {"id": "catalog-test"},
                "status": "experimental", "events": events or [],
                "entries": [{"entry_id": "CVE-1",
                             "catalog_labels": {"repro": "Full",
                                                "fix_status": "patched"},
                             "gap_labels": []}],
                "records": records}

    def _rec(self, eid, claim, outcome, selector=None, **kw):
        r = {"evidence_id": eid, "entry_id": "CVE-1", "claim_type": claim,
             "outcome": outcome, "claimant": kw.pop("claimant", "advisory"),
             "recorded_by": "recorder",
             "scope": {"product": "x",
                       "version_selector": selector or {"kind": "unknown"},
                       "configuration": "unknown"}}
        r.update(kw)
        return r

    def _run(self, pilot, args):
        import json as _json
        orig = cofflab_mcp.CatalogData._fetch_url
        cofflab_mcp.CatalogData._fetch_url = staticmethod(
            lambda url: _json.dumps(pilot).encode())
        try:
            return cofflab_mcp.tool_get_evidence(None, args)
        finally:
            cofflab_mcp.CatalogData._fetch_url = orig

    def test_wrong_build_and_range_and_conflict_and_withdrawal(self):
        assess = self._rec(
            "ev-a", "fix_assessment", "effective",
            {"kind": "exact", "build": "2.0.0"},
            attribution="independent_assessment", independent=True,
            claimant="independent-lab", observation_conditions_confirmed=True)
        pilot = self._pilot([assess])
        out = self._run(pilot, {"id": "CVE-1", "version": "2.0.0"})
        self.assertEqual(out["fix_effective"], "effective")
        self.assertEqual(out["evidence_ids"], ["ev-a"])
        self.assertEqual(out["data_revision"], "evidence-v0.1-r2-2026-12-22")
        out = self._run(pilot, {"id": "CVE-1", "version": "2.0.1"})
        self.assertEqual(out["fix_effective"], "insufficient_evidence")
        self.assertEqual(out["reason_codes"]["fix"],
                         "no_assessment_for_requested_version")
        # Withdrawal: conclusion re-adjudicated, history excluded.
        pilot["events"] = [{"type": "withdraw", "target": "ev-a",
                            "actor": "reviewer-b", "at": "2026-12-22T00:00:00Z",
                            "reason": "test", "citation": "test"}]
        out = self._run(pilot, {"id": "CVE-1", "version": "2.0.0"})
        self.assertEqual(out["fix_effective"], "insufficient_evidence")
        self.assertEqual(out["evidence_ids"], [])
        # Partial range does not cover the asked range.
        aff = self._rec("ev-r", "affected_scope", "affected",
                        {"kind": "range", "introduced": "1.0.0",
                         "fixed": "1.5.0"}, attribution="advisory_record")
        out = self._run(self._pilot([aff]),
                        {"id": "CVE-1",
                         "range": {"introduced": "1.0.0", "fixed": "2.0.0"}})
        self.assertEqual(out["affected"], "insufficient_evidence")
        self.assertEqual(out["reason_codes"]["affected"],
                         "range_not_fully_covered")
        # Same-scope conflict is disputed in either record order.
        a = self._rec("ev-1", "affected_scope", "affected",
                      {"kind": "exact", "build": "3.0.0"},
                      attribution="advisory_record", claimant="a")
        b = self._rec("ev-2", "affected_scope", "not_affected",
                      {"kind": "exact", "build": "3.0.0"},
                      attribution="advisory_record", claimant="b")
        for recs in ([a, b], [b, a]):
            out = self._run(self._pilot(recs),
                            {"id": "CVE-1", "version": "3.0.0"})
            self.assertEqual(out["affected"], "disputed")
            self.assertEqual(out["reason_codes"]["affected"],
                             "conflicting_evidence_same_scope")
