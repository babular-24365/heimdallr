"""Checks for the Ragnar patch, run against a Ragnar checkout with the patch applied.

    RAGNAR_DIR=/path/to/Ragnar python -m unittest discover -s ragnar/tests

The CI's Ragnar-compatibility job applies the patch to the newest Ragnar and
runs this. Made-up MACs, names and 192.0.2.x addresses only. The AI service is
exercised with a stand-in client: no model is called.
"""

import json
import logging
import os
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path

RAGNAR_DIR = os.environ.get("RAGNAR_DIR")
REPO = Path(__file__).resolve().parents[2]
if RAGNAR_DIR:
    sys.path.insert(0, RAGNAR_DIR)
sys.path.insert(0, str(REPO / "bridge"))

if RAGNAR_DIR:
    import ai_chat  # noqa: E402
    import ai_service  # noqa: E402
    import heimdallr_view as v  # noqa: E402
    from heimdallr_bridge.timeline import Timeline  # noqa: E402

# An AP of yours, a hidden extra network on the same AP (the locally
# administered bit set and the fourth byte changed), a neighbour, two devices.
MINE, HIDDEN, NEIGHBOUR = "0c:11:22:30:44:55", "0e:11:22:10:44:55", "5c:99:88:77:66:55"
LAPTOP, GATE = "3c:aa:bb:cc:dd:02", "6c:aa:bb:cc:dd:03"
PRINTER, PHONE = "3c:aa:bb:cc:dd:04", "7a:aa:bb:cc:dd:05"   # no name; a private address
REAL_LOOKING = (MINE, HIDDEN, NEIGHBOUR, LAPTOP, GATE, PRINTER, PHONE, "192.0.2.7")


class Client:
    """Stand-in for the OpenAI client: records each call's timeout and prompt."""

    def __init__(self, timeout=180.0, retries=1, sent=None):
        self.timeout, self.retries = timeout, retries
        self.sent = sent if sent is not None else []
        self.chat = types.SimpleNamespace(completions=types.SimpleNamespace(create=self._create))

    def with_options(self, timeout=None, max_retries=None):
        return Client(timeout, max_retries, self.sent)

    def _create(self, **payload):
        msgs = payload["messages"]
        self.sent.append({"timeout": self.timeout, "retries": self.retries,
                          "system": msgs[0]["content"], "user": msgs[1]["content"]})
        msg = types.SimpleNamespace(content="**Verdict** - stand-in answer.")
        return types.SimpleNamespace(usage=None, choices=[types.SimpleNamespace(message=msg)])


def fake_ai():
    svc = ai_service.AIService.__new__(ai_service.AIService)
    svc.client, svc.use_chat_api, svc.model = Client(), True, "stand-in"
    svc.temperature_supported, svc.temperature, svc.fallback_active = False, None, False
    svc.cache, svc.cache_ttl, svc.logger = {}, 600, logging.getLogger("stand-in")
    svc.is_enabled = lambda: True
    svc.language_directive = lambda: ""
    svc.response_language = lambda: "en"
    return svc


@unittest.skipUnless(RAGNAR_DIR, "set RAGNAR_DIR to a Ragnar checkout with the patch applied")
class PatchTest(unittest.TestCase):
    def setUp(self):
        self.now = time.time()
        self.tmp = tempfile.TemporaryDirectory()
        p = lambda n: os.path.join(self.tmp.name, n)
        for name in ("STATUS_PATH", "APS_PATH", "CLIENTS_PATH", "FINDINGS_PATH", "CONFIG_PATH",
                     "TRUST_PATH", "TIMELINE_PATH", "UPDATES_PATH"):
            setattr(v, name, p(name.lower().replace("_path", ".json")))
        now = self.now
        self.write(v.STATUS_PATH, {"state": "connected", "node": "test-node", "last_heard": now - 5,
                                   "fw_version": "0.3.0", "chip": "esp32c5",
                                   "heartbeat": {"up_ms": 3600000, "mgmt": 9000, "frames": 89, "ch": 11}})
        self.write(v.CONFIG_PATH, {"own_ssids": ["Office WiFi"], "alerts": {"profile": "alert"}})
        self.write(v.APS_PATH, {
            MINE: {"ssid": "Office WiFi", "ch": 11, "sec": "wpa2", "pmf": 1, "rssi": -60},
            HIDDEN: {"ssid": "", "hidden": True, "ch": 11, "sec": "wpa2", "pmf": 0, "rssi": -77},
            NEIGHBOUR: {"ssid": "Office WiFi", "ch": 6, "sec": "open", "pmf": 0, "rssi": -80},
        })
        self.write(v.TRUST_PATH, {"learned": {MINE: {"ssid": "Office WiFi", "how": "learned"}}})
        self.write(v.CLIENTS_PATH, {
            LAPTOP: {"ssid": "Office WiFi", "bssid": MINE, "rsn": True, "pmf": 0, "sec": "wpa2", "joins": 3,
                     "name": "Acme laptop (192.0.2.7) (from the office scan, last seen 2026-11-20)",
                     "match": "near", "first_seen": now - 3 * 86400, "last_seen": now - 100},
            GATE: {"ssid": "Office WiFi", "bssid": MINE, "rsn": True, "pmf": 1, "sec": "wpa2",
                   "name": "Gate controller", "first_seen": now - 86400, "last_seen": now},
        })
        tl = Timeline(v.TIMELINE_PATH, clock=lambda: now)
        is_ap = lambda m: m in (MINE, HIDDEN, NEIGHBOUR)
        tl.on_sta({"mac": LAPTOP, "bssid": MINE, "sub": "assoc", "ssid": "Office WiFi", "rssi": -66, "ch": 11},
                  {"match": "exact", "label": "Acme laptop"}, ts=now - 900)
        tl.on_frame({"src": HIDDEN, "dst": LAPTOP, "bssid": HIDDEN, "reason": 6, "count": 46,
                     "sub": "deauth", "ch": 11, "rssi": -74}, is_ap, ts=now - 600)
        tl.on_sta({"mac": LAPTOP, "bssid": MINE, "sub": "assoc", "ssid": "Office WiFi", "rssi": -64, "ch": 11},
                  None, ts=now - 500)
        tl.save(force=True)
        self.flood = {"ts": round(now - 600, 3), "severity": "high", "detector": "deauth_flood",
                      "summary": "Deauth flood from hidden network AP [%s] to 1 device on ch 11" % HIDDEN,
                      "src": HIDDEN, "bssid": HIDDEN, "target": "multiple", "ch": 11, "rssi": -74,
                      "frames": 46, "window_s": 10, "reasons": {"6": 46}, "targets": 1}
        self.twin = {"ts": round(now - 300, 3), "severity": "high", "detector": "evil_twin",
                     "summary": "Unknown AP broadcasting your network 'Office WiFi': %s" % NEIGHBOUR,
                     "src": NEIGHBOUR, "target": "Office WiFi", "sec": "open", "pmf": 0}
        with open(v.FINDINGS_PATH, "w", encoding="utf-8") as fh:
            for f in (self.flood, self.twin):
                fh.write(json.dumps(f) + "\n")

    def tearDown(self):
        self.tmp.cleanup()

    @staticmethod
    def write(path, data):
        Path(path).write_text(json.dumps(data), encoding="utf-8")

    def assertNoIdentifiers(self, blob):
        text = json.dumps(blob) if not isinstance(blob, str) else blob
        for s in REAL_LOOKING:
            self.assertNotIn(s, text)

    # -- the tab's data --------------------------------------------------------------

    def test_version_and_snapshot(self):
        self.assertRegex(v.VERSION, r"^\d+\.\d+\.\d+$")
        s = v.snapshot(self.now)
        self.assertEqual(s["patch_version"], v.VERSION)
        self.assertTrue(s["installed"])
        self.assertEqual(s["nodes"][0]["counts"]["findings_24h"], 2)
        trust = {a["bssid"]: a["trust"] for a in s["aps"]}
        self.assertEqual(trust[MINE], "learned")
        self.assertEqual(trust[NEIGHBOUR], "untrusted")
        self.assertEqual(s["own"]["untrusted"], 1)


    def test_radios_following_your_ap_pattern_get_a_hint(self):
        aps = json.loads(Path(v.APS_PATH).read_text(encoding="utf-8"))
        extra = "0e:11:22:20:44:55"            # your AP's extra network: LA bit set, fourth byte changed
        aps[extra] = {"ssid": "Office WiFi", "ch": 36, "sec": "wpa2", "pmf": 1, "rssi": -61}
        self.write(v.APS_PATH, aps)
        rows = {a["bssid"]: a for a in v.snapshot(self.now)["aps"]}
        self.assertEqual(rows[extra]["trust"], "untrusted", "a hint, never trust")
        self.assertEqual(rows[extra]["sibling"], {"bssid": MINE, "ssid": "Office WiFi"})
        self.assertIsNone(rows[HIDDEN]["trust"])
        self.assertEqual(rows[HIDDEN]["sibling"]["bssid"], MINE, "your AP's hidden network")
        self.assertNotIn("sibling", rows[NEIGHBOUR], "a stranger's address gets no hint")
        self.assertNotIn("sibling", rows[MINE])


    def test_forget_old_radios_request(self):
        v.update_settings({"forget": {"older_than_s": 900}})
        cfg = json.loads(Path(v.CONFIG_PATH).read_text(encoding="utf-8"))
        req = cfg["forget_request"]
        self.assertEqual(req["older_than_s"], 900)
        self.assertLessEqual(abs(req["at"] - time.time()), 5)
        self.assertEqual(cfg["own_ssids"], ["Office WiFi"], "other settings are kept")
        for bad in ({"forget": {"older_than_s": 60}}, {"forget": "all"}):
            with self.assertRaises(ValueError):
                v.update_settings(bad)
        status = json.loads(Path(v.STATUS_PATH).read_text(encoding="utf-8"))
        status["last_forget"] = {"at": req["at"], "older_than_s": 900, "removed": 3, "applied_at": req["at"] + 4}
        self.write(v.STATUS_PATH, status)
        self.assertEqual(v.snapshot(self.now)["own"]["last_forget"]["removed"], 3)
        from heimdallr_bridge import service
        self.assertIn("forget_request", service.DEFAULTS, "the bridge accepts the key instead of ignoring it")


    def test_start_fresh_request(self):
        v.update_settings({"fresh": True})
        cfg = json.loads(Path(v.CONFIG_PATH).read_text(encoding="utf-8"))
        self.assertLessEqual(abs(cfg["fresh_request"]["at"] - time.time()), 5)
        self.assertEqual(cfg["own_ssids"], ["Office WiFi"], "other settings are kept")
        v.update_settings({"fresh": "yes"})                          # only a real true asks for it
        self.assertEqual(json.loads(Path(v.CONFIG_PATH).read_text(encoding="utf-8"))["fresh_request"],
                         cfg["fresh_request"])
        from heimdallr_bridge import service
        self.assertIn("fresh_request", service.DEFAULTS)
        self.assertIn("last_seen", v.snapshot(self.now)["aps"][0], "for the Last heard column")


    def test_clear_findings_hides_without_losing_them(self):
        before = Path(v.FINDINGS_PATH).read_text(encoding="utf-8")
        cfg = json.loads(Path(v.CONFIG_PATH).read_text(encoding="utf-8"))
        cfg["findings_cleared_at"] = self.twin["ts"]                  # both findings are at or before it
        self.write(v.CONFIG_PATH, cfg)
        s = v.snapshot(self.now)
        self.assertEqual(s["nodes"][0]["counts"]["findings_24h"], 0, "the tile counts from the Clear")
        self.assertEqual([f["cleared"] for f in s["findings"]], [True, True], "still listed, for 'show cleared'")
        self.assertEqual(s["settings"]["findings_cleared_at"], self.twin["ts"])
        h = v.posture_summary(self.now)
        self.assertEqual(h["findings_last_24h"], 0)
        self.assertIn("2 earlier finding(s) were cleared by the user", h["findings_cleared"],
                      "the Dashboard says findings were cleared, so it never looks like a quiet day")
        # A new finding after the Clear counts again.
        later = dict(self.twin, ts=self.twin["ts"] + 60)
        with open(v.FINDINGS_PATH, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(later) + "\n")
        s = v.snapshot(self.now)
        self.assertEqual(s["nodes"][0]["counts"]["findings_24h"], 1)
        self.assertEqual([f["cleared"] for f in s["findings"]], [False, True, True], "newest first")
        # Explain still sees cleared findings; the file is only ever appended to.
        self.assertTrue(v.ai_context("finding", ts=self.flood["ts"], detector="deauth_flood", now=self.now))
        self.assertTrue(Path(v.FINDINGS_PATH).read_text(encoding="utf-8").startswith(before))
        # The button sets the time; false undoes it; anything else is refused.
        v.update_settings({"clear_findings": True})
        cfg = json.loads(Path(v.CONFIG_PATH).read_text(encoding="utf-8"))
        self.assertLessEqual(abs(cfg["findings_cleared_at"] - time.time()), 5)
        self.assertEqual(cfg["own_ssids"], ["Office WiFi"], "other settings are kept")
        v.update_settings({"clear_findings": False})
        self.assertNotIn("findings_cleared_at", json.loads(Path(v.CONFIG_PATH).read_text(encoding="utf-8")))
        with self.assertRaises(ValueError):
            v.update_settings({"clear_findings": "yes"})
        self.assertNotIn("findings_cleared", v.posture_summary(self.now))
        from heimdallr_bridge import service
        self.assertIn("findings_cleared_at", service.DEFAULTS, "the bridge accepts it without a warning")

    def test_first_byte_variants_are_your_ap_too(self):
        self.assertTrue(v._likely_sibling("0a:11:22:33:44:55", "86:11:22:33:44:55"), "last five bytes equal, LA bit set")
        self.assertTrue(v._likely_sibling("0c:11:22:30:44:55", "0e:11:22:10:44:55"), "the fourth-byte pattern still matches")
        self.assertFalse(v._likely_sibling("0a:11:22:33:44:55", "86:11:22:33:44:56"), "a different last byte")
        self.assertFalse(v._likely_sibling("08:11:22:33:44:55", "0c:11:22:33:44:55"), "neither locally administered")
        aps = json.loads(Path(v.APS_PATH).read_text(encoding="utf-8"))
        aps["fe:11:22:30:44:55"] = {"ssid": "", "hidden": True, "ch": 36, "sec": "wpa2", "pmf": 0}
        aps["7e:11:22:30:44:55"] = {"ssid": "element-0000", "ch": 36, "sec": "wpa2", "pmf": 0}
        self.write(v.APS_PATH, aps)
        rows = {a["bssid"]: a for a in v.snapshot(self.now)["aps"]}
        self.assertEqual(rows["fe:11:22:30:44:55"]["sibling"]["bssid"], MINE, "your AP's hidden network")
        self.assertEqual(rows["7e:11:22:30:44:55"]["sibling"]["bssid"], MINE, "a named network from your AP")
        self.assertIsNone(rows["7e:11:22:30:44:55"]["trust"], "a hint, never trust")
        self.assertNotIn("sibling", rows[NEIGHBOUR])

    def test_timeline(self):
        t = v.timeline(LAPTOP)
        self.assertEqual([e["kind"] for e in t["events"]], ["join", "kicked", "join"])
        self.assertIn("frame from a station that isn't authenticated", t["events"][1]["why"])

    def test_timeline_controls_are_local(self):
        web = Path(RAGNAR_DIR) / "web"
        html = (web / "index_modern.html").read_text(encoding="utf-8")
        js = (web / "scripts" / "heimdallr.js").read_text(encoding="utf-8")
        pane = html.split('id="heimdallr-pane-timeline"')[1].split('id="heimdallr-pane-monitoring"')[0]
        for action in ("loadHeimdallrTimeline(true)", "heimdallrTimelineCutoff(true)",
                       "heimdallrTimelineCutoff(false)"):
            self.assertIn(action, pane)
        controls = js.split("function heimdallrTimelineCutoff")[1].split("function heimdallrPickDevice")[0]
        self.assertIn("localStorage.removeItem('heimdallrTlAfter')", controls)
        self.assertNotIn("postAPI(", controls)
        self.assertIn("d.last_ts > _heimdallrTlAfter", js)

    def inventory_status(self):
        self.one_click("0.24.0")
        status = v._read_json(v.STATUS_PATH)
        status["inventory"] = {"schema": 1, "settings": dict(v._INVENTORY_DEFAULTS),
                               "radios": {"trusted": 2, "managed": 1, "unmanaged": 4},
                               "eligible": 3, "identified": 2, "mac_only": 1, "coverage_pct": 66.7,
                               "warnings": {"missing_scopes": 1}, "private": "omit"}
        self.write(v.STATUS_PATH, status)

    def test_inventory_controls_require_status_and_version(self):
        for version in ("0.23.0", "0.24.0"):
            self.one_click(version)
            self.assertIsNone(v.snapshot(self.now)["inventory_health"])
            with self.assertRaises(ValueError):
                v.update_settings({"inventory_action": "clear"})
        self.inventory_status()
        data = v.snapshot(self.now)["inventory_health"]
        self.assertEqual(data["coverage_pct"], 66.7)
        self.assertEqual(data["warnings"]["missing_scopes"], 1)
        self.assertNotIn("private", data)
        self.assertFalse(data["pending"])
        self.one_click("0.23.0")
        self.assertIsNone(v.snapshot(self.now)["inventory_health"])

    def test_inventory_round_trip_actions_and_restore(self):
        self.inventory_status()
        cfg = v._read_json(v.CONFIG_PATH)
        cfg.update(managed_bssids=[HIDDEN], client_inventory={HIDDEN: "lab"}, known={LAPTOP: "Cart"})
        self.write(v.CONFIG_PATH, cfg)
        opts = dict(v._INVENTORY_DEFAULTS, dhcp=False, refresh_s=120)
        v.update_settings({"inventory_settings": opts})
        data = v.snapshot(self.now)["inventory_health"]
        self.assertTrue(data["pending"])
        self.assertEqual(data["settings"], opts)
        for action in ("clear", "refresh", "restore"):
            result = v.update_settings({"inventory_action": action})
            current = v._read_json(v.CONFIG_PATH)
            request = current.pop("inventory_request")
            self.assertEqual(request["action"], "clear" if action == "clear" else "refresh")
            self.assertEqual(request["at"], result["inventory_at"])
            self.assertEqual(current.pop("inventory_settings"), {} if action == "restore" else opts)
            self.assertEqual(current, cfg)
        self.assertEqual(result["inventory_settings"], v._INVENTORY_DEFAULTS)

    def test_reject_invalid_inventory_edits_before_write(self):
        self.inventory_status()
        before = Path(v.CONFIG_PATH).read_bytes()
        for change in ({"dhcp": 1}, {"enabled": "true"}, {"other": 0}, {"refresh_s": 9},
                       {"refresh_s": 3601}, {"snapshot_max_age_s": 59}, {"snapshot_max_age_s": 2592001}):
            with self.assertRaises(ValueError):
                v.update_settings({"inventory_settings": dict(v._INVENTORY_DEFAULTS, **change)})
        for payload in ({"inventory_settings": {}}, {"inventory_action": "delete"},
                        {"inventory_action": "clear", "trust": HIDDEN}):
            with self.assertRaises(ValueError):
                v.update_settings(payload)
        self.assertEqual(Path(v.CONFIG_PATH).read_bytes(), before)

    def test_inventory_preferences_block_legacy_and_cached_names(self):
        client = {"bssid": MINE, "inventory_class": "trusted", "match": "exact", "name": "Legacy",
                  "identity": {"schema": 1, "source": "router", "display_name": "Cart"}}
        radios = {MINE: {"class": "trusted", "scope": "lab"}}
        def name(**settings):
            controls = {"settings": dict(v._INVENTORY_DEFAULTS, **settings)}
            return v._pmf_report({LAPTOP: client}, {}, {}, radios, controls)[0][0]["name"]
        self.assertEqual(name(), "Cart")
        self.assertEqual(name(enabled=False), "")
        client["suppress_legacy_name"] = True
        self.assertEqual(name(router=False), "")
        del client["identity"]
        self.assertEqual(name(), "")

    def test_inventory_requires_new_bridge(self):
        self.one_click("0.22.0")
        self.assertTrue(all(a["inventory"] is None for a in v.snapshot(self.now)["aps"]))
        with self.assertRaisesRegex(ValueError, "0.23.0"):
            v.update_settings({"inventory": {"bssid": HIDDEN, "scope": "lab", "class": "unmanaged"}})

    def test_manage_and_remove_leave_trust_alone(self):
        self.one_click("0.23.0")
        before = v._read_json(v.CONFIG_PATH)
        before["client_inventory"] = {MINE: "first"}
        self.write(v.CONFIG_PATH, before)
        v.update_settings({"inventory": {"bssid": HIDDEN, "scope": "lab", "class": "unmanaged"}})
        cfg = v._read_json(v.CONFIG_PATH)
        self.assertEqual(cfg["managed_bssids"], [HIDDEN])
        self.assertEqual(cfg["client_inventory"], {MINE: "first", HIDDEN: "lab"})
        row = next(a for a in v.snapshot(self.now)["aps"] if a["bssid"] == HIDDEN)
        self.assertEqual(row["inventory"]["class"], "managed")
        self.assertIsNone(row["trust"])
        v.update_settings({"inventory": {"bssid": HIDDEN, "scope": None}})
        self.assertEqual(v._read_json(v.CONFIG_PATH), dict(before, managed_bssids=[]))

    def test_inventory_blocks_conflicts_and_paths(self):
        self.one_click("0.23.0")
        v.update_settings({"untrust": NEIGHBOUR})
        before = v._read_json(v.CONFIG_PATH)
        for ap, scope in ((HIDDEN, "../lab"), (HIDDEN, ""), (NEIGHBOUR, "lab"),
                          (MINE, "lab"), ("ff:ff:ff:ff:ff:ff", "lab")):
            with self.assertRaises(ValueError):
                v.update_settings({"inventory": {"bssid": ap, "scope": scope, "class": "unmanaged"}})
        with self.assertRaises(ValueError):
            v.update_settings({"inventory": {"bssid": HIDDEN, "scope": None}, "trust": HIDDEN})
        self.assertEqual(v._read_json(v.CONFIG_PATH), before)
        v.update_settings({"inventory": {"bssid": MINE, "scope": "lab", "class": "trusted"}})
        self.assertEqual(v._read_json(v.CONFIG_PATH)["managed_bssids"], [])

    def test_managed_pmf_name_is_scoped_and_revocable(self):
        self.one_click("0.23.0")
        v.update_settings({"inventory": {"bssid": HIDDEN, "scope": "lab", "class": "unmanaged"}})
        row = {"name": "Other site", "match": "exact", "bssid": HIDDEN, "inventory_class": "managed"}
        def report():
            self.write(v.CLIENTS_PATH, {LAPTOP: row})
            return v.snapshot(self.now)["clients"][0]
        self.assertFalse(report()["name"])
        row["identity"] = {"schema": 1, "display_name": "Cart", "source": "router",
                           "hostname_last_seen": 123, "hostname_expires_at": self.now + 300}
        named = report()
        self.assertEqual((named["name"], named["name_from"], named["name_seen"]), ("Cart", "router", 123))
        self.assertEqual(named["name_expires"], self.now + 300)
        with self.assertRaisesRegex(ValueError, "previous customer"):
            v.update_settings({"inventory": {"bssid": HIDDEN, "scope": "next", "class": "managed"}})
        row["identity"]["hostname_expires_at"] = self.now - 5
        self.assertFalse(report()["name"])
        row["identity"]["hostname_expires_at"] = self.now + 300
        row["identity"]["schema"] = 2
        self.assertFalse(report()["name"])
        row["identity"]["schema"] = 1
        v.update_settings({"inventory": {"bssid": HIDDEN, "scope": None}})
        self.assertFalse(report()["name"])

    def test_update_settings(self):
        out = v.update_settings({"own_ssids": ["Office WiFi", "Lab"], "profile": "troubleshoot",
                                 "trust": NEIGHBOUR.upper()})
        self.assertEqual(out["profile"], "troubleshoot")
        self.assertIn(NEIGHBOUR, out["trusted_bssids"])
        with self.assertRaises(ValueError):
            v.update_settings({"profile": "loud"})

    # -- updates (check only) ---------------------------------------------------------

    def check(self, **over):
        doc = {"checked": round(self.now) - 600, "ok": True, "error": None,
               "installed": {"bridge": "0.15.0", "patch": v.VERSION, "firmware": "0.3.0"},
               "ragnar": {"commit": "abc1234", "has_min": True},
               "latest": {"bridge": "0.15.0", "patch": v.VERSION, "firmware": "0.7.0",
                          "ragnar_min": "456dd8d5836ef675875b4d345c40971d53951cf8"},
               "latest_checked": round(self.now) - 600}
        doc.update(over)
        self.write(v.UPDATES_PATH, doc)

    def test_updates_before_any_check(self):
        u = v.snapshot(self.now)["updates"]
        self.assertIsNone(u["checked"])
        self.assertIsNone(u["parts"])
        self.assertTrue(u["auto"], "automatic checks are on unless turned off")

    def test_updates_use_the_versions_running_now(self):
        self.check()
        u = v.updates(self.now)
        self.assertEqual(u["parts"]["patch"], {"installed": v.VERSION, "latest": v.VERSION, "state": "current"})
        self.assertEqual(u["parts"]["firmware"]["state"], "update", "fw 0.3.0 from status.json, latest 0.7.0")
        self.assertEqual(u["ragnar_min"], "456dd8d")
        status = json.loads(Path(v.STATUS_PATH).read_text(encoding="utf-8"))
        status["fw_version"] = "0.7.0"                  # reflashed since the check
        self.write(v.STATUS_PATH, status)
        self.assertEqual(v.updates(self.now)["parts"]["firmware"]["state"], "current")
        self.assertEqual(u["ragnar_dir"], os.path.dirname(os.path.abspath(v.__file__)))

    def test_updates_patch_needs_a_newer_ragnar(self):
        self.check(latest={"bridge": "0.15.0", "patch": "99.0.0", "firmware": "0.7.0",
                           "ragnar_min": "456dd8d5836ef675875b4d345c40971d53951cf8"},
                   ragnar={"commit": "1e268de", "has_min": False})
        u = v.updates(self.now)
        self.assertEqual(u["parts"]["patch"]["state"], "needs_ragnar")
        self.assertEqual(u["ragnar_commit"], "1e268de")
        self.assertFalse(u["ragnar_ok"])

    def test_updates_failed_check_keeps_the_last_answer(self):
        self.check(ok=False, error="couldn't reach GitHub: timed out", latest_checked=round(self.now) - 7200)
        u = v.updates(self.now)
        self.assertFalse(u["ok"])
        self.assertIn("timed out", u["error"])
        self.assertIsNotNone(u["parts"])
        self.check(ok=False, error="x" * 5000, latest=None)
        u = v.updates(self.now)
        self.assertIsNone(u["parts"])
        self.assertLessEqual(len(u["error"]), 200)

    def test_updates_ignore_a_damaged_file(self):
        self.check(latest={"bridge": "<script>", "patch": 3, "firmware": None, "ragnar_min": "x"},
                   ragnar={"commit": ["x"], "has_min": "yes"})
        u = v.updates(self.now)
        self.assertEqual({p["state"] for p in u["parts"].values()}, {"unknown"})
        self.assertIsNone(u["parts"]["bridge"]["latest"])
        self.assertIsNone(u["ragnar_min"])
        self.assertIsNone(u["ragnar_commit"])
        self.assertIsNone(u["ragnar_ok"])

    def test_updates_agree_with_the_bridge(self):
        from heimdallr_bridge import updates as bridge_updates
        for a, b in (("0.15.0", "0.15.0"), ("0.9.9", "0.15.0"), ("1.0.0", "0.15.0"), (None, "0.1.0"), ("x", "0.1.0")):
            self.assertEqual(v._ver_state(a, b), bridge_updates.compare(a, b), (a, b))
        from heimdallr_bridge import service
        self.assertEqual(service.DEFAULTS["updates_file"], "/var/lib/heimdallr/updates.json",
                         "the tab reads where the bridge writes")

    def test_check_updates_settings(self):
        out = v.update_settings({"check_updates": False})
        self.assertFalse(out["check_updates"])
        cfg = json.loads(Path(v.CONFIG_PATH).read_text(encoding="utf-8"))
        self.assertIs(cfg["check_updates"], False)
        self.assertFalse(v.updates(self.now)["auto"])
        before = time.time()
        v.update_settings({"check_updates_now": True})
        cfg = json.loads(Path(v.CONFIG_PATH).read_text(encoding="utf-8"))
        self.assertGreaterEqual(cfg["update_check_request"]["at"], round(before) - 1)
        self.assertEqual(v.updates(self.now)["requested_at"], cfg["update_check_request"]["at"])
        with self.assertRaises(ValueError):
            v.update_settings({"check_updates": "yes"})

    def test_monitoring_and_settings_are_independent(self):
        web = Path(RAGNAR_DIR) / "web"
        html = (web / "index_modern.html").read_text(encoding="utf-8")
        js = (web / "scripts" / "heimdallr.js").read_text(encoding="utf-8")
        tabs = [html.index('id="heimdallr-nav-' + tab + '"')
                for tab in ("timeline", "monitoring", "settings")]
        self.assertEqual(tabs, sorted(tabs))
        monitoring, settings = html.split('id="heimdallr-pane-monitoring"')[1].split(
            'id="heimdallr-pane-settings"')
        for field in ("networks", "watch", "ignore"):
            self.assertIn("heimdallr-set-" + field, monitoring)
            self.assertNotIn("heimdallr-set-" + field, settings)
        self.assertLess(settings.index("heimdallr-inventory-summary"), settings.index("heimdallr-upd-auto"))
        lists = js.split("function saveHeimdallrMonitoring()")[1].split("\n}")[0]
        global_settings = js.split("function saveHeimdallrSettings()")[1].split("\n}")[0]
        for key in ("own_ssids:", "watch:", "ignore:"):
            self.assertIn(key, lists)
            self.assertNotIn(key, global_settings)
        for key in ("profile,", "focus_own_channels:", "focus_sweep:", "watch_handshakes:", "pnl_check:"):
            self.assertIn(key, global_settings)
            self.assertNotIn(key, lists)

    def test_updates_cards_and_route(self):
        web = Path(RAGNAR_DIR) / "web"
        html = (web / "index_modern.html").read_text(encoding="utf-8")
        for el in ("heimdallr-upd-auto", "heimdallr-upd-sw-badge", "heimdallr-upd-fw-badge", "heimdallr-upd-msg"):
            self.assertIn('id="%s"' % el, html)
        js = (web / "scripts" / "heimdallr.js").read_text(encoding="utf-8")
        for fn in ("function renderHeimdallrUpdates", "function heimdallrCheckUpdates",
                   "function heimdallrAutoUpdatesChanged"):
            self.assertIn(fn, js)
        self.assertNotIn("innerHTML = u.", js, "nothing from the check goes into the page unescaped")
        app = (Path(RAGNAR_DIR) / "webapp_modern.py").read_text(encoding="utf-8")
        self.assertIn("@app.route('/api/heimdallr/updates', methods=['GET'])", app)
        self.assertIn("@app.route('/api/heimdallr/update', methods=['POST'])", app)
        self.assertIn('id="heimdallr-upd-go"', html)
        self.assertIn("function heimdallrRunUpdate", js)

    # -- one-click updates -------------------------------------------------------------

    def one_click(self, bridge="0.16.0"):
        p = lambda n: os.path.join(self.tmp.name, n)
        v.UPDATE_REQUEST_PATH, v.UPDATE_STATUS_PATH = p("update-request.json"), p("update-status.json")
        v.UPDATE_UNIT_PATH, v.UPDATE_SOURCE_PATH = p("heimdallr-update.path"), p("source")
        Path(v.UPDATE_UNIT_PATH).write_text("[Path]\n")
        Path(v.UPDATE_SOURCE_PATH).write_text("/home/x/heimdallr\n")
        status = json.loads(Path(v.STATUS_PATH).read_text(encoding="utf-8"))
        status["bridge_version"] = bridge
        self.write(v.STATUS_PATH, status)

    def test_update_button_needs_bridge_0_16_and_its_units(self):
        self.one_click(bridge="0.15.0")
        u = v.updates(self.now)
        self.assertFalse(u["can_update"])
        self.assertIn("bridge 0.16.0", u["update_why_not"])
        with self.assertRaises(ValueError):
            v.request_update(self.now)
        self.assertFalse(os.path.exists(v.UPDATE_REQUEST_PATH))
        self.one_click()
        os.remove(v.UPDATE_SOURCE_PATH)
        self.assertIn("git checkout", v.updates(self.now)["update_why_not"])
        self.one_click()
        self.assertTrue(v.updates(self.now)["can_update"])

    def test_recovery_installed_version_and_missing_status(self):
        self.one_click("0.25.0")
        self.addCleanup(setattr, v, "BRIDGE_INIT_PATH", v.BRIDGE_INIT_PATH)
        v.BRIDGE_INIT_PATH = os.path.join(self.tmp.name, "version.py")
        Path(v.BRIDGE_INIT_PATH).write_text('__version__ = "0.24.0"')
        with self.assertRaises(ValueError):
            v.request_update(self.now, "recovery")
        Path(v.BRIDGE_INIT_PATH).write_text('__version__ = "0.25.0"')
        os.remove(v.STATUS_PATH)
        self.assertTrue(v.updates(self.now)["can_recover"])
        at = v.request_update(self.now, "recovery")
        self.assertEqual(v._read_json(v.UPDATE_REQUEST_PATH), {"at": at, "what": "recovery"})
        with self.assertRaises(ValueError):
            v.request_update(self.now, "recovery")

    def test_recovery_progress_timeout_and_firmware_exclusion(self):
        self.one_click("0.25.0")
        self.addCleanup(setattr, v, "BRIDGE_INIT_PATH", v.BRIDGE_INIT_PATH)
        v.BRIDGE_INIT_PATH = os.path.join(self.tmp.name, "version.py")
        Path(v.BRIDGE_INIT_PATH).write_text('__version__ = "0.25.0"')
        self.write(v.UPDATE_STATUS_PATH, {"state": "running", "what": "firmware", "started": self.now})
        with self.assertRaisesRegex(ValueError, "already running"):
            v.request_update(self.now, "recovery")
        self.write(v.UPDATE_STATUS_PATH, {"state": "running", "what": "recovery", "started": self.now})
        run = v.updates(self.now)["run"]
        self.assertEqual([s["name"] for s in run["steps"]], ["usb", "restart", "connect", "verify"])
        self.assertEqual(v.updates(self.now+181)["run"]["state"], "failed")
        with self.assertRaises(ValueError):
            v.request_update(self.now, "firmware")

    def test_update_request_and_progress(self):
        self.one_click()
        at = v.request_update(self.now)
        self.assertEqual(json.loads(Path(v.UPDATE_REQUEST_PATH).read_text(encoding="utf-8")),
                         {"at": at, "what": "software"},
                         "only the time and the card: the updater decides what to install")
        with self.assertRaises(ValueError, msg="one at a time"):
            v.request_update(self.now)
        os.remove(v.UPDATE_REQUEST_PATH)
        self.write(v.UPDATE_STATUS_PATH, {
            "state": "running", "started": self.now - 30, "request_at": at, "finished": None, "message": "",
            "steps": {"check": {"state": "ok", "msg": "bridge 0.16.0 → 0.17.0"},
                      "download": {"state": "running", "msg": "<b>git pull</b>"},
                      "bridge": {"state": "evil"}, "patch": "nope"}})
        run = v.updates(self.now)["run"]
        self.assertEqual(run["state"], "running")
        self.assertEqual([s["state"] for s in run["steps"]], ["ok", "running", "waiting", "waiting"])
        self.assertEqual(run["steps"][1]["msg"], "<b>git pull</b>", "kept as text; the page escapes it")
        with self.assertRaises(ValueError):
            v.request_update(self.now)

    def test_a_dead_update_doesnt_stay_running(self):
        self.one_click()
        self.write(v.UPDATE_STATUS_PATH, {"state": "running", "started": self.now - 3600, "steps": {}})
        run = v.updates(self.now)["run"]
        self.assertEqual(run["state"], "failed")
        self.assertIn("journalctl -u heimdallr-update", run["message"])
        v.request_update(self.now)                  # and a new one can start
        self.write(v.UPDATE_STATUS_PATH, {"state": "pwned", "steps": {}})
        self.assertIsNone(v.updates(self.now)["run"])

    def test_readiness_from_the_last_check(self):
        self.one_click()
        self.assertIsNone(v.updates(self.now)["ready"], "bridge 0.16.0 doesn't report it")
        self.check(ready={"ok": True, "problems": []})
        self.assertEqual(v.updates(self.now)["ready"], {"ok": True, "problems": []})
        self.check(ready={"ok": False, "problems": ["/home/x/heimdallr has local changes", 7] + ["x" * 900] * 9})
        r = v.updates(self.now)["ready"]
        self.assertFalse(r["ok"])
        self.assertEqual(len(r["problems"]), 5)
        self.assertEqual(r["problems"][1], "7")
        self.assertLessEqual(max(len(p) for p in r["problems"]), 400)
        self.check(ready={"ok": "yes"})
        self.assertIsNone(v.updates(self.now)["ready"])
        js = (Path(RAGNAR_DIR) / "web" / "scripts" / "heimdallr.js").read_text(encoding="utf-8")
        body = js.split("function _heimdallrRenderReady", 1)[1].split("\nfunction ", 1)[0]
        self.assertIn("escapeHtml(p)", body)
        self.assertIn("!blocked", js, "no Update button while something is in the way")

    # -- firmware from the tab (bridge 0.17.0) ---------------------------------------

    def test_firmware_button_needs_bridge_0_17(self):
        self.one_click(bridge="0.16.1")
        u = v.updates(self.now)
        self.assertTrue(u["can_update"])
        self.assertFalse(u["can_update_fw"])
        self.assertIn("bridge 0.17.0", u["update_fw_why_not"])
        with self.assertRaises(ValueError):
            v.request_update(self.now, what="firmware")
        self.one_click(bridge="0.17.0")
        os.remove(v.UPDATE_SOURCE_PATH)
        u = v.updates(self.now)
        self.assertTrue(u["can_update_fw"], "flashing doesn't need the git checkout")
        at = v.request_update(self.now, what="firmware")
        self.assertEqual(json.loads(Path(v.UPDATE_REQUEST_PATH).read_text(encoding="utf-8")),
                         {"at": at, "what": "firmware"})
        with self.assertRaises(ValueError, msg="one update at a time, whichever card"):
            v.request_update(self.now)
        os.remove(v.UPDATE_REQUEST_PATH)
        with self.assertRaises(ValueError):
            v.request_update(self.now, what="../../etc")
        self.assertFalse(os.path.exists(v.UPDATE_REQUEST_PATH))

    def test_firmware_progress_and_readiness(self):
        self.one_click(bridge="0.17.0")
        self.write(v.UPDATE_STATUS_PATH, {
            "what": "firmware", "state": "running", "started": self.now - 30, "request_at": self.now - 31,
            "steps": {"check": {"state": "ok"}, "download": {"state": "ok"}, "backup": {"state": "running"},
                      "bridge": {"state": "ok"}}})
        run = v.updates(self.now)["run"]
        self.assertEqual(run["what"], "firmware")
        self.assertEqual([s["name"] for s in run["steps"]], ["check", "download", "backup", "flash", "verify"])
        self.assertEqual([s["state"] for s in run["steps"]], ["ok", "ok", "running", "waiting", "waiting"])
        self.write(v.UPDATE_STATUS_PATH, {"what": "<script>", "state": "done", "steps": {}})
        self.assertEqual(v.updates(self.now)["run"]["what"], "software")
        self.assertIsNone(v.updates(self.now)["fw_ready"])
        self.check(fw_ready={"ok": False, "problems": ["esptool isn't installed"] + ["x" * 900] * 9})
        r = v.updates(self.now)["fw_ready"]
        self.assertEqual((r["ok"], len(r["problems"]), r["problems"][0]), (False, 5, "esptool isn't installed"))
        self.assertLessEqual(max(len(p) for p in r["problems"]), 400)
        html = (Path(RAGNAR_DIR) / "web" / "index_modern.html").read_text(encoding="utf-8")
        for i in ("heimdallr-upd-fw-go", "heimdallr-upd-fw-ready", "heimdallr-upd-fw-why", "heimdallr-upd-fw-run"):
            self.assertIn('id="%s"' % i, html)
        js = (Path(RAGNAR_DIR) / "web" / "scripts" / "heimdallr.js").read_text(encoding="utf-8")
        self.assertIn("function heimdallrRunFirmwareUpdate", js)
        self.assertIn("!fwBlocked", js, "no firmware Update button while something is in the way")
        self.assertIn("{ what }", js)
        app = (Path(RAGNAR_DIR) / "webapp_modern.py").read_text(encoding="utf-8")
        self.assertIn("heimdallr_view.request_update(what=what)", app)

    # -- Ragnar from the tab (bridge 0.18.0) -----------------------------------------

    def test_ragnar_button_needs_bridge_0_18(self):
        self.one_click(bridge="0.17.0")
        u = v.updates(self.now)
        self.assertFalse(u["can_update_ragnar"])
        self.assertIn("bridge 0.18.0", u["update_ragnar_why_not"])
        with self.assertRaises(ValueError):
            v.request_update(self.now, what="ragnar")
        self.one_click(bridge="0.18.0")
        at = v.request_update(self.now, what="ragnar")
        self.assertEqual(json.loads(Path(v.UPDATE_REQUEST_PATH).read_text(encoding="utf-8")),
                         {"at": at, "what": "ragnar"})

    def test_ragnar_card_states(self):
        new, old = "c" * 40, "d" * 40
        rg = {"commit": "ddddddd", "has_min": True, "branch": "main", "latest": new, "state": "update", "error": None}
        p = v._ragnar_part(rg, head=old)
        self.assertEqual((p["installed"], p["latest"], p["state"], p["branch"]), ("ddddddd", "ccccccc", "update", "main"))
        self.assertEqual(v._ragnar_part(rg, head=new)["state"], "current", "updated since the check: shown at once")
        self.assertEqual(v._ragnar_part(rg, head="e" * 40)["state"], "unknown", "changed some other way: check again")
        self.assertEqual(v._ragnar_part({"commit": "ddddddd", "has_min": True})["state"], "unknown",
                         "a bridge older than 0.18.0 doesn't say")
        evil = dict(rg, latest="<script>", branch="x" * 500, error="<b>" * 300)
        p = v._ragnar_part(evil, head=old)
        self.assertIsNone(p["latest"])
        self.assertLessEqual(len(p["branch"]), 60)
        self.assertLessEqual(len(p["error"]), 200)
        self.check(ragnar={"commit": "ddddddd", "has_min": True, "latest": new, "state": "update", "branch": "main"},
                   ragnar_ready={"ok": False, "problems": ["Ragnar's folder has changes"]})
        u = v.updates(self.now)
        self.assertIn("ragnar", u["parts"])
        self.assertEqual(u["ragnar_ready"], {"ok": False, "problems": ["Ragnar's folder has changes"]})

    def test_ragnar_head_from_git_files(self):
        with tempfile.TemporaryDirectory() as d:
            gd = Path(d, ".git")
            (gd / "refs" / "heads").mkdir(parents=True)
            (gd / "HEAD").write_text("ref: refs/heads/main\n")
            (gd / "refs" / "heads" / "main").write_text("a" * 40 + "\n")
            self.assertEqual(v._ragnar_head(d), "a" * 40)
            (gd / "refs" / "heads" / "main").unlink()
            (gd / "packed-refs").write_text("# pack-refs\n%s refs/heads/main\n" % ("b" * 40))
            self.assertEqual(v._ragnar_head(d), "b" * 40)
            (gd / "HEAD").write_text("ref: refs/../../etc/passwd\n")
            self.assertIsNone(v._ragnar_head(d))
            (gd / "HEAD").write_text("c" * 40 + "\n")
            self.assertEqual(v._ragnar_head(d), "c" * 40, "a detached HEAD")
            self.assertIsNone(v._ragnar_head(os.path.join(d, "nowhere")))

    def test_ragnar_card_and_warning_on_ragnars_own_button(self):
        html = (Path(RAGNAR_DIR) / "web" / "index_modern.html").read_text(encoding="utf-8")
        for i in ("heimdallr-upd-rg-badge", "heimdallr-upd-rg-rows", "heimdallr-upd-rg-go", "heimdallr-upd-rg-run",
                  "heimdallr-upd-rg-ready", "heimdallr-upd-rg-why", "heimdallr-upd-rg-how"):
            self.assertIn('id="%s"' % i, html)
        self.assertIn("md:grid-cols-2 xl:grid-cols-3", html, "three cards in a row on a wide screen")
        warn = html.split('<span id="update-btn-text">Update System</span>', 1)[1][:600]
        self.assertIn("Heimdallr is installed: update Ragnar from Heimdallr Nodes", warn)
        js = (Path(RAGNAR_DIR) / "web" / "scripts" / "heimdallr.js").read_text(encoding="utf-8")
        self.assertIn("function heimdallrRunRagnarUpdate", js)
        body = js.split("function _heimdallrRenderRagnarCard", 1)[1].split("\nfunction ", 1)[0]
        self.assertIn("!blocked", body, "no Update button while something is in the way")
        self.assertIn("escapeHtml(note)", body)
        self.assertNotIn("${r.error}`", body.replace("${r.error}.`", ""), "the error goes through escapeHtml(note)")

    def test_update_progress_is_never_rendered_raw(self):
        js = (Path(RAGNAR_DIR) / "web" / "scripts" / "heimdallr.js").read_text(encoding="utf-8")
        body = js.split("function _heimdallrRenderRun", 1)[1].split("\nfunction ", 1)[0]
        self.assertIn("escapeHtml(st.msg)", body)
        self.assertIn("escapeHtml(run.message)", body)
        self.assertNotIn("${st.msg}", body)
        self.assertNotIn("${run.message}", body)

    def test_slow_sweep_switch_and_status(self):
        self.assertTrue(v.update_settings({})["focus_sweep"], "on unless turned off")
        out = v.update_settings({"focus_own_channels": True, "focus_sweep": False})
        self.assertFalse(out["focus_sweep"])
        self.assertTrue(v.update_settings({"focus_sweep": True})["focus_sweep"])
        self.assertIn('"focus_sweep": true', Path(v.CONFIG_PATH).read_text(encoding="utf-8"))
        status = json.loads(Path(v.STATUS_PATH).read_text(encoding="utf-8"))
        for sweep, own, gap in ((10, 10, False), (0, 0, True), (None, None, True)):
            self.write(v.STATUS_PATH, dict(status, focus_channels=[11], sweep_s=sweep))
            self.assertEqual(v.snapshot(self.now)["own"]["sweep_s"], own)
            h = v.posture_summary(self.now)
            self.assertEqual("coverage_gap" in h, gap, sweep)
            self.assertIn("every 10 s" if sweep else "not hearing other channels", h["sensor"])
        self.write(v.STATUS_PATH, dict(status, focus_channels=None, sweep_s=0))
        self.assertNotIn("coverage_gap", v.posture_summary(self.now), "hopping hears every channel already")
        bridge = (Path(__file__).resolve().parents[2] / "bridge" / "heimdallr_bridge" / "service.py").read_text(encoding="utf-8")
        self.assertIn('"focus_sweep": True', bridge, "the bridge knows the key, with the same default")

    # -- evidence for the AI ---------------------------------------------------------

    def test_finding_facts(self):
        ctx = v.ai_context("finding", ts=self.flood["ts"], detector="deauth_flood", now=self.now)
        facts = " | ".join(ctx["key_facts"])
        self.assertIn("SAME physical access point", facts)
        self.assertIn("reason 6 (frame from a station that isn't authenticated) x46", facts)
        self.assertIn("consistent with the AP itself", facts)
        self.assertIn("rejoined within 10 minutes", facts)
        self.assertNoIdentifiers(ctx)
        twin = v.ai_context("finding", ts=self.twin["ts"], detector="evil_twin", now=self.now)
        self.assertIn("NOT one of your trusted radios", " ".join(twin["key_facts"]))

    def test_stale_session_facts(self):
        f = {"detector": "deauth_ap_stale", "src": "02:aa:00:00:00:01", "bssid": "02:aa:00:00:00:01",
             "target": "multiple", "reasons": {"6": 30, "7": 5}, "ch": 11}
        facts = " | ".join(v._finding_facts(f, {}, {}, {}, {}, [], [], {}))
        self.assertIn("This is the AP working correctly", facts)
        self.assertIn("NOT an unauthorized device", facts)
        self.assertIn("never say what it shows", facts)
        self.assertNotIn("If the log", facts)
        flood = " | ".join(v._finding_facts(dict(f, detector="deauth_flood"), {}, {}, {}, {}, [], [], {}))
        self.assertNotIn("working correctly", flood)

    def test_ap_log_check_is_fixed_text_not_the_models(self):
        foot = v.explain_footer({"subject": {"detector": "deauth_ap_stale"}})
        self.assertIn("added by Heimdallr, not the AI", foot)
        self.assertIn("If they aren't, the frames were spoofed: treat it as an attack", foot)
        self.assertEqual(v.explain_footer({"subject": {"detector": "own_ap_settings"}}), "")
        self.assertEqual(v.explain_footer(None), "")

    def test_each_attack_detector_has_a_fixed_check(self):
        for det in ("deauth_flood", "deauth_broadcast", "deauth_ap_handshake", "evil_twin",
                    "own_ap_downgrade", "own_ap_clone", "csa_spoof", "karma_ap", "beacon_flood", "join_flood"):
            with self.subTest(det):
                foot = v.explain_footer({"subject": {"detector": det}})
                self.assertTrue(foot.startswith("\n\n**Check (added by Heimdallr, not the AI)** — "))
                # each says what it means when the owner can't account for it
                self.assertTrue(any(w in foot for w in ("attack", "impersonator", "spoofed")), foot)
        self.assertNotIn("--why", v.explain_footer({"subject": {"detector": "deauth_flood"}}))

    def test_flood_check_gives_the_why_command(self):
        foot = v.explain_footer({"subject": {"detector": "deauth_flood", "ch": 11, "time": "2026-12-01 10:16:30"}})
        self.assertIn("`cd /opt/heimdallr/bridge && sudo python3 -m heimdallr_bridge --why --ch 11 "
                      "--date 2026-12-01 --since 10:14 --until 10:17`", foot)
        odd = v.explain_footer({"subject": {"detector": "deauth_flood", "ch": 11, "time": "bad"}})
        self.assertNotIn("--why", odd)


    def test_broadcast_deauth_size_matters(self):
        self.assertEqual(v._short("ff:ff:ff:ff:ff:ff"), "broadcast (all devices)")
        base = {"severity": "medium", "detector": "deauth_broadcast", "src": MINE, "bssid": MINE,
                "target": "ff:ff:ff:ff:ff:ff", "ch": 11, "window_s": 10, "reasons": {"2": 1}}
        one = dict(base, ts=round(self.now - 60, 3), frames=1, summary="Broadcast deauth: 1 frame in 10 s")
        many = dict(base, ts=round(self.now - 30, 3), frames=40, severity="high", summary="Broadcast deauth: 40 frames")
        with open(v.FINDINGS_PATH, "a", encoding="utf-8") as fh:
            for f in (one, many):
                fh.write(json.dumps(f) + "\n")
        facts = " ".join(v.ai_context("finding", ts=one["ts"], detector="deauth_broadcast", now=self.now)["key_facts"])
        self.assertIn("only 1 frame in 10 s: a handful like this is routine", facts)
        self.assertNotIn("classic attack pattern", facts, "a single frame next to a benign verdict read as an attack")
        facts = " ".join(v.ai_context("finding", ts=many["ts"], detector="deauth_broadcast", now=self.now)["key_facts"])
        self.assertIn("(40 frames in 10 s): a flood like this is the classic attack pattern", facts)

    def test_device_and_pmf_plan(self):
        dev = v.ai_context("device", mac=LAPTOP, now=self.now)
        self.assertEqual(dev["subject"]["name"], "Acme laptop")
        self.assertNoIdentifiers(dev)
        plan = v.pmf_plan_context("Office WiFi", now=self.now)
        self.assertEqual(plan["counts"]["at_risk"], 1)
        self.assertEqual(plan["would_lose_wifi"][0]["name"], "Acme laptop")
        self.assertTrue(plan["key_facts"][0].startswith("NOT READY YET: requiring PMF now would cut off 1 device"))
        steps = plan["rollout_order"]
        self.assertTrue(steps[0].startswith("Deal with each device"), "blockers come first")
        self.assertLess(steps.index("Set PMF to optional on the radios where it is off, then let devices rejoin "
                                    "for a few days and check PMF Readiness again."),
                        [i for i, t in enumerate(steps) if t.startswith("Require PMF")][0])
        self.assertTrue(steps[-1].startswith("If a device cannot join"))
        self.assertNotIn("radios", plan)
        self.assertTrue(all("ap_radio" in a for a in plan["access_points"]))
        text = json.dumps([plan["key_facts"], plan["rollout_order"], plan["watch_outs"]])
        for key in ("would_lose_wifi", "access_points", "rollout_order", "watch_outs"):
            self.assertNotIn(key, text, "no field names in the text the model repeats")
        self.assertNotIn("unknown", plan, "an empty list is left out")
        self.assertTrue(any("rarely reconnect" in w for w in plan["watch_outs"]))
        self.assertEqual(plan["readiness"], "Not ready yet: requiring PMF now would cut off 1 device (Acme laptop). "
                                            "Deal with each of them first.")
        self.assertNoIdentifiers(plan)
        self.assertIsNone(v.pmf_plan_context("Nobody", now=self.now))


    def test_restart_and_baseline_facts(self):
        aps = json.loads(Path(v.APS_PATH).read_text(encoding="utf-8"))
        down = self.flood["ts"] - 40                                  # the AP went silent 40 s before the flood
        aps[HIDDEN].update({"rssi_avg": -75, "rssi_dev": 2, "rssi_n": 30,
                            "restarts": [{"down": down, "up": down + 70}]})
        self.write(v.APS_PATH, aps)
        facts = " | ".join(v.ai_context("finding", ts=self.flood["ts"], detector="deauth_flood", now=self.now)["key_facts"])
        self.assertIn("usually arrive at -75 dBm (+/- 2 dB, from 30 beacons)", facts)
        self.assertIn("consistent with the AP itself", facts)
        self.assertIn("came back 70 s later (a restart or power loss); the finding came 40 s after it went silent", facts)
        aps[HIDDEN]["rssi_avg"] = -50                                 # 24 dB off its usual signal
        aps[HIDDEN]["restarts"] = []
        self.write(v.APS_PATH, aps)
        facts = " | ".join(v.ai_context("finding", ts=self.flood["ts"], detector="deauth_flood", now=self.now)["key_facts"])
        self.assertIn("DIFFERENT transmitter", facts)
        self.assertNotIn("Restart check", facts)
        aps[HIDDEN]["gone_since"] = self.now - 30
        self.write(v.APS_PATH, aps)
        row = {a["bssid"]: a for a in v.snapshot(self.now)["aps"]}[HIDDEN]
        self.assertEqual(row["gone_since"], self.now - 30, "for the Access Points note")

    def test_posture_summary(self):
        h = v.posture_summary(self.now)
        self.assertEqual(h["findings_last_24h"], 2)
        senders = [f["sent_by"] for f in h["top_findings"]]
        self.assertIn("hidden network on 2.4 GHz ch 11 (same AP as your 'Office WiFi')", senders)
        self.assertTrue(h["untrusted_radios_using_your_names"])
        self.assertNoIdentifiers(h)


    # -- device names -----------------------------------------------------------------

    def add_printer(self, private=False):
        mac = PHONE if private else PRINTER
        clients = json.loads(Path(v.CLIENTS_PATH).read_text(encoding="utf-8"))
        clients[mac] = {"ssid": "Office WiFi", "bssid": MINE, "rsn": True, "pmf": 0, "sec": "wpa2",
                        "joins": 1, "match": "private" if private else "unknown",
                        "first_seen": self.now - 86400, "last_seen": self.now - 3600}
        self.write(v.CLIENTS_PATH, clients)
        return mac

    def test_unnamed_devices_get_a_hint_and_a_name(self):
        mac = self.add_printer()
        rows = {c["mac"]: c for c in v.snapshot(self.now)["clients"]}
        self.assertEqual((rows[mac]["name"], rows[mac]["name_hint"]), ("", "unidentified"))
        self.assertEqual((rows[LAPTOP]["name_from"], rows[LAPTOP]["name_hint"]), ("ragnar", ""))
        phone = self.add_printer(private=True)
        self.assertEqual({c["mac"]: c for c in v.snapshot(self.now)["clients"]}[phone]["name_hint"], "private")

        v.update_settings({"name": {"mac": mac.upper(), "name": "  Office\tprinter \x07"}})
        cfg = json.loads(Path(v.CONFIG_PATH).read_text(encoding="utf-8"))
        self.assertEqual(cfg["known"], {mac: "Office printer"})
        self.assertEqual(cfg["own_ssids"], ["Office WiFi"], "other settings are kept")
        rows = {c["mac"]: c for c in v.snapshot(self.now)["clients"]}
        self.assertEqual((rows[mac]["name"], rows[mac]["name_from"], rows[mac]["name_hint"]),
                         ("Office printer", "heimdallr", ""))
        plan = v.pmf_plan_context("Office WiFi", now=self.now)
        self.assertIn("Office printer", [d["name"] for d in plan["would_lose_wifi"]])

        v.update_settings({"name": {"mac": mac, "name": ""}})       # removing it
        self.assertEqual(json.loads(Path(v.CONFIG_PATH).read_text(encoding="utf-8"))["known"], {})
        self.assertEqual({c["mac"]: c for c in v.snapshot(self.now)["clients"]}[mac]["name_hint"], "unidentified")
        for bad in ({"name": "x"}, {"name": {"mac": "nope", "name": "x"}}, {"name": {"mac": mac, "name": "x" * 41}}):
            with self.assertRaises(ValueError):
                v.update_settings(bad)

    def test_unidentified_devices_are_never_waved_through(self):
        self.add_printer()
        plan = v.pmf_plan_context("Office WiFi", now=self.now)
        printer = [d for d in plan["would_lose_wifi"] if d["name"] == "unnamed"][0]
        self.assertIn("possibly unauthorized", printer["note"])
        self.assertIn("possibly unauthorized", " ".join(plan["key_facts"]))
        unid = [b for b in plan["blockers"] if b.startswith("An unidentified device")]
        self.assertEqual(len(unid), 1)
        self.assertIn("possibly unauthorized", unid[0])
        self.assertTrue(plan["blockers"][0].startswith("Acme laptop"), "named devices first")
        self.assertNoIdentifiers(plan)
        ai = fake_ai()
        ai.analyze_pmf_plan(plan)
        self.assertIn("never guess what an unnamed device is", ai.client.sent[-1]["system"])


    def test_pmf_plan_with_nothing_blocking(self):
        clients = json.loads(Path(v.CLIENTS_PATH).read_text(encoding="utf-8"))
        for mac, name in ((PRINTER, "192.0.2.9"), (PHONE, "Lab tablet")):
            clients[mac] = {"ssid": "Lab", "bssid": MINE, "rsn": True, "pmf": 1, "sec": "wpa2", "joins": 1,
                            "name": name, "match": "exact", "first_seen": self.now - 86400, "last_seen": self.now}
        self.write(v.CLIENTS_PATH, clients)
        plan = v.pmf_plan_context("Lab", now=self.now)
        self.assertEqual(plan["counts"]["ready"], 2)
        self.assertNotIn("ready_examples", plan, "ready devices gave a model something to list as blockers")
        self.assertNoIdentifiers(plan)
        self.assertNotIn("192.0.2.9", json.dumps(plan))
        ai = fake_ai()
        answer = ai.analyze_pmf_plan(plan)
        self.assertNotIn("**Blockers**", ai.client.sent[-1]["user"], "not asked of the model")
        self.assertIn("**Blockers** — None: no device seen would lose Wi-Fi.", answer)
        self.assertTrue(answer.startswith("**Readiness** — Ready for the devices seen so far"))

    def test_ip_only_names_are_known_devices(self):
        self.assertEqual(v._ai_label("192.0.2.9"), v.IP_ONLY_NAME)
        self.assertEqual(v._ai_label(""), "unnamed")
        self.assertEqual(v._ai_label("Acme laptop (192.0.2.7)"), "Acme laptop")
        self.assertEqual(ai_chat._device_name("192.0.2.9"), "known to Ragnar by IP only")


    # -- the page -----------------------------------------------------------------------

    def test_page_script_is_its_own_file(self):
        web = Path(RAGNAR_DIR) / "web"
        js = (web / "scripts" / "heimdallr.js").read_text(encoding="utf-8")
        self.assertIn("function loadHeimdallrNodes", js)
        html = (web / "index_modern.html").read_text(encoding="utf-8")
        self.assertIn('<script src="/web/scripts/heimdallr.js?v=%s" defer></script>' % v.VERSION, html,
                      "the tag's version follows heimdallr_view.VERSION, so browsers fetch a new copy")
        main = (web / "scripts" / "ragnar_modern.js").read_text(encoding="utf-8")
        self.assertNotIn("function loadHeimdallrNodes", main)
        patch = (REPO / "ragnar" / "heimdallr-nodes.patch").read_text(encoding="utf-8")
        changed = [l for l in patch.splitlines() if l.startswith(("+", "-")) and "ragnar_modern.js?v=" in l]
        self.assertEqual(changed, [], "the patch leaves Ragnar's own cache version alone; it broke on every Ragnar update")

    # -- the AI service ---------------------------------------------------------------

    def test_explain_and_plan_prompts(self):
        ai = fake_ai()
        ctx = v.ai_context("finding", ts=self.flood["ts"], detector="deauth_flood", now=self.now)
        self.assertTrue(ai.analyze_heimdallr(ctx).startswith("**Verdict**"))
        call = ai.client.sent[-1]
        self.assertEqual((call["timeout"], call["retries"]), (180.0, 1), "Ragnar's own timeout and retry")
        self.assertIn("key_facts", call["system"])
        self.assertNoIdentifiers(call["user"])
        ai.analyze_heimdallr(ctx)
        self.assertEqual(len(ai.client.sent), 1, "a repeat comes from the cache")
        answer = ai.analyze_pmf_plan(v.pmf_plan_context("Office WiFi", now=self.now))
        self.assertIn("Rollout steps", ai.client.sent[-1]["user"])
        self.assertNotIn("**Readiness**", ai.client.sent[-1]["user"], "the model no longer writes it")
        self.assertIn("No # headings", ai.client.sent[-1]["system"], "the section format is pinned")
        self.assertIn("never list\naccess point radios", ai.client.sent[-1]["user"])
        self.assertTrue(answer.startswith("**Readiness** — Not ready yet: requiring PMF now would cut off 1 device"))
        self.assertIn("**Verdict** - stand-in answer.", answer)
        self.assertNotIn("**Blockers**", ai.client.sent[-1]["user"], "Heimdallr writes Blockers")
        self.assertIn("**Blockers** —\n- Acme laptop (xx:xx:xx:cc:dd:02): Firmware or driver update, a wired "
                      "connection, a separate network left at PMF optional, or replacement.\n", answer)

    def test_posture_and_wifi_defense_unchanged_without_heimdallr(self):
        ai = fake_ai()
        base = {"total_alerts": 0, "worst": None, "by_severity": {}, "recent": []}
        ai.analyze_security_posture(dict(base))
        plain = ai.client.sent[-1]
        self.assertNotIn("Heimdallr", plain["system"] + plain["user"])
        ai.analyze_security_posture(dict(base, heimdallr=v.posture_summary(self.now)))
        rich = ai.client.sent[-1]
        self.assertEqual(rich["timeout"], plain["timeout"])
        self.assertIn("**Wi-Fi sensor**", rich["user"])
        self.assertIn('"Heimdallr Wi-Fi sensor"', rich["user"])
        wids = {"wids": {"threat": "low", "frames": 10, "counts": {}, "airspace": {}, "detections": []}}
        ai.analyze_wifi_defense(dict(wids))
        self.assertNotIn("Heimdallr", ai.client.sent[-1]["user"])
        self.assertNotIn("Heimdallr", ai.client.sent[-1]["system"])
        ai.analyze_wifi_defense(dict(wids, heimdallr=v.posture_summary(self.now)))
        self.assertIn("**Heimdallr sensor**", ai.client.sent[-1]["user"])
        # A scan made by the sensor: the AI is told what it covered and that counts can be a lower bound.
        by_sensor = {"wids": dict(wids["wids"], capture_source="Heimdallr sensor (XIAO ESP32-C5)",
                                  channels_heard=[1, 6, 11], frames_dropped=12)}
        ai.analyze_wifi_defense(by_sensor)
        self.assertIn("channels_heard", ai.client.sent[-1]["system"])
        self.assertIn("lower bound", ai.client.sent[-1]["system"])
        self.assertIn("never say those were checked", ai.client.sent[-1]["system"])
        self.assertIn('"frames_dropped": 12', ai.client.sent[-1]["user"])

    def test_report_card_grades(self):
        g = v._radio_grade
        self.assertEqual(g({"sec": "wpa3", "pmf": 2}), ("strong", []))
        self.assertEqual(g({"sec": "enterprise", "pmf": 2})[0], "strong")
        self.assertEqual(g({"sec": "enterprise", "pmf": 1})[0], "good")
        self.assertEqual(g({"sec": "wpa2", "pmf": 1, "ft": True}), ("good", ["ft"]), "802.11r is information only")
        self.assertEqual(g({"sec": "wpa2", "pmf": 0}), ("fair", ["pmf_off"]))
        self.assertEqual(g({"sec": "wpa2/wpa3", "pmf": 1}), ("good", ["transition"]),
                         "transition is never weaker than WPA2 alone")
        self.assertEqual(g({"sec": "wpa2/wpa3", "pmf": 1, "pmkid": 1})[0], "fair")
        self.assertEqual(g({"sec": "wpa3", "pmf": 2, "wps": 1})[0], "weak", "WPS on is weak, whatever else")
        self.assertEqual(g({"sec": "wpa2", "pmf": 1, "wps": 2})[1], ["wps_active"])
        self.assertEqual(g({"sec": "wpa2", "pmf": 1, "tkip": True})[0], "weak")
        self.assertEqual(g({"sec": "open", "pmf": 0})[0], "weak")
        self.assertEqual(g({"sec": "owe", "pmf": 2})[0], "good")
        self.assertEqual(g({"sec": "other"})[0], None)

    def test_pmf_readiness_says_since_when(self):
        s = v.snapshot(self.now)
        self.assertEqual(s["clients_since"], self.now - 3 * 86400)
        self.assertEqual(s["clients_total"], 2)

    def test_disassoc_to_a_never_beaconed_address(self):
        laptop, nowhere = "e0:aa:bb:00:00:0d", "22:22:22:22:22:22"
        f = {"detector": "deauth_flood", "src": laptop, "target": nowhere, "bssid": nowhere, "prot": True,
             "targets": 1}
        facts = " | ".join(v._finding_facts(f, {MINE: {"ssid": "Office WiFi"}}, {}, {}, {}, [], [], {}))
        self.assertIn("FROM a device TO xx:xx:xx:22:22:22, an address the sensor has never heard beaconing", facts)
        self.assertIn("can only disconnect that device itself", facts)
        self.assertIn("marked protected (PMF)", facts)
        self.assertIn("if they can't account for it, it stays unexplained", facts)
        for other in (dict(f, bssid=MINE, target=MINE),          # sent to a real AP: no such fact
                      dict(f, target="e0:aa:bb:00:00:0e")):       # to another device
            self.assertNotIn("never heard beaconing",
                             " | ".join(v._finding_facts(other, {MINE: {"ssid": "Office WiFi"}}, {}, {}, {},
                                                         [], [], {})))

    def test_no_sizes_tailwind_lacks(self):
        # Ragnar ships a prebuilt tailwind.css without arbitrary sizes like
        # max-h-[32rem]: the Timeline lists ignored theirs and the page grew.
        import re
        added = [l for l in (Path(__file__).resolve().parents[1] / "heimdallr-nodes.patch").read_text(
            encoding="utf-8").splitlines() if l.startswith("+") and not l.startswith("+++")]
        self.assertEqual([l for l in added if re.search(r"(?:min-|max-)?[wh]-\[", l)], [])

    def test_security_changes_shown(self):
        aps = json.loads(Path(v.APS_PATH).read_text(encoding="utf-8"))
        aps[MINE]["sec_changes"] = [{"ts": self.now - 30 * 86400, "sec": ["open", "wpa2"], "pmf": [0, 1]},
                                    {"ts": self.now - 3600, "sec": ["wpa2", "wpa2/wpa3"], "pmf": [1, 1]},
                                    {"bad": True}]
        self.write(v.APS_PATH, aps)
        row = next(a for a in v.snapshot(self.now)["aps"] if a["bssid"] == MINE)
        self.assertEqual(row["sec_changes"], [{"ts": self.now - 3600, "sec": ["wpa2", "wpa2/wpa3"], "pmf": [1, 1]}])

    def test_report_card_is_the_worst_radio(self):
        aps = json.loads(Path(v.APS_PATH).read_text(encoding="utf-8"))
        aps[MINE].update(wps=0, tkip=False, ft=False)
        second = "0c:11:22:30:44:56"
        aps[second] = {"ssid": "Office WiFi", "ch": 36, "sec": "wpa2", "pmf": 1, "wps": 1, "tkip": False}
        self.write(v.APS_PATH, aps)
        self.write(v.TRUST_PATH, {"learned": {MINE: {"ssid": "Office WiFi", "how": "learned"},
                                              second: {"ssid": "Office WiFi", "how": "same_ap"}}})
        s = v.snapshot(self.now)
        card = s["report_card"]["networks"][0]
        self.assertEqual((card["ssid"], card["radios"], card["grade"]), ("Office WiFi", 2, "weak"))
        self.assertEqual(card["issues"][0]["code"], "wps")
        self.assertEqual(card["differs"], "1 of 2 radios differ: WPS on")
        self.assertEqual(card["worst"], [second])
        self.assertIsNone(s["report_card"]["firmware_note"])
        self.assertIn("password", s["report_card"]["limits"])
        rows = {a["bssid"]: a for a in s["aps"]}
        self.assertEqual(rows[second]["issues"], ["wps"])
        self.assertEqual(rows[NEIGHBOUR]["grade"], "weak", "neighbours get badges, not a card row")
        self.assertEqual(s["issue_text"]["wps"]["label"], "WPS on")
        # the untrusted radio using the name (an evil twin) isn't part of the grade
        self.assertNotIn(NEIGHBOUR, card["worst"])
        # AI: grades are worked out here, the fixes in order
        ctx = v.report_card_context()
        self.assertEqual(ctx["kind"], "report_card")
        self.assertIn("'Office WiFi' is graded weak (1 of 2 radios differ: WPS on).", ctx["key_facts"])
        self.assertTrue(ctx["fix_order"][0].startswith("'Office WiFi': Its PIN can often be guessed"))
        self.assertNoIdentifiers(ctx)
        h = v.posture_summary(self.now)
        self.assertEqual(h["report_card"], ["'Office WiFi': weak (WPS on on 1 radio(s))"])
        c = ai_chat.compact_result("get_heimdallr", s, {})
        self.assertEqual(c["network_grades"], ["Office WiFi: weak (WPS on on 1 radio(s))"])

    def test_information_only_differences_are_not_inconsistencies(self):
        aps = json.loads(Path(v.APS_PATH).read_text(encoding="utf-8"))
        second = "0c:11:22:30:44:56"
        aps[MINE].update(wps=0, tkip=False, ft=False)
        aps[second] = {"ssid": "Office WiFi", "ch": 36, "sec": "wpa2", "pmf": 1, "wps": 0, "tkip": False, "ft": True}
        self.write(v.APS_PATH, aps)
        self.write(v.TRUST_PATH, {"learned": {MINE: {"ssid": "Office WiFi", "how": "learned"},
                                              second: {"ssid": "Office WiFi", "how": "same_ap"}}})
        card = v.snapshot(self.now)["report_card"]["networks"][0]
        self.assertEqual(card["grade"], "good")
        self.assertIsNone(card["differs"], "802.11r on one radio isn't a security difference")

    def test_report_card_with_older_firmware(self):
        card = v.snapshot(self.now)["report_card"]
        self.assertIn("0.5.0", card["firmware_note"], "no wps fields yet: say what's missing")
        self.assertEqual(card["networks"][0]["grade"], "good")

    def test_report_card_ai_answer_has_heimdallrs_grades(self):
        aps = json.loads(Path(v.APS_PATH).read_text(encoding="utf-8"))
        aps[MINE].update(wps=1)
        self.write(v.APS_PATH, aps)
        svc = ai_service.AIService.__new__(ai_service.AIService)
        svc.is_enabled = lambda: True
        svc._cache = {}
        svc._cache_get = lambda k: None
        svc._cache_set = lambda k, val: None
        svc._cache_key = lambda *a: "k"
        asked = {}

        def ask(system, user):
            asked["user"] = user
            return "**Fix first** — 1. Turn WPS off."
        svc._ask = ask
        out = svc.analyze_heimdallr(v.report_card_context())
        self.assertTrue(out.startswith("**Grades** —\n- Office WiFi: **weak** (WPS on on 1 of 1 radio(s))"), out)
        self.assertIn("**Fix first** — 1. Turn WPS off.", out)
        self.assertIn("fix_order", asked["user"])

    def test_new_detectors_get_their_own_facts(self):
        f = {"ts": self.now - 60, "severity": "high", "detector": "karma_ap", "names": 4,
             "summary": "One radio answered as 4 different network names", "src": NEIGHBOUR, "bssid": NEIGHBOUR,
             "ch": 6, "rssi": -40}
        with open(v.FINDINGS_PATH, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(f) + "\n")
        ctx = v.ai_context("finding", ts=f["ts"], detector="karma_ap", now=self.now)
        facts = " ".join(ctx["key_facts"])
        self.assertIn("used 4 different network names within a minute", facts)
        self.assertNotIn("Signal check", facts, "the deauth signal check doesn't apply")
        self.assertNotIn("PMF is", facts)

    def test_chat_tools(self):
        self.assertIn("get_heimdallr", ai_chat.TOOLS)
        self.assertIn("get_heimdallr_device", ai_chat.TOOLS)
        c = ai_chat.compact_result("get_heimdallr", v.snapshot(self.now), {"network": "Office WiFi"})
        self.assertEqual(c["your_networks"], ["Office WiFi"])
        self.assertTrue(c["pmf_devices"])
        self.assertNoIdentifiers(c)
        d = ai_chat.compact_result("get_heimdallr_device", v.timeline(LAPTOP), {"device": "acme"})
        self.assertTrue(d["matched"])
        self.assertEqual(len(d["events_newest_first"]), 3)


if __name__ == "__main__":
    unittest.main()
