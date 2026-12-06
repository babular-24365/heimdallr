"""The update check: manifest parsing, version states, Ragnar compatibility,
the background checker and the printed advice. No network: fetches are faked."""

import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from heimdallr_bridge import __version__, report, service, updates  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
NOW = 1795876659.0
MIN = "456dd8d5836ef675875b4d345c40971d53951cf8"


def manifest(**over):
    doc = {"schema": 1, "bridge": "9.0.0", "patch": "9.1.0", "firmware": "0.7.0", "ragnar_min": MIN}
    doc.update(over)
    return json.dumps(doc).encode()


class ReleaseFileTest(unittest.TestCase):
    """release.json in the repository is what every installed bridge reads."""

    def test_release_json_matches_the_code(self):
        latest = updates.parse_manifest((ROOT / "release.json").read_bytes())
        self.assertEqual(latest["bridge"], __version__, "bump release.json with the bridge")
        patch = (ROOT / "ragnar" / "heimdallr-nodes.patch").read_text(encoding="utf-8")
        self.assertTrue("+VERSION = '%s'" % latest["patch"] in patch, "bump release.json with the patch")
        cmake = (ROOT / "firmware" / "CMakeLists.txt").read_text(encoding="utf-8")
        fw = cmake.split('set(PROJECT_VER "')[1].split('"')[0]
        self.assertLessEqual(updates.version_tuple(latest["firmware"]), updates.version_tuple(fw),
                             "release.json names a firmware the source hasn't reached")

    def test_the_address_is_fixed_https_on_the_project_repo(self):
        self.assertEqual(updates.MANIFEST_URL,
                         "https://raw.githubusercontent.com/babular-24365/heimdallr/main/release.json")


class ManifestTest(unittest.TestCase):
    def test_good(self):
        self.assertEqual(updates.parse_manifest(manifest()),
                         {"bridge": "9.0.0", "patch": "9.1.0", "firmware": "0.7.0", "ragnar_min": MIN})

    def test_rejects_bad_input(self):
        for bad in (b"not json", b"[]", manifest(schema=2), manifest(bridge="latest"),
                    manifest(patch="1.2"), manifest(firmware=None), manifest(ragnar_min="456dd8d"),
                    manifest(ragnar_min="; rm -rf /" + "0" * 30), b" " * (updates.MAX_BYTES + 1)):
            with self.assertRaises(ValueError, msg=bad[:40]):
                updates.parse_manifest(bad)

    def test_extra_fields_are_dropped(self):
        got = updates.parse_manifest(manifest(url="https://example.invalid/evil.bin"))
        self.assertNotIn("url", got)


class StateTest(unittest.TestCase):
    def test_compare(self):
        self.assertEqual(updates.compare("0.15.0", "0.15.0"), "current")
        self.assertEqual(updates.compare("0.9.9", "0.15.0"), "update", "numeric, not text, order")
        self.assertEqual(updates.compare("0.16.0", "0.15.0"), "ahead")
        self.assertEqual(updates.compare(None, "0.15.0"), "unknown")

    def result(self, patch="9.1.0", has_min=True, fw="0.7.0", bridge="9.0.0"):
        return {"installed": {"bridge": bridge, "patch": patch, "firmware": fw},
                "latest": updates.parse_manifest(manifest()), "ragnar": {"commit": "abc1234", "has_min": has_min}}

    def test_states(self):
        self.assertEqual(updates.states(self.result()),
                         {"bridge": "current", "patch": "current", "firmware": "current"})
        self.assertEqual(updates.states(self.result(patch="0.15.3"))["patch"], "update")
        self.assertEqual(updates.states(self.result(patch=None))["patch"], "missing")
        self.assertEqual(updates.states(self.result(fw=None))["firmware"], "unknown")

    def test_old_ragnar_needs_updating_first(self):
        self.assertEqual(updates.states(self.result(patch="0.15.2", has_min=False))["patch"], "needs_ragnar")
        self.assertEqual(updates.states(self.result(patch=None, has_min=False))["patch"], "needs_ragnar")
        self.assertEqual(updates.states(self.result(has_min=False))["patch"], "current",
                         "an applied current patch is fine whatever Ragnar says")
        self.assertEqual(updates.states(self.result(patch="0.15.2", has_min=None))["patch"], "update",
                         "can't tell: don't claim Ragnar is too old")


class RagnarStateTest(unittest.TestCase):
    def test_commit_and_ancestry(self):
        calls = []
        out = lambda cmd: calls.append(cmd) or "abc1234"
        self.assertEqual(updates.ragnar_state("/r", MIN, rc=lambda cmd: 0, out=out),
                         {"commit": "abc1234", "has_min": True})
        self.assertIn("safe.directory=/r", calls[0])
        self.assertEqual(updates.ragnar_state("/r", MIN, rc=lambda cmd: 1, out=out)["has_min"], False)
        self.assertEqual(updates.ragnar_state("/r", MIN, rc=lambda cmd: 128, out=out)["has_min"], False,
                         "a commit the clone doesn't have yet: Ragnar is older")
        self.assertEqual(updates.ragnar_state("/r", MIN, rc=lambda cmd: None, out=out)["has_min"], None)

    def test_no_repository(self):
        self.assertEqual(updates.ragnar_state("/r", MIN, rc=lambda c: 0, out=lambda c: None),
                         {"commit": None, "has_min": None})
        self.assertEqual(updates.ragnar_state("", MIN), {"commit": None, "has_min": None})

    def test_patch_version(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertIsNone(updates.patch_version(d))
            Path(d, "heimdallr_view.py").write_text("x = 1\n")
            self.assertEqual(updates.patch_version(d), "")
            Path(d, "heimdallr_view.py").write_text("import os\n\nVERSION = '0.15.3'\n")
            self.assertEqual(updates.patch_version(d), "0.15.3")


class CheckTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = service.load_config(None)
        self.cfg.update(ragnar_dir=self.tmp.name, updates_file=os.path.join(self.tmp.name, "updates.json"))

    def tearDown(self):
        self.tmp.cleanup()

    def test_good_check(self):
        r = updates.check(self.cfg, "0.6.0", now=NOW, fetcher=lambda url: manifest(),
                          rc=lambda c: 0, out=lambda c: "abc1234")
        self.assertTrue(r["ok"])
        self.assertEqual(r["installed"], {"bridge": __version__, "patch": None, "firmware": "0.6.0"})
        self.assertEqual(r["ragnar"], {"commit": "abc1234", "has_min": True})
        self.assertEqual(updates.states(r)["firmware"], "update")

    def test_failure_keeps_the_last_good_answer(self):
        good = updates.check(self.cfg, None, now=NOW, fetcher=lambda url: manifest(),
                             rc=lambda c: 0, out=lambda c: "abc1234")

        def down(url):
            raise OSError("Name or service not known")
        r = updates.check(self.cfg, None, now=NOW + 3600, fetcher=down, previous=good,
                          rc=lambda c: 0, out=lambda c: "abc1234")
        self.assertFalse(r["ok"])
        self.assertIn("couldn't reach GitHub", r["error"])
        self.assertEqual(r["latest"], good["latest"])
        self.assertEqual(r["latest_checked"], round(NOW))
        r2 = updates.check(self.cfg, None, now=NOW, fetcher=down)
        self.assertIsNone(r2["latest"])

    def test_save_and_report_line(self):
        r = updates.check(self.cfg, "0.7.0", now=NOW, fetcher=lambda url: manifest(),
                          rc=lambda c: 0, out=lambda c: "abc1234")
        updates.save(self.cfg["updates_file"], r)
        line = report._update_line(self.cfg, NOW + 7200)
        self.assertIn("latest bridge 9.0.0, patch 9.1.0, firmware 0.7.0", line)
        self.assertIn("update: bridge, patch", line)
        self.assertIn("2 h ago", line)
        self.cfg["check_updates"] = False
        self.assertIn("automatic checks off", report._update_line(self.cfg, NOW))
        os.remove(self.cfg["updates_file"])
        self.assertTrue(report._update_line(self.cfg, NOW).startswith("not run yet"))


class DescribeTest(unittest.TestCase):
    def text(self, **kw):
        base = {"ok": True, "installed": {"bridge": "9.0.0", "patch": "9.1.0", "firmware": "0.7.0"},
                "latest": updates.parse_manifest(manifest()), "ragnar": {"commit": "abc1234", "has_min": True}}
        base["installed"].update(kw.pop("installed", {}))
        base.update(kw)
        return "\n".join(updates.describe(base, "/home/ragnar/Ragnar", now=NOW))

    def test_up_to_date(self):
        t = self.text()
        self.assertIn("Everything is up to date.", t)
        self.assertNotIn("git pull", t)

    def test_bridge_and_patch(self):
        t = self.text(installed={"bridge": "0.14.3", "patch": "0.15.3"})
        self.assertIn("cd ~/heimdallr && git pull", t)
        self.assertIn("sudo bash install.sh", t)
        self.assertIn("swap the Ragnar patch", t)

    def test_patch_missing_after_ragnar_update(self):
        t = self.text(installed={"patch": None})
        self.assertIn("NOT APPLIED", t)
        self.assertIn("Heimdallr tab is missing", t)
        self.assertNotIn("install.sh", t)

    def test_ragnar_too_old(self):
        t = self.text(installed={"patch": "0.15.2"}, ragnar={"commit": "1e268de", "has_min": False})
        self.assertIn("needs Ragnar 456dd8d or newer", t)
        self.assertNotIn("swap the Ragnar patch", t)

    def test_firmware(self):
        t = self.text(installed={"firmware": "0.6.0"})
        self.assertIn("https://babular-24365.github.io/heimdallr/flasher/", t)
        self.assertIn("Erase everything first", t)

    def test_failed_with_and_without_a_last_answer(self):
        t = self.text(ok=False, error="couldn't reach GitHub: timed out", latest_checked=NOW - 7200)
        self.assertIn("Update check failed", t)
        self.assertIn("2 h ago", t)
        t = self.text(ok=False, error="couldn't reach GitHub: timed out", latest=None)
        self.assertEqual(t, "Update check failed: couldn't reach GitHub: timed out")


class CheckerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "updates.json")
        self.t = [NOW]
        self.calls = []

        def fake(cfg, fw, now=None, previous=None, sensor=None):
            self.calls.append((fw, now) if sensor is None else (fw, now, sensor))
            return {"checked": round(now), "ok": True, "installed": {}, "latest": None}
        self.checker = updates.UpdateChecker(self.path, clock=lambda: self.t[0], checker=fake)
        self.cfg = service.load_config(None)

    def tearDown(self):
        self.tmp.cleanup()

    def poll(self, cfg=None):
        started = self.checker.poll(cfg or self.cfg, "0.7.0")
        if started:
            self.checker._thread.join(5)
        return started

    def test_first_check_after_a_minute_then_every_6_hours(self):
        self.assertFalse(self.poll())
        self.t[0] += updates.FIRST_CHECK_S
        self.assertTrue(self.poll())
        self.assertEqual(self.calls, [("0.7.0", NOW + updates.FIRST_CHECK_S)])
        self.assertTrue(Path(self.path).exists())
        self.t[0] += 3600
        self.assertFalse(self.poll())
        self.t[0] += updates.CHECK_EVERY_S
        self.assertTrue(self.poll())

    def test_off_means_only_the_button(self):
        self.cfg["check_updates"] = False
        self.t[0] += updates.CHECK_EVERY_S
        self.assertFalse(self.poll())
        self.cfg["update_check_request"] = {"at": round(self.t[0])}
        self.assertTrue(self.poll(), "the button works with automatic checks off")
        self.t[0] += 600
        self.assertFalse(self.poll(), "one request, one check")

    def test_button_pressed_twice_quickly(self):
        self.cfg["update_check_request"] = {"at": round(self.t[0]) + 1}
        self.t[0] += 1
        self.assertTrue(self.poll())
        self.cfg["update_check_request"] = {"at": round(self.t[0]) + 2}
        self.t[0] += 2
        self.assertFalse(self.poll(), "within MIN_GAP_S: wait")
        self.t[0] += updates.MIN_GAP_S
        self.assertTrue(self.poll(), "then answered")

    def test_failed_check_retries_sooner(self):
        def failing(cfg, fw, now=None, previous=None, sensor=None):
            return {"checked": round(now), "ok": False, "error": "offline", "latest": None}
        self.checker.checker = failing
        self.t[0] += updates.FIRST_CHECK_S
        self.assertTrue(self.poll())
        self.t[0] += updates.RETRY_S
        self.assertTrue(self.poll())

    def test_remembers_the_last_check_across_restarts(self):
        Path(self.path).write_text(json.dumps({"checked": round(NOW)}))
        c = updates.UpdateChecker(self.path, clock=lambda: NOW + 5, checker=lambda *a, **k: {})
        c.poll(dict(self.cfg, update_check_request={"at": round(NOW) - 100}), None)
        self.assertFalse(c.busy(), "a request older than the last check is already answered")


if __name__ == "__main__":
    unittest.main()
