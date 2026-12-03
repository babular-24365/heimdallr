"""Evil twins on networks that aren't yours (DESIGN 12.10).

    RAGNAR_DIR=/path/to/Ragnar python -m unittest discover -s ragnar/tests

Wi-Fi Defense's Trust current APs trusts every network it hears, so a
neighbour's radio it hadn't heard yet reads as a critical evil twin. With
Heimdallr's list of your networks set, that becomes a warning. Made-up MACs.
"""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

RAGNAR_DIR = os.environ.get("RAGNAR_DIR")
if RAGNAR_DIR:
    sys.path.insert(0, RAGNAR_DIR)
    import heimdallr_capture as hc  # noqa: E402
    import heimdallr_view as hv  # noqa: E402
    import pineap_watch  # noqa: E402
    import halehound_watch  # noqa: E402
    import wifi_defense as wd  # noqa: E402

BC = "ff:ff:ff:ff:ff:ff"


def beacon(src, ssid, ch=6):
    return {"kind": "beacon", "src": src, "dst": BC, "bssid": src, "ssid": ssid, "channel": ch,
            "rssi": -60, "reason": None, "protected": False, "ts": 0.0, "security": "WPA2/3"}


BASELINE = {"HomeNet": ["00:1b:2c:3d:4e:01"], "NextDoor": ["00:6a:7b:8c:9d:01"]}


def scan(*extra):
    events = [beacon("00:1b:2c:3d:4e:01", "HomeNet"), beacon("00:6a:7b:8c:9d:01", "NextDoor")]
    return wd.analyze(events + list(extra), baseline=BASELINE)


def twins(result):
    return {d["ssid"]: d for d in result["detections"] if d["type"] == "rogue_ap"
            and d["severity"] in ("evil_twin", "neighbour_twin")}


@unittest.skipUnless(RAGNAR_DIR, "set RAGNAR_DIR to a patched Ragnar checkout")
class NeighbourTwinTest(unittest.TestCase):
    def test_a_neighbours_new_radio_is_a_warning(self):
        res = hc.mark_neighbour_twins(scan(beacon("00:6a:7b:8c:9d:02", "NextDoor", 11)), ["HomeNet"])
        d = twins(res)["NextDoor"]
        self.assertEqual(d["severity"], "neighbour_twin")
        self.assertIn("isn't one of your networks", d["detail"])
        self.assertIn("If you can't identify it, treat it as an evil twin", d["detail"])
        self.assertEqual(res["threat"], "warning")

    def test_your_network_stays_critical(self):
        res = hc.mark_neighbour_twins(scan(beacon("02:99:88:77:66:55", "HomeNet", 11),
                                           beacon("00:6a:7b:8c:9d:02", "NextDoor", 11)), ["HomeNet"])
        self.assertEqual(twins(res)["HomeNet"]["severity"], "evil_twin")
        self.assertEqual(twins(res)["NextDoor"]["severity"], "neighbour_twin")
        self.assertEqual(res["threat"], "critical")

    def test_without_your_networks_nothing_changes(self):
        res = hc.mark_neighbour_twins(scan(beacon("00:6a:7b:8c:9d:02", "NextDoor", 11)), [])
        self.assertEqual(twins(res)["NextDoor"]["severity"], "evil_twin")
        self.assertEqual(res["threat"], "critical")

    def test_reads_your_networks_from_heimdallr(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "heimdallr.json"
            path.write_text(json.dumps({"own_ssids": ["HomeNet"]}))
            saved, hv.CONFIG_PATH = hv.CONFIG_PATH, str(path)
            try:
                res = hc.mark_neighbour_twins(scan(beacon("00:6a:7b:8c:9d:02", "NextDoor", 11)))
                self.assertEqual(twins(res)["NextDoor"]["severity"], "neighbour_twin")
                hv.CONFIG_PATH = str(Path(tmp) / "missing.json")
                res = hc.mark_neighbour_twins(scan(beacon("00:6a:7b:8c:9d:02", "NextDoor", 11)))
                self.assertEqual(twins(res)["NextDoor"]["severity"], "evil_twin")
            finally:
                hv.CONFIG_PATH = saved

    def test_errors_pass_through(self):
        self.assertEqual(hc.mark_neighbour_twins({"error": "x"}, ["HomeNet"]), {"error": "x"})

    def test_scores_like_a_duplicate_ssid(self):
        self.assertEqual(wd._SEV_RANK["neighbour_twin"], 2)
        self.assertEqual(pineap_watch._RF_WEIGHTS[("rogue_ap", "neighbour_twin")],
                         pineap_watch._RF_WEIGHTS[("rogue_ap", "duplicate_ssid")])
        self.assertNotIn(("rogue_ap", "neighbour_twin"), halehound_watch._WIFI_WEIGHTS)
        self.assertNotIn(("rogue_ap", "duplicate_ssid"), halehound_watch._WIFI_WEIGHTS)

    def test_both_scan_paths_use_it(self):
        src = Path(RAGNAR_DIR, "wifi_defense.py").read_text(encoding="utf-8")
        self.assertIn("heimdallr_capture.note_deep_cards(heimdallr_capture.mark_neighbour_twins(result))", src)
        self.assertIn("return note_deep_cards(mark_neighbour_twins(result), raw)",
                      Path(RAGNAR_DIR, "heimdallr_capture.py").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
