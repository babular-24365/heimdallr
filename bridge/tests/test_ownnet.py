"""Your own networks: trust learning, evil twins, live reload, channel focus. Made-up MACs."""

import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from heimdallr_bridge import service  # noqa: E402
from heimdallr_bridge.aps import ApBook  # noqa: E402
from heimdallr_bridge.outputs import StatusFile  # noqa: E402
from heimdallr_bridge.ownnet import OwnNetworks  # noqa: E402

MINE_A = "0a:11:22:33:44:01"     # one of my APs
MINE_B = "0a:11:22:33:44:02"     # another radio of the same AP (same first five bytes)
TWIN = "0e:99:88:77:66:55"       # stranger broadcasting my network name


def ap(bssid, ssid="Office WiFi", ch=36, sec="wpa2", pmf=1):
    return {"t": "ap", "bssid": bssid, "ssid": ssid, "hidden": False, "ch": ch, "rssi": -60,
            "sec": sec, "pmf": pmf, "why": "new"}


class Clock:
    def __init__(self):
        self.t = 1795876659.0

    def __call__(self):
        return self.t


class Mem:
    def __init__(self):
        self.items = []

    def write(self, r):
        self.items.append(r)

    def close(self):
        pass


class OwnNetworksTest(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmp.cleanup()

    def own(self, path=None):
        return OwnNetworks(path, clock=self.clock, learn_s=900, realert_s=3600)

    def test_known_radios_trusted_and_learning_window(self):
        o = self.own()
        o.configure(["Office WiFi"], [], {MINE_A: {"ssid": "Office WiFi"}, TWIN: {"ssid": "Other"}})
        self.assertTrue(o.is_trusted(MINE_A))
        self.assertIsNone(o.check(ap("0c:00:00:00:00:01")))       # heard while learning
        self.assertTrue(o.is_trusted("0c:00:00:00:00:01"))
        self.assertIn("Office WiFi", o.learning())

    def test_after_learning_same_ap_is_low_and_stranger_is_evil_twin(self):
        o = self.own()
        o.configure(["Office WiFi"], [], {MINE_A: {"ssid": "Office WiFi"}})
        self.clock.t += 901
        self.assertEqual(o.check(ap(MINE_B))["kind"], "same_ap")
        self.assertTrue(o.is_trusted(MINE_B))
        self.assertEqual(o.check(ap(TWIN))["kind"], "evil_twin")
        self.assertFalse(o.is_trusted(TWIN))
        self.assertIsNone(o.check(ap(TWIN)))                         # not repeated within the hour
        self.clock.t += 3601
        self.assertEqual(o.check(ap(TWIN))["kind"], "evil_twin")
        self.assertIsNone(o.check(ap(TWIN, ssid="Neighbour")))      # not my network

    def test_manual_trust_and_removing_a_network(self):
        o = self.own()
        o.configure(["Office WiFi"], [TWIN.upper()], {MINE_A: {"ssid": "Office WiFi"}})
        self.clock.t += 901
        self.assertIsNone(o.check(ap(TWIN)))
        o.configure([], [], {})
        self.assertFalse(o.is_trusted(MINE_A))
        self.assertIsNone(o.check(ap("0c:00:00:00:00:09")))

    def test_untrust_marks_a_radio_as_not_mine(self):
        o = self.own()
        o.configure(["Office WiFi"], [], {MINE_A: {"ssid": "Office WiFi"}, TWIN: {"ssid": "Office WiFi"}})
        self.assertTrue(o.is_trusted(TWIN))                          # was there when the network was added
        o.configure(["Office WiFi"], [], {}, distrusted_bssids=[TWIN])
        self.assertFalse(o.is_trusted(TWIN))
        self.assertEqual(o.check(ap(TWIN))["kind"], "evil_twin")    # alerts even while learning
        o2 = self.own()
        o2.configure(["Office WiFi"], [], {TWIN: {"ssid": "Office WiFi"}}, distrusted_bssids=[TWIN])
        self.assertFalse(o2.is_trusted(TWIN))                        # never trusted in the first place

    def test_persistence_and_channels(self):
        path = os.path.join(self.tmp.name, "trusted.json")
        o = self.own(path)
        o.configure(["Office WiFi"], [], {MINE_A: {"ssid": "Office WiFi"}})
        o.restore_channels = [1, 6, 11]
        o.mark_dirty()
        o.save()
        o2 = self.own(path).load()
        self.assertTrue(o2.is_trusted(MINE_A))
        self.assertEqual(o2.restore_channels, [1, 6, 11])
        o2.configure(["Office WiFi"], [], {})             # same network: no new learning window
        self.clock.t += 901
        self.assertEqual(o2.check(ap(TWIN))["kind"], "evil_twin")
        self.assertEqual(o2.channels({MINE_A: {"ch": 149}, TWIN: {"ch": 6}}), [149])


class BridgeOwnNetworksTest(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()

    def bridge(self, **cfg_over):
        cfg = service.load_config(None)
        cfg.update(cfg_over)
        self.findings = Mem()
        aps = ApBook(None, clock=self.clock)
        aps.learn(ap(MINE_A))
        own = OwnNetworks(None, clock=self.clock, learn_s=900)
        b = service.Bridge(cfg, self.findings, Mem(), StatusFile(None), None, wall=self.clock, aps=aps, own=own)
        self.sent = []
        b.send = self.sent.append
        return b

    def test_evil_twin_finding(self):
        b = self.bridge(own_ssids=["Office WiFi"])
        self.clock.t += 901
        b.handle(ap(TWIN, sec="open"))
        f = self.findings.items[-1]
        self.assertEqual((f["severity"], f["detector"], f["src"], f["target"]), ("high", "evil_twin", TWIN, "Office WiFi"))
        self.assertIn("open, PMF optional (yours: wpa2, PMF optional)", f["summary"])
        self.assertIn("click Trust on it in Heimdallr Nodes > Access Points", f["summary"])   # not Settings
        self.assertIn("If you can't account for it, treat it as an impersonator", f["summary"])
        b.handle(ap("0e:99:88:77:66:56", pmf=0))
        self.assertIn("wpa2, no PMF (yours: wpa2, PMF optional)", self.findings.items[-1]["summary"])
        b.handle(ap(MINE_B))
        self.assertEqual(self.findings.items[-1]["detector"], "own_ap_new_radio")
        self.assertEqual(self.findings.items[-1]["severity"], "low")

    def test_downgrade_then_clone(self):
        b = self.bridge(own_ssids=["Office WiFi"])
        self.clock.t += 901
        b.handle(dict(ap(MINE_A, pmf=0), why="changed"))
        f = self.findings.items[-1]
        self.assertEqual((f["detector"], f["severity"], f["src"]), ("own_ap_downgrade", "high", MINE_A))
        self.assertIn("wpa2, no PMF (was wpa2, PMF optional)", f["summary"])
        self.assertEqual(f["was"], {"sec": "wpa2", "pmf": 1, "ch": 36})
        self.clock.t += 5
        b.handle(dict(ap(MINE_A), why="changed"))                 # back again: two transmitters
        f = self.findings.items[-1]
        self.assertEqual((f["detector"], f["severity"]), ("own_ap_clone", "high"))
        self.assertIn("keeps switching between wpa2, no PMF on ch 36 and wpa2, PMF optional on ch 36", f["summary"])
        n = len(self.findings.items)
        for _ in range(4):                                          # keeps flipping: no repeat within the hour
            self.clock.t += 5
            b.handle(dict(ap(MINE_A, pmf=0), why="changed"))
            self.clock.t += 5
            b.handle(dict(ap(MINE_A), why="changed"))
        self.assertEqual(len(self.findings.items), n)

    def test_channel_clone_and_normal_channel_change(self):
        b = self.bridge(own_ssids=["Office WiFi"])
        b.handle(dict(ap(MINE_A, ch=40), why="changed"))           # auto channel: nothing
        self.assertEqual(self.findings.items, [])
        self.clock.t += 601
        b.handle(dict(ap(MINE_A, ch=36), why="changed"))           # back after 10 min: still normal
        self.assertEqual(self.findings.items, [])
        self.clock.t += 5
        b.handle(dict(ap(MINE_A, ch=40), why="changed"))           # back within seconds: clone
        self.assertEqual(self.findings.items[-1]["detector"], "own_ap_clone")

    def test_upgrade_is_low_and_neighbours_ignored(self):
        b = self.bridge(own_ssids=["Office WiFi"])
        b.handle(dict(ap(MINE_A, sec="wpa3", pmf=2), why="changed"))
        f = self.findings.items[-1]
        self.assertEqual((f["detector"], f["severity"]), ("own_ap_settings", "low"))
        n = len(self.findings.items)
        b.aps.learn(ap(TWIN, ssid="Neighbour"))
        b.handle(dict(ap(TWIN, ssid="Neighbour", sec="open", pmf=0), why="changed"))
        self.assertEqual(len(self.findings.items), n)

    def test_apply_config_live(self):
        b = self.bridge()
        b.handle(ap(TWIN))
        self.assertEqual(self.findings.items, [])                 # no own networks yet
        cfg = service.load_config(None)
        cfg.update(own_ssids=["Office WiFi"])
        cfg["alerts"]["profile"] = "troubleshoot"
        b.apply_config(cfg)
        self.assertEqual(b.rules.cfg["profile"], "troubleshoot")
        self.assertEqual(b.status["own_ssids"], ["Office WiFi"])
        self.assertTrue(b.own.is_trusted(MINE_A))
        self.assertTrue(b.own.is_trusted(TWIN))                    # already known when the network was added


    def test_forget_old_radios(self):
        b = self.bridge(own_ssids=["Office WiFi"])                  # MINE_A learned and trusted at t=0
        self.clock.t += 3600
        b.aps.learn(ap(TWIN, ssid=""))                               # a hidden radio, heard an hour later
        self.clock.t += 7200                                         # MINE_A silent for 3 h, TWIN for 2 h
        b.aps.learn(ap(MINE_B))                                      # still on air
        cfg = dict(b.cfg, forget_request={"older_than_s": 5400, "at": self.clock.t})
        b.apply_config(cfg)
        self.assertEqual(sorted(b.aps.all()), [MINE_B], "radios unheard for 90 min are gone")
        self.assertEqual((b.status["last_forget"]["removed"], b.status["aps_known"]), (2, 1))
        self.assertTrue(b.own.is_trusted(MINE_A), "learned trust is kept: no evil twin if it comes back")
        self.clock.t += 3600
        b.apply_config(cfg)                                          # applied again, e.g. after a restart
        self.assertEqual(sorted(b.aps.all()), [MINE_B], "counted from the request: nothing heard since goes")
        self.assertEqual(b.status["last_forget"]["removed"], 2, "the result stays")
        b.apply_config(dict(cfg, forget_request={"older_than_s": 60, "at": self.clock.t}))
        self.assertEqual(sorted(b.aps.all()), [MINE_B], "under 10 minutes is refused")


    def test_start_fresh(self):
        b = self.bridge(own_ssids=["Office WiFi"])                  # MINE_A learned at t=0
        self.clock.t += 901                                          # learning window over
        b.handle(ap(TWIN))                                           # evil twin alerted
        b.clients.learn({"mac": "3c:00:00:00:00:01", "ssid": "Office WiFi", "bssid": MINE_A, "rsn": True, "pmf": 1})
        cfg = dict(b.cfg, fresh_request={"at": self.clock.t})
        b.apply_config(cfg)
        self.assertEqual((len(b.aps), len(b.clients)), (0, 0))
        self.assertFalse(b.own.is_trusted(MINE_A), "learned trust cleared")
        self.assertEqual(list(b.own.learning()), ["Office WiFi"], "the learning window is open again")
        self.assertIn("last_fresh", b.status)
        n = len(self.findings.items)
        self.clock.t += 300
        b.handle(dict(ap(MINE_A), why="refresh"))                    # re-reported within the window
        self.assertTrue(b.own.is_trusted(MINE_A), "learned again, not alerted")
        self.assertEqual(len(self.findings.items), n)
        b.apply_config(cfg)                                          # same request again, e.g. after a restart
        self.assertEqual(len(b.aps), 1, "carried out once only")
        self.assertTrue(b.own.is_trusted(MINE_A))


    # -- firmware 0.4.0: restarts, ages and the signal baseline --------------------

    def test_gone_and_back_mark_a_restart(self):
        b = self.bridge(own_ssids=["Office WiFi"])
        self.clock.t += 901
        b.handle(dict(ap(MINE_A), why="refresh", rssi_avg=-58, rssi_dev=2, rssi_n=40, age_ms=0))
        a = b.aps.get(MINE_A)
        self.assertEqual((a["rssi_avg"], a["rssi_dev"], a["rssi_n"]), (-58, 2, 40), "baseline kept")
        heard = self.clock.t
        self.clock.t += 25
        self.assertEqual(b.handle(dict(ap(MINE_A), why="gone", age_ms=20000)), [], "a silent radio isn't checked")
        a = b.aps.get(MINE_A)
        self.assertEqual(a["gone_since"], round(heard + 5))
        self.assertEqual(a["last_seen"], round(heard + 5), "gone doesn't count as heard")
        self.clock.t += 60
        b.handle(dict(ap(MINE_A), why="back", down_ms=80000, age_ms=0))
        a = b.aps.get(MINE_A)
        self.assertNotIn("gone_since", a)
        self.assertEqual(a["restarts"][-1], {"down": round(self.clock.t - 80), "up": round(self.clock.t)})
        self.assertEqual(self.findings.items, [], "a restart alone isn't a finding")

    def test_findings_right_after_a_restart_say_so(self):
        b = self.bridge(own_ssids=["Office WiFi"])
        self.clock.t += 901
        b.handle(dict(ap(MINE_A), why="gone", age_ms=20000))
        self.clock.t += 30
        b.handle(dict(ap(MINE_A, pmf=0), why="back", down_ms=50000, age_ms=0))   # boots with default settings
        f = self.findings.items[-1]
        self.assertEqual((f["detector"], f["severity"]), ("own_ap_downgrade", "high"), "still reported")
        self.assertIn("This AP restarted: it was silent for 50 s and came back 0 s ago", f["summary"])
        self.assertEqual(f["ap_restart"]["state"], "back")
        self.clock.t += 600                                          # long after: a downgrade is just a downgrade
        b.handle(dict(ap(MINE_A, pmf=1), why="changed"))
        b.handle(dict(ap(MINE_A, pmf=0), why="changed"))
        self.assertNotIn("restarted", self.findings.items[-1]["summary"])

    def test_dump_and_ages(self):
        b = self.bridge()
        b.handle(dict(ap("0a:11:22:33:44:99"), why="dump_gone", age_ms=120000))
        self.assertIsNone(b.aps.get("0a:11:22:33:44:99"), "a gone radio isn't learned from a dump")
        self.clock.t += 100
        b.handle(dict(ap(MINE_B), why="dump", age_ms=30000))
        self.assertEqual(b.aps.get(MINE_B)["last_seen"], round(self.clock.t - 30), "last heard from the age")

    def test_start_fresh_asks_for_the_table(self):
        b = self.bridge(own_ssids=["Office WiFi"])
        b.apply_config(dict(b.cfg, fresh_request={"at": self.clock.t}))
        self.assertIn({"cmd": "aps"}, self.sent, "the list refills at once")

    def test_channel_focus_and_restore(self):
        b = self.bridge(own_ssids=["Office WiFi"], focus_own_channels=True)
        b.handle({"t": "cfg", "channels": [1, 6, 11, 36]})
        self.assertEqual(self.sent[-1], {"cmd": "set", "channels": [36]})
        self.assertEqual(b.own.restore_channels, [1, 6, 11, 36])
        b.handle({"t": "cfg", "channels": [36]})                   # node confirms; nothing more sent
        self.assertEqual(len(self.sent), 1)
        cfg = dict(b.cfg, focus_own_channels=False)
        b.apply_config(cfg)
        self.assertEqual(self.sent[-1], {"cmd": "set", "channels": [1, 6, 11, 36]})
        self.assertIsNone(b.own.restore_channels)

    def test_sweep_follows_focus_and_the_switch(self):
        b = self.bridge(own_ssids=["Office WiFi"], focus_own_channels=True)
        b.handle({"t": "cfg", "channels": [1, 6, 11, 36], "sweep_s": 0})
        self.assertIn({"cmd": "set", "sweep_s": service.SWEEP_S}, self.sent, "focus on: sweep by default")
        self.assertEqual(b.status["sweep_s"], service.SWEEP_S)
        n = len(self.sent)
        b.handle({"t": "cfg", "channels": [36], "sweep_s": service.SWEEP_S})   # node confirms
        self.assertEqual(len(self.sent), n, "nothing more sent")
        b.apply_config(dict(b.cfg, focus_sweep=False))
        self.assertEqual(self.sent[-1], {"cmd": "set", "sweep_s": 0}, "the switch turns it off")
        b.handle({"t": "cfg", "channels": [36], "sweep_s": 0})
        b.apply_config(dict(b.cfg, focus_sweep=True))
        self.assertEqual(self.sent[-1], {"cmd": "set", "sweep_s": service.SWEEP_S})
        b.handle({"t": "cfg", "channels": [36], "sweep_s": service.SWEEP_S})
        b.apply_config(dict(b.cfg, focus_own_channels=False))
        self.assertIn({"cmd": "set", "sweep_s": 0}, self.sent[-2:], "no focus: no sweep")
        self.assertIn({"cmd": "set", "channels": [1, 6, 11, 36]}, self.sent[-2:])

    def test_no_sweep_commands_to_older_firmware(self):
        b = self.bridge(own_ssids=["Office WiFi"], focus_own_channels=True)
        b.handle({"t": "cfg", "channels": [1, 6, 11, 36]})          # 0.4.0: no sweep_s in cfg
        self.assertEqual(self.sent, [{"cmd": "set", "channels": [36]}])
        self.assertIsNone(b.status["sweep_s"])

    def test_no_sweep_without_focus(self):
        b = self.bridge(own_ssids=["Office WiFi"])
        b.handle({"t": "cfg", "channels": [1, 6, 11, 36], "sweep_s": 0})
        self.assertEqual(self.sent, [])
        b.handle({"t": "cfg", "channels": [1, 6, 11, 36], "sweep_s": 10})   # left on by an earlier run
        self.assertEqual(self.sent, [{"cmd": "set", "sweep_s": 0}])

    def test_no_focus_without_a_node(self):
        b = self.bridge(own_ssids=["Office WiFi"], focus_own_channels=True)
        b.send = None
        b.handle({"t": "cfg", "channels": [1, 6]})
        self.assertEqual(self.sent, [])

    def test_config_watcher_reloads_on_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "heimdallr.json")
            Path(path).write_text(json.dumps({"alerts": {"profile": "alert"}}))
            b = self.bridge()
            w = service.ConfigWatcher(path, every_s=0)
            Path(path).write_text(json.dumps({"alerts": {"profile": "off"}, "own_ssids": ["Office WiFi"]}))
            st = os.stat(path)
            os.utime(path, (st.st_atime, st.st_mtime + 5))
            w.poll(b)
            self.assertEqual(b.rules.cfg["profile"], "off")
            Path(path).write_text("{ not json")
            os.utime(path, (st.st_atime, st.st_mtime + 10))
            w.poll(b)                                              # bad file: keeps the old config
            self.assertEqual(b.rules.cfg["profile"], "off")


if __name__ == "__main__":
    unittest.main()
