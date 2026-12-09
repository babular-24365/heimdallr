"""PMKID, handshake-capture and saved-network leak checks (design section 13).
Made-up MAC addresses only."""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from heimdallr_bridge import service  # noqa: E402
from heimdallr_bridge.aps import ApBook  # noqa: E402
from heimdallr_bridge.capture import CaptureDesk, final_path  # noqa: E402
from heimdallr_bridge.clients import ClientBook  # noqa: E402
from heimdallr_bridge.handshakes import HandshakeWatch  # noqa: E402
from heimdallr_bridge.outputs import StatusFile  # noqa: E402
from heimdallr_bridge.ownnet import OwnNetworks  # noqa: E402
from heimdallr_bridge.timeline import Timeline, event_text  # noqa: E402

AP = "02:aa:00:00:00:01"
OTHER_AP = "02:cc:00:00:00:01"
STA = "02:bb:00:00:00:02"
STA2 = "02:bb:00:00:00:03"
STA3 = "02:bb:00:00:00:04"
LAPTOP = "00:1b:00:00:00:05"
BC = "ff:ff:ff:ff:ff:ff"
BASE = {"rssi_avg": -60, "rssi_dev": 1, "rssi_n": 50}


class Clock:
    def __init__(self):
        self.t = 1795876659.0

    def __call__(self):
        return self.t


def eap(msg, sta=STA, bssid=AP, pmkid=False):
    return {"t": "eap", "msg": msg, "pmkid": pmkid, "sta": sta, "bssid": bssid,
            "to_ap": msg in (2, 4), "ch": 6, "rssi": -60}


class WatchTest(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.aps = ApBook(None, clock=self.clock)
        self.aps.learn(dict({"t": "ap", "bssid": AP, "ssid": "Office", "ch": 6, "sec": "wpa2"}, **BASE))
        self.own = OwnNetworks(None, clock=self.clock)
        self.own.configure(["Office"], [AP], self.aps.all())
        self.clients = ClientBook(None, clock=self.clock)
        self.w = HandshakeWatch(self.aps, self.own, self.clients, self.clock, lambda: "n")

    def run_eap(self, *recs):
        out = []
        for r in recs:
            out += self.w.eap(r, self.clock.t)
            self.clock.t += 0.05
        return out

    def test_pmkid_exposed_once(self):
        out = self.run_eap(eap(1, pmkid=True), eap(2))
        self.assertEqual([(f["detector"], f["severity"]) for f in out], [("pmkid_exposed", "low")])
        self.assertIn("includes a PMKID", out[0]["summary"])
        self.assertTrue(self.aps.get(AP).get("pmkid"))
        self.assertEqual(self.run_eap(eap(1, sta=STA2, pmkid=True), eap(2, sta=STA2)), [])

    def test_answered_message_1_is_fine(self):
        self.run_eap(eap(1, pmkid=True), eap(2), eap(3), eap(4))
        self.clock.t += 5
        self.assertEqual(self.w.tick(self.clock.t), [])

    def test_one_unanswered_is_medium_three_are_high(self):
        self.run_eap(eap(1, pmkid=True))
        self.clock.t += 3
        out = self.w.tick(self.clock.t)
        self.assertEqual([(f["detector"], f["severity"]) for f in out], [("pmkid_harvest", "medium")])
        self.assertIn("may also have missed a weak device's answer", out[0]["summary"])
        for sta in (STA2, STA3):
            self.run_eap(eap(1, sta=sta, pmkid=True))
            self.clock.t += 3
            out = self.w.tick(self.clock.t)
        self.assertEqual([(f["detector"], f["severity"]) for f in out], [("pmkid_harvest", "high")])
        self.assertIn("3 times within a minute (to 3 devices)", out[0]["summary"])

    def test_other_networks_are_left_alone(self):
        out = self.run_eap(eap(1, bssid=OTHER_AP, pmkid=True))
        self.clock.t += 3
        self.assertEqual(out + self.w.tick(self.clock.t), [])

    def test_a_focus_enables_harvest_detection_for_the_target_ap(self):
        self.w.set_focus_bssid(OTHER_AP)
        self.w.deauth({"src": OTHER_AP, "dst": STA, "bssid": OTHER_AP}, False, False, self.clock.t)
        out = self.run_eap(eap(1, bssid=OTHER_AP), eap(2, bssid=OTHER_AP))
        self.assertEqual([(f["detector"], f["severity"]) for f in out], [("handshake_harvest", "high")])
        self.assertEqual(out[0]["bssid"], OTHER_AP)

    def test_a_focus_does_not_enable_the_pmkid_advisories_for_the_target(self):
        self.w.set_focus_bssid(OTHER_AP)
        out = self.run_eap(eap(1, bssid=OTHER_AP, pmkid=True))   # would be pmkid_exposed on your own AP
        self.clock.t += 3
        self.assertEqual(out + self.w.tick(self.clock.t), [], "no pmkid_exposed or pmkid_harvest about a target")
        self.assertIsNone(self.aps.get(OTHER_AP))

    def test_clearing_the_focus_turns_harvest_off_again(self):
        self.w.set_focus_bssid(OTHER_AP)
        self.w.set_focus_bssid(None)
        self.w.deauth({"src": OTHER_AP, "dst": STA, "bssid": OTHER_AP}, False, False, self.clock.t)
        self.assertEqual(self.run_eap(eap(1, bssid=OTHER_AP), eap(2, bssid=OTHER_AP)), [])

    def test_your_own_pmkid_advisory_still_fires_during_a_focus_elsewhere(self):
        self.w.set_focus_bssid(OTHER_AP)
        out = self.run_eap(eap(1, pmkid=True), eap(2))          # AP is your own network
        self.assertEqual([(f["detector"]) for f in out], ["pmkid_exposed"])

    def test_handshake_after_a_forged_deauth_is_high(self):
        self.w.deauth({"src": OTHER_AP, "dst": STA, "bssid": OTHER_AP}, False, False, self.clock.t)
        out = self.run_eap(eap(1), eap(2), eap(3))
        self.assertEqual([(f["detector"], f["severity"]) for f in out], [("handshake_harvest", "high")])
        self.assertIn("which isn't one of your radios", out[0]["summary"])

    def test_spoofed_ap_address_at_the_wrong_signal_is_high(self):
        self.w.deauth({"src": AP, "dst": STA, "bssid": AP}, False, False, self.clock.t)
        out = self.run_eap(eap(1), eap(2))
        self.assertEqual(out[0]["severity"], "high")
        self.assertIn("NOT at its usual signal", out[0]["summary"])

    def test_reconnect_after_your_aps_stale_deauth_is_normal(self):
        for fit in ("close", "near", "any"):
            with self.subTest(fit):
                self.w.deauth({"src": AP, "dst": STA, "bssid": AP}, fit, True, self.clock.t)
                self.assertEqual(self.run_eap(eap(1), eap(2), eap(3), eap(4)), [])
                self.clock.t += 20
        self.assertEqual(self.w.reconnects[AP], 3)

    def test_broadcast_from_your_ap_at_its_signal_is_medium(self):
        self.w.deauth({"src": AP, "dst": BC, "bssid": AP}, False, True, self.clock.t)
        out = self.run_eap(eap(1), eap(2))
        self.assertEqual((out[0]["detector"], out[0]["severity"]), ("handshake_harvest", "medium"))
        self.assertIn("restarts or changes a setting", out[0]["summary"])

    def test_old_deauth_doesnt_count(self):
        self.w.deauth({"src": OTHER_AP, "dst": STA, "bssid": OTHER_AP}, False, False, self.clock.t)
        self.clock.t += 30
        self.assertEqual(self.run_eap(eap(1), eap(2)), [])

    def test_off(self):
        self.w.configure(False, False)
        self.assertEqual(self.run_eap(eap(1, pmkid=True)), [])

    def test_pnl_leak_only_when_on(self):
        names = ["Home", "Cafe Free", "Hotel Guest", "Airport", "Office"]
        probe = lambda ss: {"t": "probe", "sta": LAPTOP, "ss": ss, "ch": 6, "rssi": -50}
        self.assertEqual([f for n in names for f in self.w.probe(probe(n), self.clock.t)], [])
        self.w.configure(True, True)
        out = []
        for n in names:
            out += self.w.probe(probe(n), self.clock.t)
            self.clock.t += 10
        self.assertEqual([(f["detector"], f["severity"]) for f in out], [("pnl_leak", "low")])
        self.assertEqual(out[0]["networks"], ["Airport", "Cafe Free", "Home", "Hotel Guest"])
        self.assertNotIn("Office", out[0]["summary"])                  # your own network isn't a leak
        self.assertEqual(self.w.probe(probe("Library"), self.clock.t), [])   # once a day

    def test_own_devices_for_the_sensor(self):
        self.clients.learn({"mac": LAPTOP, "bssid": AP, "ssid": "Office"})
        self.clients.learn({"mac": STA, "bssid": AP, "ssid": "Office"})          # random address
        self.clients.learn({"mac": "00:1b:00:00:00:09", "bssid": OTHER_AP, "ssid": "Neighbour"})
        self.assertEqual(self.w.own_devices(), [LAPTOP])


class TimelineTest(unittest.TestCase):
    def test_full_and_incomplete_handshakes(self):
        tl = Timeline(None, clock=lambda: 1000.0)
        for i, m in enumerate((1, 2, 3, 4)):
            tl.on_eap(eap(m), ts=1000.0 + i * 0.01)
        tl.on_eap(eap(1), ts=2000.0)
        tl.on_eap(eap(2), ts=2000.1)
        tl.on_eap(eap(1), ts=2002.0)       # the device tries again: the last one stopped at 2
        kinds = [e["kind"] for e in tl.get(STA)["events"]]
        self.assertEqual(kinds, ["handshake", "handshake_incomplete"])
        texts = [event_text(e) for e in tl.get(STA)["events"]]
        self.assertIn("(full handshake)", texts[0])
        self.assertIn("messages 1-2): usually a wrong password", texts[1])

    @staticmethod
    def kick(reason=2, prot=False, src=AP, count=4):
        return {"t": "df", "sub": "deauth", "src": src, "dst": STA, "bssid": AP, "reason": reason,
                "prot": prot, "rssi": -40, "ch": 6, "count": count}

    @staticmethod
    def join(bssid=AP):
        return {"t": "sta", "sub": "assoc", "mac": STA, "bssid": bssid, "ssid": "Guest", "ch": 6, "rssi": -42}

    def test_kick_after_messages_1_2_is_a_failed_login(self):
        # Wrong password: the AP never sends message 3, disconnects the device, and it gives up.
        tl = Timeline(None, clock=lambda: 1000.0)
        tl.on_sta(self.join(), ts=1000.0)
        tl.on_eap(eap(1), ts=1000.2)
        tl.on_eap(eap(2), ts=1000.3)
        tl.on_frame(self.kick(), ts=1001.0)
        ev = tl.get(STA)["events"]
        self.assertEqual([e["kind"] for e in ev], ["join", "handshake_incomplete", "kicked"])
        self.assertEqual(ev[1]["msgs"], [1, 2])
        self.assertNotIn("early", ev[2], "already explained by the incomplete handshake")
        tl.on_eap(eap(1), ts=1003.0)       # tries again later: no second note for the same attempt
        self.assertEqual(len(tl.get(STA)["events"]), 3)

    def test_late_note_goes_in_time_order(self):
        # Messages 1-2 at 15:30, nothing more; the next attempt's join and message 1 at 15:38.
        tl = Timeline(None, clock=lambda: 1000.0)
        tl.on_sta(self.join(), ts=1000.0)
        tl.on_eap(eap(1), ts=1000.1)
        tl.on_eap(eap(2), ts=1000.2)
        tl.on_sta(self.join(), ts=1480.0)
        tl.on_eap(eap(1), ts=1480.1)
        d = tl.get(STA)
        self.assertEqual([(e["kind"], e["ts"]) for e in d["events"]],
                         [("join", 1000.0), ("handshake_incomplete", 1000.1), ("join", 1480.0)])
        self.assertEqual((d["last_kind"], d["last_ts"]), ("join", 1480.0))

    def test_old_file_is_sorted_on_load(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "tl.json"
            path.write_text(json.dumps({STA: {"events": [{"ts": 1000.0, "kind": "join", "bssid": AP},
                                                         {"ts": 1480.0, "kind": "join", "bssid": AP},
                                                         {"ts": 1000.1, "kind": "handshake_incomplete",
                                                          "bssid": AP, "msgs": [1, 2]}]}}))
            tl = Timeline(str(path), clock=lambda: 1500.0).load()
            self.assertEqual([e["ts"] for e in tl.get(STA)["events"]], [1000.0, 1000.1, 1480.0])

    def test_join_before_its_handshake_in_the_same_second(self):
        tl = Timeline(None, clock=lambda: 1000.0)
        tl.on_eap(eap(1), ts=1000.2)
        tl.on_eap(eap(2), ts=1000.3)
        tl.on_sta(self.join(), ts=1000.6)          # reported a moment after the frames
        tl.on_eap(eap(1), ts=1005.0)                # tries again: the first one is noted
        self.assertEqual([e["kind"] for e in tl.get(STA)["events"]], ["join", "handshake_incomplete"])

    def test_silent_rejection_is_noted_after_30_s(self):
        # The AP never answers message 2 and never disconnects; the phone moves to another network.
        tl = Timeline(None, clock=lambda: 1000.0)
        tl.on_sta(self.join(), ts=1000.0)
        tl.on_eap(eap(1), ts=1000.1)
        tl.on_eap(eap(2), ts=1000.2)
        tl.on_eap(eap(1, sta=STA2), ts=1000.3)          # only message 1 seen: the sensor may have missed the rest
        self.assertEqual(tl.expire(1020.0), [])
        out = tl.expire(1031.0)
        self.assertEqual([(e["kind"], e["ts"], e["msgs"], e["ch"]) for e in out],
                         [("handshake_incomplete", 1000.1, [1, 2], 6)])
        self.assertIsNone(tl.get(STA2))
        self.assertEqual(tl.expire(2000.0), [])           # once only
        tl.on_eap(eap(1), ts=2001.0)
        self.assertEqual([e["kind"] for e in tl.get(STA)["events"]], ["join", "handshake_incomplete"])

    def test_kick_long_after_or_after_message_3_is_not(self):
        tl = Timeline(None, clock=lambda: 1000.0)
        tl.on_eap(eap(1), ts=1000.0)
        tl.on_eap(eap(2), ts=1000.1)
        tl.on_frame(self.kick(), ts=1020.0)                 # 20 s later: something else
        self.assertEqual([e["kind"] for e in tl.get(STA)["events"]], ["kicked"])
        tl = Timeline(None, clock=lambda: 1000.0)
        tl.on_eap(eap(1), ts=1100.0)
        tl.on_eap(eap(2), ts=1100.1)
        tl.on_eap(eap(3), ts=1100.2)
        tl.on_frame(self.kick(), ts=1100.5)                 # the password was right
        self.assertNotIn("handshake_incomplete", [e["kind"] for e in tl.get(STA)["events"]])

    def test_kick_right_after_joining_hints_at_the_password(self):
        for reason, early, words in ((15, "likely", "often a wrong password"),
                                     (14, "likely", "often a wrong password"),
                                     (23, "likely", "wrong username or password"),
                                     (2, "possible", "possibly a wrong password")):
            with self.subTest(reason):
                tl = Timeline(None, clock=lambda: 1000.0)
                tl.on_sta(self.join(), ts=1000.0)
                tl.on_frame(self.kick(reason), ts=1001.0)
                k = tl.get(STA)["events"][-1]
                self.assertEqual(k.get("early"), early)
                self.assertIn("right after joining: ", k["why"])
                self.assertIn(words, k["why"])
                self.assertIn(words, event_text(k))

    def test_no_hint_when_it_doesnt_apply(self):
        cases = {
            "late": (1010.0, 2, False, AP, AP),
            "other reason": (1001.0, 3, False, AP, AP),
            "protected": (1001.0, 2, True, AP, AP),
            "other AP": (1001.0, 2, False, AP, OTHER_AP),
        }
        for name, (t, reason, prot, src, joined) in cases.items():
            with self.subTest(name):
                tl = Timeline(None, clock=lambda: 1000.0)
                tl.on_sta(self.join(joined), ts=1000.0)
                tl.on_frame(self.kick(reason, prot, src), ts=t)
                self.assertNotIn("early", tl.get(STA)["events"][-1])
        tl = Timeline(None, clock=lambda: 1000.0)        # got as far as message 3
        tl.on_sta(self.join(), ts=1000.0)
        for m in (1, 2, 3):
            tl.on_eap(eap(m), ts=1000.1 + m / 10)
        tl.on_frame(self.kick(15), ts=1001.0)
        self.assertNotIn("early", tl.get(STA)["events"][-1])

    def test_unknown_kind_and_broken_pipe(self):
        from heimdallr_bridge import timeline
        self.assertEqual(event_text({"kind": "teleported", "bssid": AP}), "teleported at %s" % AP)
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "tl.json")
            tl = Timeline(path)
            tl.on_sta(self.join())
            tl.save(force=True)
            real = timeline._main
            def broken(argv=None):
                raise BrokenPipeError
            timeline._main = broken
            try:
                saved = os.dup(sys.stdout.fileno())
                try:
                    self.assertEqual(timeline.main(["--file", path]), 0)
                finally:
                    os.dup2(saved, sys.stdout.fileno())
                    os.close(saved)
            finally:
                timeline._main = real


class Mem:
    def __init__(self, keep=None):
        self.keep = keep

    def write(self, r):
        if self.keep is not None:
            self.keep.append(r)

    def close(self):
        pass


class ServiceTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.clock = Clock()
        self.cfg = service.load_config(None)
        self.cfg["trusted_bssids"] = [AP]
        self.found = []
        self.sent = []
        self.b = service.Bridge(self.cfg, Mem(self.found), Mem(), StatusFile(str(Path(self.tmp.name) / "s.json")),
                                None, clock=lambda: 0.0, wall=self.clock)
        self.b.send = self.sent.append
        self.b.handle(dict({"t": "ap", "bssid": AP, "ssid": "Office", "hidden": False, "ch": 6, "sec": "wpa2",
                            "pmf": 1, "why": "new"}, **BASE))

    def tearDown(self):
        self.tmp.cleanup()

    def test_heartbeat_expires_stalled_handshakes(self):
        self.b.handle(eap(1))
        self.b.handle(eap(2))
        self.clock.t += 31
        self.b.handle({"t": "hb", "up_ms": 31000})
        self.assertEqual([e["kind"] for e in self.b.timeline.get(STA)["events"]], ["handshake_incomplete"])

    def test_settings_reach_the_sensor(self):
        self.b.handle({"t": "cfg", "channels": [6], "capture": True, "deep": True, "eapol": True, "pnl": False})
        self.assertFalse([c for c in self.sent if "eapol" in c or "pnl" in c])
        self.assertEqual(self.b.status["deep"], {"supported": True, "watch_handshakes": True,
                                                 "pnl_check": False, "pnl_devices": 0})
        self.b.handle({"t": "sta", "mac": LAPTOP, "bssid": AP, "ssid": "Office", "sub": "assoc"})
        cfg = dict(self.cfg, pnl_check=True)
        self.b.apply_config(cfg)
        self.assertIn({"cmd": "set", "pnl": True}, self.sent)
        self.assertIn({"cmd": "pnl", "macs": [LAPTOP]}, self.sent)

    def test_old_firmware_is_left_alone(self):
        self.b.handle({"t": "cfg", "channels": [6], "capture": True})
        self.b.apply_config(dict(self.cfg, pnl_check=True))
        self.assertFalse([c for c in self.sent if c.get("cmd") == "pnl" or "pnl" in c])
        self.assertFalse(self.b.status["deep"]["supported"])

    def test_forged_deauth_then_handshake_through_the_bridge(self):
        self.b.handle({"t": "df", "sub": "deauth", "src": OTHER_AP, "dst": STA, "bssid": OTHER_AP, "reason": 7,
                       "prot": False, "rssi": -40, "ch": 6, "count": 1})
        for m in (1, 2, 3, 4):
            self.b.handle(eap(m))
        hh = [f for f in self.found if f.get("detector") == "handshake_harvest"]
        self.assertEqual([f["severity"] for f in hh], ["high"])
        self.assertEqual(self.b.timeline.get(STA)["events"][-1]["kind"], "handshake")

    def test_your_aps_stale_deauth_then_handshake_is_quiet(self):
        self.b.handle({"t": "df", "sub": "deauth", "src": AP, "dst": STA, "bssid": AP, "reason": 6,
                       "prot": False, "rssi": -60, "ch": 6, "count": 1})
        for m in (1, 2, 3, 4):
            self.b.handle(eap(m))
        self.assertFalse([f for f in self.found if f.get("detector") == "handshake_harvest"])
        self.assertEqual(self.b.handshakes.reconnects[AP], 1)

    def test_heartbeat_ticks_and_reports(self):
        self.b.handle(eap(1, pmkid=True))
        self.clock.t += 5
        self.b.handle({"t": "hb", "up_ms": 10 ** 7, "data": 900, "eap": 3, "eap_dropped": 0, "probes": 0})
        self.assertIn("pmkid_harvest", [f.get("detector") for f in self.found])
        self.assertEqual(self.b.status["heartbeat"]["data"], 900)
        self.assertEqual(self.b.status["handshakes"]["pmkid_m1"], 1)


class DeepCaptureTest(unittest.TestCase):
    def test_deep_request_and_eap_lines(self):
        with tempfile.TemporaryDirectory() as d:
            t = [100.0]
            desk = CaptureDesk(d, clock=lambda: t[0], wall=lambda: 1795876659.0)
            with open(os.path.join(d, "capture-request.json"), "w") as fh:
                json.dump({"id": "abc", "seconds": 5, "channel": 0, "deep": True}, fh)
            sent = []
            desk.poll(sent.append, True)
            self.assertEqual(sent, [{"cmd": "capture", "s": 5, "ch": 0, "id": "abc", "deep": True}])
            desk.handle({"t": "eap", "msg": 1, "pmkid": True, "sta": STA, "bssid": AP})   # before fstart: no
            desk.handle({"t": "fstart", "id": "abc", "deep": True, "eapol": True, "probes": False})
            t[0] = 101.5
            desk.handle({"t": "eap", "msg": 1, "pmkid": True, "sta": STA, "bssid": AP, "to_ap": False,
                         "ch": 6, "rssi": -60, "up_ms": 5})
            desk.handle({"t": "f", "k": 4, "s": LAPTOP, "d": BC, "b": BC, "ch": 6, "r": -50, "ms": 10, "ss": "Home"})
            desk.handle({"t": "fdone", "id": "abc", "dropped": 0, "chs": [6], "why": "done"})
            with open(final_path(d, "abc"), encoding="utf-8") as fh:
                lines = [json.loads(x) for x in fh]
            self.assertEqual(lines[0], {"t": "eap", "msg": 1, "pmkid": True, "sta": STA, "bssid": AP,
                                        "to_ap": False, "ch": 6, "rssi": -60, "ms": 1500})
            self.assertEqual(lines[1]["ss"], "Home")
            self.assertEqual(lines[-1]["deep"], {"deep": True, "eapol": True, "probes": False, "asked": True})


if __name__ == "__main__":
    unittest.main()
