"""Examination of a machine: files in a directory of the test, and answers of the commands as systemd and kubectl give them."""
import calendar
import copy
import importlib.machinery
import importlib.util
import json
import os
import sqlite3
import sys
import tempfile
import time
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
loader = importlib.machinery.SourceFileLoader("holoscope_verify", os.path.join(ROOT, "roles", "verify", "files", "holoscope-verify"))
verify = importlib.util.module_from_spec(importlib.util.spec_from_loader("holoscope_verify", loader))
sys.dont_write_bytecode = True
loader.exec_module(verify)

NOW = calendar.timegm((2026, 12, 20, 10, 30, 0))
SETTINGS = {"parts": [], "wait": 0, "services": ["holoscope-rules", "k3s"], "sensor": False, "sensors": ["sensor-1"], "experiments": ["ssh"],
            "upload": True, "hour": ""}
METADATA = {"namespace": "sensor-1", "name": "ssh", "generation": 2}
SITE = {
    "nodes": [{"metadata": {"name": "sensor-1"}, "status": {"conditions": [{"type": "Ready", "status": "True"}]}}],
    "daemonsets": [{"metadata": m, "status": {"observedGeneration": 2, "desiredNumberScheduled": 1, "updatedNumberScheduled": 1, "numberReady": 1}}
                   for m in (METADATA, {**METADATA, "namespace": "holoscope", "name": "logs"})],
    "pods": [{"metadata": {"namespace": "sensor-1", "name": "ssh-1", "labels": {"holoscope.io/experiment": "ssh"}},
              "status": {"podIP": "10.42.1.5", "conditions": [{"type": "Ready", "status": "True"}]}}],
    "experiments": [{"metadata": METADATA, "status": {"state": "Active", "pod": "10.42.1.5", "observedGeneration": 2, "outbound": "open",
                                                      "reportedAt": "2026-12-20T10:29:30Z"}}]}


def stamp(seconds):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(seconds))


class Verify(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root, self.answers, former = folder.name, {}, verify.run
        self.addCleanup(setattr, verify, "run", former)
        verify.run = lambda *command: next((a for words, a in self.answers.items() if words in " ".join(command)), "")

    def write(self, name, content, age=0):
        path = os.path.join(self.root, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(content if isinstance(content, str) else json.dumps(content))
        os.utime(path, (NOW - age, NOW - age))

    def examine(self, part, **settings):
        return verify.State({**SETTINGS, "parts": [part], **settings}, self.root, NOW).examine()

    # The machine

    def sensor(self):
        self.answers = {"is-active": "active\nactive\n", "ControlGroup": "/system.slice/holoscope-capture.service\n"}
        self.write("sys/fs/cgroup/system.slice/holoscope-capture.service/cgroup.procs", "10\n11\n12\n13\n")
        for process, name in ((10, "python3"), (11, "dumpcap"), (12, "tcpdump"), (13, "conntrack")):
            self.write(f"proc/{process}/comm", name + "\n")
        self.write("var/lib/holoscope/agent/cluster.json", {}, age=3)

    def test_a_running_sensor_has_no_problem(self):
        self.sensor()
        state = self.examine("machine", sensor=True)
        self.assertEqual((state.problems, state.notes), ([], []))

    def test_a_stopped_service_and_a_failed_unit_are_problems(self):
        self.sensor()
        self.answers.update({"is-active": "active\nfailed\n", "--failed": "k3s.service loaded failed failed K3s\nother.service loaded failed failed Other\n"})
        state = self.examine("machine", sensor=True)
        self.assertEqual(state.problems, ["the service k3s is failed", "k3s.service has failed"])
        self.assertEqual(state.notes, ["other.service has failed"])

    def test_a_failed_round_of_the_collection_is_no_problem_of_the_machine(self):
        self.sensor()
        self.answers["--failed"] = "holoscope-collect.service loaded failed failed Fetch\nholoscope-upload.service loaded failed failed Send\n"
        state = self.examine("machine", sensor=True)
        self.assertEqual((state.problems, state.notes), ([], []))

    def test_a_missing_recorder_is_a_problem(self):
        self.sensor()
        self.write("proc/11/comm", "sleep\n")
        self.assertEqual(self.examine("machine", sensor=True).problems, ["no dumpcap runs: the packets are not recorded"])

    def test_an_agent_without_the_cluster_is_a_problem(self):
        self.sensor()
        self.write("var/lib/holoscope/agent/cluster.json", {}, age=200)
        self.assertEqual(self.examine("machine", sensor=True).problems, ["the agent has no answer of the cluster since 200 s"])
        os.remove(os.path.join(self.root, "var/lib/holoscope/agent/cluster.json"))
        self.assertEqual(self.examine("machine", sensor=True).problems, ["the agent has never had an answer of the cluster"])

    def test_only_present_errors_of_the_agent_are_problems(self):
        self.sensor()
        events = [{"@timestamp": stamp(NOW - age), "event": "agent-error", "error": f"{age} s ago"} for age in (300, 5)]
        self.write("var/lib/holoscope/agent/events/20261220.jsonl", json.dumps(events[0]) + "\nagent-error is no event\n")
        self.assertEqual(self.examine("machine", sensor=True).problems, [])
        self.write("var/lib/holoscope/agent/events/20261220.jsonl", "".join(json.dumps(e) + "\n" for e in events))
        self.assertEqual(self.examine("machine", sensor=True).problems, ["the agent reports agent-error: 5 s ago"])

    def test_a_due_restart_is_a_note(self):
        self.sensor()
        self.write("run/reboot-required", "")
        state = self.examine("machine", sensor=True)
        self.assertEqual((state.problems, state.notes), ([], ["an update takes effect with the next restart"]))

    # The cluster

    def site(self, change=lambda site: None, **settings):
        site = copy.deepcopy(SITE)
        change(site)
        self.answers = {f"get {kind}": json.dumps({"items": items}) for kind, items in site.items()}
        return self.examine("cluster", **settings)

    def test_a_running_site_has_no_problem(self):
        state = self.site()
        self.assertEqual((state.problems, state.notes), ([], []))

    def test_a_cluster_without_an_answer_is_a_problem(self):
        self.assertEqual(self.examine("cluster").problems, ["the cluster gives no answer"])

    def test_the_sensors_are_those_of_the_inventory(self):
        self.assertEqual(self.site(sensors=["sensor-1", "sensor-2"]).problems, ["sensor-2 is not in the cluster"])
        self.assertEqual(self.site(sensors=[]).problems, ["sensor-1 is in the cluster and not in the inventory"])
        self.assertEqual(self.site(lambda s: s["nodes"][0]["status"]["conditions"][0].update(status="Unknown")).problems, ["sensor-1 is not ready"])

    def test_the_experiments_are_those_of_the_files(self):
        self.assertEqual(self.site(experiments=["ssh", "web"]).problems, ["the experiment web has a file and does not run"])
        self.assertEqual(self.site(experiments=[]).problems, ["the experiment ssh runs and has no file"])
        self.assertEqual(self.site(experiments=None).problems, [])

    def test_the_pods_of_the_platform_must_be_ready(self):
        self.assertEqual(self.site(lambda s: s["daemonsets"][1]["status"].update(numberReady=0)).problems, ["the pods of logs are not all ready"])

    def test_an_experiment_in_another_state_is_a_problem(self):
        def refused(site):
            site["experiments"][0]["status"].update(state="Refused", message="the sensor does not capture 192.0.2.1")
        self.assertEqual(self.site(refused).problems, ["the experiment ssh on sensor-1 is Refused: the sensor does not capture 192.0.2.1"])
        self.assertEqual(self.site(lambda s: s["experiments"][0].pop("status")).problems, ["the experiment ssh on sensor-1 is without a state"])
        self.assertEqual(self.site(lambda s: s["experiments"][0]["status"].update(reportedAt="2026-12-20T10:20:00Z")).problems,
                         ["the experiment ssh on sensor-1 has no report since 2026-12-20T10:20:00Z"])

    def test_the_state_of_a_former_pod_or_file_is_a_problem(self):
        expected = ["the experiment ssh on sensor-1 still has a former state"]
        self.assertEqual(self.site(lambda s: s["pods"][0]["status"].update(podIP="10.42.1.6")).problems, expected)
        self.assertEqual(self.site(lambda s: s["pods"][0]["metadata"].update(deletionTimestamp="2026-12-20T10:29:59Z")).problems, expected)
        self.assertEqual(self.site(lambda s: s["experiments"][0]["status"].update(observedGeneration=1)).problems, expected)
        self.assertEqual(self.site(lambda s: s["daemonsets"][0]["status"].update(updatedNumberScheduled=0)).problems, expected)

    def test_closed_outbound_access_is_a_note(self):
        state = self.site(lambda s: s["experiments"][0]["status"].update(outbound="closed"))
        self.assertEqual((state.problems, state.notes), ([], ["the experiment ssh on sensor-1 has its outbound access closed by the brakes"]))

    # The data

    def results(self, collected=60, uploaded=60, problems=(), delivered=()):
        for name, folder in (("collect", "srv"), ("collect-telemetry", "srv/telemetry")):
            self.write(f"etc/holoscope/{name}.json", {"directory": "/" + folder, "sensors": {"sensor-1": {}}})
            self.write(f"{folder}/state/sensor-1.json", {"last_success": stamp(NOW - collected), "problems": list(problems)})
        for name in ("holoscope-upload", "holoscope-upload-telemetry"):
            self.write(f"var/lib/{name}/upload.json", {"time": stamp(NOW - uploaded), "problems": list(problems)})
            db = sqlite3.connect(os.path.join(self.root, f"var/lib/{name}/delivered.db"))
            db.execute("create table if not exists delivered (name text primary key, bytes integer, modified integer, sha256 text, time integer)")
            db.execute("delete from delivered")
            for kind, age in delivered if name == "holoscope-upload" else ():
                db.execute("insert into delivered values (?, 100, 0, '', ?)", (f"raw/{kind}/site=campus/sensor=sensor-1/date=2026-12-20/{age}", NOW - age))
            db.commit()
            db.close()

    def test_recent_results_have_no_problem(self):
        self.results(delivered=[("packets", 600), ("packets", 4200), ("logs", 90000)])
        state = self.examine("data")
        self.assertEqual((state.problems, state.deliveries), ([], ["sensor-1 packets: 2 files, 200 bytes, last at 10:20:00Z"]))

    def test_the_deliveries_of_one_hour(self):
        self.results(delivered=[("packets", 600), ("packets", 4200), ("logs", 5400), ("logs", 5401)])
        state = self.examine("data", hour="2026-12-20T09")
        self.assertEqual(state.deliveries, ["sensor-1 logs: 1 files, 100 bytes, last at 09:00:00Z", "sensor-1 packets: 1 files, 100 bytes, last at 10:20:00Z"])

    def test_old_results_are_problems(self):
        self.results(collected=1000, uploaded=1000)
        self.assertEqual(self.examine("data").problems, ["the last collection of the telemetry of sensor-1 was at 2026-12-20T10:13:20Z",
                                                         "the last upload of the telemetry ended at 2026-12-20T10:13:20Z"])
        self.assertEqual(self.examine("data", upload=False).problems, ["the last collection of the telemetry of sensor-1 was at 2026-12-20T10:13:20Z"])

    def test_reported_problems_are_problems(self):
        self.results(problems=["no space"])
        self.assertEqual(self.examine("data").problems, [
            "collection of the recordings of sensor-1: no space", "collection of the telemetry of sensor-1: no space",
            "upload of the recordings: no space", "upload of the telemetry: no space"])

    def test_missing_results_are_problems(self):
        self.results()
        os.remove(os.path.join(self.root, "srv/state/sensor-1.json"))
        os.remove(os.path.join(self.root, "var/lib/holoscope-upload/upload.json"))
        self.assertEqual(self.examine("data").problems, ["the recordings of sensor-1 were never collected", "the recordings were never uploaded"])

    def test_a_sensor_that_delivers_no_more_packets_is_a_problem(self):
        self.results(delivered=[("packets", 4 * 3600), ("logs", 60)])
        self.assertEqual(self.examine("data").problems, ["the last recording of sensor-1 was delivered 4.0 hours ago"])

    def test_an_unreadable_part_is_a_problem(self):
        self.assertIn("the state of the data is not readable: FileNotFoundError", self.examine("data").problems[0])


if __name__ == "__main__":
    unittest.main()
