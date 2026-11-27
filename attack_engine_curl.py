#!/usr/bin/env python3

import argparse
import concurrent.futures
import importlib.util
import os
import queue
import re
import signal
import subprocess
import sys
import threading
import time
from playit_client import PlayItClient, BASE_DIR

EXPLOITS_DIR = os.path.join(BASE_DIR, "exploits")


def _run_process_with_timeout(cmd, timeout_sec: float, flag_regex: re.Pattern, shell: bool = False) -> list:
    proc = None
    try:
        kwargs = {
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": True,
            "shell": shell,
        }
        if os.name != "nt":
            kwargs["start_new_session"] = True
        proc = subprocess.Popen(cmd, **kwargs)
        stdout, stderr = proc.communicate(timeout=timeout_sec)
        output = (stdout or "") + "\n" + (stderr or "")
        return flag_regex.findall(output)
    except subprocess.TimeoutExpired:
        if proc:
            try:
                if os.name != "nt":
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                else:
                    proc.kill()
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        return []
    except Exception:
        return []


def run_shell_exploit(script_path: str, host: str, port: int, timeout_sec: float, flag_regex: re.Pattern) -> list:
    return _run_process_with_timeout(["bash", script_path, host, str(port)], timeout_sec, flag_regex)


def run_curl_template(cmd_template: str, host: str, port: int, timeout_sec: float, flag_regex: re.Pattern) -> list:
    rendered = cmd_template.replace("{host}", host).replace("{port}", str(port))
    return _run_process_with_timeout(rendered, timeout_sec, flag_regex, shell=True)


def run_subprocess_exploit(script_path: str, host: str, port: int, timeout_sec: float, flag_regex: re.Pattern) -> list:
    return _run_process_with_timeout([sys.executable, script_path, host, str(port)], timeout_sec, flag_regex)


def run_module_exploit(mod, host: str, port: int, flag_regex: re.Pattern) -> list:
    try:
        res = mod.exploit(host, int(port))
        if not res:
            return []
        if isinstance(res, (list, tuple, set)):
            text = " ".join(str(x) for x in res)
        else:
            text = str(res)
        return flag_regex.findall(text)
    except Exception:
        return []


class CurlAttackEngine:
    def __init__(self, client: PlayItClient, adhoc_challenge: int = None, adhoc_curl: str = None):
        self.client = client
        self.adhoc_challenge = adhoc_challenge
        self.adhoc_curl = adhoc_curl
        self.flag_regex = re.compile(client.config.get("flag_regex", r"PLAYIT\{[A-Za-z0-9_\-]+\}"))
        self.max_workers = int(client.config.get("max_workers_per_challenge", 9))
        self.timeout_sec = float(client.config.get("exploit_timeout_seconds", 12))
        self.flush_interval = float(client.config.get("batch_flush_interval_seconds", 2.0))

        self.flag_queue = queue.Queue()
        self.submitted_cache = set()
        self.captured_targets_in_tick = set()
        self.unlocked_challenges = set()
        self.lock = threading.Lock()
        self.stop_event = threading.Event()

    def discover_exploits(self) -> list:
        if self.adhoc_curl and self.adhoc_challenge is not None:
            return [{
                "challenge_id": int(self.adhoc_challenge),
                "name": "adhoc_curl",
                "kind": "curl_template",
                "template": self.adhoc_curl,
            }]

        os.makedirs(EXPLOITS_DIR, exist_ok=True)
        exploits = []
        for fname in sorted(os.listdir(EXPLOITS_DIR)):
            if fname.startswith("_"):
                continue
            m = re.match(r"^chal_(\d+)_", fname)
            if not m:
                continue
            cid = int(m.group(1))
            fpath = os.path.join(EXPLOITS_DIR, fname)

            if fname.endswith(".sh"):
                exploits.append({
                    "challenge_id": cid,
                    "name": fname,
                    "path": fpath,
                    "kind": "shell",
                })
            elif fname.endswith(".py"):
                try:
                    spec = importlib.util.spec_from_file_location(f"exp_{cid}_{fname[:-3]}", fpath)
                    mod = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(mod)
                    use_subproc = bool(getattr(mod, "USE_SUBPROCESS", False))
                    exploits.append({
                        "challenge_id": cid,
                        "name": fname,
                        "path": fpath,
                        "module": mod,
                        "kind": "py_subproc" if use_subproc else "py_mod",
                    })
                except Exception as e:
                    print(f"[!] Error loading exploit {fname}: {e}")
        return exploits

    def execute_wave(self, tick_id: int, wave_num: int):
        exploits = self.discover_exploits()
        if not exploits:
            print(f"[!] No .sh or .py exploit scripts found in {EXPLOITS_DIR}")
            return

        chals_list = self.client.get_challenges()
        if not isinstance(chals_list, list):
            return
        active_chals = {int(c["id"]): c for c in chals_list if not c.get("maintenance", False)}

        services_map = self.client.get_services_map()
        if not isinstance(services_map, dict):
            return

        our_team_id = str(self.client.config.get("team_id", 101))
        tasks = []

        for exp in exploits:
            cid = exp["challenge_id"]
            if cid not in active_chals:
                continue
            team_endpoints = services_map.get(str(cid), {})
            for tid_str, endpoints in team_endpoints.items():
                if tid_str == our_team_id:
                    continue
                if (tick_id, cid, tid_str) in self.captured_targets_in_tick:
                    continue
                for ep in endpoints:
                    if ":" in ep:
                        host, port_s = ep.rsplit(":", 1)
                        tasks.append((tick_id, cid, tid_str, host, int(port_s), exp))

        if not tasks:
            return

        print(f"[*] [Tick {tick_id} | Wave {wave_num}] Launching {len(tasks)} parallel jobs (workers={self.max_workers * 2})...")
        t0 = time.time()
        found_in_wave = 0

        def _worker(job):
            t_id, c_id, victim_tid, host, port, exp = job
            time.sleep(0.03 * (int(victim_tid) % 10))
            kind = exp["kind"]
            if kind == "curl_template":
                flags = run_curl_template(exp["template"], host, port, self.timeout_sec, self.flag_regex)
            elif kind == "shell":
                flags = run_shell_exploit(exp["path"], host, port, self.timeout_sec, self.flag_regex)
            elif kind == "py_subproc":
                flags = run_subprocess_exploit(exp["path"], host, port, self.timeout_sec, self.flag_regex)
            else:
                flags = run_module_exploit(exp["module"], host, port, self.flag_regex)
            return (t_id, c_id, victim_tid, exp["name"], flags)

        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers * 2) as pool:
            futures = [pool.submit(_worker, job) for job in tasks]
            for fut in concurrent.futures.as_completed(futures):
                try:
                    t_id, c_id, victim_tid, exp_name, flags = fut.result()
                    if flags:
                        with self.lock:
                            self.captured_targets_in_tick.add((t_id, c_id, victim_tid))
                            for fl in flags:
                                if fl not in self.submitted_cache:
                                    self.flag_queue.put(fl)
                                    found_in_wave += 1
                except Exception:
                    pass

        elapsed = time.time() - t0
        print(f"[+] [Tick {tick_id} | Wave {wave_num}] Completed in {elapsed:.2f}s. Queued {found_in_wave} new candidate flags.")
        self.flush_flag_queue()

    def flush_flag_queue(self):
        batch = []
        with self.lock:
            while not self.flag_queue.empty() and len(batch) < 128:
                fl = self.flag_queue.get_nowait()
                if fl not in self.submitted_cache:
                    self.submitted_cache.add(fl)
                    batch.append(fl)

        if not batch:
            return

        gs = self.client.get_game_status()
        if isinstance(gs, dict) and not gs.get("match", {}).get("accepting_submissions", True):
            print("[!] match.accepting_submissions is False! Holding flags in queue.")
            with self.lock:
                for fl in batch:
                    self.submitted_cache.discard(fl)
                    self.flag_queue.put(fl)
            return

        res = self.client.submit_flags(batch)
        acc = res.get("accepted_count", 0)
        rej = res.get("rejected_count", 0)
        print(f"[SUBMIT BATCH] Sent {len(batch)} flags -> Accepted: {acc} | Rejected: {rej}")
        if rej > 0 and acc == 0:
            print(f"               Sample reject detail: {res.get('results', [])[:2]}")

        for item in res.get("results", []):
            if item.get("status") == "accepted":
                cid = item.get("challenge_id")
                if cid and cid not in self.unlocked_challenges:
                    self.unlocked_challenges.add(cid)
                    ssh_info = self.client.get_ssh_session(cid)
                    print("=" * 70)
                    print(f" [!!!] SSH UNLOCKED FOR CHALLENGE {cid}! DEFENDER CAN NOW PATCH!")
                    print(f"       Host/Hint : {ssh_info.get('connection_hint')}")
                    print(f"       Username  : {ssh_info.get('username')} | Password: {ssh_info.get('password')}")
                    print("=" * 70)

    def run_once(self):
        gs = self.client.get_game_status()
        tick_id = gs.get("current_tick", {}).get("id", 1) if isinstance(gs, dict) else 1
        self.execute_wave(tick_id, wave_num=1)

    def run_daemon(self):
        print("=" * 70)
        print("PARALLEL ATTACK ENGINE ACTIVE")
        print("=" * 70)
        last_tick = -1
        wave2_done_for_tick = -1
        tick_start_ts = time.time()

        wave1_delay = float(self.client.config.get("tick_wave1_delay_seconds", 3))
        wave2_delay = float(self.client.config.get("tick_wave2_delay_seconds", 20))

        while not self.stop_event.is_set():
            gs = self.client.get_game_status()
            if not isinstance(gs, dict) or "current_tick" not in gs:
                time.sleep(2)
                continue

            curr_tick = int(gs["current_tick"]["id"])
            if curr_tick != last_tick:
                last_tick = curr_tick
                tick_start_ts = time.time()
                print(f"\n>>> New Tick Detected: Tick #{curr_tick}. Waiting {wave1_delay}s for checker flag placement...")
                time.sleep(wave1_delay)
                self.execute_wave(curr_tick, wave_num=1)

            elif wave2_done_for_tick != curr_tick and (time.time() - tick_start_ts) >= wave2_delay:
                wave2_done_for_tick = curr_tick
                self.execute_wave(curr_tick, wave_num=2)

            self.flush_flag_queue()
            time.sleep(self.flush_interval)


def main():
    parser = argparse.ArgumentParser(description="Multi-threaded Curl/Shell/Python Attack Engine")
    parser.add_argument("--once", action="store_true", help="Run 1 immediate wave and exit")
    parser.add_argument("--challenge", "-c", type=int, help="Challenge ID for ad-hoc --curl mode")
    parser.add_argument("--curl", type=str, help="Ad-hoc curl command template using {host} and {port}")
    args = parser.parse_args()

    if args.curl and args.challenge is None:
        parser.error("--curl requires --challenge <id>")

    client = PlayItClient()
    if not client.token:
        print("[*] No JWT found in config.json. Authenticating automatically...")
        client.authenticate()

    engine = CurlAttackEngine(client, adhoc_challenge=args.challenge, adhoc_curl=args.curl)
    if args.once:
        engine.run_once()
    else:
        try:
            engine.run_daemon()
        except KeyboardInterrupt:
            print("\n[*] Stopping Attack Engine.")


if __name__ == "__main__":
    main()
