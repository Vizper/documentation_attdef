#!/usr/bin/env python3

import json
import os
import re
import ssl
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_CONFIG_PATH = os.path.join(BASE_DIR, "config.json")


class PlayItClient:
    def __init__(self, config_path: str = DEFAULT_CONFIG_PATH):
        self.config_path = config_path
        self.config = self._load_config()
        self.ssl_ctx = ssl.create_default_context()
        self.ssl_ctx.check_hostname = False
        self.ssl_ctx.verify_mode = ssl.CERT_NONE
        # Ignore system HTTP/HTTPS proxy so WireGuard/local CTF IPs (10.0.2.3 / 127.0.0.1) connect directly!
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=self.ssl_ctx),
        )

    def _load_config(self) -> dict:
        if os.path.exists(self.config_path):
            with open(self.config_path, "r", encoding="utf-8") as f:
                return json.load(f)
        return {
            "api_base": "https://x.x.x.x",
            "token": "",
            "flag_regex": r"PLAYIT\{[A-Za-z0-9_\-]+\}",
        }

    def save_config(self):
        with open(self.config_path, "w", encoding="utf-8") as f:
            json.dump(self.config, f, indent=2)

    @property
    def api_base(self) -> str:
        return self.config.get("api_base", "https://x.x.x.x").rstrip("/")

    @property
    def token(self) -> str:
        return self.config.get("token", "")

    def request(self, method: str, path: str, body: dict = None, auth: bool = True, raw_response: bool = False, max_retries: int = 3):
        url = f"{self.api_base}{path}"
        headers = {"Accept": "application/json"}
        data_bytes = None
        if body is not None:
            data_bytes = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if auth and self.token:
            headers["Authorization"] = f"Bearer {self.token}"

        for attempt in range(max_retries + 1):
            req = urllib.request.Request(url, data=data_bytes, headers=headers, method=method)
            try:
                with self.opener.open(req, timeout=10) as resp:
                    raw = resp.read()
                    if raw_response:
                        return resp.status, dict(resp.headers), raw
                    text = raw.decode("utf-8", errors="ignore")
                    return resp.status, dict(resp.headers), json.loads(text) if text else {}
            except urllib.error.HTTPError as e:
                err_body = e.read().decode("utf-8", errors="ignore")
                try:
                    err_json = json.loads(err_body)
                except Exception:
                    err_json = {"title": "HTTP Error", "status": e.code, "detail": err_body}

                # Handle HTTP 429 Retry-After automatically
                if e.code == 429 and attempt < max_retries:
                    retry_after = float(e.headers.get("Retry-After", "3"))
                    print(f"[!] HTTP 429 Rate Limit on {path}. Waiting {retry_after}s (Retry-After)...")
                    time.sleep(retry_after + 0.2)
                    continue
                return e.code, dict(e.headers), err_json
            except Exception as e:
                if attempt < max_retries:
                    time.sleep(1.0)
                    continue
                return 0, {}, {"title": "Network Error", "status": 0, "detail": str(e)}

    # --- Account & Team ---
    def authenticate(self, email: str = None, password: str = None) -> dict:
        email = email or self.config.get("email")
        password = password or self.config.get("password")
        status, _, data = self.request("POST", "/api/v2/authenticate", {"email": email, "password": password}, auth=False)
        if status == 200 and "token" in data:
            self.config["email"] = email
            self.config["token"] = data["token"]
            self.save_config()
            # Automatically fetch session to update team_id
            self.get_session()
        return data

    def register(self, display_name: str, email: str, password: str) -> dict:
        status, _, data = self.request("POST", "/api/v2/register", {
            "display_name": display_name,
            "email": email,
            "password": password,
        }, auth=False)
        if status == 200 and "token" in data:
            self.config["email"] = email
            self.config["token"] = data["token"]
            self.save_config()
        return data

    def get_session(self) -> dict:
        status, _, data = self.request("GET", "/api/v2/session")
        if status == 200 and "team_id" in data:
            self.config["team_id"] = data["team_id"]
            self.config["team_name"] = data.get("team_name", "")
            self.save_config()
        return data

    def join_team(self, team_key: str) -> dict:
        status, _, data = self.request("POST", "/api/v2/me/team", {"team_key": team_key})
        if status == 200 and "token" in data:
            self.config["token"] = data["token"]
            self.save_config()
            self.get_session()
        return data

    def get_team_members(self):
        _, _, data = self.request("GET", "/api/v2/me/team/members")
        return data

    # --- Challenges, Services & Source ---
    def get_challenges(self):
        _, _, data = self.request("GET", "/api/v2/challenges", auth=False)
        return data

    def get_services_map(self):
        _, _, data = self.request("GET", "/api/v2/services")
        return data

    def get_team_services(self):
        _, _, data = self.request("GET", "/api/v2/team/services")
        return data

    def download_wireguard(self, out_dir: str) -> str:
        os.makedirs(out_dir, exist_ok=True)
        status, headers, raw = self.request("GET", "/api/v2/me/wireguard", raw_response=True)
        if status != 200:
            raise RuntimeError(f"Failed to download WireGuard config (HTTP {status}): {raw.decode('utf-8', 'ignore')}")
        disp = headers.get("Content-Disposition", "")
        m = re.search(r'filename="?([^";]+)"?', disp)
        fname = m.group(1) if m else "wireguard_file.conf"
        out_path = os.path.join(out_dir, fname)
        with open(out_path, "wb") as f:
            f.write(raw)
        return out_path

    def download_challenge_source(self, challenge_id: int, out_dir: str, extract: bool = True) -> str:
        os.makedirs(out_dir, exist_ok=True)
        status, headers, raw = self.request("GET", f"/api/v2/challenges/{challenge_id}/source", raw_response=True)
        if status != 200:
            raise RuntimeError(f"HTTP {status} downloading source for challenge {challenge_id}")
        disp = headers.get("Content-Disposition", "")
        m = re.search(r'filename="?([^";]+)"?', disp)
        fname = m.group(1) if m else f"challenge_{challenge_id}.tar.gz"
        archive_path = os.path.join(out_dir, fname)
        with open(archive_path, "wb") as f:
            f.write(raw)
        if extract and archive_path.endswith(".tar.gz"):
            extract_dir = os.path.join(out_dir, f"chal_{challenge_id}_src")
            os.makedirs(extract_dir, exist_ok=True)
            with tarfile.open(archive_path, "r:gz") as tar:
                tar.extractall(path=extract_dir)
            return extract_dir
        return archive_path

    # --- Flag Submission & Recovery ---
    def submit_flags(self, flags: list) -> dict:
        if not flags:
            return {"results": [], "accepted_count": 0, "rejected_count": 0}
        batch = list(flags)[:128]
        status, _, data = self.request("POST", "/api/v2/submit", {"flags": batch})
        return data

    def get_ssh_session(self, challenge_id: int) -> dict:
        _, _, data = self.request("POST", f"/api/v2/services/{challenge_id}/ssh-session")
        return data

    def restart_service(self, challenge_id: int) -> dict:
        _, _, data = self.request("POST", f"/api/v2/services/{challenge_id}/reset/restart")
        return data

    def factory_reset_service(self, challenge_id: int) -> dict:
        _, _, data = self.request("POST", f"/api/v2/services/{challenge_id}/reset/factory")
        return data

    # --- Match & Scoreboard ---
    def get_game_status(self) -> dict:
        _, _, data = self.request("GET", "/api/v2/game/status", auth=False)
        return data

    def get_scoreboard(self) -> list:
        _, _, data = self.request("GET", "/api/v2/scoreboard", auth=False)
        return data

    def get_attacks(self, limit: int = 20, attacker: str = "", victim: str = "", service: str = "") -> dict:
        params = {"limit": str(limit)}
        if attacker:
            params["attacker"] = attacker
        if victim:
            params["victim"] = victim
        if service:
            params["service"] = service
        q = urllib.parse.urlencode(params)
        _, _, data = self.request("GET", f"/api/v2/attacks?{q}", auth=False)
        return data

    def get_announcements(self) -> list:
        _, _, data = self.request("GET", "/api/v2/announcements", auth=False)
        return data
