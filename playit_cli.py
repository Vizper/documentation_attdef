#!/usr/bin/env python3

import argparse
import json
import os
import sys
from playit_client import PlayItClient, BASE_DIR


def cmd_register(client: PlayItClient, args):
    if args.api_base:
        client.config["api_base"] = args.api_base
        client.save_config()
    print(f"[*] Registering {args.display_name} ({args.email}) at {client.api_base} ...")
    res = client.register(args.display_name, args.email, args.password)
    if "token" in res:
        client.config["password"] = args.password
        client.save_config()
        print("[+] Registered! JWT & credentials saved to config.json.")
    else:
        print(f"[-] Registration response: {res}")


def cmd_bootstrap(client: PlayItClient, args):
    print("=" * 68)
    print(" BOOTSTRAPPING ENVIRONMENT")
    print("=" * 68)
    if args.api_base:
        client.config["api_base"] = args.api_base
        client.save_config()

    # 1. Authenticate
    email = args.email or client.config.get("email")
    password = args.password or client.config.get("password")
    print(f"[1/5] Authenticating as {email} at {client.api_base} ...")
    auth_res = client.authenticate(email, password)
    if "token" not in auth_res:
        print(f"[-] Authentication failed: {auth_res}")
        sys.exit(1)
    print("[+] Authenticated! JWT saved to config.json.")

    # 2. Check session & team_id
    sess = client.get_session()
    print(f"[2/5] Session Identity: Player={sess.get('display_name')} | Team={sess.get('team_id')} ({sess.get('team_name')}) | Role={sess.get('role')}")
    if sess.get("team_id") == 0 and args.team_key:
        print(f"[*] team_id is 0. Joining team with key {args.team_key} ...")
        join_res = client.join_team(args.team_key)
        print(f"[+] Join team result: {join_res}")
        sess = client.get_session()

    # 3. Download WireGuard configuration
    wg_dir = os.path.join(BASE_DIR, "downloads", "wireguard")
    try:
        wg_path = client.download_wireguard(wg_dir)
        print(f"[3/5] WireGuard config saved to: {wg_path}")
    except Exception as e:
        print(f"[!] WireGuard config download warning: {e}")

    # 4. Fetch Challenges & Download all .tar.gz source packages
    chals = client.get_challenges()
    src_base = os.path.join(BASE_DIR, "downloads", "sources")
    print(f"[4/5] Found {len(chals)} published challenges:")
    for c in chals:
        cid = c["id"]
        print(f"      - ID {cid}: {c['name']} (category={c['category']}, protocol={c['protocol']}, maintenance={c['maintenance']})")
        if c.get("has_source_download"):
            try:
                extracted = client.download_challenge_source(cid, src_base, extract=True)
                print(f"        [+] Source downloaded & extracted to: {extracted}")
            except Exception as e:
                print(f"        [!] Failed to download source for challenge {cid}: {e}")

    # 5. Fetch Services IP:Port mapping and save targets.json
    svc_map = client.get_services_map()
    targets_path = os.path.join(BASE_DIR, "downloads", "targets.json")
    os.makedirs(os.path.dirname(targets_path), exist_ok=True)
    with open(targets_path, "w", encoding="utf-8") as f:
        json.dump(svc_map, f, indent=2)
    print(f"[5/5] Opponent service endpoints saved to: {targets_path}")
    print("=" * 68)
    print(" BOOTSTRAP COMPLETE! Next step: Run attack_engine.py or inspect sources.")
    print("=" * 68)


def cmd_status(client: PlayItClient, args):
    gs = client.get_game_status()
    print(f"\n=== GAME STATUS ===")
    print(json.dumps(gs, indent=2))

    ts = client.get_team_services()
    print(f"\n=== OUR TEAM SERVICES (SLA & SSH UNLOCK STATUS) ===")
    if isinstance(ts, list):
        for s in ts:
            unlock_str = "UNLOCKED (SSH READY!)" if s.get("unlocked") else "LOCKED (Need 1 accepted enemy flag)"
            print(f" - [Chal {s['challenge_id']}: {s['name']}] Endpoint={s['endpoint']} | SLA={s.get('sla_status')} ({s.get('sla_message')}) | SSH={unlock_str} | Cooldown={s.get('reset_cooldown')}s")
    else:
        print(ts)

    sb = client.get_scoreboard()
    print(f"\n=== TOP SCOREBOARD ===")
    if isinstance(sb, list):
        for row in sb[:10]:
            print(f" #{row['rank']} {row['team']:<18} | Total: {row['total']:>6} (Atk: {row['attack']}, Def: {row['defense']}, SLA: {row['sla']})")


def cmd_ssh(client: PlayItClient, args):
    res = client.get_ssh_session(args.challenge)
    print(json.dumps(res, indent=2))


def cmd_restart(client: PlayItClient, args):
    print(f"[*] Requesting patch-preserving restart for challenge {args.challenge} (30s cooldown, 0 penalty)...")
    res = client.restart_service(args.challenge)
    print(json.dumps(res, indent=2))


def cmd_factory(client: PlayItClient, args):
    if not args.confirm_penalty:
        print("[!] WARNING: Factory reset wipes all patches & active flags and costs -25 Defense points!")
        print("    Add --confirm-penalty if you really want to execute Factory Reset.")
        sys.exit(1)
    res = client.factory_reset_service(args.challenge)
    print(json.dumps(res, indent=2))


def cmd_submit(client: PlayItClient, args):
    res = client.submit_flags(args.flags)
    print(json.dumps(res, indent=2))


def main():
    parser = argparse.ArgumentParser(description="Toolkit CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_reg = sub.add_parser("register", help="Register a new player account and save JWT")
    p_reg.add_argument("--api", "--api-base", dest="api_base", type=str, help="Override API base URL (e.g. https://x.x.x.x:8443)")
    p_reg.add_argument("--display-name", type=str, required=True, help="Player display name")
    p_reg.add_argument("--email", type=str, required=True, help="Account email")
    p_reg.add_argument("--password", type=str, required=True, help="Account password")
    p_reg.add_argument("--insecure", action="store_true", help="Skip TLS certificate verification (already default)")

    p_boot = sub.add_parser("bootstrap", help="Login, download WireGuard, download all challenge .tar.gz sources, and map targets")
    p_boot.add_argument("--api", "--api-base", dest="api_base", type=str, help="Override API base URL (e.g. https://x.x.x.x:8443)")
    p_boot.add_argument("--email", type=str, help="Account email")
    p_boot.add_argument("--password", type=str, help="Account password")
    p_boot.add_argument("--team-key", type=str, help="Team key if account has team_id == 0")
    p_boot.add_argument("--insecure", action="store_true", help="Skip TLS certificate verification (already default)")

    sub.add_parser("status", help="Show match tick status, our SLA/SSH unlock state, and scoreboard")

    p_ssh = sub.add_parser("ssh", help="Retrieve SSH credentials for an unlocked service")
    p_ssh.add_argument("--challenge", "-c", type=int, required=True, help="Challenge ID")

    p_res = sub.add_parser("restart", help="Restart service while keeping patches (0 penalty, 30s cooldown)")
    p_res.add_argument("--challenge", "-c", type=int, required=True, help="Challenge ID")

    p_fac = sub.add_parser("factory-reset", help="Factory reset service (-25 Defense penalty, 90s cooldown)")
    p_fac.add_argument("--challenge", "-c", type=int, required=True, help="Challenge ID")
    p_fac.add_argument("--confirm-penalty", action="store_true", help="Confirm -25 Defense point penalty")

    p_sub = sub.add_parser("submit", help="Manually submit 1-128 flags in a single batch")
    p_sub.add_argument("flags", nargs="+", help="Flag strings to submit")

    args = parser.parse_args()
    client = PlayItClient()

    if args.cmd == "register":
        cmd_register(client, args)
    elif args.cmd == "bootstrap":
        cmd_bootstrap(client, args)
    elif args.cmd == "status":
        cmd_status(client, args)
    elif args.cmd == "ssh":
        cmd_ssh(client, args)
    elif args.cmd == "restart":
        cmd_restart(client, args)
    elif args.cmd == "factory-reset":
        cmd_factory(client, args)
    elif args.cmd == "submit":
        cmd_submit(client, args)


if __name__ == "__main__":
    main()
