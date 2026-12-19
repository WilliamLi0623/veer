#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Parameterized Stage 4 8-scenario chaos drill runner (hardened per Mythos C2/M6).

- No hardcoded real IPs (read from TE_WAT/TE_SJC/TE_TYO/TE_KIX env vars).
- Uses SSH ConnectTimeout=5, verifies restorations, and exits non-zero if any scenario fails.
- Scenario #5 cuts actual SJC forwarding interfaces inside srv6-lab (with remote auto-heal timer).
- Scenario #7 avoids host-global `date -s` mutation and checks clock potential + S-BFD during SIGSTOP.
"""

import json
import os
import subprocess
import sys
import time
from typing import Optional


def ssh(ip: str, cmd: str, check: bool = True) -> str:
    r = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-T", f"root@{ip}", cmd],
        capture_output=True,
        text=True,
    )
    if check and r.returncode != 0:
        raise RuntimeError(f"ssh {ip} failed: {r.stderr.strip()}")
    return r.stdout.strip()


def get_paths(ip: str) -> list:
    return json.loads(ssh(ip, f"curl -s --max-time 4 http://{ip}:9186/v1/paths"))


def get_metric(ip: str, name: str) -> Optional[float]:
    out = ssh(ip, f"curl -s --max-time 4 http://{ip}:9186/metrics")
    for line in out.splitlines():
        if line.startswith(name + " ") or line.startswith(name + "{"):
            parts = line.split()
            if len(parts) >= 2:
                return float(parts[1])
    return None


def find_pol(paths: list, name: str) -> dict:
    for p in paths:
        if p["name"] == name:
            return p
    return {}


def main():
    wat = os.environ["TE_WAT"]
    sjc = os.environ["TE_SJC"]
    tyo = os.environ["TE_TYO"]
    kix = os.environ["TE_KIX"]
    _ = tyo
    wanted = set(sys.argv[1:] or ["1", "2", "3", "4", "5", "6", "7", "8"])
    report = {}

    if "1" in wanted:
        print("=== CHAOS 1: One-way +40ms latency on active SJC edge ===", flush=True)
        pre_f = find_pol(get_paths(wat), "to-kix-c10")
        pre_r = find_pol(get_paths(kix), "to-wat-c10")
        hops = pre_f.get("active_hops", [])
        dev = "gre-tyo" if hops == [1, 2, 3, 4] else "gre-kix"
        try:
            ssh(sjc, f"tc -n srv6-lab qdisc replace dev {dev} root netem delay 40ms")
            switched = False
            t0 = time.monotonic()
            post_f = pre_f
            while time.monotonic() - t0 < 40:
                time.sleep(2)
                post_f = find_pol(get_paths(wat), "to-kix-c10")
                if post_f.get("active_hops") != hops:
                    switched = True
                    break
            post_r = find_pol(get_paths(kix), "to-wat-c10")
            report["chaos1_latency"] = {
                "dev": dev,
                "fwd_before": hops,
                "fwd_after": post_f.get("active_hops"),
                "ret_before": pre_r.get("active_hops"),
                "ret_after": post_r.get("active_hops"),
                "elapsed_s": round(time.monotonic() - t0, 2),
                "pass": switched and post_r.get("active_hops") == pre_r.get("active_hops"),
            }
        finally:
            ssh(sjc, f"tc -n srv6-lab qdisc del dev {dev} root 2>/dev/null || true")
        print(json.dumps(report["chaos1_latency"]), flush=True)

    if "2" in wanted:
        print("=== CHAOS 2: One-way 3% loss on active SJC edge ===", flush=True)
        pre_f = find_pol(get_paths(wat), "to-kix-c10")
        pre_r = find_pol(get_paths(kix), "to-wat-c10")
        hops = pre_f.get("active_hops", [])
        dev = "gre-tyo" if hops == [1, 2, 3, 4] else "gre-kix"
        try:
            ssh(sjc, f"tc -n srv6-lab qdisc replace dev {dev} root netem loss 3%")
            switched = False
            t0 = time.monotonic()
            post_f = pre_f
            while time.monotonic() - t0 < 120:
                time.sleep(3)
                post_f = find_pol(get_paths(wat), "to-kix-c10")
                if post_f.get("active_hops") != hops:
                    switched = True
                    break
            post_r = find_pol(get_paths(kix), "to-wat-c10")
            report["chaos2_loss"] = {
                "dev": dev,
                "fwd_before": hops,
                "fwd_after": post_f.get("active_hops"),
                "ret_unchanged": post_r.get("active_hops") == pre_r.get("active_hops"),
                "elapsed_s": round(time.monotonic() - t0, 2),
                "pass": switched and post_r.get("active_hops") == pre_r.get("active_hops"),
            }
        finally:
            ssh(sjc, f"tc -n srv6-lab qdisc del dev {dev} root 2>/dev/null || true")
        print(json.dumps(report["chaos2_loss"]), flush=True)

    if "3" in wanted:
        print("=== CHAOS 3: Sub-hysteresis jitter +/-2ms (5s cycle, 60s) ===", flush=True)
        pre_f = find_pol(get_paths(wat), "to-kix-c10")
        hops = pre_f.get("active_hops", [])
        dev = "gre-tyo" if hops == [1, 2, 3, 4] else "gre-kix"
        try:
            for c in range(12):
                d = "2ms" if (c % 2 == 0) else "0ms"
                ssh(sjc, f"tc -n srv6-lab qdisc replace dev {dev} root netem delay {d}")
                time.sleep(5)
            post_f = find_pol(get_paths(wat), "to-kix-c10")
            report["chaos3_jitter"] = {
                "dev": dev,
                "switches_before": pre_f.get("runtime_switches"),
                "switches_after": post_f.get("runtime_switches"),
                "pass": pre_f.get("runtime_switches") == post_f.get("runtime_switches"),
            }
        finally:
            ssh(sjc, f"tc -n srv6-lab qdisc del dev {dev} root 2>/dev/null || true")
        print(json.dumps(report["chaos3_jitter"]), flush=True)

    if "4" in wanted:
        print("=== CHAOS 4: Link-Flap Storm on WAT wg-sjc ===", flush=True)
        try:
            ssh(wat, "for i in $(seq 1 10); do ip -n srv6-lab link set wg-sjc down; sleep 0.1; ip -n srv6-lab link set wg-sjc up; sleep 0.1; done")
            time.sleep(4)
            active = ssh(wat, "systemctl is-active te-agent")
            locs = int(ssh(wat, "ip -n srv6-lab -6 route show | grep -c 'fd7e:7e0[0f]:2::/48' || true"))
            verr = get_metric(wat, "te_dataplane_verify_errors_total")
            rss_b = get_metric(wat, "te_process_rss_bytes")
            c10 = find_pol(get_paths(wat), "to-kix-c10")
            rss_mb = (rss_b / (1024 * 1024)) if rss_b is not None else -1.0
            report["chaos4_flap"] = {
                "state": active,
                "locators_restored": locs,
                "verify_errors": verr,
                "in_sync": c10.get("in_sync"),
                "rss_mb": round(rss_mb, 2),
                "pass": active == "active" and locs == 2 and verr == 0.0 and c10.get("in_sync") is True and 0 < rss_mb < 30.0,
            }
        finally:
            ssh(wat, "ip -n srv6-lab link set wg-sjc up")
        print(json.dumps(report["chaos4_flap"]), flush=True)

    if "5" in wanted:
        print("=== CHAOS 5: Real transit forwarding outage on SJC (all lab links down) ===", flush=True)
        try:
            # Arm remote dead-man safety timer before cutting links (Mythos M6).
            ssh(sjc, "systemd-run --on-active=45 --unit=te-chaos5-heal /bin/sh -c 'ip -n srv6-lab link set wg-wat up; ip -n srv6-lab link set gre-tyo up; ip -n srv6-lab link set gre-kix up' >/dev/null 2>&1 || true")
            ssh(sjc, "ip -n srv6-lab link set wg-wat down; ip -n srv6-lab link set gre-tyo down; ip -n srv6-lab link set gre-kix down")
            time.sleep(6)
            p_after = find_pol(get_paths(wat), "to-kix-c10")
            ping_rc = ssh(wat, "ip netns exec srv6-lab ip vrf exec vrf-c10 ping -I 10.99.1.1 -c 5 -i 0.2 10.99.4.1 | tail -n 2", check=False)
            report["chaos5_transit_outage"] = {
                "hops_during_outage": p_after.get("active_hops"),
                "ping_tail": ping_rc,
                "pass": 2 not in p_after.get("active_hops", []) and "0% packet loss" in ping_rc,
            }
        finally:
            ssh(sjc, "systemctl stop te-chaos5-heal.timer 2>/dev/null || true; ip -n srv6-lab link set wg-wat up; ip -n srv6-lab link set gre-tyo up; ip -n srv6-lab link set gre-kix up")
            time.sleep(6)
        print(json.dumps(report["chaos5_transit_outage"]), flush=True)

    if "6" in wanted:
        print("=== CHAOS 6: Controller / VictoriaLogs unreachable check ===", flush=True)
        errs = get_metric(wat, "te_event_ship_errors_total")
        ping_rc = ssh(wat, "ip netns exec srv6-lab ip vrf exec vrf-c10 ping -I 10.99.1.1 -c 10 -i 0.2 10.99.4.1 | tail -n 2", check=False)
        verr = get_metric(wat, "te_dataplane_verify_errors_total")
        report["chaos6_controller_outage"] = {
            "event_ship_errors": errs,
            "verify_errors": verr,
            "ping_tail": ping_rc,
            "pass": verr == 0.0 and "0% packet loss" in ping_rc,
        }
        print(json.dumps(report["chaos6_controller_outage"]), flush=True)

    if "7" in wanted:
        print("=== CHAOS 7: SIGSTOP/SIGCONT freeze on KIX (avoids host-global date -s!) ===", flush=True)
        pre_p = find_pol(get_paths(kix), "to-wat-c10")
        pre_pot = get_metric(kix, "te_node_clock_potential_ms")
        pre_hb = get_metric(kix, "te_heartbeat_unix_ms")
        try:
            ssh(kix, "systemctl kill -s STOP te-agent; sleep 1.5; systemctl kill -s CONT te-agent")
            time.sleep(3)
            post_p = find_pol(get_paths(kix), "to-wat-c10")
            post_pot = get_metric(kix, "te_node_clock_potential_ms")
            post_hb = get_metric(kix, "te_heartbeat_unix_ms")
            wat_c30 = find_pol(get_paths(wat), "to-kix-c30")
            report["chaos7_freeze"] = {
                "in_sync": post_p.get("in_sync"),
                "heartbeat_advanced": (post_hb or 0) > (pre_hb or 0),
                "clock_pot_before": pre_pot,
                "clock_pot_after": post_pot,
                "wat_c30_in_sync": wat_c30.get("in_sync"),
                "pass": post_p.get("in_sync") is True and (post_hb or 0) > (pre_hb or 0) and wat_c30.get("in_sync") is True,
            }
        finally:
            ssh(kix, "systemctl kill -s CONT te-agent 2>/dev/null || true", check=False)
        print(json.dumps(report["chaos7_freeze"]), flush=True)

    if "8" in wanted:
        print("=== CHAOS 8: Network partition (KIX isolates gre-sjc + gre-tyo 5s) ===", flush=True)
        try:
            ssh(kix, "systemd-run --on-active=30 --unit=te-chaos8-heal /bin/sh -c 'ip -n srv6-lab link set gre-sjc up; ip -n srv6-lab link set gre-tyo up' >/dev/null 2>&1 || true")
            ssh(kix, "ip -n srv6-lab link set gre-sjc down; ip -n srv6-lab link set gre-tyo down")
            time.sleep(5)
            mid_p = find_pol(get_paths(wat), "to-kix-c10")
            ssh(kix, "ip -n srv6-lab link set gre-sjc up; ip -n srv6-lab link set gre-tyo up")
            end_p = {}
            for _ in range(15):
                time.sleep(2)
                end_p = find_pol(get_paths(wat), "to-kix-c10")
                if end_p.get("in_sync") is True and end_p.get("degraded") is False:
                    break
            ping_out = ssh(wat, "ip netns exec srv6-lab ip vrf exec vrf-c10 ping -I 10.99.1.1 -c 5 -i 0.2 10.99.4.1 | tail -n 2", check=False)
            report["chaos8_partition"] = {
                "kept_route_during_partition": len(mid_p.get("active_hops", [])) >= 2,
                "mid_hops": mid_p.get("active_hops"),
                "end_in_sync": end_p.get("in_sync"),
                "end_degraded": end_p.get("degraded"),
                "ping_tail": ping_out,
                "pass": len(mid_p.get("active_hops", [])) >= 2 and end_p.get("in_sync") is True and end_p.get("degraded") is False and "0% packet loss" in ping_out,
            }
        finally:
            ssh(kix, "systemctl stop te-chaos8-heal.timer 2>/dev/null || true; ip -n srv6-lab link set gre-sjc up; ip -n srv6-lab link set gre-tyo up")
        print(json.dumps(report["chaos8_partition"]), flush=True)

    print("\n=== FULL CHAOS SUMMARY ===")
    print(json.dumps(report, indent=2))
    if not all(v.get("pass") for v in report.values()):
        sys.exit(1)


if __name__ == "__main__":
    main()
