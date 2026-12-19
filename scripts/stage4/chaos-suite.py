#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Parameterized Stage 4 8-scenario chaos drill runner (no hardcoded real IPs).

Usage:
  export TE_WAT=<MGMT_IP> TE_SJC=<MGMT_IP> TE_TYO=<MGMT_IP> TE_KIX=<MGMT_IP>
  ./chaos-suite.py [1 2 3 4 5 6 7 8]
"""

import json
import os
import subprocess
import sys
import time


def ssh(ip: str, cmd: str, check: bool = True) -> str:
    r = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-T", f"root@{ip}", cmd],
        capture_output=True,
        text=True,
    )
    if check and r.returncode != 0:
        raise RuntimeError(f"ssh {ip} failed: {r.stderr.strip()}")
    return r.stdout.strip()


def get_paths(ip: str) -> list:
    return json.loads(ssh(ip, f"curl -s --max-time 4 http://{ip}:9186/v1/paths"))


def get_metric(ip: str, name: str) -> float:
    out = ssh(ip, f"curl -s --max-time 4 http://{ip}:9186/metrics")
    for line in out.splitlines():
        if line.startswith(name + " "):
            return float(line.split()[1])
    return 0.0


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
        print("=== CHAOS 1: One-way +40ms latency on SJC gre-kix ===", flush=True)
        pre_f = find_pol(get_paths(wat), "to-kix-c10")
        pre_r = find_pol(get_paths(kix), "to-wat-c10")
        try:
            ssh(sjc, "tc -n srv6-lab qdisc replace dev gre-kix root netem delay 40ms")
            switched = False
            t0 = time.monotonic()
            post_f = pre_f
            while time.monotonic() - t0 < 35:
                time.sleep(2)
                post_f = find_pol(get_paths(wat), "to-kix-c10")
                if post_f.get("active_hops") != pre_f.get("active_hops"):
                    switched = True
                    break
            post_r = find_pol(get_paths(kix), "to-wat-c10")
            report["chaos1_latency"] = {
                "fwd_before": pre_f.get("active_hops"),
                "fwd_after": post_f.get("active_hops"),
                "ret_before": pre_r.get("active_hops"),
                "ret_after": post_r.get("active_hops"),
                "elapsed_s": round(time.monotonic() - t0, 2),
                "pass": switched and post_r.get("active_hops") == pre_r.get("active_hops"),
            }
        finally:
            ssh(sjc, "tc -n srv6-lab qdisc del dev gre-kix root 2>/dev/null || true", check=False)
        print(json.dumps(report["chaos1_latency"]), flush=True)

    if "2" in wanted:
        print("=== CHAOS 2: One-way 3% loss on SJC gre-kix ===", flush=True)
        ssh(wat, "systemctl restart te-agent")
        time.sleep(10)
        pre_f = find_pol(get_paths(wat), "to-kix-c10")
        pre_r = find_pol(get_paths(kix), "to-wat-c10")
        try:
            ssh(sjc, "tc -n srv6-lab qdisc replace dev gre-kix root netem loss 3%")
            switched = False
            t0 = time.monotonic()
            post_f = pre_f
            while time.monotonic() - t0 < 45:
                time.sleep(3)
                post_f = find_pol(get_paths(wat), "to-kix-c10")
                if post_f.get("active_hops") != pre_f.get("active_hops"):
                    switched = True
                    break
            post_r = find_pol(get_paths(kix), "to-wat-c10")
            report["chaos2_loss"] = {
                "fwd_before": pre_f.get("active_hops"),
                "fwd_after": post_f.get("active_hops"),
                "ret_unchanged": post_r.get("active_hops") == pre_r.get("active_hops"),
                "elapsed_s": round(time.monotonic() - t0, 2),
                "pass": switched,
            }
        finally:
            ssh(sjc, "tc -n srv6-lab qdisc del dev gre-kix root 2>/dev/null || true", check=False)
        print(json.dumps(report["chaos2_loss"]), flush=True)

    if "3" in wanted:
        print("=== CHAOS 3: Sub-hysteresis jitter +/-2ms (5s cycle, 60s) ===", flush=True)
        ssh(wat, "systemctl restart te-agent")
        time.sleep(36)  # ensure hold-down (min_hold_s=30) has expired!
        pre_f = find_pol(get_paths(wat), "to-kix-c10")
        try:
            for c in range(12):
                d = "2ms" if (c % 2 == 0) else "0ms"
                ssh(sjc, f"tc -n srv6-lab qdisc replace dev gre-kix root netem delay {d}")
                time.sleep(5)
            post_f = find_pol(get_paths(wat), "to-kix-c10")
            report["chaos3_jitter"] = {
                "switches_before": pre_f.get("switches"),
                "switches_after": post_f.get("switches"),
                "hops_before": pre_f.get("active_hops"),
                "hops_after": post_f.get("active_hops"),
                "pass": pre_f.get("switches") == post_f.get("switches"),
            }
        finally:
            ssh(sjc, "tc -n srv6-lab qdisc del dev gre-kix root 2>/dev/null || true", check=False)
        print(json.dumps(report["chaos3_jitter"]), flush=True)

    if "4" in wanted:
        print("=== CHAOS 4: 10 Hz Link-Flap Storm on WAT wg-sjc ===", flush=True)
        try:
            ssh(wat, "for i in $(seq 1 10); do ip -n srv6-lab link set wg-sjc down; sleep 0.1; ip -n srv6-lab link set wg-sjc up; sleep 0.1; done")
            time.sleep(4)
            active = ssh(wat, "systemctl is-active te-agent")
            locs = ssh(wat, "ip -n srv6-lab -6 route show | grep -c 'fd7e:7e0[0f]:2::/48' || true")
            verr = get_metric(wat, "te_dataplane_verify_errors_total")
            rss_mb = get_metric(wat, "te_process_rss_bytes") / (1024 * 1024)
            report["chaos4_flap_10hz"] = {
                "state": active,
                "locators_restored": int(locs),
                "verify_errors": verr,
                "rss_mb": round(rss_mb, 2),
                "pass": active == "active" and int(locs) == 2 and verr == 0 and rss_mb < 30.0,
            }
        finally:
            ssh(wat, "ip -n srv6-lab link set wg-sjc up", check=False)
        print(json.dumps(report["chaos4_flap_10hz"]), flush=True)

    if "5" in wanted:
        print("=== CHAOS 5: Transit node daemon stop (SJC te-agent) ===", flush=True)
        try:
            ssh(sjc, "systemctl stop te-agent")
            time.sleep(10)
            p_after = find_pol(get_paths(wat), "to-kix-c10")
            ping_rc = ssh(wat, "ip netns exec srv6-lab ip vrf exec vrf-c10 ping -I 10.99.1.1 -c 5 -i 0.2 10.99.4.1 | tail -n 2", check=False)
            report["chaos5_node_down"] = {
                "hops_during_outage": p_after.get("active_hops"),
                "ping_tail": ping_rc,
                "pass": 2 not in p_after.get("active_hops", []) and "0% packet loss" in ping_rc,
            }
        finally:
            ssh(sjc, "systemctl start te-agent", check=False)
            time.sleep(5)
        print(json.dumps(report["chaos5_node_down"]), flush=True)

    if "7" in wanted:
        print("=== CHAOS 7: Clock step +0.5s & SIGSTOP/SIGCONT on KIX ===", flush=True)
        pre_p = find_pol(get_paths(kix), "to-wat-c10")
        pre_cyc = get_metric(kix, "te_cycle_inconsistency_total")
        try:
            ssh(kix, "date -s '+0.5 seconds' >/dev/null")
            time.sleep(5)
            ssh(kix, "systemctl kill -s STOP te-agent; sleep 1.5; systemctl kill -s CONT te-agent")
            time.sleep(3)
            post_p = find_pol(get_paths(kix), "to-wat-c10")
            post_cyc = get_metric(kix, "te_cycle_inconsistency_total")
            report["chaos7_clock_stop"] = {
                "switches_before": pre_p.get("switches"),
                "switches_after": post_p.get("switches"),
                "cycle_delta": post_cyc - pre_cyc,
                "in_sync": post_p.get("in_sync"),
                "pass": post_p.get("in_sync") is True and post_p.get("switches") == pre_p.get("switches"),
            }
        finally:
            ssh(kix, "date -s '-0.5 seconds' >/dev/null; chronyc makestep >/dev/null 2>&1 || true; systemctl kill -s CONT te-agent 2>/dev/null || true", check=False)
        print(json.dumps(report["chaos7_clock_stop"]), flush=True)

    if "8" in wanted:
        print("=== CHAOS 8: Network partition (KIX isolates gre-sjc + gre-tyo 5s) ===", flush=True)
        try:
            ssh(kix, "ip -n srv6-lab link set gre-sjc down; ip -n srv6-lab link set gre-tyo down")
            time.sleep(5)
            mid_p = find_pol(get_paths(wat), "to-kix-c10")
            ssh(kix, "ip -n srv6-lab link set gre-sjc up; ip -n srv6-lab link set gre-tyo up")
            time.sleep(8)
            end_p = find_pol(get_paths(wat), "to-kix-c10")
            ping_out = ssh(wat, "ip netns exec srv6-lab ip vrf exec vrf-c10 ping -I 10.99.1.1 -c 5 -i 0.2 10.99.4.1 | tail -n 2", check=False)
            report["chaos8_partition"] = {
                "kept_route_during_partition": len(mid_p.get("active_hops", [])) >= 2,
                "mid_hops": mid_p.get("active_hops"),
                "end_in_sync": end_p.get("in_sync"),
                "end_degraded": end_p.get("degraded"),
                "ping_tail": ping_out,
                "pass": len(mid_p.get("active_hops", [])) >= 2 and end_p.get("in_sync") is True and "0% packet loss" in ping_out,
            }
        finally:
            ssh(kix, "ip -n srv6-lab link set gre-sjc up; ip -n srv6-lab link set gre-tyo up", check=False)
        print(json.dumps(report["chaos8_partition"]), flush=True)

    print("\n=== FULL CHAOS SUMMARY ===")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
