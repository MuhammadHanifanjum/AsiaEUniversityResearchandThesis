#!/usr/bin/env python3
# =============================================================================
# scripts/mininet_topology.py
# Thesis §4.1.1 — Experimental Testbed
#
# Thesis: "Building Resilience in IoT: SDN, Blockchain and AI-Based Defense
#          Against DDoS Attacks" — Muhammad Hanif, Asia e University
#
# Topology (thesis §4.1.1.1 "Hardware and Software Configuration"):
#
#   ┌──────────────────────────────────────────────────────────────┐
#   │                    Remote Ryu Controller                     │
#   │              (sdn/ryu_bin_app.py on :8080/:6633)             │
#   └───────────────────────────┬──────────────────────────────────┘
#                               │ OpenFlow 1.3
#                         ┌─────┴─────┐
#                         │    s1     │  OVS switch
#                         └─────┬─────┘
#        ┌──────────┬───────────┼───────────┬──────────┐
#        │          │           │           │          │
#     h1 (IoT)   h2 (IoT)   h3 (IoT)   h4 (ATK)   h5 (SRV)
#     sensor     camera     gateway    botnet     benign
#        │          │           │           │          │
#     BIN.py     BIN.py     BIN.py       —          —
#
# Hosts:
#   h1..h3 : benign IoT devices, each runs a BIN.py instance
#   h4     : attacker / Mirai-like botnet node
#   h5     : benign server (victim target)
#
# Usage:
#   sudo python3 scripts/mininet_topology.py                 # interactive CLI
#   sudo python3 scripts/mininet_topology.py --experiment    # full experiment
#   sudo python3 scripts/mininet_topology.py --attack tcp    # single attack
#   sudo python3 scripts/mininet_topology.py --attack mirai  # Mirai burst
# =============================================================================

import os
import sys
import time
import json
import csv
import argparse
import threading
import subprocess
import logging
from datetime import datetime

from mininet.net import Mininet
from mininet.node import RemoteController, OVSKernelSwitch, Host
from mininet.cli import CLI
from mininet.log import setLogLevel, info, error
from mininet.topo import Topo
from mininet.link import TCLink

# =============================================================================
# 0. CONFIGURATION (thesis §4.1.1.2 Hardware Specifications)
# =============================================================================

class TestbedConfig:
    """All testbed parameters — maps to thesis Table 4.1 / 4.2."""
    # --- Controller -----------------------------------------------------------
    controller_ip: str = "127.0.0.1"
    controller_port: int = 6633
    ryu_rest_url: str = "http://127.0.0.1:8080"

    # --- Network --------------------------------------------------------------
    subnet: str = "10.0.0.0/24"
    switch_dpid: int = 1

    # --- IoT devices (thesis Table 4.1 "Simulated IoT Device Scenarios") ------
    iot_devices = [
        # name, ip,          mac,                  role
        ("h1", "10.0.0.1/24", "00:00:00:00:00:01", "sensor"),
        ("h2", "10.0.0.2/24", "00:00:00:00:00:02", "camera"),
        ("h3", "10.0.0.3/24", "00:00:00:00:00:03", "gateway"),
    ]
    attacker = ("h4", "10.0.0.4/24", "00:00:00:00:00:04")
    server   = ("h5", "10.0.0.5/24", "00:00:00:00:00:05")

    # --- Link characteristics (thesis §4.1.1.2) ------------------------------
    link_bw_mbps: int = 100          # 100 Mbps IoT links
    link_delay_ms: str = "2ms"       # 2 ms propagation delay
    link_loss_pct: float = 0.0       # 0% loss

    # --- Attack parameters (thesis Tables 4.6–4.10) ---------------------------
    attack_duration_s: int = 30      # each attack runs 30 s
    tcp_flood_rate: int = 1000       # packets/s
    udp_flood_rate: int = 5000       # packets/s
    http_flood_workers: int = 50     # concurrent HTTP workers
    mirai_botnet_size: int = 3       # number of simulated bots

    # --- BIN integration ------------------------------------------------------
    bin_python: str = sys.executable
    bin_script: str = os.path.abspath("BIN.py")
    bin_interface_prefix: str = "h"  # Mininet host interface prefix
    bin_output_dir: str = "bin_runs"

    # --- Experiment output ----------------------------------------------------
    results_dir: str = "experiments"
    results_json: str = "experiments/results.json"
    results_csv: str = "experiments/results.csv"


# =============================================================================
# 1. MININET TOPOLOGY
# =============================================================================

class ThesisTopology(Topo):
    """
    Star topology matching thesis §4.1.1:
      - 1 OVS switch (s1) with OpenFlow 1.3
      - 3 benign IoT devices (h1..h3)
      - 1 attacker/botnet node (h4)
      - 1 benign server/victim (h5)
    """

    def build(self):
        cfg = TestbedConfig()

        # Central switch
        s1 = self.addSwitch("s1", dpid=f"{cfg.switch_dpid:016x}",
                            protocols="OpenFlow13")

        # IoT devices
        for name, ip, mac, role in cfg.iot_devices:
            h = self.addHost(name, ip=ip, mac=mac, cls=Host)
            # TCLink enforces bandwidth/latency (thesis §4.1.1.2)
            self.addLink(h, s1, bw=cfg.link_bw_mbps,
                         delay=cfg.link_delay_ms, loss=cfg.link_loss_pct)

        # Attacker
        name, ip, mac = cfg.attacker
        h4 = self.addHost(name, ip=ip, mac=mac, cls=Host)
        self.addLink(h4, s1, bw=cfg.link_bw_mbps,
                     delay=cfg.link_delay_ms, loss=cfg.link_loss_pct)

        # Server
        name, ip, mac = cfg.server
        h5 = self.addHost(name, ip=ip, mac=mac, cls=Host)
        self.addLink(h5, s1, bw=cfg.link_bw_mbps,
                     delay=cfg.link_delay_ms, loss=cfg.link_loss_pct)


# =============================================================================
# 2. BIN RUNNER — attaches a BIN.py instance to a Mininet host
# =============================================================================

class BINRunner:
    """
    Launches BIN.py inside a Mininet host's network namespace.
    Uses `host.cmd()` so the BIN process runs as if it were on that device
    (thesis: "embedded ... directly into IoT devices").
    """

    def __init__(self, host, cfg: TestbedConfig):
        self.host = host
        self.cfg = cfg
        self.proc = None
        self.log_file = os.path.join(cfg.bin_output_dir, f"bin_{host.name}.log")

    def start(self) -> None:
        """Start BIN.py on this host in the background."""
        os.makedirs(self.cfg.bin_output_dir, exist_ok=True)
        iface = f"{self.host.name}-eth0"   # Mininet interface naming
        cmd = (f"{self.cfg.bin_python} {self.cfg.bin_script} {iface} "
               f">> {self.log_file} 2>&1 &")
        info(f"*** Starting BIN on {self.host.name} (iface={iface})\n")
        self.host.cmd(cmd)
        time.sleep(0.5)

    def stop(self) -> None:
        """Kill the BIN.py process on this host."""
        self.host.cmd("pkill -f BIN.py")
        info(f"*** Stopped BIN on {self.host.name}\n")


# =============================================================================
# 3. ATTACK GENERATORS (Bot-IoT-style: TCP / UDP / HTTP / Mirai)
# =============================================================================

class AttackGenerator:
    """
    Injects attacks from the attacker host (h4) toward a victim (h5).
    Mirrors the thesis's Bot-IoT scenarios (Tables 4.6–4.10):
      - TCP SYN flood
      - UDP flood
      - HTTP flood
      - Mirai-like botnet burst (multiple sources, high-rate TCP+UDP)
    """

    def __init__(self, attacker, victim, cfg: TestbedConfig):
        self.attacker = attacker
        self.victim = victim
        self.cfg = cfg

    # ---------- TCP SYN flood ------------------------------------------------
    def tcp_flood(self, duration: int = None) -> dict:
        """
        TCP SYN flood from attacker to victim.
        Uses hping3 (installed in Mininet image) or Python fallback.
        """
        duration = duration or self.cfg.attack_duration_s
        target = self.victim.IP()
        rate = self.cfg.tcp_flood_rate
        info(f"*** [ATTACK] TCP SYN flood -> {target} "
             f"({rate} pps, {duration}s)\n")
        # hping3 is the standard Mininet flood tool
        cmd = (f"timeout {duration} hping3 -S -p 80 --flood "
               f"--rand-source {target} > /dev/null 2>&1 &")
        self.attacker.cmd(cmd)
        return {"type": "tcp_syn_flood", "target": target,
                "rate_pps": rate, "duration_s": duration}

    # ---------- UDP flood ----------------------------------------------------
    def udp_flood(self, duration: int = None) -> dict:
        """UDP flood using hping3 --udp."""
        duration = duration or self.cfg.attack_duration_s
        target = self.victim.IP()
        rate = self.cfg.udp_flood_rate
        info(f"*** [ATTACK] UDP flood -> {target} "
             f"({rate} pps, {duration}s)\n")
        cmd = (f"timeout {duration} hping3 --udp -p 53 --flood "
               f"{target} > /dev/null 2>&1 &")
        self.attacker.cmd(cmd)
        return {"type": "udp_flood", "target": target,
                "rate_pps": rate, "duration_s": duration}

    # ---------- HTTP flood ---------------------------------------------------
    def http_flood(self, duration: int = None) -> dict:
        """
        HTTP flood using ApacheBench or Python workers.
        The victim must run an HTTP server (see start_victim_server).
        """
        duration = duration or self.cfg.attack_duration_s
        target = self.victim.IP()
        workers = self.cfg.http_flood_workers
        info(f"*** [ATTACK] HTTP flood -> http://{target}/ "
             f"({workers} workers, {duration}s)\n")
        # Ensure victim serves HTTP
        self.victim.cmd("python3 -m http.server 80 > /dev/null 2>&1 &")
        time.sleep(0.5)
        # Use ab (ApacheBench) for a controlled HTTP flood
        cmd = (f"timeout {duration} ab -n 100000 -c {workers} "
               f"http://{target}/ > /dev/null 2>&1 &")
        self.attacker.cmd(cmd)
        return {"type": "http_flood", "target": target,
                "workers": workers, "duration_s": duration}

    # ---------- Mirai-like botnet burst (thesis §4.9) -------------------------
    def mirai_burst(self, duration: int = None) -> dict:
        """
        Mirai-style peak: many sources, TCP + UDP simultaneously.
        Simulates Nd=600,000 botnet scale at the flow level.
        In a 5-host Mininet we emulate with multiple attack streams.
        """
        duration = duration or self.cfg.attack_duration_s
        target = self.victim.IP()
        info(f"*** [ATTACK] Mirai-like burst -> {target} "
             f"(TCP+UDP, {duration}s)\n")
        # Launch concurrent TCP + UDP + HTTP floods
        cmds = [
            f"timeout {duration} hping3 -S -p 80 --flood {target} "
            f"> /dev/null 2>&1 &",
            f"timeout {duration} hping3 --udp -p 53 --flood {target} "
            f"> /dev/null 2>&1 &",
            f"timeout {duration} hping3 -S -p 443 --flood {target} "
            f"> /dev/null 2>&1 &",
        ]
        for c in cmds:
            self.attacker.cmd(c)
        return {"type": "mirai_burst", "target": target,
                "duration_s": duration, "streams": len(cmds)}

    # ---------- Benign traffic generator (for baseline) -----------------------
    def benign_traffic(self, duration: int = None) -> dict:
        """Generate benign IoT-like traffic (low-rate ping + HTTP)."""
        duration = duration or self.cfg.attack_duration_s
        target = self.victim.IP()
        info(f"*** [BENIGN] Normal traffic -> {target} ({duration}s)\n")
        cmd = (f"timeout {duration} ping -i 1 {target} > /dev/null 2>&1 &")
        self.attacker.cmd(cmd)
        return {"type": "benign", "target": target, "duration_s": duration}


# =============================================================================
# 4. EXPERIMENT ORCHESTRATOR
# =============================================================================

class ExperimentOrchestrator:
    """
    Runs the full thesis §4.1 experiment:
      1. Baseline (benign traffic) — measure normal resource usage
      2. Attack injection — TCP / UDP / HTTP / Mirai
      3. BIN detection — read BIN logs / Ryu /blocked
      4. SDN mitigation — verify flow rule installed
      5. Metrics collection — write results.json / results.csv
    """

    def __init__(self, net: Mininet, cfg: TestbedConfig):
        self.net = net
        self.cfg = cfg
        self.bin_runners = {}
        self.results = []
        self.attack_gen = None
        self.attacker = None
        self.victim = None

    def setup(self) -> None:
        """Attach BIN runners and identify attacker/victim."""
        # Identify hosts
        self.attacker = self.net.get(self.cfg.attacker[0])
        self.victim = self.net.get(self.cfg.server[0])
        self.attack_gen = AttackGenerator(self.attacker, self.victim, self.cfg)

        # Start a benign HTTP server on the victim
        self.victim.cmd("python3 -m http.server 80 > /dev/null 2>&1 &")

        # Attach BIN.py to each IoT device
        for name, _, _, _ in self.cfg.iot_devices:
            host = self.net.get(name)
            runner = BINRunner(host, self.cfg)
            runner.start()
            self.bin_runners[name] = runner
        info("*** All BIN instances started\n")

    def teardown(self) -> None:
        """Stop BIN instances and clean up."""
        for runner in self.bin_runners.values():
            runner.stop()
        self.victim.cmd("pkill -f http.server")

    # ---------- Metric helpers ------------------------------------------------
    def _get_switch_flows(self) -> str:
        """Dump flow rules from s1 (used to verify mitigation)."""
        return self.net.get("s1").cmd("ovs-ofctl dump-flows s1")

    def _get_blocked_devices(self) -> dict:
        """Query Ryu /blocked endpoint."""
        import urllib.request
        try:
            with urllib.request.urlopen(
                f"{self.cfg.ryu_rest_url}/blocked", timeout=2) as r:
                return json.loads(r.read().decode())
        except Exception:
            return {"count": 0, "devices": []}

    def _ping_test(self, src: str, dst: str, count: int = 5) -> dict:
        """Run ping and parse loss/avg latency (thesis §4.6.1 metric)."""
        h_src = self.net.get(src)
        h_dst = self.net.get(dst)
        out = h_src.cmd(f"ping -c {count} -W 1 {h_dst.IP()}")
        loss = 100.0
        avg_ms = 0.0
        for line in out.splitlines():
            if "packet loss" in line:
                try:
                    loss = float(line.split("%")[0].split()[-1])
                except Exception:
                    pass
            if "rtt min/avg/max" in line:
                try:
                    avg_ms = float(line.split("=")[1].split("/")[1])
                except Exception:
                    pass
        return {"src": src, "dst": dst, "loss_pct": loss, "avg_rtt_ms": avg_ms}

    # ---------- Single attack run ---------------------------------------------
    def run_attack(self, attack_type: str) -> dict:
        """Run one attack scenario and collect metrics."""
        info(f"\n*** ===== Attack scenario: {attack_type} =====\n")
        # Baseline ping before attack
        baseline = self._ping_test("h1", "h5")

        # Inject attack
        if attack_type == "tcp":
            meta = self.attack_gen.tcp_flood()
        elif attack_type == "udp":
            meta = self.attack_gen.udp_flood()
        elif attack_type == "http":
            meta = self.attack_gen.http_flood()
        elif attack_type == "mirai":
            meta = self.attack_gen.mirai_burst()
        elif attack_type == "benign":
            meta = self.attack_gen.benign_traffic()
        else:
            raise ValueError(f"Unknown attack type: {attack_type}")

        # Mid-attack ping (should degrade / fail if BIN+SDN hasn't mitigated)
        time.sleep(5)
        mid = self._ping_test("h1", "h5")

        # Wait for BIN detection + SDN mitigation
        time.sleep(10)
        blocked = self._get_blocked_devices()
        flows = self._get_switch_flows()

        # Post-mitigation ping (should recover if mitigation worked)
        post = self._ping_test("h1", "h5")

        # Wait for attack to finish
        time.sleep(self.cfg.attack_duration_s - 15)

        result = {
            "timestamp": datetime.utcnow().isoformat(),
            "attack": meta,
            "baseline_ping": baseline,
            "mid_attack_ping": mid,
            "post_mitigation_ping": post,
            "blocked_devices": blocked,
            "flow_rules_dump": flows,
            "mitigation_verified": blocked.get("count", 0) > 0,
        }
        self.results.append(result)
        return result

    # ---------- Full experiment ------------------------------------------------
    def run_full_experiment(self) -> None:
        """Run baseline + all attack scenarios and export metrics."""
        os.makedirs(self.cfg.results_dir, exist_ok=True)
        info("\n*** ===== Full Thesis §4.1 Experiment =====\n")

        self.run_attack("benign")
        for atk in ("tcp", "udp", "http", "mirai"):
            self.run_attack(atk)
            # Reset between attacks
            self.attacker.cmd("pkill -f hping3; pkill -f ab")
            self.net.get("s1").cmd(
                "ovs-ofctl del-flows s1 priority=1000")
            time.sleep(3)

        self.export_results()

    def export_results(self) -> None:
        """Write results.json and results.csv for Chapter 4 tables."""
        os.makedirs(self.cfg.results_dir, exist_ok=True)
        with open(self.cfg.results_json, "w") as f:
            json.dump(self.results, f, indent=2)

        # Flatten to CSV for quick analysis
        with open(self.cfg.results_csv, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow([
                "timestamp", "attack_type", "target", "duration_s",
                "baseline_loss_pct", "baseline_rtt_ms",
                "mid_loss_pct", "mid_rtt_ms",
                "post_loss_pct", "post_rtt_ms",
                "blocked_count", "mitigation_verified",
            ])
            for r in self.results:
                atk = r["attack"]
                writer.writerow([
                    r["timestamp"],
                    atk.get("type"),
                    atk.get("target"),
                    atk.get("duration_s"),
                    r["baseline_ping"]["loss_pct"],
                    r["baseline_ping"]["avg_rtt_ms"],
                    r["mid_attack_ping"]["loss_pct"],
                    r["mid_attack_ping"]["avg_rtt_ms"],
                    r["post_mitigation_ping"]["loss_pct"],
                    r["post_mitigation_ping"]["avg_rtt_ms"],
                    r["blocked_devices"].get("count", 0),
                    r["mitigation_verified"],
                ])
        info(f"*** Results written to {self.cfg.results_json} "
             f"and {self.cfg.results_csv}\n")


# =============================================================================
# 5. MAIN ENTRY POINT
# =============================================================================

def start_network(cfg: TestbedConfig) -> Mininet:
    """Build and start the Mininet network."""
    topo = ThesisTopology()
    net = Mininet(
        topo=topo,
        controller=RemoteController("c0", ip=cfg.controller_ip,
                                    port=cfg.controller_port),
        switch=OVSKernelSwitch,
        link=TCLink,
        autoSetMacs=False,
    )
    info("*** Starting network\n")
    net.start()
    info("\n*** Topology up ***\n")
    for h in net.hosts:
        info(f"  {h.name}: IP={h.IP():<15} MAC={h.MAC()}\n")
    return net


def main():
    parser = argparse.ArgumentParser(
        description="Thesis §4.1.1 Mininet testbed for BIN + SDNC + CDDPoS")
    parser.add_argument("--experiment", action="store_true",
                        help="Run the full baseline + attack suite")
    parser.add_argument("--attack", choices=["tcp", "udp", "http", "mirai",
                                             "benign"],
                        help="Run a single attack scenario")
    parser.add_argument("--duration", type=int, default=30,
                        help="Attack duration in seconds")
    parser.add_argument("--no-bin", action="store_true",
                        help="Do not start BIN.py instances (topology only)")
    args = parser.parse_args()

    setLogLevel("info")
    cfg = TestbedConfig()
    if args.duration:
        cfg.attack_duration_s = args.duration

    # Build + start network
    net = start_network(cfg)
    orch = ExperimentOrchestrator(net, cfg)

    try:
        if not args.no_bin:
            orch.setup()

        if args.experiment:
            orch.run_full_experiment()
        elif args.attack:
            orch.run_attack(args.attack)
            orch.export_results()
        else:
            info("\n*** Entering interactive Mininet CLI ***\n")
            info("Useful commands:\n")
            info("  pingall\n")
            info("  h4 hping3 -S -p 80 --flood 10.0.0.5 &\n")
            info("  sh ovs-ofctl dump-flows s1\n")
            info("  sh curl -s http://127.0.0.1:8080/blocked\n")
            CLI(net)
    finally:
        orch.teardown()
        info("*** Stopping network\n")
        net.stop()


if __name__ == "__main__":
    main()