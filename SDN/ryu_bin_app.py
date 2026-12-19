# sdn/ryu_bin_app.py
# Ryu application for BIN.py SDNC integration
#
# Provides:
#   POST /block                       — block a malicious device (MAC/IP/port)
#   GET  /blocked                     — list currently blocked devices
#   POST /unblock                     — restore a blocked device
#   POST /cddpos/oversight            — confirm/veto a CDDPoS block  
#   GET  /cddpos/oversight/history    — audit trail of oversight decisions
#   GET  /cddpos/oversight/stats      — oversight counts + latency stats
#   POST /cddpos/oversight/policy     — update the oversight policy
#
# Run with:
#   ryu-manager sdn/ryu_bin_app.py --observe-links

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, ipv4, tcp, udp
from ryu.app.wsgi import ControllerBase, WSGIApplication, route, Response
from ryu.lib import dpid as dpid_lib

import json
import time
import logging
import threading
from collections import defaultdict, deque
from typing import Any, Dict, List, Optional

LOG = logging.getLogger("RyuBIN")

# =============================================================================
# Global state shared between the REST controller and the Ryu app
# =============================================================================

blocked_devices: Dict[str, Dict[str, Any]] = {}   # key -> block record
blocked_ports: Dict[tuple, Dict[str, Any]] = {}   # (dpid, port_no) -> cfg
switch_ports: Dict[int, Dict[int, bytes]] = defaultdict(dict)  # dpid -> {port: hw_addr}

# --- CDDPoS oversight state (new) --------------------------------------------
_oversight_lock = threading.RLock()
oversight_history: List[Dict[str, Any]] = []      # capped at 1000 entries
oversight_decisions = deque(maxlen=1000)          # (decision, latency_s)
oversight_policy: Dict[str, Any] = {
    # Default policy (thesis §3.2.3):
    #  - veto if any tx has DDoS=True and confidence < 0.5
    #  - veto if any tx sender is in the blacklist
    #  - confirm otherwise
    "min_confidence": 0.5,
    "veto_on_low_confidence": True,
    "veto_on_blacklisted_sender": True,
    "blacklisted_senders": set(),      # set of addresses
    "allowed_tx_types": None,          # None = allow all
    "max_block_age_s": 300.0,          # reject very old proposals
}


# =============================================================================
# 1. Ryu application (switch handshake, packet-in, flow/port blocking)
# =============================================================================

class BINBlockApp(app_manager.RyuApp):
    """
    Ryu application that listens for switch connections and provides
    helper methods to install drop rules and block ports.
    """
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]
    _CONTEXTS = {"wsgi": WSGIApplication}

    def __init__(self, *args, **kwargs):
        super(BINBlockApp, self).__init__(*args, **kwargs)
        self.datapaths: Dict[int, Any] = {}         # dpid -> datapath
        self.mac_to_port: Dict[int, Dict[str, int]] = {}
        self.logger = LOG

        # Mount the WSGI REST controller on /bin
        wsgi = kwargs.get("wsgi")
        if wsgi is not None:
            wsgi.register(BINBlockRestController, {"app": self})
            self.logger.info("REST controller mounted on /bin and /cddpos")

    # -----------------------------------------------------------------------
    # Switch handshake: install table-miss and record ports
    # -----------------------------------------------------------------------
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        dp = ev.msg.datapath
        ofproto = dp.ofproto
        parser = dp.ofproto_parser

        self.datapaths[dp.id] = dp

        # Record all ports and their hardware addresses
        for port in ev.msg.ports:
            switch_ports[dp.id][port.port_no] = port.hw_addr
            self.logger.info("Switch %s port %s hw_addr=%s",
                             dpid_lib.dpid_to_str(dp.id),
                             port.port_no, port.hw_addr)

        # Install table-miss: send unknown packets to controller
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                          ofproto.OFPCML_NO_BUFFER)]
        inst = [parser.OFPInstructionActions(
            ofproto.OFPIT_APPLY_ACTIONS, actions)]
        mod = parser.OFPFlowMod(
            datapath=dp, priority=0, match=match, instructions=inst)
        dp.send_msg(mod)

        self.logger.info("Switch %s connected, table-miss installed",
                         dpid_lib.dpid_to_str(dp.id))

    # -----------------------------------------------------------------------
    # Packet-in: learn MAC -> port mapping
    # -----------------------------------------------------------------------
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg = ev.msg
        dp = msg.datapath
        ofproto = dp.ofproto
        parser = dp.ofproto_parser
        in_port = msg.match['in_port']

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        if eth is None:
            return

        # Learn source MAC -> in_port
        self.mac_to_port.setdefault(dp.id, {})
        self.mac_to_port[dp.id][eth.src] = in_port

        # Flood only if destination unknown
        if eth.dst in self.mac_to_port[dp.id]:
            out_port = self.mac_to_port[dp.id][eth.dst]
        else:
            out_port = ofproto.OFPP_FLOOD

        actions = [parser.OFPActionOutput(out_port)]
        match = parser.OFPMatch(in_port=in_port, eth_dst=eth.dst,
                                eth_src=eth.src)
        self._add_flow(dp, priority=10, match=match, actions=actions,
                       idle_timeout=60)

        # Send the packet out
        out = parser.OFPPacketOut(
            datapath=dp, buffer_id=msg.buffer_id,
            in_port=in_port, actions=actions, data=msg.data)
        dp.send_msg(out)

    # -----------------------------------------------------------------------
    # Flow / port blocking helpers
    # -----------------------------------------------------------------------
    def _add_flow(self, datapath, priority, match, actions,
                  idle_timeout=0, hard_timeout=0):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        inst = [parser.OFPInstructionActions(
            ofproto.OFPIT_APPLY_ACTIONS, actions)]
        mod = parser.OFPFlowMod(
            datapath=datapath, priority=priority, match=match,
            instructions=inst,
            idle_timeout=idle_timeout, hard_timeout=hard_timeout)
        datapath.send_msg(mod)

    def block_by_mac(self, mac, dpid=None):
        """Install a drop flow rule matching a specific MAC address."""
        targets = [self.datapaths[dpid]] if dpid else list(self.datapaths.values())
        for dp in targets:
            parser = dp.ofproto_parser
            match = parser.OFPMatch(eth_src=mac)
            self._add_flow(dp, priority=1000, match=match, actions=[])
            match2 = parser.OFPMatch(eth_dst=mac)
            self._add_flow(dp, priority=1000, match=match2, actions=[])
            self.logger.info("Drop rule installed for MAC %s on dpid %s",
                             mac, dp.id)

    def block_by_ip(self, ip, dpid=None):
        """Install a drop flow rule matching a specific IPv4 address."""
        targets = [self.datapaths[dpid]] if dpid else list(self.datapaths.values())
        for dp in targets:
            parser = dp.ofproto_parser
            match = parser.OFPMatch(eth_type=0x0800, ipv4_src=ip)
            self._add_flow(dp, priority=1000, match=match, actions=[])
            match2 = parser.OFPMatch(eth_type=0x0800, ipv4_dst=ip)
            self._add_flow(dp, priority=1000, match=match2, actions=[])
            self.logger.info("Drop rule installed for IP %s on dpid %s",
                             ip, dp.id)

    def block_port(self, dpid, port_no):
        """Bring a switch port down using OFPPortMod with OFPPC_PORT_DOWN."""
        dp = self.datapaths.get(dpid)
        if dp is None:
            self.logger.error("Unknown dpid %s", dpid)
            return False

        ofproto = dp.ofproto
        parser = dp.ofproto_parser
        hw_addr = switch_ports.get(dpid, {}).get(port_no)
        if hw_addr is None:
            self.logger.error("Unknown port %s on dpid %s", port_no, dpid)
            return False

        blocked_ports[(dpid, port_no)] = {
            "hw_addr": hw_addr,
            "time": time.time()
        }
        config = ofproto.OFPPC_PORT_DOWN
        mask = ofproto.OFPPC_PORT_DOWN
        req = parser.OFPPortMod(
            datapath=dp, port_no=port_no, hw_addr=hw_addr,
            config=config, mask=mask, advertise=0)
        dp.send_msg(req)
        self.logger.info("Port %s on dpid %s brought DOWN", port_no, dpid)
        return True

    def unblock_port(self, dpid, port_no):
        """Restore a port by clearing OFPPC_PORT_DOWN."""
        dp = self.datapaths.get(dpid)
        if dp is None:
            return False
        ofproto = dp.ofproto
        parser = dp.ofproto_parser
        hw_addr = switch_ports.get(dpid, {}).get(port_no)
        if hw_addr is None:
            return False
        req = parser.OFPPortMod(
            datapath=dp, port_no=port_no, hw_addr=hw_addr,
            config=0, mask=ofproto.OFPPC_PORT_DOWN, advertise=0)
        dp.send_msg(req)
        blocked_ports.pop((dpid, port_no), None)
        self.logger.info("Port %s on dpid %s restored", port_no, dpid)
        return True

    # -----------------------------------------------------------------------
    # CDDPoS oversight (thesis §3.2.3) — centralized confirm/veto
    # -----------------------------------------------------------------------
    def evaluate_block(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """
        Apply the oversight policy to a proposed block and return
        {"decision": "confirmed"|"vetoed", "reason": ..., "block_hash": ...}.

        The policy is configurable via POST /cddpos/oversight/policy.
        """
        t0 = time.time()
        block_hash = payload.get("block_hash") or payload.get("block_index")
        txs = payload.get("transactions", []) or []

        decision = "confirmed"
        reason = "policy_default_confirm"

        with _oversight_lock:
            policy = dict(oversight_policy)

        # Rule 0: reject very old proposals
        age = payload.get("age_s")
        if age is not None and age > policy.get("max_block_age_s", 1e9):
            decision, reason = "vetoed", "stale_proposal"
        else:
            # Rule 1: veto on low confidence DDoS tx
            if policy.get("veto_on_low_confidence", True):
                min_conf = policy.get("min_confidence", 0.5)
                for tx in txs:
                    if tx.get("ddos"):
                        conf = tx.get("confidence", 1.0)
                        if conf < min_conf:
                            decision = "vetoed"
                            reason = f"low_confidence:{conf:.3f}<{min_conf}"
                            break
            # Rule 2: veto on blacklisted sender
            if decision == "confirmed" and policy.get("veto_on_blacklisted_sender", True):
                blacklist = policy.get("blacklisted_senders", set())
                for tx in txs:
                    sender = tx.get("sender") or tx.get("ip")
                    if sender and sender in blacklist:
                        decision = "vetoed"
                        reason = f"blacklisted_sender:{sender}"
                        break
            # Rule 3: tx-type filter
            allowed = policy.get("allowed_tx_types")
            if decision == "confirmed" and allowed is not None:
                for tx in txs:
                    if tx.get("type") not in allowed:
                        decision = "vetoed"
                        reason = f"disallowed_tx_type:{tx.get('type')}"
                        break

        latency = time.time() - t0
        record = {
            "timestamp": time.time(),
            "block_hash": block_hash,
            "decision": decision,
            "reason": reason,
            "tx_count": len(txs),
            "latency_s": latency,
        }
        with _oversight_lock:
            oversight_history.append(record)
            if len(oversight_history) > 1000:
                del oversight_history[:len(oversight_history) - 1000]
            oversight_decisions.append((decision, latency))

        return record


# =============================================================================
# 2. REST API Controller (BIN block + CDDPoS oversight)
# =============================================================================

class BINBlockRestController(ControllerBase):
    """
    REST endpoints mounted on Ryu's WSGI server (port 8080 by default).

    BIN.py calls:
        POST /block
            body: {"ip": "192.168.1.50", "mac": "...", "port": 2, "dpid": 1}

    CDDPoSNode calls:
        POST /cddpos/oversight
            body: {"block_hash": "...", "block_index": 12,
                   "proposer": "validator_0",
                   "transactions": [{"hash": "...", "sender": "...",
                                     "ddos": true, "confidence": 0.94}, ...]}
            returns: {"decision": "confirmed"|"vetoed", "reason": "...",
                      "block_hash": "...", "latency_s": 0.002}

    Other endpoints:
        GET  /cddpos/oversight/history
        GET  /cddpos/oversight/stats
        POST /cddpos/oversight/policy
    """

    def __init__(self, req, link, data, **config):
        super(BINBlockRestController, self).__init__(req, link, data, **config)
        self.app: BINBlockApp = data["app"]

    # ---------- BIN endpoints ------------------------------------------------
    @route("bin", "/block", methods=["POST"])
    def block_device(self, req, **kwargs):
        """Block a malicious device via IP/MAC/port rules."""
        try:
            body = req.json if req.body else {}
        except Exception:
            return Response(status=400, body="Invalid JSON")

        ip = body.get("ip")
        mac = body.get("mac")
        port = body.get("port")
        dpid = body.get("dpid")

        if not any([ip, mac, port]):
            return Response(status=400,
                            body="Provide at least one of: ip, mac, port")

        actions_taken = []
        if ip:
            self.app.block_by_ip(ip, dpid)
            actions_taken.append({"type": "ip_drop", "value": ip})
        if mac:
            self.app.block_by_mac(mac, dpid)
            actions_taken.append({"type": "mac_drop", "value": mac})
        if port is not None and dpid is not None:
            ok = self.app.block_port(int(dpid), int(port))
            actions_taken.append({"type": "port_down",
                                  "dpid": dpid, "port": port, "ok": ok})

        key = f"{ip or ''}|{mac or ''}|{port or ''}"
        blocked_devices[key] = {
            "ip": ip, "mac": mac, "port": port, "dpid": dpid,
            "actions": actions_taken, "timestamp": time.time()
        }
        LOG.info("Blocked device: %s", actions_taken)
        return Response(status=200, content_type="application/json",
                        body=json.dumps({
                            "status": "blocked",
                            "actions": actions_taken,
                            "blocked_at": time.time()
                        }))

    @route("bin", "/blocked", methods=["GET"])
    def list_blocked(self, req, **kwargs):
        return Response(status=200, content_type="application/json",
                        body=json.dumps({
                            "count": len(blocked_devices),
                            "devices": list(blocked_devices.values())
                        }))

    @route("bin", "/unblock", methods=["POST"])
    def unblock_device(self, req, **kwargs):
        try:
            body = req.json if req.body else {}
        except Exception:
            return Response(status=400, body="Invalid JSON")
        dpid = body.get("dpid")
        port = body.get("port")
        if dpid is None or port is None:
            return Response(status=400, body="Provide dpid and port")
        ok = self.app.unblock_port(int(dpid), int(port))
        return Response(status=200, content_type="application/json",
                        body=json.dumps({"restored": ok}))

    # ---------- CDDPoS oversight endpoints (NEW) -----------------------------
    @route("bin", "/cddpos/oversight", methods=["POST"])
    def cddpos_oversight(self, req, **kwargs):
        """
        Centralized oversight: confirm or veto a proposed CDDPoS block.
        Called by CDDPoSNode._maybe_finalize() after quorum is reached.

        Request JSON:
            {
              "block_hash": "...",
              "block_index": 12,
              "proposer": "validator_0",
              "age_s": 0.4,
              "transactions": [
                {"hash": "...", "sender": "10.0.0.4", "ddos": true,
                 "confidence": 0.94, "type": "attack_evidence"}
              ]
            }

        Response JSON:
            {"decision": "confirmed"|"vetoed",
             "reason": "...",
             "block_hash": "...",
             "latency_s": 0.002}
        """
        try:
            body = req.json if req.body else {}
        except Exception:
            return Response(status=400, body="Invalid JSON")

        if "transactions" not in body and "block_hash" not in body:
            return Response(status=400,
                            body="Provide at least block_hash or transactions")

        record = self.app.evaluate_block(body)
        LOG.info("CDDPoS oversight: block=%s decision=%s reason=%s",
                 record["block_hash"], record["decision"], record["reason"])
        return Response(status=200, content_type="application/json",
                        body=json.dumps({
                            "decision": record["decision"],
                            "reason": record["reason"],
                            "block_hash": record["block_hash"],
                            "latency_s": record["latency_s"],
                            "timestamp": record["timestamp"],
                        }))

    @route("bin", "/cddpos/oversight/history", methods=["GET"])
    def cddpos_oversight_history(self, req, **kwargs):
        """Return the audit trail of oversight decisions (most recent first)."""
        with _oversight_lock:
            hist = list(reversed(oversight_history[-200:]))
        return Response(status=200, content_type="application/json",
                        body=json.dumps({
                            "count": len(hist),
                            "history": hist
                        }))

    @route("bin", "/cddpos/oversight/stats", methods=["GET"])
    def cddpos_oversight_stats(self, req, **kwargs):
        """Return counts of confirmed/vetoed + median decision latency."""
        with _oversight_lock:
            decisions = list(oversight_decisions)
        total = len(decisions)
        confirmed = sum(1 for d, _ in decisions if d == "confirmed")
        vetoed = total - confirmed
        latencies = sorted(l for _, l in decisions)
        median = latencies[len(latencies) // 2] if latencies else 0.0
        return Response(status=200, content_type="application/json",
                        body=json.dumps({
                            "total": total,
                            "confirmed": confirmed,
                            "vetoed": vetoed,
                            "median_latency_s": median,
                            "mean_latency_s": (sum(latencies) / total) if total else 0.0,
                        }))

    @route("bin", "/cddpos/oversight/policy", methods=["POST"])
    def cddpos_oversight_policy(self, req, **kwargs):
        """
        Update the oversight policy at runtime.

        Request JSON (any subset):
            {"min_confidence": 0.6,
             "veto_on_low_confidence": true,
             "veto_on_blacklisted_sender": true,
             "blacklisted_senders": ["10.0.0.4"],
             "allowed_tx_types": ["attack_evidence"],
             "max_block_age_s": 300}
        """
        try:
            body = req.json if req.body else {}
        except Exception:
            return Response(status=400, body="Invalid JSON")

        with _oversight_lock:
            for key in ("min_confidence", "veto_on_low_confidence",
                        "veto_on_blacklisted_sender", "allowed_tx_types",
                        "max_block_age_s"):
                if key in body:
                    oversight_policy[key] = body[key]
            # Convert list to set for blacklist
            if "blacklisted_senders" in body:
                oversight_policy["blacklisted_senders"] = set(
                    body["blacklisted_senders"])
            snapshot = {
                k: (list(v) if isinstance(v, set) else v)
                for k, v in oversight_policy.items()
            }
        return Response(status=200, content_type="application/json",
                        body=json.dumps({
                            "status": "updated",
                            "policy": snapshot
                        }))