from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet
from ryu.lib.packet import ethernet
from ryu.lib.packet import ipv4
from ryu.lib.packet import tcp
import json
import time

class DDoSDetector(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]
    
    def __init__(self, *args, **kwargs):
        super(DDoSDetector, self).__init__(*args, **kwargs)
        self.mac_to_port = {}
        self.blocked_hosts = set()
        self.detection_count = 0
        self.start_time = time.time()

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        
        # Install table-miss flow entry
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                          ofproto.OFPCML_NO_BUFFER)]
        self.add_flow(datapath, 0, match, actions)

    def add_flow(self, datapath, priority, match, actions, buffer_id=None):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS,
                                             actions)]
        if buffer_id:
            mod = parser.OFPFlowMod(datapath=datapath, buffer_id=buffer_id,
                                    priority=priority, match=match,
                                    instructions=inst)
        else:
            mod = parser.OFPFlowMod(datapath=datapath, priority=priority,
                                    match=match, instructions=inst)
        datapath.send_msg(mod)

    def block_host(self, datapath, ip_address):
        """Block traffic from a specific host"""
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        
        # Drop rule with higher priority
        match = parser.OFPMatch(eth_type=0x0800, ipv4_src=ip_address)
        self.add_flow(datapath, 100, match, [])
        
        self.logger.info("BLOCKED host: %s", ip_address)
        self.blocked_hosts.add(ip_address)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match['in_port']

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        tcp_pkt = pkt.get_protocol(tcp.tcp)

        if not eth or not ip_pkt:
            return

        dst = eth.dst
        src = eth.src
        dpid = datapath.id
        self.mac_to_port.setdefault(dpid, {})

        # Learn MAC address to avoid FLOOD next time
        self.mac_to_port[dpid][src] = in_port

        if dst in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][dst]
        else:
            out_port = ofproto.OFPP_FLOOD

        actions = [parser.OFPActionOutput(out_port)]

        # Check for DDoS payload in TCP data
        if tcp_pkt and tcp_pkt.buffer_id:
            try:
                payload = msg.data[msg.data.find(tcp_pkt) + len(tcp_pkt):]
                payload_str = payload.decode('utf-8', errors='ignore')
                
                # Check for DDoS indication in payload
                if 'DDoS=true' in payload_str:
                    self.detection_count += 1
                    self.logger.info("DDoS DETECTED from %s! Blocking host...", ip_pkt.src)
                    
                    # Block the malicious host
                    self.block_host(datapath, ip_pkt.src)
                    
                    # Don't forward malicious packets
                    return
                    
            except Exception as e:
                self.logger.debug("Error parsing payload: %s", e)

        # Install flow entry only if not flooding
        if out_port != ofproto.OFPP_FLOOD:
            match = parser.OFPMatch(in_port=in_port, eth_dst=dst, eth_src=src)
            if msg.buffer_id != ofproto.OFP_NO_BUFFER:
                self.add_flow(datapath, 1, match, actions, msg.buffer_id)
                return
            else:
                self.add_flow(datapath, 1, match, actions)

        data = None
        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            data = msg.data

        out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id,
                                  in_port=in_port, actions=actions, data=data)
        datapath.send_msg(out)

    def print_stats(self):
        """Print statistics"""
        elapsed = time.time() - self.start_time
        self.logger.info("=== STATISTICS ===")
        self.logger.info("Detection time: %.2f seconds", elapsed)
        self.logger.info("DDoS detections: %d", self.detection_count)
        self.logger.info("Blocked hosts: %d", len(self.blocked_hosts))
        if self.blocked_hosts:
            self.logger.info("Blocked IPs: %s", list(self.blocked_hosts))