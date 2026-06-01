from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import MAIN_DISPATCHER, CONFIG_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, ipv4, icmp, tcp, arp
from collections import defaultdict, deque
from flask import Flask, render_template_string
import threading
import time


class SecureSDNController(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        # L2 learning
        self.mac_to_port = defaultdict(dict)
        self.datapaths = {}
        self.ip_to_mac = {
            '10.0.0.1': '00:00:00:00:00:01',
            '10.0.0.2': '00:00:00:00:00:02',
            '10.0.0.3': '00:00:00:00:00:03',
            '10.0.1.1': '00:00:00:00:01:01',
            '10.0.99.1': '00:00:00:00:99:01',
            '10.0.99.2': '00:00:00:00:99:02'
        }
        self.host_locations = {
            '10.0.0.1': {'mac': '00:00:00:00:00:01', 'dpid': 1, 'port': 1},
            '10.0.0.2': {'mac': '00:00:00:00:00:02', 'dpid': 1, 'port': 2},
            '10.0.0.3': {'mac': '00:00:00:00:00:03', 'dpid': 1, 'port': 3},
            '10.0.1.1': {'mac': '00:00:00:00:01:01', 'dpid': 2, 'port': 1},
            '10.0.99.1': {'mac': '00:00:00:00:99:01', 'dpid': 3, 'port': 1},
            '10.0.99.2': {'mac': '00:00:00:00:99:02', 'dpid': 3, 'port': 2}
        }
        self.host_identity = {}
        self.redirect_sessions = {}
        self.honeypot_reverse_sessions = {}

        # Threat tracking
        self.score = defaultdict(int)
        self.last_seen = {}
        self.dst_history = defaultdict(deque)
        self.port_history = defaultdict(deque)
        self.pps_window = defaultdict(deque)
        self.flood_score = defaultdict(int)
        self.scan_score = defaultdict(int)
        self.honeypot_score = defaultdict(int)
        self.honeypot_hits = defaultdict(int)
        self.quarantine_start = {}
        self.quarantine_time = 20
        self.logged_state = {}
        self.event_reason = {}
        self.event_time = {}
        self.last_target = {}
        self.hp_macs = {
            '10.0.99.1': '00:00:00:00:99:01',
            '10.0.99.2': '00:00:00:00:99:02'
        }

        # Scoring controls
        self.window_size = 30
        self.max_score = 100
        self.warning_threshold = 15
        self.redirect_threshold = 30
        self.quarantine_threshold = 55
        self.block_threshold = 85
        self.whitelist_ports = {22, 80, 443}


        self.app = Flask(__name__)
        threading.Thread(target=self.run_dashboard, daemon=True).start()

        # Honeypots
        self.hp1 = '10.0.99.1'
        self.hp2 = '10.0.99.2'
        self.whitelist_ips = {self.hp1, self.hp2}

        self.logger.info("🔐 Secure SDN Controller started")

    # ------------------------------------------------------

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        self.datapaths[datapath.id] = datapath

        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(
            ofproto.OFPP_CONTROLLER,
            ofproto.OFPCML_NO_BUFFER
        )]
        self.add_flow(datapath, 0, match, actions)

    def add_flow(self, datapath, priority, match, actions, idle_timeout=0, hard_timeout=0):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        inst = [parser.OFPInstructionActions(
            ofproto.OFPIT_APPLY_ACTIONS, actions
        )]

        mod = parser.OFPFlowMod(
            datapath=datapath,
            priority=priority,
            match=match,
            instructions=inst,
            idle_timeout=idle_timeout,
            hard_timeout=hard_timeout
        )
        datapath.send_msg(mod)

    # ------------------------------------------------------

    def run_dashboard(self):

        @self.app.route("/")
        def dashboard():
            data = []
            summary = {
                "total_hosts": len(self.host_locations),
                "tracked_hosts": len(self.score),
                "active_threats": 0,
                "warnings": 0,
                "redirected": 0,
                "quarantined": 0,
                "blocked": 0,
                "honeypot_hits": sum(self.honeypot_hits.values())
            }
            zones = {
                "Office": {"total": 0, "active": 0},
                "Data Center": {"total": 0, "active": 0},
                "Honeypot": {"total": 0, "active": 0}
            }

            for ip in self.host_locations:
                if ip.startswith("10.0.99."):
                    zones["Honeypot"]["total"] += 1
                elif ip.startswith("10.0.1."):
                    zones["Data Center"]["total"] += 1
                else:
                    zones["Office"]["total"] += 1

            for ip, score in self.score.items():
                zone = "Office"
                if ip.startswith("10.0.99."):
                    zone = "Honeypot"
                elif ip.startswith("10.0.1."):
                    zone = "Data Center"

                state = self.logged_state.get(ip, "Normal")
                normalized_state = state.lower().replace(" ", "-")
                ports = sorted({port for _, port in self.port_history[ip]})
                hp_hits = self.honeypot_hits[ip]
                reason = self.event_reason.get(ip, "-")
                event_time = self.event_time.get(ip, "-")
                session = self.redirect_sessions.get(ip, {})
                target = session.get("victim_ip", self.last_target.get(ip, "-"))
                behavior = self.describe_behavior(reason)
                honeypot_action = self.describe_honeypot_action(state, hp_hits, session)

                if state != "Normal" or score > 0:
                    zones[zone]["active"] += 1
                    summary["active_threats"] += 1
                if state == "warning":
                    summary["warnings"] += 1
                elif state == "hp1":
                    summary["redirected"] += 1
                elif state == "hp2":
                    summary["quarantined"] += 1
                elif state == "blocked":
                    summary["blocked"] += 1

                data.append({
                    "ip": ip,
                    "zone": zone,
                    "score": score,
                    "state": state,
                    "state_class": normalized_state,
                    "ports": ports,
                    "hp_hits": hp_hits,
                    "reason": reason,
                    "target": target,
                    "behavior": behavior,
                    "honeypot_action": honeypot_action,
                    "time": event_time
                })

            data.sort(key=lambda item: (item["state"] == "Normal", -item["score"], item["ip"]))

            return render_template_string(TEMPLATE, attacks=data, summary=summary, zones=zones)

        self.app.run(host="0.0.0.0", port=5000, debug=False)

    # ------------------------------------------------------

    def prune_window(self, entries, now):
        while entries and now - entries[0][0] > self.window_size:
            entries.popleft()

    def clamp_score(self, src_ip):
        self.score[src_ip] = max(0, min(self.max_score, self.score[src_ip]))
        return self.score[src_ip]

    def add_score(self, src_ip, points, reason):
        self.score[src_ip] += points
        self.event_reason[src_ip] = reason
        self.event_time[src_ip] = time.strftime("%H:%M:%S")
        return self.clamp_score(src_ip)

    def apply_decay(self, src_ip, now):
        last = self.last_seen.get(src_ip)
        if last and now - last > 10:
            decay = int((now - last) // 10)
            if decay > 0:
                self.score[src_ip] -= decay
                self.clamp_score(src_ip)

    def is_whitelisted(self, src_ip, dst_ip=None, dst_port=None):
        if src_ip in self.whitelist_ips:
            return True
        if dst_ip in self.whitelist_ips:
            return False
        return dst_port in self.whitelist_ports

    def set_state(self, src_ip, state, reason):
        self.logged_state[src_ip] = state
        self.event_reason[src_ip] = reason
        self.event_time[src_ip] = time.strftime("%H:%M:%S")

    def describe_behavior(self, reason):
        labels = {
            "warning_icmp_flood": "Repeated ping traffic",
            "high_icmp_flood": "High-rate ICMP flood",
            "critical_icmp_flood": "Critical ICMP flood",
            "many_destinations_scan": "Scanning multiple hosts",
            "tcp_port_scan": "TCP port scanning",
            "honeypot_contact": "Contacted honeypot service",
            "attacker_identity_block": "Blocked attacker identity",
            "quarantine": "Quarantine threshold reached",
            "suspicious": "Suspicious traffic pattern",
            "warning": "Warning threshold reached"
        }
        return labels.get(reason, "Normal traffic observed" if reason == "-" else reason.replace("_", " "))

    def describe_honeypot_action(self, state, hp_hits, session):
        if state == "hp1":
            return "Redirected to hp1"
        if state == "hp2":
            return "Quarantined to hp2"
        if state == "blocked":
            return "Blocked by controller"
        if session:
            return "Redirect session active"
        if hp_hits > 0:
            return "Touched honeypot"
        return "No honeypot action"

    def choose_honeypot(self, score):
        return self.hp2 if score >= self.quarantine_threshold else self.hp1

    def get_out_port_for_mac(self, datapath, mac_addr):
        return self.mac_to_port[datapath.id].get(mac_addr, datapath.ofproto.OFPP_FLOOD)

    def learn_host_identity(self, src_ip, src_mac, dpid, in_port):
        expected = self.host_locations.get(src_ip)
        if not expected:
            return
        if expected["mac"] != src_mac:
            return
        if expected["dpid"] != dpid or expected["port"] != in_port:
            return
        self.host_identity[src_ip] = dict(expected)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        dpid = datapath.id

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        icmp_pkt = pkt.get_protocol(icmp.icmp)
        tcp_pkt = pkt.get_protocol(tcp.tcp)
        arp_pkt = pkt.get_protocol(arp.arp)

        if eth.ethertype == 0x88cc:
            return
           
        in_port = msg.match['in_port']
        src_mac = eth.src
        dst_mac = eth.dst

        self.mac_to_port[dpid][src_mac] = in_port
        if ip_pkt:
            self.ip_to_mac[ip_pkt.src] = src_mac
            self.learn_host_identity(ip_pkt.src, src_mac, dpid, in_port)
        elif arp_pkt:
            self.ip_to_mac[arp_pkt.src_ip] = src_mac
            self.learn_host_identity(arp_pkt.src_ip, src_mac, dpid, in_port)

        if dst_mac in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][dst_mac]
        else:
            out_port = ofproto.OFPP_FLOOD
            

        # ---- ARP handling (REQUIRED) ----
        if eth.ethertype == 0x0806:
            actions = [parser.OFPActionOutput(out_port)]

            out = parser.OFPPacketOut(
                datapath=datapath,
                buffer_id=msg.buffer_id,
                in_port=in_port,
                actions=actions,
                data=msg.data
            )
            datapath.send_msg(out)
            return

        score = 0
        if ip_pkt:            
            src_ip = ip_pkt.src
            dst_ip = ip_pkt.dst
            now = time.time()
            self.last_target[src_ip] = dst_ip
            dst_port = tcp_pkt.dst_port if tcp_pkt else None
            is_tcp_initiator = bool(
                tcp_pkt and
                (tcp_pkt.bits & tcp.TCP_SYN) and
                not (tcp_pkt.bits & tcp.TCP_ACK)
            )
            is_icmp_echo_request = bool(icmp_pkt and icmp_pkt.type == 8)

            if src_ip in [self.hp1, self.hp2]:
                if self.handle_honeypot_return(datapath, msg, src_ip, dst_ip):
                    return
                actions = [parser.OFPActionOutput(out_port)]
                out = parser.OFPPacketOut(
                    datapath=datapath,
                    buffer_id=msg.buffer_id,
                    in_port=in_port,
                    actions=actions,
                    data=msg.data
                )
                datapath.send_msg(out)
                return

            self.apply_decay(src_ip, now)

            if not self.is_whitelisted(src_ip, dst_ip, dst_port):
                # --- 1. ICMP FLOOD LOGIC: count echo requests, not replies ---
                if is_icmp_echo_request:
                    self.pps_window[src_ip].append((now, "icmp"))
                    self.prune_window(self.pps_window[src_ip], now)
                    pps = len(self.pps_window[src_ip]) / self.window_size

                    if pps > 60:
                        self.flood_score[src_ip] += 10
                        self.add_score(src_ip, 10, "critical_icmp_flood")
                    elif pps > 30:
                        self.flood_score[src_ip] += 5
                        self.add_score(src_ip, 5, "high_icmp_flood")
                    elif pps > 10:
                        self.flood_score[src_ip] += 2
                        self.add_score(src_ip, 2, "warning_icmp_flood")

                # --- 2. DESTINATION DIVERSITY: count initiators, not replies ---
                if (tcp_pkt and is_tcp_initiator) or (not icmp_pkt and not tcp_pkt):
                    self.prune_window(self.dst_history[src_ip], now)
                    old_dsts = {dst for _, dst in self.dst_history[src_ip]}
                    self.dst_history[src_ip].append((now, dst_ip))
                    self.prune_window(self.dst_history[src_ip], now)
                    unique_dsts = {dst for _, dst in self.dst_history[src_ip]}
                    if dst_ip not in old_dsts and len(unique_dsts) >= 5:
                        self.scan_score[src_ip] += 3
                        self.add_score(src_ip, 3, "many_destinations_scan")

                # --- 3. TCP PORT SCAN: unique initiated non-standard ports in time window ---
                if is_tcp_initiator and dst_port not in self.whitelist_ports:
                    self.prune_window(self.port_history[src_ip], now)
                    old_ports = {port for _, port in self.port_history[src_ip]}
                    self.port_history[src_ip].append((now, dst_port))
                    self.prune_window(self.port_history[src_ip], now)
                    unique_ports = {port for _, port in self.port_history[src_ip]}
                    if dst_port not in old_ports and len(unique_ports) >= 5:
                        self.scan_score[src_ip] += 5
                        self.add_score(src_ip, 5, "tcp_port_scan")
                        self.logger.info(
                            f"🚨 TCP SCAN from {src_ip} | ports={sorted(unique_ports)} | score={self.score[src_ip]}"
                        )

            if dst_ip in [self.hp1, self.hp2] and not icmp_pkt:
                self.honeypot_hits[src_ip] += 1
                self.honeypot_score[src_ip] += 2
                self.add_score(src_ip, 2, "honeypot_contact")

            self.last_seen[src_ip] = now
            score = self.clamp_score(src_ip)

            if src_ip in self.quarantine_start:
                if score >= self.block_threshold or now - self.quarantine_start[src_ip] > self.quarantine_time:
                    self.logger.info(
                        f"⛔ QUARANTINE OVER -> BLOCKING {src_ip} | score={score}"
                    )
                    self.block_ip(datapath, src_ip, src_mac, in_port)
                    return
                    
                self.redirect(datapath, msg, self.hp2)
                return

            elif score >= self.quarantine_threshold:
                self.quarantine_start[src_ip] = now
                if self.logged_state.get(src_ip) != "hp2":
                    self.logger.info(
                        f"🔥 QUARANTINED {src_ip} → hp2 | score={score}"
                    )
                    self.set_state(src_ip, "hp2", self.event_reason.get(src_ip, "quarantine"))
                self.redirect(datapath, msg, self.hp2)
                return

            elif score >= self.redirect_threshold:
                if self.logged_state.get(src_ip) != "hp1":
                    self.logger.info(
                        f"⚠️ LOW THREAT {src_ip} → hp1 | score={score}"
                    )
                    self.set_state(src_ip, "hp1", self.event_reason.get(src_ip, "suspicious"))
                self.redirect(datapath, msg, self.hp1)
                return

            elif score >= self.warning_threshold:
                self.set_state(src_ip, "warning", self.event_reason.get(src_ip, "warning"))

            if icmp_pkt and score < self.warning_threshold:
                self.logger.info(
                    f"📡 PING {src_ip} → {dst_ip} | score={score}"
                )

        actions = [parser.OFPActionOutput(out_port)]

        if not icmp_pkt and not tcp_pkt and out_port != ofproto.OFPP_FLOOD and score < 5:
            match = parser.OFPMatch(
                eth_src=src_mac,
                eth_dst=dst_mac
            )
            self.add_flow(datapath, 1, match, actions, idle_timeout=30, hard_timeout=60)

        out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=msg.buffer_id,
            in_port=in_port,
            actions=actions,
            data=msg.data
        )
        datapath.send_msg(out)

    # ------------------------------------------------------

    def handle_honeypot_return(self, datapath, msg, hp_ip, attacker_ip):
        session = self.honeypot_reverse_sessions.get((hp_ip, attacker_ip))
        if not session:
            session = self.redirect_sessions.get(attacker_ip)

        if not session or session["honeypot_ip"] != hp_ip:
            return False

        attacker_location = self.host_locations.get(attacker_ip) or self.host_identity.get(attacker_ip, {})
        attacker_dp = self.datapaths.get(attacker_location.get("dpid"), datapath)
        parser = attacker_dp.ofproto_parser
        ofproto = attacker_dp.ofproto
        attacker_mac = session["attacker_mac"]
        attacker_port = attacker_location.get("port") or self.get_out_port_for_mac(attacker_dp, attacker_mac)

        actions = [
            parser.OFPActionSetField(ipv4_src=session["victim_ip"]),
            parser.OFPActionSetField(eth_src=session["victim_mac"]),
            parser.OFPActionSetField(eth_dst=attacker_mac),
            parser.OFPActionOutput(attacker_port)
        ]

        out = parser.OFPPacketOut(
            datapath=attacker_dp,
            buffer_id=ofproto.OFP_NO_BUFFER,
            in_port=ofproto.OFPP_CONTROLLER,
            actions=actions,
            data=msg.data
        )
        attacker_dp.send_msg(out)
        return True

    def redirect(self, datapath, msg, new_dst_ip):
        parser = datapath.ofproto_parser
        ofproto = datapath.ofproto

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        ip_pkt = pkt.get_protocol(ipv4.ipv4)

        if not ip_pkt:
            return

        src_ip = ip_pkt.src
        dst_ip = ip_pkt.dst
        hp_mac = self.hp_macs[new_dst_ip]
        victim_mac = self.ip_to_mac.get(dst_ip, eth.dst)
        hp_location = self.host_locations.get(new_dst_ip, {})
        hp_dp = self.datapaths.get(hp_location.get("dpid"), datapath)
        parser = hp_dp.ofproto_parser
        ofproto = hp_dp.ofproto
        hp_out_port = hp_location.get("port") or self.get_out_port_for_mac(hp_dp, hp_mac)

        session = {
            "attacker_ip": src_ip,
            "attacker_mac": eth.src,
            "victim_ip": dst_ip,
            "victim_mac": victim_mac,
            "honeypot_ip": new_dst_ip,
            "honeypot_mac": hp_mac
        }
        self.redirect_sessions[src_ip] = session
        self.honeypot_reverse_sessions[(new_dst_ip, src_ip)] = session

        actions = [
            parser.OFPActionSetField(ipv4_dst=new_dst_ip),
            parser.OFPActionSetField(eth_dst=hp_mac),
            parser.OFPActionOutput(hp_out_port)
        ]

        out = parser.OFPPacketOut(
            datapath=hp_dp,
            buffer_id=ofproto.OFP_NO_BUFFER,
            in_port=ofproto.OFPP_CONTROLLER,
            actions=actions,
            data=msg.data
        )
        hp_dp.send_msg(out)

    def block_ip(self, datapath, src_ip, src_mac=None, in_port=None):
        identity = self.host_locations.get(src_ip) or self.host_identity.get(src_ip, {})
        src_mac = src_mac or identity.get("mac")
        source_dpid = identity.get("dpid", datapath.id)
        source_port = identity.get("port") or in_port
        source_dp = self.datapaths.get(source_dpid, datapath)
        parser = source_dp.ofproto_parser
        ofproto = source_dp.ofproto

        match_fields = {
            "eth_type": 0x0800,
            "ipv4_src": src_ip
        }
        if src_mac:
            match_fields["eth_src"] = src_mac
        if source_port:
            match_fields["in_port"] = source_port

        match = parser.OFPMatch(**match_fields)
        actions = []

        inst = [parser.OFPInstructionActions(
            ofproto.OFPIT_APPLY_ACTIONS, actions
        )]

        mod = parser.OFPFlowMod(
            datapath=source_dp,
            priority=100,
            match=match,
            instructions=inst
        )
        source_dp.send_msg(mod)

        self.quarantine_start.pop(src_ip, None)
        self.set_state(src_ip, "blocked", "attacker_identity_block")

    # ------------------------------------------------------

TEMPLATE = """
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="5">
<title>Secure SDN Operator Dashboard</title>
<style>
* { box-sizing: border-box; }
body {
  margin: 0;
  background: #f4f7fb;
  color: #182033;
  font-family: Arial, Helvetica, sans-serif;
}
.page {
  width: min(1180px, calc(100vw - 32px));
  margin: 24px auto;
}
.header {
  display: flex;
  justify-content: space-between;
  gap: 16px;
  align-items: flex-end;
  margin-bottom: 18px;
}
h1 {
  margin: 0 0 6px;
  font-size: 30px;
  letter-spacing: 0;
}
.subtitle {
  margin: 0;
  color: #647084;
  font-size: 15px;
}
.refresh {
  color: #647084;
  font-size: 13px;
  white-space: nowrap;
}
.cards {
  display: grid;
  grid-template-columns: repeat(6, minmax(130px, 1fr));
  gap: 12px;
  margin-bottom: 14px;
}
.card {
  background: #fff;
  border: 1px solid #dce3ee;
  border-radius: 8px;
  padding: 14px;
  box-shadow: 0 10px 24px rgba(24, 32, 51, 0.06);
}
.card .label {
  color: #647084;
  font-size: 12px;
  text-transform: uppercase;
  letter-spacing: .04em;
  margin-bottom: 8px;
}
.card .value {
  font-size: 26px;
  font-weight: 700;
}
.card.danger { border-top: 4px solid #dc3f3f; }
.card.warn { border-top: 4px solid #f59e0b; }
.card.good { border-top: 4px solid #1f8a5b; }
.layout {
  display: grid;
  grid-template-columns: 360px 1fr;
  gap: 14px;
}
.panel {
  background: #fff;
  border: 1px solid #dce3ee;
  border-radius: 8px;
  box-shadow: 0 10px 24px rgba(24, 32, 51, 0.06);
  overflow: hidden;
}
.panel h2 {
  margin: 0;
  padding: 14px 16px;
  font-size: 18px;
  border-bottom: 1px solid #e5eaf2;
}
.zone-list {
  padding: 12px;
  display: grid;
  gap: 10px;
}
.zone {
  border: 1px solid #e0e6ef;
  border-radius: 8px;
  padding: 12px;
}
.zone.office { background: #eef6ff; }
.zone.data-center { background: #effaf4; }
.zone.honeypot { background: #fff5ed; }
.zone-name {
  display: flex;
  justify-content: space-between;
  gap: 10px;
  font-weight: 700;
  margin-bottom: 6px;
}
.zone small {
  color: #647084;
}
.guidance {
  padding: 14px 16px 16px;
  color: #475569;
  line-height: 1.45;
  font-size: 14px;
}
.guidance strong { color: #182033; }
table {
  border-collapse: collapse;
  width: 100%;
  font-size: 14px;
}
th, td {
  padding: 12px 14px;
  border-bottom: 1px solid #e5eaf2;
  text-align: left;
  vertical-align: middle;
}
th {
  background: #f8fafc;
  color: #475569;
  font-size: 12px;
  text-transform: uppercase;
  letter-spacing: .04em;
}
tr:hover { background: #f8fafc; }
.ip { font-weight: 700; }
.muted { color: #647084; }
.score {
  display: inline-flex;
  min-width: 42px;
  justify-content: center;
  padding: 5px 8px;
  border-radius: 8px;
  background: #edf2f7;
  font-weight: 700;
}
.score.high { background: #fee2e2; color: #991b1b; }
.score.medium { background: #ffedd5; color: #9a3412; }
.score.low { background: #e0f2fe; color: #075985; }
.badge {
  display: inline-flex;
  align-items: center;
  padding: 6px 10px;
  border-radius: 999px;
  font-weight: 700;
  font-size: 12px;
}
.badge.normal { background: #dcfce7; color: #166534; }
.badge.warning { background: #fef3c7; color: #92400e; }
.badge.hp1 { background: #ffedd5; color: #9a3412; }
.badge.hp2 { background: #fee2e2; color: #991b1b; }
.badge.blocked { background: #111827; color: #fff; }
.ports {
  max-width: 180px;
  color: #475569;
  word-break: break-word;
}
.detail {
  max-width: 220px;
  color: #475569;
  line-height: 1.35;
}
.empty {
  padding: 24px;
  text-align: center;
  color: #647084;
}
@media (max-width: 980px) {
  .cards { grid-template-columns: repeat(2, 1fr); }
  .layout { grid-template-columns: 1fr; }
  .header { align-items: flex-start; flex-direction: column; }
}
@media (max-width: 620px) {
  .page { width: min(100vw - 18px, 1180px); margin: 12px auto; }
  .cards { grid-template-columns: 1fr; }
  table { min-width: 980px; }
  .panel.table-panel { overflow-x: auto; }
}
</style>
</head>
<body>
<main class="page">
  <section class="header">
    <div>
      <h1>Secure SDN Operator Dashboard</h1>
      <p class="subtitle">Simple view of host status, threat score, honeypot activity, and mitigation actions.</p>
    </div>
    <div class="refresh">Auto-refresh: 5s</div>
  </section>

  <section class="cards">
    <div class="card good">
      <div class="label">Known Hosts</div>
      <div class="value">{{ summary.total_hosts }}</div>
    </div>
    <div class="card">
      <div class="label">Tracked</div>
      <div class="value">{{ summary.tracked_hosts }}</div>
    </div>
    <div class="card warn">
      <div class="label">Active Threats</div>
      <div class="value">{{ summary.active_threats }}</div>
    </div>
    <div class="card warn">
      <div class="label">Redirected</div>
      <div class="value">{{ summary.redirected }}</div>
    </div>
    <div class="card danger">
      <div class="label">Quarantined</div>
      <div class="value">{{ summary.quarantined }}</div>
    </div>
    <div class="card danger">
      <div class="label">Blocked</div>
      <div class="value">{{ summary.blocked }}</div>
    </div>
  </section>

  <section class="layout">
    <div class="panel">
      <h2>Network Zones</h2>
      <div class="zone-list">
        <div class="zone office">
          <div class="zone-name"><span>Office</span><span>{{ zones["Office"].active }}/{{ zones["Office"].total }}</span></div>
          <small>Users and workstations: h1, h2, h3</small>
        </div>
        <div class="zone data-center">
          <div class="zone-name"><span>Data Center</span><span>{{ zones["Data Center"].active }}/{{ zones["Data Center"].total }}</span></div>
          <small>Protected service host: h4</small>
        </div>
        <div class="zone honeypot">
          <div class="zone-name"><span>Honeypot</span><span>{{ zones["Honeypot"].active }}/{{ zones["Honeypot"].total }}</span></div>
          <small>Deception hosts: hp1, hp2</small>
        </div>
      </div>
      <div class="guidance">
        <strong>Operator rule:</strong> normal hosts should stay green. Suspicious hosts move from warning to honeypot redirect, quarantine, then block.
      </div>
    </div>

    <div class="panel table-panel">
      <h2>Host Threat View</h2>
      {% if attacks %}
      <table>
        <tr>
          <th>Host</th>
          <th>Zone</th>
          <th>State</th>
          <th>Score</th>
          <th>Target</th>
          <th>Behavior</th>
          <th>Honeypot / Action</th>
          <th>Ports</th>
          <th>HP Hits</th>
          <th>Last Seen</th>
        </tr>

        {% for a in attacks %}
        <tr>
          <td class="ip">{{ a.ip }}</td>
          <td>{{ a.zone }}</td>
          <td><span class="badge {{ a.state_class }}">{{ a.state }}</span></td>
          <td>
            <span class="score {% if a.score >= 55 %}high{% elif a.score >= 30 %}medium{% elif a.score > 0 %}low{% endif %}">
              {{ a.score }}
            </span>
          </td>
          <td>{{ a.target }}</td>
          <td class="detail">{{ a.behavior }}</td>
          <td class="detail">{{ a.honeypot_action }}</td>
          <td class="ports">{{ a.ports if a.ports else "-" }}</td>
          <td>{{ a.hp_hits }}</td>
          <td class="muted">{{ a.time }}</td>
        </tr>
        {% endfor %}
      </table>
      {% else %}
      <div class="empty">No host activity recorded yet. Run traffic tests to populate the dashboard.</div>
      {% endif %}
    </div>
  </section>
</main>
</body>
</html>
"""
