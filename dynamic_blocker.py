from pox.core import core
import pox.openflow.libopenflow_01 as of
from pox.lib.util import dpid_to_str
from pox.lib.addresses import IPAddr
import time

log = core.getLogger()

THRESHOLD = 50        # packets before blocking
TIME_WINDOW = 10      # seconds

class DynamicHostBlocker(object):
    def __init__(self, connection):
        self.connection = connection
        self.mac_to_port = {}
        self.packet_count = {}   # {src_ip: [timestamps]}
        self.blocked_hosts = set()
        connection.addListeners(self)
        log.info("Controller started on switch %s" % dpid_to_str(connection.dpid))

    def block_host(self, src_ip):
        if src_ip not in self.blocked_hosts:
            self.blocked_hosts.add(src_ip)
            msg = of.ofp_flow_mod()
            msg.priority = 100
            msg.match.nw_src = IPAddr(src_ip)
            msg.match.dl_type = 0x0800
            # No actions = DROP
            self.connection.send(msg)
            log.warning("BLOCKED host: %s (exceeded %d packets in %d seconds)"
                        % (src_ip, THRESHOLD, TIME_WINDOW))

    def is_suspicious(self, src_ip):
        now = time.time()
        if src_ip not in self.packet_count:
            self.packet_count[src_ip] = []
        # Keep only packets within time window
        self.packet_count[src_ip] = [
            t for t in self.packet_count[src_ip] if now - t < TIME_WINDOW
        ]
        self.packet_count[src_ip].append(now)
        count = len(self.packet_count[src_ip])
        log.debug("Host %s: %d packets in last %d seconds" % (src_ip, count, TIME_WINDOW))
        return count > THRESHOLD

    def _handle_PacketIn(self, event):
        packet = event.parsed
        if not packet.parsed:
            return

        src_mac = str(packet.src)
        dst_mac = str(packet.dst)
        in_port = event.port

        # Learn MAC to port mapping
        self.mac_to_port[src_mac] = in_port

        # Get IP layer
        ip_packet = packet.find('ipv4')
        if ip_packet:
            src_ip = str(ip_packet.srcip)

            # Check if already blocked
            if src_ip in self.blocked_hosts:
                log.info("Dropping packet from already-blocked host: %s" % src_ip)
                return

            # Check if suspicious
            if self.is_suspicious(src_ip):
                self.block_host(src_ip)
                return

        # Forward packet normally
        if dst_mac in self.mac_to_port:
            out_port = self.mac_to_port[dst_mac]
        else:
            out_port = of.OFPP_FLOOD

        msg = of.ofp_flow_mod()
        msg.match = of.ofp_match.from_packet(packet, in_port)
        msg.idle_timeout = 30
        msg.hard_timeout = 60
        msg.actions.append(of.ofp_action_output(port=out_port))
        msg.data = event.ofp
        self.connection.send(msg)


class DynamicBlockerLauncher(object):
    def __init__(self):
        core.openflow.addListeners(self)
        log.info("Dynamic Host Blocker ready. Waiting for switches...")

    def _handle_ConnectionUp(self, event):
        log.info("Switch connected: %s" % dpid_to_str(event.dpid))
        DynamicHostBlocker(event.connection)


def launch():
    core.registerNew(DynamicBlockerLauncher)
