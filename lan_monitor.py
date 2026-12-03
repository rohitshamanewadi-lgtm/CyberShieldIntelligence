"""LAN discovery and passive packet monitoring for Windows/Linux.

Use only on networks you own or are authorized to administer.
Requires Scapy and (on Windows) Npcap. Packet monitoring is passive.
"""
from __future__ import annotations

import ipaddress
import platform
import subprocess
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone

try:
    from scapy.all import ARP, Ether, IP, TCP, UDP, conf, srp, sniff, get_if_addr
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

try:
    import psutil
except ImportError:
    psutil = None


class LANMonitor:
    def __init__(self):
        self._lock = threading.Lock()
        self._events = deque(maxlen=250)
        self._packet_counts = defaultdict(deque)
        self._syn_counts = defaultdict(deque)
        self._running = False
        self._thread = None
        self._stop_event = threading.Event()
        self.interface = None
        self.local_ip = None
        self.gateway = None
        self.network = None
        self.last_devices = []

    def network_info(self):
        """Determine the active default-route interface and its IPv4 subnet."""
        if not SCAPY_AVAILABLE:
            raise RuntimeError("Scapy is not installed. Run: python -m pip install scapy")
        try:
            iface, gateway, _ = conf.route.route("0.0.0.0")
            local_ip = get_if_addr(iface)
            if not local_ip or local_ip == "0.0.0.0":
                raise RuntimeError("Could not determine the active IPv4 address")

            netmask = None
            if psutil:
                for name, addresses in psutil.net_if_addrs().items():
                    if name == str(iface) or name.replace("_", "-") == str(iface):
                        for addr in addresses:
                            if addr.family.name == "AF_INET" and addr.address == local_ip:
                                netmask = addr.netmask
                                break
            if not netmask:
                # Conservative fallback for common home networks.
                netmask = "255.255.255.0"

            network = ipaddress.ip_network(f"{local_ip}/{netmask}", strict=False)
            if network.num_addresses > 256:
                raise RuntimeError(
                    f"Detected subnet {network} is larger than /24. Refusing a broad scan."
                )

            self.interface = iface
            self.local_ip = local_ip
            self.gateway = gateway
            self.network = str(network)
            return {
                "interface": str(iface),
                "local_ip": local_ip,
                "gateway": gateway,
                "network": str(network),
            }
        except Exception as exc:
            raise RuntimeError(
                f"Unable to identify the active LAN interface: {exc}. "
                "Check that Scapy/Npcap is installed and Wi-Fi is connected."
            ) from exc

    def discover_devices(self):
        """ARP-discover hosts on the active local subnet (maximum /24)."""
        info = self.network_info()
        try:
            request = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=info["network"])
            answered, _ = srp(request, timeout=3, retry=1, iface=self.interface, verbose=False)
            devices = []
            for _, response in answered:
                devices.append({
                    "ip": response.psrc,
                    "mac": response.hwsrc,
                    "is_this_laptop": response.psrc == self.local_ip,
                    "is_gateway": response.psrc == self.gateway,
                })
            devices.sort(key=lambda item: tuple(int(part) for part in item["ip"].split(".")))
            self.last_devices = devices
            return {"network": info, "count": len(devices), "devices": devices}
        except PermissionError as exc:
            raise RuntimeError("ARP discovery needs administrator/root privileges.") from exc
        except Exception as exc:
            raise RuntimeError(f"LAN discovery failed: {exc}") from exc

    def _add_event(self, event):
        event["time"] = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
        with self._lock:
            self._events.appendleft(event)

    def _packet_callback(self, packet):
        if IP not in packet:
            return
        src = packet[IP].src
        dst = packet[IP].dst
        try:
            src_obj = ipaddress.ip_address(src)
            # Focus on private LAN traffic; do not label internet traffic as a LAN device.
            if not src_obj.is_private or src == self.local_ip:
                return
        except ValueError:
            return

        now = time.time()
        with self._lock:
            times = self._packet_counts[src]
            times.append(now)
            while times and now - times[0] > 10:
                times.popleft()

            port = None
            protocol = "IP"
            is_syn = False
            if TCP in packet:
                protocol = "TCP"
                port = int(packet[TCP].dport)
                flags = int(packet[TCP].flags)
                is_syn = bool(flags & 0x02) and not bool(flags & 0x10)
            elif UDP in packet:
                protocol = "UDP"
                port = int(packet[UDP].dport)

            if is_syn:
                syn_times = self._syn_counts[src]
                syn_times.append(now)
                while syn_times and now - syn_times[0] > 10:
                    syn_times.popleft()
            else:
                syn_times = self._syn_counts[src]

            packet_rate = len(times)
            syn_rate = len(syn_times)

        # Heuristic indicators, not proof of malicious activity.
        if syn_rate >= 25:
            self._add_event({
                "source_ip": src, "destination_ip": dst, "protocol": protocol,
                "port": port, "severity": "high", "kind": "TCP SYN burst",
                "description": f"Observed {syn_rate} TCP SYN packets from {src} in 10 seconds. Investigate; this can also be legitimate traffic.",
                "packet_count_10s": packet_rate,
            })
        elif packet_rate >= 100:
            self._add_event({
                "source_ip": src, "destination_ip": dst, "protocol": protocol,
                "port": port, "severity": "medium", "kind": "High packet rate",
                "description": f"Observed {packet_rate} packets from {src} in 10 seconds. Investigate; this is a heuristic alert.",
                "packet_count_10s": packet_rate,
            })

    def _sniff_worker(self):
        try:
            sniff(
                iface=self.interface,
                filter="ip",
                prn=self._packet_callback,
                store=False,
                stop_filter=lambda _packet: self._stop_event.is_set(),
            )
        except Exception as exc:
            self._add_event({
                "source_ip": "", "destination_ip": "", "protocol": "",
                "severity": "warning", "kind": "Capture error",
                "description": str(exc), "packet_count_10s": 0,
            })
        finally:
            self._running = False

    def start(self):
        if self._running:
            return {"running": True, "message": "Packet monitoring is already running."}
        info = self.network_info()
        self._stop_event.clear()
        self._running = True
        self._thread = threading.Thread(target=self._sniff_worker, daemon=True)
        self._thread.start()
        return {"running": True, "network": info, "message": "Passive packet monitoring started."}

    def stop(self):
        self._stop_event.set()
        # Scapy sniff can be blocking; stopping may take until the next packet arrives.
        self._running = False
        return {"running": False, "message": "Stop requested."}

    def events(self):
        with self._lock:
            return list(self._events)

    def block_ip_windows(self, ip_text):
        """Add an inbound Windows Firewall block for a private LAN host.

        This affects this laptop only; it does not disconnect a device from Wi-Fi.
        Run Flask as Administrator. The caller must explicitly request the block.
        """
        if platform.system() != "Windows":
            raise RuntimeError("This firewall action is implemented for Windows only.")
        ip_obj = ipaddress.ip_address(ip_text)
        if ip_obj.version != 4 or not ip_obj.is_private:
            raise ValueError("Only a private IPv4 LAN address can be blocked.")
        if ip_text in {self.local_ip, self.gateway, "127.0.0.1"}:
            raise ValueError("Refusing to block this laptop, the gateway, or localhost.")
        rule_name = "CyberShield_Block_" + ip_text.replace(".", "_")
        command = [
            "netsh", "advfirewall", "firewall", "add", "rule",
            f"name={rule_name}", "dir=in", "action=block",
            f"remoteip={ip_text}", "enable=yes", "profile=any",
        ]
        result = subprocess.run(command, capture_output=True, text=True, timeout=15)
        if result.returncode != 0:
            raise RuntimeError(result.stderr.strip() or result.stdout.strip() or "netsh failed; run VS Code as Administrator.")
        return {"ip": ip_text, "rule": rule_name, "message": "Inbound traffic from this IP is blocked on this laptop."}


lan_monitor = LANMonitor()
