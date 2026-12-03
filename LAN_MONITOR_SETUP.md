# Real LAN monitor setup (Windows)

This adds ARP device discovery, passive packet monitoring, heuristic alerts, and an explicitly confirmed Windows Firewall inbound block to the existing Flask app.

## Install additions

Activate your project's virtual environment, then run:

```powershell
python -m pip install scapy psutil
```

Install **Npcap** from https://npcap.com/ and enable WinPcap API-compatible mode during setup. Scapy uses Npcap on Windows for ARP and packet capture.

## Run with permissions

1. Connect the laptop to the Wi-Fi/LAN you own or are authorized to monitor.
2. Open VS Code as Administrator if you need ARP discovery or the firewall-block button.
3. Activate the virtual environment.
4. Run your existing app as usual:

```powershell
python main.py
```

5. Sign in, then open **LAN Monitor** in the navigation bar, or visit `http://127.0.0.1:5000/lan-monitor`.
6. Click **Discover LAN devices**.
7. Click **Start packet monitoring** to begin passive capture.
8. Review events. Use **Block on this laptop** only after checking the IP and confirming the action.

## Important limitations

- ARP discovery finds devices that respond on the selected local IPv4 subnet. It does not guarantee every sleeping or isolated device will appear.
- The subnet scan is deliberately limited to /24 (256 addresses maximum).
- Packet capture sees traffic delivered to or visible on this laptop's interface. Normal Wi-Fi client isolation and switched networks prevent a laptop from seeing all other devices' unicast traffic. Router/AP mirroring or an authorized network sensor is needed for broader visibility.
- Alerts are simple rate heuristics (TCP SYN burst / high packet rate), not a trained AI verdict and not proof of malicious behavior.
- The Windows Firewall action creates an inbound block on this laptop only. It does not disconnect the phone or another device from the router. To block a device from Wi-Fi, use the router's access-control feature.
- Do not scan or monitor networks without permission. Blocking is manual; there is no automatic blocking.
- The original `/api/scan/network` demo endpoint still uses simulated threat data. Use the new `/lan-monitor` page for real LAN discovery and passive capture.
