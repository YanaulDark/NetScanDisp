# 🌐 netscan (`NetScanDisp`)

A fast, lightweight CLI utility written in **Rust** for discovering and identifying devices on your local network.  

`netscan` wraps `arp-scan` and enriches raw ARP results with multi-threaded TCP port probing, multi-protocol hostname resolution (Reverse DNS, mDNS/Avahi, NetBIOS), and automatic device-type fingerprinting — rendered in a clean, colorized terminal table.

## ✨ Features

- **Fast ARP Discovery:** Uses `arp-scan --localnet` under the hood to reliably find active IPv4 hosts.
- **Smart Device Fingerprinting:** Automatically categorizes routers, iOS/Android devices, Windows/macOS/Linux machines, Smart TVs, printers, IP cameras, and IoT gadgets.
- **Multi-Protocol Hostname Resolution:** Resolves device names via Reverse DNS, `avahi-resolve` (mDNS/Bonjour), and `nmblookup` (NetBIOS).
- **Concurrent Port Probing:** Checks common service ports (`SSH`, `HTTP/S`, `SMB`, `RDP`, `AFP`, `IPP`, `iOS Sync`, etc.) in parallel using scoped threads.
- **Clean Terminal Output:** Formats results into a neat UTF-8 rounded table with MAC vendor lookup and randomized MAC detection.

## 📸 Example Output

```text
Scanning local network and identifying devices...

🌐 Local Network Devices
╭───┬───────────────┬───────────────────────────────────┬───────────────┬───────────────────┬────────────────────────────────────────╮
│ # │ IP Address    │ Device Type                       │ Hostname      │ MAC Address       │ Vendor / Open Ports                    │
├───┼───────────────┼───────────────────────────────────┼───────────────┼───────────────────┼────────────────────────────────────────┤
│ 1 │ 192.168.1.1   │ 🌐 Wi-Fi Router / Gateway         │ _gateway      │ d4:5f:25:fd:20:50 │ Shenzhen YOUHUA Technology (DNS, HTTP) │
│ 2 │ 192.168.1.13  │ 💻 Laptop / PC / Media Box        │ workstation   │ b4:8c:9d:68:46:01 │ AzureWave Technology Inc. (SSH)        │
│ 3 │ 192.168.1.40  │ 💡 Smart Home / IoT               │ —             │ 34:86:da:25:20:db │ Unknown Vendor                         │
│ 4 │ 192.168.1.154 │ 💻 This Machine                   │ archlinux     │ 90:de:80:e7:b1:04 │ Local Interface (wlan0)                │
│ 5 │ 192.168.1.196 │ 📱 Smartphone / Tablet (Random MAC)│ —             │ ca:54:33:27:0d:40 │ Randomized MAC                         │
╰───┴───────────────┴───────────────────────────────────┴───────────────┴───────────────────┴────────────────────────────────────────╯
Total: 5 device(s) online
```

## 📋 Prerequisites

`netscan` relies on `arp-scan` for raw ARP packet scanning. Optional tools improve hostname discovery:

- **Required:** `arp-scan`, `iproute2` (`ip`)
- **Optional (for better hostname resolution):**
  - `avahi-utils` (`avahi-resolve` for mDNS / Apple / Linux hostnames)
  - `samba-common-bin` or `samba` (`nmblookup` for Windows NetBIOS names)

### Installing dependencies on Linux

**Arch Linux:**
```bash
sudo pacman -S arp-scan avahi samba
```

**Debian / Ubuntu:**
```bash
sudo apt update && sudo apt install arp-scan avahi-utils samba-common-bin
```

**Fedora:**
```bash
sudo dnf install arp-scan avahi-tools samba-client
```

## 🚀 Installation

### From Pre-built Binaries (Releases)
1. Download the latest binary from the [Releases](https://github.com) page (or via `wget`):
```bash
wget https://github.com/latest/download/netscan-linux-x86_64
chmod +x netscan-linux-x86_64
sudo mv netscan-linux-x86_64 /usr/local/bin/netscan
```

### Build from Source
Ensure you have the [Rust toolchain](https://rustup.rs) installed:
```bash
git clone https://github.com
cd NetScanDisp
cargo build --release
sudo cp target/release/netscan /usr/local/bin/netscan
```

## 🛠 Usage

Because `arp-scan` requires raw socket access to send ARP frames, run `netscan` with `sudo`:

```bash
sudo netscan
```

> **Tip:** To run `netscan` without typing a password every time, you can add a rule via `sudo visudo`:
> ```text
> yourusername ALL=(ALL) NOPASSWD: /usr/local/bin/netscan
> ```

## 📄 License

This project is licensed under the MIT License.
