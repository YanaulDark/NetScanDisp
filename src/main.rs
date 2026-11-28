use colored::*;
use comfy_table::modifiers::UTF8_ROUND_CORNERS;
use comfy_table::presets::UTF8_FULL;
use comfy_table::{Attribute, Cell, Color, ContentArrangement, Table};
use dns_lookup::lookup_addr;
use regex::Regex;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::process::{Command, exit};
use std::thread;
use std::time::Duration;

const PROBE_PORTS: &[(u16, &str)] = &[
    (22, "SSH"),
    (53, "DNS"),
    (80, "HTTP"),
    (443, "HTTPS"),
    (445, "SMB"),
    (548, "AFP"),
    (631, "IPP"),
    (3389, "RDP"),
    (5000, "UPnP/NAS"),
    (8008, "Cast/TV"),
    (8080, "Web-UI"),
    (9100, "Printer"),
    (62078, "iOS Sync"),
];

#[derive(Clone, Debug)]
struct Device {
    ip: Ipv4Addr,
    mac: String,
    vendor: String,
    is_self: bool,
    hostname: String,
    ports: Vec<(u16, &'static str)>,
    device_type: String,
}

fn get_default_gateway() -> Option<Ipv4Addr> {
    let output = Command::new("ip")
        .args(["route", "show", "default"])
        .output()
        .ok()?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let re = Regex::new(r"default via (\d+\.\d+\.\d+\.\d+)").ok()?;
    let caps = re.captures(&stdout)?;
    caps.get(1)?.as_str().parse().ok()
}

fn get_local_hostname() -> String {
    Command::new("hostname")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "localhost".to_string())
}

fn resolve_hostname(ip: Ipv4Addr) -> String {
    // 1. Standard Reverse DNS / NSS
    if let Ok(host) = lookup_addr(&IpAddr::V4(ip)) {
        let clean = host.trim_end_matches(".local").to_string();
        if clean != ip.to_string() && !clean.is_empty() {
            return clean;
        }
    }

    // 2. Avahi mDNS (Apple, Linux, Smart TVs, Printers)
    if let Ok(output) = Command::new("avahi-resolve")
        .args(["-a", &ip.to_string()])
        .output()
    {
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            if let Some(name) = stdout.split_whitespace().nth(1) {
                return name.trim_end_matches(".local").to_string();
            }
        }
    }

    // 3. NetBIOS (Windows hosts, if samba-common-bin is installed)
    if let Ok(output) = Command::new("nmblookup")
        .args(["-A", &ip.to_string()])
        .output()
    {
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            for line in stdout.lines() {
                if line.contains("<00>") && !line.contains("GROUP") {
                    if let Some(name) = line.split_whitespace().next() {
                        return name.to_string();
                    }
                }
            }
        }
    }

    "—".to_string()
}

fn scan_ports(ip: Ipv4Addr) -> Vec<(u16, &'static str)> {
    let mut open = Vec::new();
    let timeout = Duration::from_millis(180);

    for &(port, label) in PROBE_PORTS {
        let addr = SocketAddr::new(IpAddr::V4(ip), port);
        if TcpStream::connect_timeout(&addr, timeout).is_ok() {
            open.push((port, label));
        }
    }
    open
}

fn guess_device_type(dev: &Device, gateway_ip: Option<Ipv4Addr>) -> String {
    if dev.is_self {
        return "This Machine".to_string();
    }

    if Some(dev.ip) == gateway_ip {
        return "Wi-Fi Router / Gateway".to_string();
    }

    let vendor = dev.vendor.to_lowercase();
    let hostname = dev.hostname.to_lowercase();
    let ports: HashSet<u16> = dev.ports.iter().map(|(p, _)| *p).collect();

    // By signature ports
    if ports.contains(&62078) {
        return "iPhone / iPad".to_string();
    }
    if ports.contains(&9100) || ports.contains(&631) {
        return "Network Printer".to_string();
    }
    if ports.contains(&8008) {
        return "Smart TV / Chromecast".to_string();
    }
    if ports.contains(&3389)
        || (ports.contains(&445) && !ports.contains(&548) && !vendor.contains("apple"))
    {
        return "Windows PC / Laptop".to_string();
    }
    if ports.contains(&548)
        || vendor.contains("apple")
        || hostname.contains("macbook")
        || hostname.contains("imac")
    {
        return "Mac / Apple Device".to_string();
    }

    // By hostname keywords
    if ["iphone", "ipad"].iter().any(|k| hostname.contains(k)) {
        return "iPhone / iPad".to_string();
    }
    if ["android", "galaxy", "redmi", "poco", "xiaomi", "pixel"]
        .iter()
        .any(|k| hostname.contains(k))
    {
        return "Android Smartphone".to_string();
    }
    if ["tv", "bravia", "tizen", "webos", "mi-box"]
        .iter()
        .any(|k| hostname.contains(k))
    {
        return "Smart TV / Set-Top Box".to_string();
    }
    if ["desktop", "laptop", "pc", "win"]
        .iter()
        .any(|k| hostname.contains(k))
    {
        return "PC / Workstation".to_string();
    }

    // By MAC vendor / flags
    if vendor.contains("locally administered") {
        return "Smartphone / Tablet (Random MAC)".to_string();
    }
    if ["espressif", "tuya", "xiaomi", "yeelight", "sonoff", "aqara"]
        .iter()
        .any(|k| vendor.contains(k))
    {
        return "Smart Home / IoT".to_string();
    }
    if ["hikvision", "dahua", "ezviz", "reolink"]
        .iter()
        .any(|k| vendor.contains(k))
    {
        return "IP Camera".to_string();
    }
    if [
        "intel",
        "azurewave",
        "realtek",
        "liteon",
        "qualcomm",
        "mediatek",
    ]
    .iter()
    .any(|k| vendor.contains(k))
    {
        return "Laptop / PC / Media Box".to_string();
    }
    if ports.contains(&22) && ports.contains(&80) {
        return "Network Appliance / Server".to_string();
    }
    if ports.contains(&22) {
        return "Linux / Server / SBC".to_string();
    }

    "Unknown Device".to_string()
}

fn run_arp_scan() -> Vec<Device> {
    let output = match Command::new("arp-scan").arg("--localnet").output() {
        Ok(out) => out,
        Err(e) => {
            eprintln!(
                "{} Failed to execute arp-scan: {}",
                "Error:".red().bold(),
                e
            );
            exit(1);
        }
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("Operation not permitted") || stderr.contains("Permission denied") {
            eprintln!(
                "{} Root privileges required. Run with {}",
                "Error:".red().bold(),
                "sudo netscan".yellow().bold()
            );
        } else {
            eprintln!("{} arp-scan failed:\n{}", "Error:".red().bold(), stderr);
        }
        exit(1);
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let iface_re = Regex::new(
        r"Interface:\s+(\S+),.*MAC:\s+([0-9a-fA-F:]{17}),\s+IPv4:\s+(\d+\.\d+\.\d+\.\d+)",
    )
    .unwrap();
    let host_re = Regex::new(r"^(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:]{17})\s+(.*)$").unwrap();

    let mut devices = Vec::new();

    for line in stdout.lines() {
        if let Some(caps) = iface_re.captures(line) {
            let iface = &caps[1];
            let mac = caps[2].to_string();
            if let Ok(ip) = caps[3].parse::<Ipv4Addr>() {
                devices.push(Device {
                    ip,
                    mac,
                    vendor: format!("Local Interface ({})", iface),
                    is_self: true,
                    hostname: String::new(),
                    ports: Vec::new(),
                    device_type: String::new(),
                });
            }
            continue;
        }

        if let Some(caps) = host_re.captures(line) {
            if let Ok(ip) = caps[1].parse::<Ipv4Addr>() {
                devices.push(Device {
                    ip,
                    mac: caps[2].to_string(),
                    vendor: caps[3].trim().to_string(),
                    is_self: false,
                    hostname: String::new(),
                    ports: Vec::new(),
                    device_type: String::new(),
                });
            }
        }
    }

    devices.sort_by_key(|d| d.ip);
    devices
}

fn main() {
    println!(
        "{}",
        "Scanning local network and identifying devices..."
            .cyan()
            .bold()
    );

    let gateway_ip = get_default_gateway();
    let raw_devices = run_arp_scan();

    // Probe all discovered devices concurrently using scoped threads
    let devices: Vec<Device> = thread::scope(|s| {
        let handles: Vec<_> = raw_devices
            .into_iter()
            .map(|mut dev| {
                s.spawn(move || {
                    if dev.is_self {
                        dev.hostname = get_local_hostname();
                    } else {
                        dev.hostname = resolve_hostname(dev.ip);
                        dev.ports = scan_ports(dev.ip);
                    }
                    dev.device_type = guess_device_type(&dev, gateway_ip);
                    dev
                })
            })
            .collect();

        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    let mut table = Table::new();
    table
        .load_preset(UTF8_FULL)
        .apply_modifier(UTF8_ROUND_CORNERS)
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_header(vec![
            Cell::new("#").fg(Color::DarkGrey),
            Cell::new("IP Address")
                .fg(Color::Magenta)
                .add_attribute(Attribute::Bold),
            Cell::new("Device Type")
                .fg(Color::Magenta)
                .add_attribute(Attribute::Bold),
            Cell::new("Hostname")
                .fg(Color::Magenta)
                .add_attribute(Attribute::Bold),
            Cell::new("MAC Address")
                .fg(Color::Magenta)
                .add_attribute(Attribute::Bold),
            Cell::new("Vendor / Open Ports")
                .fg(Color::Magenta)
                .add_attribute(Attribute::Bold),
        ]);
    for (idx, dev) in devices.iter().enumerate() {
        let vendor_clean = if dev.vendor.contains("locally administered") {
            "Randomized MAC".to_string()
        } else if dev.vendor == "(Unknown)" {
            "Unknown Vendor".to_string()
        } else {
            dev.vendor.clone()
        };
        let details = if dev.ports.is_empty() {
            vendor_clean
        } else {
            let services: Vec<&str> = dev.ports.iter().map(|(_, label)| *label).collect();
            format!("{} ({})", vendor_clean, services.join(", "))
        };
        table.add_row(vec![
            Cell::new(idx + 1).fg(Color::DarkGrey),
            Cell::new(dev.ip.to_string())
                .fg(Color::Cyan)
                .add_attribute(Attribute::Bold),
            Cell::new(&dev.device_type).fg(Color::White),
            Cell::new(&dev.hostname).fg(Color::Yellow),
            Cell::new(&dev.mac).fg(Color::Green),
            Cell::new(details),
        ]);
    }
    println!("\n {}\n{}", "Local Network Devices".bold(), table);
    println!(
        "{} {} device(s) online\n",
        "Total:".bold(),
        devices.len().to_string().cyan().bold()
    );
}
