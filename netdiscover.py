#!/usr/bin/env python3
"""
NetDiscover - Descubrimiento completo de dispositivos en la red local.
"""

import socket
import subprocess
import re
import sys
import ipaddress
import argparse
import time
import struct
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

BANNER = """
╔══════════════════════════════════════╗
║          NetDiscover v1.0            ║
║   Descubrimiento completo de redes   ║
╚══════════════════════════════════════╝
"""

# OUI Database ampliada
OUI_DB = {
    "00037F": "Cisco", "000C29": "VMware", "00155D": "Hyper-V",
    "001A11": "Google", "002590": "Cisco", "0050B6": "Cisco",
    "00802D": "Xerox", "00904C": "Cisco", "00A0C9": "Intel",
    "00D0BC": "3Com", "080007": "Apple", "080020": "Sun",
    "081440": "TP-Link", "0A5E3A": "Huawei", "0C9D92": "Huawei",
    "10A4B0": "Huawei", "10C37B": "Cisco", "180373": "D-Link",
    "1CC1D5": "D-Link", "200505": "Huawei", "24B657": "Ubiquiti",
    "24F5A2": "TP-Link", "28107B": "Broadcom", "2C36F8": "Apple",
    "2C542D": "Apple", "2C56DC": "Intel", "30344A": "Intel",
    "30B5C2": "Belkin", "38229D": "Cisco", "38F3AB": "Cisco",
    "3C0754": "Cisco", "3C8D20": "Huawei", "404A03": "Aruba",
    "48746E": "Aruba", "4C5FD5": "Aruba", "4CE101": "Huawei",
    "500604": "Netgear", "5057A8": "Cisco", "50C58D": "Intel",
    "54A51B": "Huawei", "585076": "Huawei", "5CF9DD": "Apple",
    "60D819": "Cisco", "64A3CB": "Huawei", "68DB54": "Huawei",
    "68F728": "Intel", "6C5A34": "Aruba", "6C709F": "Apple",
    "6CBEEE": "Huawei", "70B3D5": "Huawei", "70E843": "Cisco",
    "74648A": "Cisco", "78A106": "Huawei", "78ACC0": "Huawei",
    "78D6F0": "Huawei", "80A1D7": "Huawei", "843A4B": "Huawei",
    "84A6C8": "Huawei", "885A92": "Cisco", "8C8590": "Cisco",
    "8CB82C": "Huawei", "9017AC": "D-Link", "909090": "Huawei",
    "90E2BA": "Huawei", "9440C9": "Huawei", "944A09": "Cisco",
    "94B8C8": "Dell", "98DED0": "Dell", "9C2903": "Huawei",
    "9C5B96": "Aruba", "A0369F": "Huawei", "A0B862": "Huawei",
    "A42B8C": "Huawei", "A8572E": "Huawei", "A8D3C8": "Huawei",
    "AC1F6B": "D-Link", "AC84C9": "Cisco", "B0BF9A": "Ubiquiti",
    "B0E27E": "Huawei", "B0EED0": "Huawei", "B4A4E3": "Cisco",
    "B47C9C": "Huawei", "B4E9C0": "Cisco", "B805AB": "Huawei",
    "B852E0": "Huawei", "B8A386": "Huawei", "B8E589": "Apple",
    "BC2C6D": "Huawei", "BC4F5B": "Huawei", "BCCC18": "Huawei",
    "C006C3": "Huawei", "C0C1C0": "Cisco", "C42AF0": "Huawei",
    "C825C9": "Huawei", "C89C1D": "Huawei", "C8D2C1": "Huawei",
    "CC5D4E": "Cisco", "CCD8C1": "Huawei", "D067E5": "Cisco",
    "D0C282": "Apple", "D4037E": "D-Link", "D48373": "Huawei",
    "D89E3F": "Apple", "DC164F": "Huawei", "DC4EDE": "Huawei",
    "DC8C8C": "Huawei", "DCA7D8": "Huawei", "DCDECA": "Huawei",
    "DD711C": "Cisco", "E0040F": "Huawei", "E06A6F": "Huawei",
    "E0ACCB": "Huawei", "E0B9BA": "D-Link", "E0CC7A": "Cisco",
    "E0DADB": "Huawei", "E47FB9": "Huawei", "E494C8": "Huawei",
    "E4A3E1": "Huawei", "E8B748": "Cisco", "E8CC32": "Huawei",
    "E8E732": "Huawei", "EC169D": "Huawei", "EC388F": "TP-Link",
    "F07972": "Huawei", "F09FC2": "Huawei", "F407B9": "Apple",
    "F41F0B": "Huawei", "F4A52A": "Huawei", "F4CFE2": "TP-Link",
    "F84F57": "Huawei", "F8B136": "Huawei", "F8E4FB": "Intel",
    "FC4A6C": "Huawei", "FCFBFB": "Cisco", "FCD4F6": "Huawei",
    "FCE998": "Cisco",
}

# MAC ranges conocidos para clasificar dispositivos
APPLE_OUI = {"080007", "2C36F8", "2C542D", "5CF9DD", "6C709F",
             "B8E589", "D0C282", "D89E3F", "F407B9", "F0F61C"}
SAMSUNG_OUI = {"001E5E", "0050F2", "082E5F", "0C5A19", "100D7F",
               "48137B", "5067AE", "5858C3", "5C51F4", "643150"}
INTEL_OUI = {"00A0C9", "2C56DC", "30344A", "50C58D", "68F728",
             "F8E4FB"}


def get_vendor(mac):
    if not mac or mac == "??:??:??:??:??:??":
        return "Desconocido"
    oui = mac.upper().replace(":", "")[:6]
    return OUI_DB.get(oui, "Desconocido")


def classify_device(mac, hostname, vendor):
    """Clasifica el tipo de dispositivo."""
    mac_up = mac.upper().replace(":", "")[:6] if mac else ""
    hostname_l = (hostname or "").lower()

    if mac_up in APPLE_OUI or any(x in hostname_l for x in ["apple", "macbook", "mac", "iphone", "ipad", "ipod"]):
        if any(x in hostname_l for x in ["iphone"]):
            return "iPhone"
        if any(x in hostname_l for x in ["ipad"]):
            return "iPad"
        if any(x in hostname_l for x in ["macbook", "mac-pro", "macmini"]):
            return "Mac"
        return "Apple"

    if mac_up in SAMSUNG_OUI or "samsung" in hostname_l:
        return "Samsung"

    if "windows" in hostname_l or "desktop" in hostname_l or "pc-" in hostname_l:
        return "PC (Windows)"
    if "linux" in hostname_l or "ubuntu" in hostname_l or "raspberry" in hostname_l:
        return "Linux"
    if "android" in hostname_l or "xiaomi" in hostname_l or "huawei" in hostname_l:
        return "Android"

    if vendor in ("Cisco", "Huawei", "TP-Link", "Netgear", "D-Link", "Ubiquiti", "Aruba", "Belink"):
        return "Router/Switch"
    if vendor == "Intel" or vendor == "Broadcom":
        if ":" in (mac or "") and int(mac.split(":")[0], 16) % 2 == 0:
            return "PC/Laptop"

    return "Desconocido"


def resolve_hostname(ip, timeout_val=3):
    try:
        r = subprocess.run(
            ["host", ip],
            capture_output=True, text=True, timeout=timeout_val
        )
        m = re.search(r"domain name pointer (.+)\.?$", r.stdout, re.M)
        if m:
            return m.group(1).rstrip(".")
    except Exception:
        pass
    try:
        h, _, _ = socket.gethostbyaddr(ip)
        return h
    except Exception:
        return None


def get_default_network():
    """Detecta la red local en macOS."""
    try:
        r = subprocess.run(["ifconfig", "en0"], capture_output=True, text=True, timeout=5)
        m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", r.stdout)
        if not m:
            return None
        ip = m.group(1)

        m2 = re.search(r"netmask (\S+)", r.stdout)
        if m2:
            mask_int = int(m2.group(1), 16)
            mask = ".".join(str((mask_int >> i) & 0xFF) for i in [24, 16, 8, 0])
        else:
            mask = "255.255.255.0"

        return str(ipaddress.IPv4Network(f"{ip}/{mask}", strict=False))
    except Exception:
        return None


def try_import_scapy():
    """Intenta importar scapy desde varias ubicaciones."""
    try:
        import scapy.all as scapy
        return scapy
    except ImportError:
        pass
    # Buscar en venv comunes
    import os, glob
    py_ver = f"python{sys.version_info.major}.{sys.version_info.minor}"
    for base in [os.path.expanduser("~"), "/tmp", os.getcwd()]:
        for pattern in [
            f"{base}/netdiscover_venv/lib/{py_ver}/site-packages",
            f"{base}/scapy_venv/lib/{py_ver}/site-packages",
            f"{base}/venv/lib/{py_ver}/site-packages",
        ]:
            for p in glob.glob(pattern):
                if p not in sys.path:
                    sys.path.insert(0, p)
                    try:
                        import scapy.all as scapy
                        return scapy
                    except ImportError:
                        sys.path.pop(0)
    return None


def scan_arp_scapy(network_str, timeout):
    """Escaneo ARP con scapy (el mas completo)."""
    scapy = try_import_scapy()
    if scapy is None:
        return None

    try:
        arp = scapy.ARP(pdst=network_str)
        eth = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
        ans, _ = scapy.srp(eth / arp, timeout=timeout, verbose=False)
        devices = []
        for _, rcv in ans:
            devices.append({
                "ip": rcv.psrc,
                "mac": rcv.hwsrc,
            })
        return devices
    except Exception:
        return None


def ping_host(ip, timeout):
    try:
        r = subprocess.run(
            ["ping", "-c1", "-t1", "-W", str(int(timeout * 1000)), "-q", ip],
            capture_output=True, text=True, timeout=timeout + 2
        )
        return r.returncode == 0
    except Exception:
        return False


def scan_ping_arp(network_str, timeout, workers):
    """Escaneo combinado ping + lectura ARP."""
    network = ipaddress.IPv4Network(network_str, strict=False)
    ips = [str(ip) for ip in network.hosts()]

    print(f"  [i] Escaneando {network_str} con {workers} hilos...")

    alive = []
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futures = {ex.submit(ping_host, ip, timeout): ip for ip in ips}
        for f in as_completed(futures):
            if f.result():
                alive.append(futures[f])

    print(f"  [+] {len(alive)} dispositivos respondieron a ping")
    print("  [i] Obteniendo direcciones MAC...")

    # Esperar a que el kernel procese las respuestas ARP
    time.sleep(2)

    # Obtener MAC de cada dispositivo individualmente con arp -n
    devices = []
    for ip in alive:
        mac = get_single_mac(ip)
        devices.append({"ip": ip, "mac": mac or "??:??:??:??:??:??"})

    # Tambien leer tabla ARP completa para encontrar dispositivos
    # que no respondieron ping pero estan en la red
    arp_data = _read_arp_table()
    for ip, mac in arp_data.items():
        if ip not in [d["ip"] for d in devices]:
            try:
                ip_obj = ipaddress.IPv4Address(ip)
                if ip_obj in network:
                    devices.append({"ip": ip, "mac": mac, "arp_only": True})
            except Exception:
                pass

    return devices


def get_single_mac(ip):
    """Obtiene MAC de una IP especifica."""
    try:
        r = subprocess.run(["arp", "-n", ip], capture_output=True, text=True, timeout=5)
        m = re.search(r"at\s+(([\da-fA-F]{1,2}:){5}[\da-fA-F]{1,2})", r.stdout)
        if m:
            parts = m.group(1).split(":")
            return ":".join(p.zfill(2) for p in parts)
    except Exception:
        pass
    return None


def _read_arp_table():
    """Lee la tabla ARP completa del sistema."""
    macs = {}
    try:
        r = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=5)
        for m in re.finditer(r"\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+(([\da-fA-F]{1,2}:){5}[\da-fA-F]{1,2})", r.stdout):
            ip = m.group(1)
            mac_raw = m.group(2)
            parts = mac_raw.split(":")
            macs[ip] = ":".join(p.zfill(2) for p in parts)
    except Exception:
        pass
    return macs


def scan_mdns(devices, timeout=2):
    """Descubre nombres via mDNS/Bonjour usando dns-sd de macOS."""
    try:
        for d in devices:
            ip = d["ip"]
            try:
                r = subprocess.run(
                    ["dns-sd", "-G", "v4", ip],
                    capture_output=True, text=True, timeout=timeout
                )
                # Buscar nombre en salida de dns-sd
                for line in r.stdout.splitlines():
                    if "can be reached at" in line.lower():
                        parts = line.split()
                        if len(parts) >= 4:
                            d["hostname"] = parts[3].rstrip(".")
                            break
            except Exception:
                pass
    except Exception:
        pass
    return devices


def probe_port(ip, port, timeout=1):
    """Prueba si un puerto esta abierto."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        r = s.connect_ex((ip, port))
        s.close()
        return r == 0
    except Exception:
        return False


def detect_services(devices, workers=50):
    """Detecta servicios comunes en los dispositivos."""
    common_ports = [80, 443, 22, 8080, 8443, 21, 3306, 3389]

    def check_ports(ip):
        open_ports = []
        for p in common_ports:
            if probe_port(ip, p, 0.5):
                open_ports.append(p)
        return ip, open_ports

    with ThreadPoolExecutor(max_workers=workers) as ex:
        futures = {ex.submit(check_ports, d["ip"]): d for d in devices}
        for f in as_completed(futures):
            d = futures[f]
            try:
                _, ports = f.result()
                if ports:
                    services = {
                        80: "HTTP", 443: "HTTPS", 22: "SSH",
                        8080: "HTTP", 8443: "HTTPS", 21: "FTP",
                        3306: "MySQL", 3389: "RDP",
                    }
                    d["services"] = [services.get(p, str(p)) for p in sorted(ports)]
            except Exception:
                pass

    return devices


def is_local_ip(ip):
    """Filtra IPs multicast y de enlace local."""
    try:
        ip_obj = ipaddress.IPv4Address(ip)
        return not (ip_obj.is_multicast or ip_obj.is_link_local)
    except Exception:
        return False


def main():
    parser = argparse.ArgumentParser(
        description="NetDiscover - Descubrimiento completo de dispositivos en red local",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Ejemplos:
  %(prog)s
  %(prog)s -n 192.168.1.0/24 --quick
  %(prog)s -n 10.0.0.0/24 --arponly
  %(prog)s -n 192.168.1.0/24 -v --deep
        """,
    )
    parser.add_argument("-n", "--network", help="Red a escanear (ej: 192.168.1.0/24)")
    parser.add_argument("--timeout", type=float, default=1.0, help="Timeout por host")
    parser.add_argument("--workers", type=int, default=150, help="Hilos paralelos")
    parser.add_argument("--arponly", action="store_true", help="Solo leer tabla ARP (sin ping)")
    parser.add_argument("--quick", action="store_true", help="Escaneo rapido (sin sondeo de puertos)")
    parser.add_argument("--deep", action="store_true", help="Escaneo profundo (con deteccion de servicios)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Modo verbose")
    args = parser.parse_args()

    print(BANNER)

    if args.network:
        try:
            network = ipaddress.IPv4Network(args.network, strict=False)
        except ValueError:
            print(f"  [!] Red invalida: {args.network}")
            sys.exit(1)
    else:
        print("  [i] Detectando red local...")
        net = get_default_network()
        if not net:
            print("  [!] No se pudo detectar la red. Usa -n.")
            sys.exit(1)
        network = ipaddress.IPv4Network(net)
        print(f"  [i] Red detectada: {network}")

    network_str = str(network)
    print(f"  [i] Inicio: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print()

    devices = []

    # Metodo 1: ARP con scapy (si esta disponible)
    if not args.arponly:
        print("  [i] Intentando ARP scan con scapy...")
        d = scan_arp_scapy(network_str, args.timeout)
        if d is not None:
            devices = d
            print(f"  [+] ARP scan encontro {len(devices)} dispositivos")
        else:
            print("  [!] scapy no disponible, usando ping+ARP...")
            devices = scan_ping_arp(network_str, args.timeout, args.workers)
    else:
        # Solo leer tabla ARP
        print("  [i] Leyendo tabla ARP existente...")
        arp_data = _read_arp_table()
        devices = [{"ip": ip, "mac": mac} for ip, mac in arp_data.items() if is_local_ip(ip)]
        if not devices:
            time.sleep(1)
            arp_data = _read_arp_table()
            devices = [{"ip": ip, "mac": mac} for ip, mac in arp_data.items() if is_local_ip(ip)]

    if not devices:
        print("  [!] No se encontraron dispositivos.")
        sys.exit(0)

    # Resolver hostnames
    print("  [i] Resolviendo hostnames...")
    with ThreadPoolExecutor(max_workers=min(len(devices), 20)) as ex:
        futures = {ex.submit(resolve_hostname, d["ip"]): d for d in devices}
        for f in as_completed(futures):
            try:
                d = futures[f]
                d["hostname"] = f.result(timeout=5)
            except Exception:
                pass

    # mDNS discovery
    if not args.quick:
        print("  [i] Descubriendo nombres via mDNS...")
        devices = scan_mdns(devices)

    # Detectar servicios
    if args.deep and not args.quick:
        print("  [i] Detectando servicios en puertos comunes...")
        devices = detect_services(devices)

    # Clasificar y enriquecer datos
    for d in devices:
        d["vendor"] = get_vendor(d.get("mac", ""))
        d["type"] = classify_device(
            d.get("mac", ""),
            d.get("hostname"),
            d["vendor"]
        )

    # Mostrar resultados
    print()
    print(f"  [>] Dispositivos encontrados: {len(devices)}")
    print()

    if args.deep:
        header = f"  {'IP':<16} {'MAC':<20} {'Fabricante':<16} {'Tipo':<20} {'Hostname':<25} {'Servicios':<20}"
        sep = f"  {'-'*16} {'-'*20} {'-'*16} {'-'*20} {'-'*25} {'-'*20}"
    else:
        header = f"  {'IP':<16} {'MAC':<20} {'Fabricante':<16} {'Tipo':<20} {'Hostname':<30}"
        sep = f"  {'-'*16} {'-'*20} {'-'*16} {'-'*20} {'-'*30}"

    print(header)
    print(sep)

    for d in sorted(devices, key=lambda x: ipaddress.IPv4Address(x["ip"])):
        ip = d["ip"]
        mac = d.get("mac", "??:??:??:??:??:??")
        vendor = d.get("vendor", "Desconocido")
        dtype = d.get("type", "Desconocido")
        hostname = d["hostname"] or "-"

        if dtype == "Desconocido":
            # Intentar deducir por MAC privada
            if mac != "??:??:??:??:??:??" and int(mac.split(":")[0], 16) & 0x02:
                dtype = "Phone/Tablet"

        if args.deep:
            services = ", ".join(d.get("services", [])) or "-"
            print(f"  {ip:<16} {mac:<20} {vendor:<16} {dtype:<20} {hostname:<25} {services:<20}")
        else:
            print(f"  {ip:<16} {mac:<20} {vendor:<16} {dtype:<20} {hostname:<30}")

    print()
    print(f"  [i] Escaneo completado a las {datetime.now().strftime('%H:%M:%S')}")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n  [!] Interrumpido")
        sys.exit(1)
