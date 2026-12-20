#!/usr/bin/env python3
"""
Sunda-OSINT: Alat OSINT Pasif Basa Sunda pikeun Linux.
Nganalisis inpormasi publik domain (DNS, RDAP, SSL/TLS, Header HTTP, sareng IP).
"""

import argparse
import json
import socket
import ssl
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

USER_AGENT = "Sunda-OSINT/1.0 (Linux; Passive-Recon)"
TIMEOUT = 10


def fetch_json(url: str) -> dict[str, Any] | None:
    """Ngunduh data JSON tina URL publik."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except (urllib.error.URLError, json.JSONDecodeError, TimeoutError):
        return None


def cek_dns(domain: str) -> dict[str, list[str]]:
    """Mariksa rékaman DNS (A, AAAA, MX, NS, TXT) ngaliwatan dns.google."""
    records: dict[str, list[str]] = {}
    for rtype in ("A", "AAAA", "MX", "NS", "TXT"):
        data = fetch_json(f"https://dns.google/resolve?name={domain}&type={rtype}")
        answers = data.get("Answer", []) if data else []
        records[rtype] = [ans.get("data", "") for ans in answers if ans.get("data")]
    return records


def cek_rdap(domain: str) -> dict[str, Any]:
    """Nyandak inpormasi registrasi domain tina RDAP publik."""
    data = fetch_json(f"https://rdap.org/domain/{domain}")
    if not data:
        return {"status": "Teu tiasa nyandak data RDAP"}

    events = {ev.get("eventAction"): ev.get("eventDate") for ev in data.get("events", [])}
    nameservers = [ns.get("ldhName") for ns in data.get("nameservers", []) if ns.get("ldhName")]

    return {
        "ngaran_domain": data.get("ldhName", domain),
        "status_domain": data.get("status", []),
        "tanggal_daptar": events.get("registration", "-"),
        "kadaluarsa": events.get("expiration", "-"),
        "diropéa": events.get("last changed", "-"),
        "nameservers": nameservers,
    }


def cek_ssl(domain: str, port: int = 443) -> dict[str, Any]:
    """Mariksa sertipikat SSL/TLS langsung tina port 443."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((domain, port), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                issuer = dict(x[0] for x in cert.get("issuer", []))
                subject = dict(x[0] for x in cert.get("subject", []))
                san = [val for kind, val in cert.get("subjectAltName", []) if kind == "DNS"]
                return {
                    "subjek": subject.get("commonName", "-"),
                    "penerbit": issuer.get("organizationName", issuer.get("commonName", "-")),
                    "mimiti_berlaku": cert.get("notBefore", "-"),
                    "kadaluarsa": cert.get("notAfter", "-"),
                    "san_domain": san[:15],
                }
    except (socket.error, ssl.SSLError, TimeoutError) as exc:
        return {"kasalahan": str(exc)}


def cek_http_headers(domain: str) -> dict[str, Any]:
    """Mariksa header HTTP sareng header kaamanan utama."""
    req = urllib.request.Request(
        f"https://{domain}",
        method="HEAD",
        headers={"User-Agent": USER_AGENT},
    )
    security_keys = (
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Referrer-Policy",
    )
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            headers = dict(resp.headers.items())
            return {
                "status_http": resp.status,
                "server": headers.get("Server", "-"),
                "header_kaamanan": {k: headers.get(k, "Teu aya") for k in security_keys},
            }
    except urllib.error.HTTPError as exc:
        return {"status_http": exc.code, "kasalahan": str(exc)}
    except (urllib.error.URLError, TimeoutError) as exc:
        return {"kasalahan": str(exc)}


def cek_ip_info(domain: str) -> dict[str, Any]:
    """Nangtukeun alamat IP sareng info jaringan publikna."""
    try:
        ip = socket.gethostbyname(domain)
    except socket.gaierror as exc:
        return {"kasalahan": f"Teu tiasa ngarobah domain ka IP: {exc}"}

    geo = fetch_json(f"https://ipwho.is/{ip}")
    if not geo or not geo.get("success", True):
        return {"ip": ip, "info": "Data geolokasi teu sayogi"}

    conn = geo.get("connection", {})
    return {
        "ip": ip,
        "nagara": geo.get("country", "-"),
        "kota": geo.get("city", "-"),
        "isp": conn.get("isp", "-"),
        "asn": conn.get("asn", "-"),
    }


def jalankeun_sadaya(domain: str) -> dict[str, Any]:
    """Ngajalankeun sadaya pamariksaan OSINT pasif pikeun hiji domain."""
    print(f"\n[*] Ngamimitian pamariksaan OSINT pasif pikeun: {domain}")
    return {
        "target": domain,
        "waktu_utc": datetime.now(timezone.utc).isoformat(),
        "ip_info": cek_ip_info(domain),
        "dns": cek_dns(domain),
        "rdap": cek_rdap(domain),
        "ssl_tls": cek_ssl(domain),
        "http_headers": cek_http_headers(domain),
    }


def simpen_laporan(hasil: dict[str, Any], path_file: Path) -> None:
    """Nyimpen hasil pamariksaan kana file JSON."""
    path_file.parent.mkdir(parents=True, exist_ok=True)
    path_file.write_text(json.dumps(hasil, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[+] Laporan parantos disimpen ka: {path_file}")


def menu_interaktif() -> None:
    """Antarbeungeut menu interaktif dina Basa Sunda."""
    print("=== Wilujeng Sumping di Sunda-OSINT (Linux) ===")
    domain = input("Lebetkeun ngaran domain target (contona: example.com): ").strip()
    if not domain:
        print("[!] Domain teu kenging kosong.")
        return

    while True:
        print(f"\nTarget aktip: {domain}")
        print("1. Pamariksaan DNS")
        print("2. Info Domain (RDAP / WHOIS)")
        print("3. Inspeksi Sertipikat SSL/TLS")
        print("4. Pamariksaan Header Kaamanan HTTP")
        print("5. Info IP & Lokasi Jaringan")
        print("6. Jalankeun Sadayana + Simpen Laporan JSON")
        print("0. Kaluar")

        pilihan = input("Pilih menu (0-6): ").strip()
        if pilihan == "0":
            print("Hatur nuhun parantos nganggo Sunda-OSINT.")
            break
        elif pilihan == "1":
            print(json.dumps(cek_dns(domain), indent=2, ensure_ascii=False))
        elif pilihan == "2":
            print(json.dumps(cek_rdap(domain), indent=2, ensure_ascii=False))
        elif pilihan == "3":
            print(json.dumps(cek_ssl(domain), indent=2, ensure_ascii=False))
        elif pilihan == "4":
            print(json.dumps(cek_http_headers(domain), indent=2, ensure_ascii=False))
        elif pilihan == "5":
            print(json.dumps(cek_ip_info(domain), indent=2, ensure_ascii=False))
        elif pilihan == "6":
            hasil = jalankeun_sadaya(domain)
            print(json.dumps(hasil, indent=2, ensure_ascii=False))
            ngaran_file = Path(f"laporan_{domain.replace('.', '_')}.json")
            simpen_laporan(hasil, ngaran_file)
        else:
            print("[!] Pilihan teu valid, mangga cobi deui.")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Sunda-OSINT: Alat OSINT pasif pikeun Linux dina Basa Sunda."
    )
    parser.add_argument("-d", "--domain", help="Ngaran domain target (contona: example.com)")
    parser.add_argument("-o", "--output", type=Path, help="Simpen hasil kana file JSON")
    args = parser.parse_args()

    if args.domain:
        hasil = jalankeun_sadaya(args.domain.strip())
        print(json.dumps(hasil, indent=2, ensure_ascii=False))
        if args.output:
            simpen_laporan(hasil, args.output)
    else:
        menu_interaktif()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Program dieureunkeun ku pamaké.")
        sys.exit(0)