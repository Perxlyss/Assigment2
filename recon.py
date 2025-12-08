#!/usr/bin/env python3
"""
recon.py - Python-based network reconnaissance tool
Author: Your Name
"""

import argparse, socket, ssl, json, csv, time, base64, logging, concurrent.futures, os, hashlib, re
from urllib.parse import urljoin
from datetime import datetime
import requests
from bs4 import BeautifulSoup

# ----------------------
# Logging configuration
# ----------------------
logger = logging.getLogger("recon")
handler = logging.StreamHandler()
formatter = logging.Formatter("[%(levelname)s] %(message)s")
handler.setFormatter(formatter)
logger.addHandler(handler)
logger.setLevel(logging.INFO)

# ----------------------
# Helper functions
# ----------------------
def parse_ports(spec):
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            a, b = part.split("-", 1)
            ports.update(range(int(a), int(b)+1))
        else:
            ports.add(int(part))
    return sorted(ports)

def base64_banner(data):
    return base64.b64encode(data.encode(errors='replace')).decode()

# ----------------------
# TCP Connect Scan
# ----------------------
def probe_tcp(host, port, timeout=2.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        s.close()
        return {"Port": port, "Status": "Open", "Error": None}
    except socket.timeout:
        return {"Port": port, "Status": "Timeout", "Error": "Timeout"}
    except ConnectionRefusedError:
        return {"Port": port, "Status": "Closed", "Error": "Refused"}
    except socket.gaierror:
        return {"Port": port, "Status": "Error", "Error": "Name_Error"}
    except Exception as e:
        return {"Port": port, "Status": "Error", "Error": str(e)}

def scan_host(host, ports, workers=50, timeout=2.0):
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as exe:
        futures = {exe.submit(probe_tcp, host, p, timeout): p for p in ports}
        for fut in concurrent.futures.as_completed(futures):
            results.append(fut.result())
    return sorted(results, key=lambda x: x["port"])

# ----------------------
# Banner grabbing
# ----------------------
def grab_banner(host, port, timeout=2.0):
    probes = {
        "generic": None,
        "http_get": b"GET / HTTP/1.0\r\nHost: example\r\n\r\n",
        "smtp_helo": b"HELO example.com\r\n"
    }
    for name, payload in probes.items():
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            s.connect((host, port))
            if payload:
                s.sendall(payload)
            try:
                data = s.recv(4096)
            except socket.timeout:
                data = b""
            s.close()
            if data:
                return {
                    "raw": base64.b64encode(data).decode(),
                    "snippet": data.decode(errors='replace')[:200],
                    "probe_used": name
                }
        except:
            continue
    return {"raw": None, "snippet": None, "probe_used": None}

# ----------------------
# HTTP probing
# ----------------------
def probe_http(host, port, timeout=5.0, force_http=False):
    schemes = ["http"]
    if port in [443, 8443, 9443] or force_http:
        schemes.append("https")
    results = {}
    for scheme in schemes:
        url = f"{scheme}://{host}:{port}/"
        try:
            r = requests.get(url, timeout=timeout, allow_redirects=True)
            title, forms, meta_desc = parse_html_metadata(r)
            cookies = r.cookies.get_dict()
            results = {
                "url": url,
                "status_code": r.status_code,
                "final_url": r.url,
                "title": title,
                "meta_description": meta_desc,
                "server_header": r.headers.get("Server"),
                "content_type": r.headers.get("Content-Type"),
                "set_cookies": list(cookies.keys()),
                "body_sample": r.text[:4096]
            }
            break
        except requests.exceptions.RequestException:
            continue
    return results

def parse_html_metadata(response):
    try:
        soup = BeautifulSoup(response.text, "html.parser")
        title = soup.title.string.strip() if soup.title else None
        meta = soup.find("meta", attrs={"name": "description"})
        meta_desc = meta["content"].strip() if meta and meta.get("content") else None
        return title, [], meta_desc
    except:
        return None, [], None

# ----------------------
# TLS probing (standard library only)
# ----------------------
def probe_tls(host, port, timeout=5.0):
    """
    Retrieve TLS certificate information using only Python standard library.
    Returns dict with subject CN, issuer CN, SANs, validity, expired flag.
    """
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()

        def extract_cn(dn):
            for rdn in dn:
                for key, val in rdn:
                    if key.lower() == "commonname":
                        return val
            return None

        subject_cn = extract_cn(cert.get("subject", []))
        issuer_cn  = extract_cn(cert.get("issuer", []))
        san_list   = [val for key, val in cert.get("subjectAltName", []) if key.lower() == "dns"]

        def parse_dt(s):
            try:
                return datetime.strptime(s, "%b %d %H:%M:%S %Y GMT")
            except:
                return None

        not_before = cert.get("notBefore")
        not_after  = cert.get("notAfter")
        expired = False
        if not_after:
            dt = parse_dt(not_after)
            if dt and datetime.utcnow() > dt:
                expired = True

        return {
            "subject_cn": subject_cn,
            "issuer_cn": issuer_cn,
            "san": san_list,
            "not_before": not_before,
            "not_after": not_after,
            "expired": expired,
            "full_cert": cert
        }

    except Exception as e:
        return {"error": str(e)}

# ----------------------
# Fingerprinting (CMS/WAF)
# ----------------------
def fingerprint_service(host, port, http_result):
    tags = []
    # simple heuristics
    if http_result:
        body = http_result.get("body_sample", "").lower()
        url_base = http_result.get("final_url", "")
        if "/wp-login.php" in body or "/xmlrpc.php" in body:
            tags.append("WordPress")
        if "/robots.txt" in body:
            tags.append("robots_txt")
        if "/sitemap.xml" in body:
            tags.append("sitemap_xml")
        server = http_result.get("server_header", "")
        if server:
            if "cloudflare" in server.lower():
                tags.append("WAF_Cloudflare")
            if "mod_security" in server.lower():
                tags.append("WAF_ModSecurity")
        try:
            favicon_url = urljoin(url_base, "/favicon.ico")
            r = requests.get(favicon_url, timeout=3)
            hash_fav = hashlib.sha256(r.content).hexdigest()
            tags.append(f"favicon_sha256:{hash_fav[:8]}")
        except:
            pass
    return tags

# ----------------------
# Output
# ----------------------
def save_results(results, json_file="results.json", csv_file="results.csv"):
    with open(json_file, "w") as f:
        json.dump(results, f, indent=2)
    # CSV flattened
    with open(csv_file, "w", newline="") as f:
        writer = csv.writer(f)
        headers = ["host","port","status","banner_snippet","http_status",
                   "title","server_header","cert_subject_cn","cert_notAfter","fingerprint_tags"]
        writer.writerow(headers)
        for host, data in results.items():
            for port_info in data["ports"]:
                writer.writerow([
                    host,
                    port_info.get("port"),
                    port_info.get("status"),
                    port_info.get("banner", {}).get("snippet"),
                    port_info.get("http", {}).get("status_code"),
                    port_info.get("http", {}).get("title"),
                    port_info.get("http", {}).get("server_header"),
                    port_info.get("tls", {}).get("subject_cn"),
                    port_info.get("tls", {}).get("not_after"),
                    ",".join(port_info.get("fingerprint_tags", []))
                ])
    logger.info(f"Results saved: {json_file}, {csv_file}")

# ----------------------
# Main function
# ----------------------
def main():
    p = argparse.ArgumentParser()
    p.add_argument("--targets", default="Example_Targets.txt")
    p.add_argument("--ports", default="1-1024")
    p.add_argument("--workers", type=int, default=50)
    p.add_argument("--timeout", type=float, default=2.0)
    p.add_argument("--http", action="store_true")
    p.add_argument("--tls", action="store_true")
    p.add_argument("--resume", action="store_true")
    p.add_argument("--retry", type=int, default=1)
    p.add_argument("-v","--verbose", action="store_true")
    args = p.parse_args()

    if args.verbose:
        logger.setLevel(logging.DEBUG)

    ports = parse_ports(args.ports)

    # Load targets
    if not os.path.exists(args.targets):
        logger.error(f"Targets file not found: {args.targets}")
        return
    with open(args.targets) as f:
        targets = [line.strip() for line in f if line.strip()]

    results = {}
    if args.resume and os.path.exists("results.json"):
        with open("results.json") as f:
            results = json.load(f)

    for host in targets:
        logger.info(f"Scanning host: {host}")
        if host in results and args.resume:
            scanned_ports = {p["port"] for p in results[host]["ports"]}
        else:
            scanned_ports = set()
        host_data = results.get(host, {"ports":[]})
        to_scan_ports = [p for p in ports if p not in scanned_ports]
        port_scan_results = scan_host(host, to_scan_ports, workers=args.workers, timeout=args.timeout)
        for pinfo in port_scan_results:
            port = pinfo["port"]
            logger.debug(f"Port {port} status: {pinfo['status']}")
            if pinfo["status"] == "open":
                banner = grab_banner(host, port, timeout=args.timeout)
                http_res = probe_http(host, port, timeout=args.timeout, force_http=args.http)
                tls_res = probe_tls(host, port, timeout=args.timeout) if args.tls else {}
                fingerprint = fingerprint_service(host, port, http_res)
                port_info = {
                    "port": port,
                    "status": pinfo["status"],
                    "error": pinfo.get("error"),
                    "banner": banner,
                    "http": http_res,
                    "tls": tls_res,
                    "fingerprint_tags": fingerprint
                }
            else:
                port_info = pinfo
            host_data["ports"].append(port_info)
        results[host] = host_data

    save_results(results)

if __name__ == "__main__":
    main()
