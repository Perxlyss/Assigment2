import sys
import json
import csv
import urllib.parse
import requests
import socket
import concurrent.futures
import time
import ssl
import re
from bs4 import BeautifulSoup
import base64
import hashlib
from typing import Optional, Dict, Any, List, Tuple, Union

# config & constants
MAX_REDIRECTS = 5
HTTP_TIMEOUT = 10
NETWORK_TIMEOUT = 3.0
BANNER_READ_SIZE = 4096
RETRY_ATTEMPTS = 1
WORKER_THREADS = 50
MAX_REQUESTS_PER_SECOND = 10

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) ReconTool/1.0",
    "curl/7.68.0 ReconTool/1.0",
    "sqlmap/1.5.4 ReconTool/1.0",
    "Nikto/2.1.6 ReconTool/1.0",
    "python-requests/2.x ReconTool/1.0"
]

HTTP_HEADERS = {
    "User-Agent": USER_AGENTS[0],
    "Accept": "*/*",
    "X-Forwarded-For": "1.2.3.4", 
}

# Common Probes for various network services
SERVICE_PROBES = {
    "http_get": b"GET / HTTP/1.0\r\nHost: example\r\n\r\n",
    "smtp_helo": b"HELO example.com\r\n", 
    "ftp_hello": b"HELP\r\n", # <<< ADD A GENERIC PROBE FOR FTP
    "generic": None 
}


# --- GLOBAL CONCURRENCY & RATE LIMITING ---

class RateLimiter:
    """Implements a simple token bucket for global rate limiting."""
    def __init__(self, max_requests_per_sec):
        self.interval = 1.0 / max_requests_per_sec
        self.last_request_time = 0

    def wait(self):
        current_time = time.time()
        time_since_last_request = current_time - self.last_request_time
        
        if time_since_last_request < self.interval:
            time_to_wait = self.interval - time_since_last_request
            time.sleep(time_to_wait)
            current_time = time.time() # Update current time after sleeping
            
        self.last_request_time = current_time

GLOBAL_RATE_LIMITER = RateLimiter(MAX_REQUESTS_PER_SECOND)

# --- UTILITY FUNCTIONS ---

def log_error(msg: str, e: Exception = None):
    """Logs errors to stderr."""
    error_msg = f"[!] ERROR: {msg}"
    if e:
        error_msg += f" ({type(e).__name__}: {str(e)})"
    print(error_msg, file=sys.stderr)

def parse_port_spec(spec: str) -> List[int]:
    """Parses a comma-separated port specification (e.g., '21-25,80,443')."""
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            try:
                a, b = part.split("-", 1)
                ports.update(range(int(a), int(b) + 1))
            except ValueError:
                 log_error(f"Invalid port range specified: {part}")
        else:
            try:
                ports.add(int(part))
            except ValueError:
                log_error(f"Invalid single port specified: {part}")
    return sorted(ports)

def load_targets_from_file(filename: str) -> List[str]:
    """Reads targets from the specified file."""
    try:
        with open(filename, 'r') as f:
            # Filter out empty lines and whitespace
            targets = [line.strip() for line in f if line.strip()]
        return targets
    except FileNotFoundError:
        log_error(f"Input file not found: {filename}")
        return []

# --- NETWORK PRIMITIVES (from user snippets) ---

def probe_tcp(host: str, port: int, timeout: float = NETWORK_TIMEOUT) -> Tuple[int, bool, Optional[str]]:
    """Attempts a TCP connection."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        s.close()
        return (port, True, None)
    except socket.timeout:
        return (port, False, "timeout")
    except ConnectionRefusedError:
        return (port, False, "refused")
    except socket.gaierror:
        return (port, False, "name_error") 
    except Exception as e:
        return (port, False, str(e))

def grab_banner_tcp(host: str, port: int, timeout: float = NETWORK_TIMEOUT, send_bytes: Optional[bytes] = None) -> Tuple[bool, str]:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    banner_bytes = b""
    try:
        s.connect((host, port))
        if send_bytes:
            s.sendall(send_bytes)
        
        # Use non-blocking read to collect all initial data until timeout
        s.settimeout(timeout / 2)
        while True:
            try:
                data = s.recv(BANNER_READ_SIZE)
                if not data:
                    break
                banner_bytes += data
                if len(banner_bytes) >= BANNER_READ_SIZE * 2:
                    break
            except socket.timeout:
                break
        
        s.close()

        banner = banner_bytes.decode(errors='ignore')
        # Return success and the banner (Base64 encode if it looks non-printable)
        if any(c.isspace() or not c.isprintable() for c in banner) and not banner.lower().startswith(("http/", "ssh-")):
             return True, base64.b64encode(banner_bytes)
        return True, banner[:1000] 

    except Exception as e:
        if isinstance(e, ssl.SSLError):
            return True, f"SSl/TLS handshake failed during banner grab: {str(e)[:50]}"
        return False, str(e)


# --- ADVANCED FINGERPRINTING & ANALYSIS ---

def get_favicon_hash(host: str, port: int, use_tls: bool, custom_path: Optional[str] = None) -> Optional[str]:
    protocol = "https" if use_tls else "http"
    
    # NEW FIX: Use custom_path if provided, otherwise default to /favicon.ico
    if custom_path:
        url = custom_path
    else:
        url = f"{protocol}://{host}:{port}/favicon.ico"
        
    try:
        # Use requests for HTTP requests (allow_redirects=True is already fixed)
        r = requests.get(url, timeout=5, stream=True, allow_redirects=True)
        if r.status_code == 200 and 'image' in r.headers.get('Content-Type', ''):
            # ... (hashing logic is correct)
            hasher = hashlib.sha256()
            for chunk in r.iter_content(chunk_size=4096):
                hasher.update(chunk)
            return hasher.hexdigest()
    except Exception:
        pass
    return None

def _get_cert_cn(cert_part):
    # Helper to safely extract Common Name from a certificate part.
    for item in cert_part:
        # Each item is ( (key, value), ) format
        key, value = item[0] 
        if key == 'commonName':
            return value
    return None

def analyze_tls_certificate(host: str, port: int) -> Dict[str, Any]:
    
    result: Dict[str, Any] = {"status": "NO_TLS_HANDSHAKE"}
    try:
        context = ssl.create_default_context()
        # Use SNI for host
        with socket.create_connection((host, port), timeout=NETWORK_TIMEOUT) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                
                # Basic Extraction
                result["status"] = "SUCCESS"
                result["subject_cn"] = _get_cert_cn(cert['subject'])
                result["issuer_cn"] = _get_cert_cn(cert['issuer'])
                result["not_before"] = cert.get('notBefore')
                result["not_after"] = cert.get('notAfter')
                result["expired"] = ssl.cert_time_to_seconds(cert.get('notAfter')) < time.time()
                result["san_names"] = cert.get('subjectAltName', [])

                
                # Basic Weakness Detection
                # 1. Signature Algorithm Check
                sig_alg = cert.get('sig_alg', '').lower()
                result["weakness_flags"] = []
                if 'md5' in sig_alg:
                    result["weakness_flags"].append("WEAK_SIGNATURE_MD5")
                
                # 2. Key Size Check (Requires better low-level access, but a conceptual check)
                # if RSA key size < 2048, flag it.
                # Since standard lib doesn't easily expose key size, we flag the gap:
                result["weakness_flags"].append("MANUAL_KEY_SIZE_CHECK_NEEDED")


    except ssl.SSLError as e:
        result["status"] = "SSL_ERROR"
        result["error"] = str(e)
    except Exception as e:
        result["status"] = "TLS_CONNECTION_FAILED"
        result["error"] = str(e)
        
    return result

def http_prober(host: str, port: int, use_tls: bool) -> Dict[str, Any]:
    """Attempts an HTTP(S) request and extracts required web metadata."""
    protocol = "https" if use_tls else "http"
    url = f"{protocol}://{host}:{port}/"
    result: Dict[str, Any] = {"http_url": url, "http_status": None, "final_url": url}
    
    try:
        GLOBAL_RATE_LIMITER.wait()

        session = requests.Session()
        session.max_redirects = MAX_REDIRECTS

        r = requests.get(url, headers=HTTP_HEADERS, timeout=HTTP_TIMEOUT, 
                         allow_redirects=True, stream=True)
        
        result["http_status"] = r.status_code
        result["final_url"] = r.url
        
        # HTML Title
        soup = BeautifulSoup(r.text, 'html.parser')
        result["title"] = soup.title.string.strip() if soup.title and soup.title.string else None
        
        # Headers & Fingerprinting
        headers = {k: v for k, v in r.headers.items()}
        server_header = headers.get("Server")

        # Base64 Encode the Server header if it exists
        if server_header:
            # 1. Encode the string to bytes (using UTF-8)
            server_header_bytes = server_header.encode('utf-8')
            # 2. Base64 encode the bytes
            encoded_header_bytes = base64.b64encode(server_header_bytes)
            # 3. Decode the result back to a string for JSON storage
            result["server_header"] = encoded_header_bytes.decode('utf-8')
        else:
            result["server_header"] = None

        result["set_cookie_summary"] = headers.get("Set-Cookie")
        
        # Response body sample (first 4KiB)
        body_sample = r.content[:4096].decode(errors='ignore')
        
        # Fingerprinting Heuristics
        result["fingerprint_tags"] = web_fingerprinter(headers, body_sample)
        result["favicon_hash"] = get_favicon_hash(host, port, use_tls)

    except requests.exceptions.RequestException as e:
        result["http_status"] = "ERROR"
        result["error"] = str(e)
    except Exception as e:
        result["http_status"] = "GENERIC_ERROR"
        result["error"] = str(e)
        
    return result

def web_fingerprinter(headers: Dict[str, str], body_sample: str) -> List[str]:
    tags: List[str] = []
    body_lower = body_sample.lower()
    
    # ... (Existing WAF/CDN Checks)
    if headers.get("Via"):
        tags.append("CDN:Via") # Generic CDN/Proxy
    
    # 2. CMS Fingerprinting (Expansion)
    # ... (Existing CMS Checks)

    # ADD THESE CHECKS:
    if "generator\" content=\"jekyll" in body_lower:
        tags.append("CMS:Jekyll")
    if "generator\" content=\"netlify" in body_lower:
        tags.append("CMS:Netlify")
    if 'c/p/m/' in body_lower: # Example path for Moodle
        tags.append("CMS:Moodle")
    if 'bitrix' in body_lower:
        tags.append("CMS:Bitrix")
    
    # 3. Programming Language/Framework Fingerprinting (from headers)
    if headers.get("X-Powered-By"):
        tags.append(f"Tech:{headers['X-Powered-By']}")
    if headers.get("X-AspNet-Version"):
        tags.append(f"Tech:ASP.NET")
    if headers.get("Server"):
        tags.append(f"Server:{headers['Server']}")
        
    return tags

# --- MAIN SCAN LOGIC ---

def run_target_scan(host: str, ports_spec: str, do_http: bool, do_tls: bool, workers: int, retry: int) -> Dict[str, Any]:
    """Orchestrates the full TCP scan, banner, HTTP, and TLS checks for one host.

    This implementation fixes previous issues: undefined variables (port_int),
    incorrect probe keys, and broken indentation/flow.
    """

    scan_start = time.time()
    ports = parse_port_spec(ports_spec)
    host_results: Dict[str, Any] = {"host": host, "scan_time": 0.0, "ports": {}}

    print(f"[*] Scanning {host} on {len(ports)} ports...")

    # 1. Initial TCP Connect Scan (Multithreaded)
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as exe:
        futures = {exe.submit(probe_tcp, host, p, NETWORK_TIMEOUT): p for p in ports}

        for fut in concurrent.futures.as_completed(futures):
            port, open_status, reason = fut.result()

            try:
                port_int = int(port)
            except Exception:
                log_error(f"Invalid port value received: {port}")
                continue

            port_result: Dict[str, Any] = {"status": "closed", "proto": "tcp"}

            if open_status:
                port_result["status"] = "open"

                # Pick an appropriate probe for the port
                if port_int in [80, 8080]:
                    probe_to_send = SERVICE_PROBES.get("http_get")
                elif port_int == 21:
                    probe_to_send = SERVICE_PROBES.get("ftp_hello") or SERVICE_PROBES.get("generic")
                elif port_int in [25, 587]:
                    probe_to_send = SERVICE_PROBES.get("smtp_helo")
                else:
                    probe_to_send = SERVICE_PROBES.get("generic")

                ok, banner = grab_banner_tcp(host, port_int, send_bytes=probe_to_send)
                port_result["banner_snippet"] = banner if ok else f"ERROR: {banner}"

                # Determine whether this appears to be HTTP
                is_http_port = port_int in [80, 443, 8080, 8443] or (isinstance(banner, str) and banner.startswith(("HTTP/", "SSL/", "SSH-")))

                if do_http or is_http_port:
                    use_tls = port_int in [443, 8443] or (isinstance(port_result["banner_snippet"], str) and port_result["banner_snippet"].lower().startswith(("ssl", "tls")))
                    port_result["http_details"] = http_prober(host, port_int, use_tls)

                    if do_tls and use_tls:
                        port_result["tls_cert"] = analyze_tls_certificate(host, port_int)

            else:
                if reason:
                    port_result["status"] = reason

            host_results["ports"][str(port_int)] = port_result

    host_results["scan_time"] = time.time() - scan_start
    return host_results


# --- OUTPUT & REPORTING ---

def generate_csv_summary(data: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Flattens the structured JSON data into a list of CSV rows."""
    csv_rows = []
    for host, host_data in data.items():
        if host  == "metadata":
            continue

        for port, pdata in host_data["ports"].items():
            if pdata["status"] == "open":
                
                # Default/Fallback values
                service_hint = pdata["banner_snippet"].split()[0] if pdata["banner_snippet"] else "N/A"
                http_status = ""
                title = ""
                server_header = ""
                cert_subject_cn = ""
                cert_not_after = ""
                fingerprint_tags = ""
                
                # HTTP Details
                if "http_details" in pdata:
                    h_det = pdata["http_details"]
                    http_status = str(h_det.get("http_status", ""))
                    title = h_det.get("title", "")
                    encoded_header = h_det.get("server_header")
                    if encoded_header:
                        try:
                            decoded_bytes = base64.b64decode(encoded_header.encode('utf-8'))
                            server_header = decoded_bytes.decode('utf-8', errors='ignore')
                        except Exception:
                            server_header = "B64_DECODE_ERROR"
                    else:
                        server_header = ""
                    fingerprint_tags = ", ".join(h_det.get("fingerprint_tags", []))
                    
                # TLS Details
                if "tls_cert" in pdata and pdata["tls_cert"]["status"] == "SUCCESS":
                    t_cert = pdata["tls_cert"]
                    cert_subject_cn = t_cert.get("subject_cn", "")
                    cert_not_after = t_cert.get("not_after", "")
                
                # Create CSV Row
                csv_rows.append({
                    "host": host,
                    "port": port,
                    "proto": pdata.get("proto", "tcp"),
                    "service_hint": service_hint,
                    "http_status": http_status,
                    "title": title,
                    "server_header": server_header,
                    "cert_subject_cn": cert_subject_cn,
                    "cert_notAfter": cert_not_after,
                    "banner_snippet": pdata["banner_snippet"],
                    "fingerprint_tags": fingerprint_tags
                })
    return csv_rows

def save_results_json(data: Dict[str, Any], filename: str):
    """Saves the structured dictionary to a JSON file."""
    try:
        with open(filename, "w") as fh:
            json.dump(data, fh, indent=2)
        print(f"[+] Results saved to JSON: {filename}")
    except IOError as e:
        log_error(f"Could not write JSON file {filename}", e)

def save_results_csv(csv_data: List[Dict[str, Any]], filename: str):
    """Saves the flattened data to a CSV file."""
    if not csv_data:
        print("[*] No open services found to write to CSV.")
        return
        
    fieldnames = list(csv_data[0].keys())
    try:
        with open(filename, "w", newline='') as fh:
            writer = csv.DictWriter(fh, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(csv_data)
        print(f"[+] Results saved to CSV: {filename}")
    except IOError as e:
        log_error(f"Could not write CSV file {filename}", e)

##############################
# main execution point
##############################

def main():
    
    # 0. Argument Parsing & Defaults
    if len(sys.argv) < 2 or (len(sys.argv) == 2 and not sys.argv[1].startswith('-')):
        print("Usage: python recon_tool.py <target_file> [options]")
        print("\nRequired:")
        print("  <target_file>             : Must be Example_Targets.txt")
        print("\nOptions:")
        print("  --ports <spec>            : Ports for scan (default: 1-1024)")
        print("  --http                    : Force HTTP probe on all open ports")
        print("  --tls                     : Perform full TLS analysis on perceived TLS ports")
        print("  --workers <num>           : Max concurrent threads (default: 50)")
        print("  --retry <N>               : Retry transient network failures N times (default: 1)")
        print("  --resume                  : Resume scan from existing results.json")
        print("  -v, --verbose             : Enable verbose logging")
        print("\nOutput (Fixed by Requirement): results.json and results.csv")
        sys.exit(1)

    # Simple check for target file requirement
    if sys.argv[1] != "Example_Targets.txt":
        log_error("Script must be run with 'Example_Targets.txt' as the first argument as required.")
        sys.exit(1)
        
    targets = load_targets_from_file("Example_Targets.txt")
    if not targets:
        log_error("No valid targets found in Example_Targets.txt. Exiting.")
        sys.exit(1)
        
    # Parse CLI Arguments
    ports_spec = "1-1024"
    if "--ports" in sys.argv:
        ports_spec = sys.argv[sys.argv.index("--ports") + 1]
        
    do_http = "--http" in sys.argv
    do_tls = "--tls" in sys.argv
    do_resume = "--resume" in sys.argv
    
    if "--workers" in sys.argv:
        WORKER_THREADS = int(sys.argv[sys.argv.index("--workers") + 1])
    if "--retry" in sys.argv:
        RETRY_ATTEMPTS = int(sys.argv[sys.argv.index("--retry") + 1])
        
    # 1. Resume / Initialize Results
    all_results: Dict[str, Any] = {}
    if do_resume:
        try:
            with open("results.json", "r") as f:
                all_results = json.load(f)
                print("[*] Resuming scan from existing results.json.")
                all_results["metadata"] = {"resumed": True, "timestamp": time.time()}
        except (FileNotFoundError, json.JSONDecodeError):
            print("[*] Resume flag set, but results.json not found or invalid. Starting fresh.")
    else:
         all_results["metadata"] = {"resumed": False, "timestamp": time.time()}

    # 2. Main Scan Loop
    targets_to_scan = [t for t in targets if t not in all_results]
    
    if do_resume:
        print(f"[*] Scanning {len(targets_to_scan)}/{len(targets)} new targets...")
    else:
        print(f"[*] Scanning {len(targets_to_scan)} targets...")

    for host in targets_to_scan:
        try:

            host_data = run_target_scan(host, ports_spec, do_http, do_tls, WORKER_THREADS, RETRY_ATTEMPTS)
            all_results[host] = host_data
        except Exception as e:
            log_error(f"Critical error during scan of host {host}", e)

    # 3. Final Output
    csv_data = generate_csv_summary(all_results)
    
    save_results_json(all_results, "results.json")
    save_results_csv(csv_data, "results.csv")

if __name__ == '__main__':
    main()