import sys
import json
import csv
import requests
import socket
import concurrent.futures
import time
import ssl
import base64
import hashlib
from typing import Optional, Dict, Any, List, Tuple, Union
from bs4 import BeautifulSoup
import random

MAX_REDIRECTS = 5                                  # Maximum HTTP redirects to follow.
HTTP_TIMEOUT = 10                                  # Timeout for HTTP requests (using 'requests' library).
NETWORK_TIMEOUT = 3.0                              # General network timeout for socket operations (port scan/banner grab).
BANNER_READ_SIZE = 4096                            # Buffer size for reading service banners.
RETRY_ATTEMPTS = 1                                 # Number of times to retry transient network failures.
WORKER_THREADS = 50                                # Default maximum concurrent threads for scanning.
MAX_REQUESTS_PER_SECOND = 10                       # Limit for outgoing requests to prevent flooding.

USER_AGENTS = [                                    # List of User-Agents to rotate for HTTP requests.
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) ReconTool/1.0",
    "curl/7.68.0 ReconTool/1.0",
    "sqlmap/1.5.4 ReconTool/1.0",
    "Nikto/2.1.6 ReconTool/1.0",
    "python-requests/2.x ReconTool/1.0"
]

def get_random_user_agent() -> str:                # Utility function to select a random User-Agent.
    return random.choice(USER_AGENTS)

HTTP_HEADERS = {                                   # Base HTTP headers for web requests.
    "User-Agent": get_random_user_agent(),
    "Accept": "*/*",
    "X-Forwarded-For": "1.2.3.4",                  # Faking an IP address in a header.
}

SERVICE_PROBES = {                                 # Dictionary of byte strings to send for initial service probing (banner grabbing).
    "http": b"GET / HTTP/1.0\r\nHost: example\r\n\r\n",
    "smtp": b"HELO example.com\r\n", 
    "ftp": b"HELP\r\n", 
}


class RateLimiter:                                 # Class to enforce the maximum requests per second limit.
    def __init__(self, max_requests_per_sec):       # Initializes the limiter with the request interval.
        self.interval = 1.0 / max_requests_per_sec
        self.last_request_time = 0

    def wait(self):                                # Blocks execution if the request limit has been exceeded recently.
        current_time = time.time()
        time_since_last_request = current_time - self.last_request_time
        
        if time_since_last_request < self.interval:
            time_to_wait = self.interval - time_since_last_request
            time.sleep(time_to_wait)
            current_time = time.time() 
            
        self.last_request_time = current_time

GLOBAL_RATE_LIMITER = RateLimiter(MAX_REQUESTS_PER_SECOND) # The shared rate limiter instance.

def log_error(msg: str, e: Exception = None):      # Simple error logging function to stderr.
    error_msg = f"[!] ERROR: {msg}"
    if e:
        error_msg += f" ({type(e).__name__}: {str(e)})"
    print(error_msg, file=sys.stderr)

def parse_port_spec(spec: str) -> List[int]:       # Parses port specifications (e.g., "80,443,100-200") into a list of integers.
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

def load_targets_from_file(filename: str) -> List[str]: # Reads and returns a list of targets (hosts) from a file.
    try:
        with open(filename, 'r') as f:
            targets = [line.strip() for line in f if line.strip()]
        return targets
    except FileNotFoundError:
        log_error(f"Input file not found: {filename}")
        return []

def probe_tcp(host: str, port: int, timeout: float = NETWORK_TIMEOUT) -> Tuple[int, bool, Optional[str]]: # Performs a basic TCP port scan connection attempt.
    GLOBAL_RATE_LIMITER.wait()
    
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        s.close()
        return (port, True, None)                       # Port is open.
    except socket.timeout:
        return (port, False, "timeout")                # Connection timed out.
    except ConnectionRefusedError:
        return (port, False, "refused")                # Connection refused (usually port closed).
    except socket.gaierror:
        return (port, False, "name_error") 
    except Exception as e:
        return (port, False, str(e))

def grab_banner_tcp(host: str, port: int, timeout: float = NETWORK_TIMEOUT, send_bytes: Optional[bytes] = None) -> Tuple[bool, str]: # Attempts to connect, send a probe, and read the service banner.
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    banner_bytes = b""
    try:
        s.connect((host, port))
        if send_bytes:
            s.sendall(send_bytes)
        
        s.settimeout(timeout / 2)
        while True:
            data = s.recv(BANNER_READ_SIZE)
            if not data:
                break
            banner_bytes += data
            if len(banner_bytes) >= BANNER_READ_SIZE * 2: # Stop reading if banner is very large.
                break
            
        s.close()

        banner = banner_bytes.decode(errors='ignore')
        if any(c not in ' \n\r\t' and not c.isprintable() for c in banner): # Check for non-printable characters.
            return True, base64.b64encode(banner_bytes).decode('ascii') # Base64 encode non-text banners.
        
        return True, banner.strip()[:1000] 

    except Exception as e:
        if isinstance(e, ssl.SSLError):
             return False, f"SSL/TLS handshake failed during banner grab: {str(e)[:50]}" # Special handling for TLS handshake errors.
        return False, str(e)


def get_favicon_hash(host: str, port: int, use_tls: bool, custom_path: Optional[str] = None) -> Optional[str]: # Fetches the favicon and calculates its hash (useful for fingerprinting).
    protocol = "https" if use_tls else "http"
    
    if custom_path:
        url = custom_path
    else:
        url = f"{protocol}://{host}:{port}/favicon.ico"
        
    try:
        r = requests.get(url, headers=HTTP_HEADERS, timeout=5, stream=True, allow_redirects=True)
        if r.status_code == 200 and 'image' in r.headers.get('Content-Type', ''):
            hasher = hashlib.sha256()
            for chunk in r.iter_content(chunk_size=4096):
                hasher.update(chunk)
            return hasher.hexdigest()                          # Returns the SHA256 hash.
    except Exception:
        pass
    return None

def _get_cert_cn(cert_part):                               # Helper to extract Common Name (CN) from certificate details.
    for item in cert_part:
        key, value = item[0] 
        if key == 'commonName':
            return value
    return None

def analyse_tls_certificate(host: str, port: int) -> Dict[str, Any]: # Connects and extracts details from a host's TLS/SSL certificate.
    result: Dict[str, Any] = {"status": "NO_TLS_HANDSHAKE"}
    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=NETWORK_TIMEOUT) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                
                result["status"] = "SUCCESS"
                result["subject_cn"] = _get_cert_cn(cert['subject'])
                result["issuer_cn"] = _get_cert_cn(cert['issuer'])
                result["not_before"] = cert.get('notBefore')
                result["not_after"] = cert.get('notAfter')
                result["expired"] = ssl.cert_time_to_seconds(cert.get('notAfter')) < time.time()
                result["san_names"] = cert.get('subjectAltName', [])

                result["weakness_flags"] = []
                sig_alg = cert.get('sig_alg', '').lower()
                if 'md5' in sig_alg:
                    result["weakness_flags"].append("WEAK_SIGNATURE_MD5")
                
                result["weakness_flags"].append("MANUAL_KEY_SIZE_CHECK_NEEDED")


    except ssl.SSLError as e:
        result["status"] = "SSL_ERROR"
        result["error"] = str(e)
    except Exception as e:
        result["status"] = "TLS_CONNECTION_FAILED"
        result["error"] = str(e)
        
    return result

def http_prober(host: str, port: int, use_tls: bool) -> Dict[str, Any]: # Performs an HTTP request, collects details (status, title, headers), and runs web fingerprinting.
    protocol = "https" if use_tls else "http"
    url = f"{protocol}://{host}:{port}/"
    result: Dict[str, Any] = {"http_url": url, "http_status": None, "final_url": url}
    
    try:
        request_headers = HTTP_HEADERS.copy()
        request_headers["User-Agent"] = get_random_user_agent()
        
        GLOBAL_RATE_LIMITER.wait()

        session = requests.Session()
        session.max_redirects = MAX_REDIRECTS

        r = session.get(url, headers=request_headers, timeout=HTTP_TIMEOUT, 
                             allow_redirects=True, stream=True)
        
        result["http_status"] = r.status_code
        result["final_url"] = r.url
        
        soup = BeautifulSoup(r.text, 'html.parser')          # Parses HTML to extract the page title.
        result["title"] = soup.title.string.strip() if soup.title and soup.title.string else None
        
        headers = {k: v for k, v in r.headers.items()}
        server_header = headers.get("Server")

        if server_header:                                    # Base64-encodes the Server header for storage.
            server_header_bytes = server_header.encode('utf-8')
            encoded_header_bytes = base64.b64encode(server_header_bytes)
            result["server_header"] = encoded_header_bytes.decode('utf-8')
        else:
            result["server_header"] = None

        result["set_cookie_summary"] = headers.get("Set-Cookie")
        
        body_sample = r.text[:4096]
        
        result["fingerprint_tags"] = web_fingerprinter(headers, body_sample) # Runs web fingerprinting.
        result["favicon_hash"] = get_favicon_hash(host, port, use_tls) # Gets favicon hash.

    except requests.exceptions.RequestException as e:
        result["http_status"] = "ERROR"
        result["error"] = str(e)
    except Exception as e:
        result["http_status"] = "GENERIC_ERROR"
        result["error"] = str(e)
        
    return result

def web_fingerprinter(headers: Dict[str, str], body_sample: str) -> List[str]: # Heuristically identifies web technologies based on headers and HTML content.
    tags: List[str] = []
    body_lower = body_sample.lower()
    
    if headers.get("Via"):
        tags.append("CDN:Via") 
    
    if "generator\" content=\"jekyll" in body_lower: # Checks for CMS generator meta tags.
        tags.append("CMS:Jekyll")
    if "generator\" content=\"netlify" in body_lower:
        tags.append("CMS:Netlify")
    if 'c/p/m/' in body_lower:
        tags.append("CMS:Moodle")
    if 'bitrix' in body_lower:
        tags.append("CMS:Bitrix")
    
    if headers.get("X-Powered-By"):
        tags.append(f"Tech:{headers['X-Powered-By']}")
    if headers.get("X-AspNet-Version"):
        tags.append(f"Tech:ASP.NET")
    if headers.get("Server"):
        tags.append(f"Server:{headers['Server']}")
        
    return tags

def run_target_scan(host: str, ports_spec: str, do_http: bool, do_tls: bool, workers: int, retry: int) -> Dict[str, Any]: # Main scanning logic for a single host. Orchestrates port scan, banner grabbing, and web/TLS analysis using a thread pool.

    scan_start = time.time()
    ports = parse_port_spec(ports_spec)
    host_results: Dict[str, Any] = {"host": host, "scan_time": 0.0, "ports": {}}

    print(f"[*] Scanning {host} on {len(ports)} ports...")

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as exe: # Uses ThreadPoolExecutor for concurrent port probing.
        futures = {exe.submit(probe_tcp, host, p, NETWORK_TIMEOUT): p for p in ports}

        for fut in concurrent.futures.as_completed(futures): # Collects results from the thread pool.
            port, open_status, reason = fut.result()
            port_int = int(port)
            port_result: Dict[str, Any] = {"status": "closed", "proto": "tcp"}

            if open_status:
                port_result["status"] = "open"

                probe_to_send = None                       # Determines which probe to send for banner grabbing based on common ports.
                if port_int in [80, 8080]:
                    probe_to_send = SERVICE_PROBES.get("http")
                elif port_int == 21:
                    probe_to_send = SERVICE_PROBES.get("ftp")
                elif port_int in [25, 587]:
                    probe_to_send = SERVICE_PROBES.get("smtp")

                ok, banner = grab_banner_tcp(host, port_int, send_bytes=probe_to_send) # Grabs the service banner.
                port_result["banner_snippet"] = banner if ok else f"ERROR: {banner}"

                is_http_port = port_int in [80, 443, 8080, 8443] or (isinstance(banner, str) and banner.startswith(("HTTP/", "SSL/", "SSH-")))
                
                use_tls = port_int in [443, 8443] or (isinstance(port_result["banner_snippet"], str) and port_result["banner_snippet"].lower().startswith(("ssl", "tls")))

                if do_http or is_http_port:                 # Performs HTTP probing if explicitly requested or if port/banner suggests it's a web service.
                    port_result["http_details"] = http_prober(host, port_int, use_tls)

                    if do_tls and use_tls:                   # Performs TLS certificate analysis if requested and port suggests TLS.
                        port_result["tls_cert"] = analyse_tls_certificate(host, port_int)

            else:
                if reason:
                    port_result["status"] = reason

            host_results["ports"][str(port_int)] = port_result

    host_results["scan_time"] = time.time() - scan_start
    return host_results


def generate_csv_summary(data: Dict[str, Any]) -> List[Dict[str, Any]]: # Flattens the structured JSON scan results into a list of dictionaries suitable for CSV output, focusing on open ports.
    csv_rows = []
    for host, host_data in data.items():
        if host == "metadata":
            continue

        for port, pdata in host_data["ports"].items():
            if pdata["status"] == "open":
                
                service_hint = pdata["banner_snippet"].split()[0] if isinstance(pdata["banner_snippet"], str) and pdata["banner_snippet"] else "N/A"
                http_status = ""
                title = ""
                server_header = ""
                cert_subject_cn = ""
                cert_not_after = ""
                fingerprint_tags = ""
                
                if "http_details" in pdata:
                    h_det = pdata["http_details"]
                    http_status = str(h_det.get("http_status", ""))
                    title = h_det.get("title", "")
                    encoded_header = h_det.get("server_header")
                    if encoded_header:
                        try:                                 # Decodes the Server header from Base64 for the CSV.
                            decoded_bytes = base64.b64decode(encoded_header.encode('utf-8'))
                            server_header = decoded_bytes.decode('utf-8', errors='ignore')
                        except Exception:
                            server_header = "B64_DECODE_ERROR"
                    else:
                        server_header = ""
                    fingerprint_tags = ", ".join(h_det.get("fingerprint_tags", []))
                    
                if "tls_cert" in pdata and pdata["tls_cert"]["status"] == "SUCCESS":
                    t_cert = pdata["tls_cert"]
                    cert_subject_cn = t_cert.get("subject_cn", "")
                    cert_not_after = t_cert.get("not_after", "")
                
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

def save_results_json(data: Dict[str, Any], filename: str): # Saves the full structured scan data to a JSON file.
    try:
        with open(filename, "w") as fh:
            json.dump(data, fh, indent=2)
        print(f"[+] Results saved to JSON: {filename}")
    except IOError as e:
        log_error(f"Could not write JSON file {filename}", e)

def save_results_csv(csv_data: List[Dict[str, Any]], filename: str): # Saves the summary data to a CSV file.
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

def main():                                                # Main execution function for argument parsing and scan orchestration.
    
    if len(sys.argv) < 2 or (len(sys.argv) == 2 and not sys.argv[1].startswith('-')):
        print("Usage: python recon_tool.py <target_file> [options]")
        print("\nRequired:")
        print("   <target_file>              : Must be Example_Targets.txt")
        print("\nOptions:")
        print("   --ports <spec>             : Ports for scan (default: 1-1024)")
        print("   --http                     : Force HTTP probe on all open ports")
        print("   --tls                      : Perform full TLS analysis on perceived TLS ports")
        print("   --workers <num>            : Max concurrent threads (default: 50)")
        print("   --retry <N>                : Retry transient network failures N times (default: 1)")
        print("   --resume                   : Resume scan from existing results.json")
        print("   -v, --verbose              : Enable verbose logging")
        print("\nOutput (Fixed by Requirement): results.json and results.csv")
        sys.exit(1)

    if sys.argv[1] != "Example_Targets.txt":
        log_error("Script must be run with 'Example_Targets.txt' as the first argument as required.")
        sys.exit(1)
        
    targets = load_targets_from_file("Example_Targets.txt")
    if not targets:
        log_error("No valid targets found in Example_Targets.txt. Exiting.")
        sys.exit(1)
        
    ports_spec = "1-1024"
    if "--ports" in sys.argv:
        ports_spec = sys.argv[sys.argv.index("--ports") + 1]
        
    do_http = "--http" in sys.argv
    do_tls = "--tls" in sys.argv
    do_resume = "--resume" in sys.argv
    
    workers = WORKER_THREADS
    retry = RETRY_ATTEMPTS
    
    if "--workers" in sys.argv:
        try:
            workers = int(sys.argv[sys.argv.index("--workers") + 1])
        except ValueError:
            log_error("Invalid worker count specified. Using default.")
            
    if "--retry" in sys.argv:
        try:
            retry = int(sys.argv[sys.argv.index("--retry") + 1])
        except ValueError:
            log_error("Invalid retry count specified. Using default.")
            
    all_results: Dict[str, Any] = {}
    if do_resume:                                            # Logic to resume a scan from an existing results.json file.
        try:
            with open("results.json", "r") as f:
                all_results = json.load(f)
                print("[*] Resuming scan from existing results.json.")
                all_results["metadata"] = {"resumed": True, "timestamp": time.time()}
        except (FileNotFoundError, json.JSONDecodeError):
            print("[*] Resume flag set, but results.json not found or invalid. Starting fresh.")
    else:
        all_results["metadata"] = {"resumed": False, "timestamp": time.time()}

    targets_to_scan = [t for t in targets if t not in all_results] # Filters out targets already scanned in a resumed session.
    
    if do_resume:
        print(f"[*] Scanning {len(targets_to_scan)}/{len(targets)} new targets...")
    else:
        print(f"[*] Scanning {len(targets_to_scan)} targets...")

    for host in targets_to_scan:
        try:
            host_data = run_target_scan(host, ports_spec, do_http, do_tls, workers, retry) # Calls the main scan function per host.
            all_results[host] = host_data
        except Exception as e:
            log_error(f"Critical error during scan of host {host}", e)

    csv_data = generate_csv_summary(all_results)
    
    save_results_json(all_results, "results.json")
    save_results_csv(csv_data, "results.csv")

if __name__ == '__main__':
    main()                                                   # Entry point of the script.