import json
import re
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import dns.resolver
import httpx

TIMEOUT_SECONDS = 5
PORT_TIMEOUT_SECONDS = 1.5
MAX_WORKERS = 8
COMMON_PORTS = [21, 22, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 8080,23]
SECURITY_HEADERS = {
    "content-security-policy": "Content-Security-Policy",
    "strict-transport-security": "Strict-Transport-Security",
    "x-content-type-options": "X-Content-Type-Options",
    "x-frame-options": "X-Frame-Options",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
}
SEVERITY_WEIGHTS = {"critical": 100, "high": 60, "medium": 30, "low": 10, "info": 0}


class ReconEngine:
    def __init__(self, output_dir: str | Path = "outputs") -> None:
        self.output_dir = Path(output_dir)

    @staticmethod
    def utc_now() -> datetime:
        return datetime.now(timezone.utc)

    @staticmethod
    def format_utc(dt: datetime | None = None) -> str:
        base = dt if dt else ReconEngine.utc_now()
        return base.isoformat().replace("+00:00", "Z")

    @staticmethod
    def normalize_target(raw: str) -> str:
        target = raw.strip()
        if not target:
            raise ValueError("Target is required")

        if not re.match(r"^https?://", target, flags=re.IGNORECASE):
            target = f"https://{target}"

        parsed = urlparse(target)
        if not parsed.hostname:
            raise ValueError("Could not parse hostname from target")
        return target

    @staticmethod
    def parse_cert_name(name_entries: list[tuple[tuple[str, str], ...]]) -> dict[str, str]:
        parsed: dict[str, str] = {}
        for entry in name_entries:
            for key, value in entry:
                parsed[key] = value
        return parsed

    @staticmethod
    def resolve_dns(domain: str) -> dict[str, Any]:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = TIMEOUT_SECONDS

        record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME"]
        results: dict[str, Any] = {}

        for record_type in record_types:
            try:
                answers = resolver.resolve(domain, record_type)
                records = sorted({r.to_text().strip() for r in answers})
                results[record_type] = {"ok": True, "records": records}
            except Exception as exc:
                results[record_type] = {"ok": False, "error": str(exc), "records": []}

        return results

    @staticmethod
    def fetch_tls_info(domain: str) -> dict[str, Any]:
        ctx = ssl.create_default_context()
        sock: socket.socket | None = None

        try:
            sock = socket.create_connection((domain, 443), timeout=TIMEOUT_SECONDS)
            with ctx.wrap_socket(sock, server_hostname=domain) as conn:
                cert = conn.getpeercert()
                cipher = conn.cipher()
                version = conn.version()

            expiry_raw = cert.get("notAfter")
            expiry_days = None
            if expiry_raw:
                expiry_dt = datetime.strptime(expiry_raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                expiry_days = (ReconEngine.utc_now() - expiry_dt).days * -1

            sans = [entry[1] for entry in cert.get("subjectAltName", []) if len(entry) > 1]

            return {
                "ok": True,
                "subject": ReconEngine.parse_cert_name(cert.get("subject", [])),
                "issuer": ReconEngine.parse_cert_name(cert.get("issuer", [])),
                "serial_number": cert.get("serialNumber"),
                "certificate_version": cert.get("version"),
                "not_before": cert.get("notBefore"),
                "not_after": cert.get("notAfter"),
                "subject_alt_names": sans,
                "cipher": cipher,
                "tls_version": version,
                "expiry_days": expiry_days,
            }
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    @staticmethod
    def fetch_http_profile(url: str) -> dict[str, Any]:
        try:
            with httpx.Client(timeout=TIMEOUT_SECONDS, follow_redirects=True) as client:
                response = client.get(url)

                base = f"{response.url.scheme}://{response.url.host}"
                robots_status = client.get(f"{base}/robots.txt").status_code
                security_txt_status = client.get(f"{base}/.well-known/security.txt").status_code

                headers = {k: v for k, v in response.headers.items()}

                return {
                    "ok": True,
                    "final_url": str(response.url),
                    "http_version": response.http_version,
                    "status_code": response.status_code,
                    "reason_phrase": response.reason_phrase,
                    "redirect_chain": [str(r.url) for r in response.history],
                    "headers": headers,
                    "content_length": len(response.content),
                    "server": headers.get("server"),
                    "robots_txt_status": robots_status,
                    "security_txt_status": security_txt_status,
                }
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    @staticmethod
    def scan_port(domain: str, port: int) -> dict[str, Any]:
        for family in (socket.AF_INET, socket.AF_INET6):
            sock = socket.socket(family, socket.SOCK_STREAM)
            sock.settimeout(PORT_TIMEOUT_SECONDS)
            try:
                code = sock.connect_ex((domain, port))
                if code == 0:
                    return {"port": port, "open": True}
            except Exception:
                pass
            finally:
                sock.close()

        return {"port": port, "open": False}

    @staticmethod
    def scan_common_ports(domain: str) -> dict[str, Any]:
        rows: list[dict[str, Any]] = []
        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
            futures = {pool.submit(ReconEngine.scan_port, domain, p): p for p in COMMON_PORTS}
            for future in as_completed(futures):
                rows.append(future.result())

        rows.sort(key=lambda item: item["port"])
        open_ports = [item["port"] for item in rows if item["open"]]
        return {"ports": rows, "open_ports": open_ports, "total_open": len(open_ports)}

    @staticmethod
    def classify_risk(tls: dict[str, Any], http_data: dict[str, Any], ports: dict[str, Any]) -> list[dict[str, str]]:
        items: list[dict[str, str]] = []

        def add(severity: str, title: str, details: str, recommendation: str) -> None:
            items.append(
                {
                    "severity": severity,
                    "title": title,
                    "details": details,
                    "recommendation": recommendation,
                }
            )

        if not tls.get("ok"):
            add("high", "TLS unavailable", tls.get("error", "Unknown TLS error"), "Ensure port 443 is reachable with a valid certificate.")
        else:
            expiry_days = tls.get("expiry_days")
            if isinstance(expiry_days, int):
                if expiry_days < 0:
                    add("critical", "TLS certificate expired", f"Expired {abs(expiry_days)} days ago", "Replace certificate immediately.")
                elif expiry_days < 30:
                    add("high", "TLS certificate expiring soon", f"Expires in {expiry_days} days", "Renew certificate before expiry.")

            tls_version = (tls.get("tls_version") or "").upper()
            if "TLSV1" in tls_version and "TLSV1.3" not in tls_version and "TLSV1.2" not in tls_version:
                add("high", "Legacy TLS version", tls_version, "Disable old TLS versions and allow TLS 1.2/1.3 only.")

        if not http_data.get("ok"):
            add("high", "HTTP request failed", http_data.get("error", "Unknown HTTP error"), "Check target availability and firewall rules.")
        else:
            headers_lower = {k.lower(): v for k, v in http_data.get("headers", {}).items()}

            for key, canonical in SECURITY_HEADERS.items():
                if key not in headers_lower:
                    add("medium", "Missing security header", canonical, f"Set {canonical} with an appropriate policy.")

            server = headers_lower.get("server")
            if server:
                add("low", "Server banner exposed", server, "Mask or minimize technology disclosure in server headers.")

            status_code = http_data.get("status_code")
            if isinstance(status_code, int):
                if status_code >= 500:
                    add("medium", "Server-side error status", f"HTTP {status_code}", "Investigate backend stability and error handling.")
                elif status_code in (301, 302) and not str(http_data.get("final_url", "")).startswith("https://"):
                    add("medium", "Redirect ends on non-HTTPS", str(http_data.get("final_url")), "Force HTTPS for all redirect targets.")

            if http_data.get("security_txt_status") != 200:
                add("low", "security.txt missing", "No /.well-known/security.txt detected", "Publish security.txt for vulnerability disclosure guidance.")

        open_ports = ports.get("open_ports", [])
        non_web = [p for p in open_ports if p not in (80, 443)]
        if non_web:
            add("medium", "Additional exposed ports", ", ".join(str(p) for p in non_web), "Restrict internet-facing services to required ports only.")

        if not items:
            add("info", "No obvious external weaknesses", "Core checks passed", "Continue with deeper authenticated testing.")

        return items

    @staticmethod
    def summarize_risk(findings: list[dict[str, str]]) -> dict[str, Any]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        score = 0

        for finding in findings:
            sev = finding.get("severity", "info").lower()
            if sev in counts:
                counts[sev] += 1
            score += SEVERITY_WEIGHTS.get(sev, 0)

        rating = "Low"
        if score >= 160:
            rating = "Critical"
        elif score >= 90:
            rating = "High"
        elif score >= 40:
            rating = "Medium"

        return {"score": score, "rating": rating, "counts": counts}

    def write_results(self, domain: str, report: dict[str, Any]) -> Path:
        self.output_dir.mkdir(parents=True, exist_ok=True)
        safe_domain = re.sub(r"[^a-zA-Z0-9._-]", "_", domain)
        path = self.output_dir / f"{safe_domain}_recon_{self.utc_now().strftime('%Y%m%d_%H%M%SZ')}.json"
        with path.open("w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2)
        return path

    def run(self, raw_target: str) -> dict[str, Any]:
        target = self.normalize_target(raw_target)
        domain = urlparse(target).hostname or ""

        with ThreadPoolExecutor(max_workers=4) as pool:
            dns_future = pool.submit(self.resolve_dns, domain)
            tls_future = pool.submit(self.fetch_tls_info, domain)
            http_future = pool.submit(self.fetch_http_profile, target)
            port_future = pool.submit(self.scan_common_ports, domain)

            dns_data = dns_future.result()
            tls_data = tls_future.result()
            http_data = http_future.result()
            port_data = port_future.result()

        findings = self.classify_risk(tls_data, http_data, port_data)
        risk_summary = self.summarize_risk(findings)

        report = {
            "target": target,
            "domain": domain,
            "scanned_at_utc": self.format_utc(),
            "summary": risk_summary,
            "dns": dns_data,
            "tls": tls_data,
            "http": http_data,
            "ports": port_data,
            "risk_findings": findings,
        }

        output_file = self.write_results(domain, report)
        report["output_file"] = str(output_file)
        return report
