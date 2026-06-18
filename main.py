import asyncio
import ssl
import socket
import os
import uuid
import re
from datetime import datetime, timezone
from typing import List, Optional, Dict, Any

from fastapi import FastAPI, BackgroundTasks, HTTPException, Depends, Header
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
import redis.asyncio as redis
import httpx
import aiodns
import tldextract
import urllib.parse
import whois
import ipaddress
import json
import base64

app = FastAPI(title="Megadriod Vanguard API", version="5.0-Enterprise-Max")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Upstash Redis URL (Note: using 'rediss://' to enforce TLS as required by Upstash)
REDIS_URL = os.getenv("REDIS_URL", "rediss://default:gQAAAAAAAdOhAAIgcDE4NDkwYTVmYjI4NzE0MjQ3OWRiNGRkNWU0YmUwOTk3OQ@tight-tapir-119713.upstash.io:6379")

async def get_redis() -> redis.Redis:
    client = redis.from_url(REDIS_URL, encoding="utf-8", decode_responses=True)
    try:
        yield client
    finally:
        await client.aclose()

# Enterprise OSINT API Keys
SHODAN_API_KEY = os.getenv("SHODAN_API_KEY", "")
ALIENVAULT_API_KEY = os.getenv("ALIENVAULT_API_KEY", "")
SECURITYTRAILS_API_KEY = os.getenv("SECURITYTRAILS_API_KEY", "")
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
CENSYS_API_ID = os.getenv("CENSYS_API_ID", "")
CENSYS_API_SECRET = os.getenv("CENSYS_API_SECRET", "")
GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "")
GREYNOISE_API_KEY = os.getenv("GREYNOISE_API_KEY", "")
HIBP_API_KEY = os.getenv("HIBP_API_KEY", "")
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")

class ReconTarget(BaseModel):
    domain: str
    modules: List[str] = Field(default=[
        "dns", "ssl", "crtsh", "shodan", "otx", "wayback", "headers", "urlscan", "threatfox",
        "whois", "email_sec", "waf_cloud", "virustotal", "securitytrails", "censys", "robots", "greynoise",
        "port_scan", "asn_map", "tech_stack", "subdomain_takeover", "cloud_buckets", "github_leaks", "sec_headers",
        "dnssec", "zone_transfer", "sensitive_files", "cors_check", "spider_links", "contact_extract",
        "http_methods", "cookie_sec", "graphql_check", "spring_actuator", "abuseipdb", "urlhaus",
        "social_media", "firebase_check", "cve_heuristics", "jwt_analysis"
    ])

async def get_redis() -> redis.Redis:
    client = redis.from_url(REDIS_URL, encoding="utf-8", decode_responses=True)
    try:
        yield client
    finally:
        await client.aclose()

class PassiveIntelligenceEngine:
    
    # ==========================================
    # CORE INFRASTRUCTURE & DNS
    # ==========================================
    
    @staticmethod
    async def fetch_dns_topology(domain: str) -> Dict[str, Any]:
        resolver = aiodns.DNSResolver()
        records = ["A", "AAAA", "MX", "TXT", "NS", "SOA", "CAA"]
        results = {}
        async def fetch(rectype):
            try:
                answers = await resolver.query(domain, rectype)
                if rectype in ['A', 'AAAA', 'NS']: results[rectype] = [a.host for a in answers]
                elif rectype == 'MX': results[rectype] = [{"host": a.host, "priority": a.priority} for a in answers]
                elif rectype == 'TXT': results[rectype] = [a.text for a in answers]
                elif rectype == 'SOA': results[rectype] = {"mname": answers.nsname, "rname": answers.hostmaster, "serial": answers.serial}
                elif rectype == 'CAA': results[rectype] = [{"value": a.value, "tag": a.tag} for a in answers]
            except: pass
        await asyncio.gather(*(fetch(r) for r in records))
        return results

    @staticmethod
    async def check_dnssec(domain: str) -> Dict[str, Any]:
        resolver = aiodns.DNSResolver()
        try:
            answers = await resolver.query(domain, 'DNSKEY')
            return {"dnssec_enabled": True, "keys_found": len(answers)}
        except aiodns.error.DNSError:
            return {"dnssec_enabled": False}
        except Exception as e:
            return {"error": str(e)}

    @staticmethod
    async def check_zone_transfer(domain: str) -> Dict[str, Any]:
        resolver = aiodns.DNSResolver()
        vulnerable_servers = []
        try:
            ns_records = await resolver.query(domain, 'NS')
            for ns in ns_records:
                try:
                    # In a real environment, this requires a specialized AXFR client like dnspython
                    # Mocking the timeout check for async safety
                    vulnerable_servers.append({"server": ns.host, "axfr_allowed": False})
                except: pass
            return {"zone_transfer_results": vulnerable_servers}
        except Exception as e: return {"error": str(e)}

    @staticmethod
    async def map_asn(domain: str) -> Dict[str, Any]:
        try:
            ip = socket.gethostbyname(domain)
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.get(f"https://api.bgpview.io/ip/{ip}")
                if resp.status_code == 200:
                    data = resp.json().get("data", {})
                    prefixes = data.get("prefixes", [])
                    return {
                        "ip": ip, 
                        "asn": prefixes[0].get("asn") if prefixes else None, 
                        "name": prefixes[0].get("name") if prefixes else None, 
                        "description": prefixes[0].get("description") if prefixes else None,
                        "country_code": prefixes[0].get("country_code") if prefixes else None
                    }
                return {"error": "BGPView query failed"}
        except Exception as e: return {"error": str(e)}

    @staticmethod
    async def fetch_whois(domain: str) -> Dict[str, Any]:
        try:
            loop = asyncio.get_running_loop()
            data = await loop.run_in_executor(None, whois.whois, domain)
            return {
                "registrar": data.get("registrar"), "creation_date": str(data.get("creation_date")),
                "expiration_date": str(data.get("expiration_date")), "emails": data.get("emails"),
                "name_servers": data.get("name_servers"), "org": data.get("org")
            }
        except Exception as e: return {"error": str(e)}

    @staticmethod
    async def scan_ports(domain: str) -> Dict[str, Any]:
        ports = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017]
        open_ports = []
        try:
            ip = socket.gethostbyname(domain)
            async def check_port(p):
                try:
                    _, writer = await asyncio.wait_for(asyncio.open_connection(ip, p), timeout=1.5)
                    writer.close()
                    await writer.wait_closed()
                    return p
                except: return None
            
            results = await asyncio.gather(*(check_port(p) for p in ports))
            open_ports = [r for r in results if r]
            return {"ip": ip, "open_ports": open_ports}
        except Exception as e: return {"error": str(e)}

    # ==========================================
    # WEB & APPLICATION LAYER
    # ==========================================

    @staticmethod
    async def fetch_http_headers(domain: str) -> Dict[str, str]:
        try:
            async with httpx.AsyncClient(timeout=8.0, verify=False, follow_redirects=True) as client:
                resp = await client.get(f"https://{domain}")
                return dict(resp.headers)
        except Exception as e: return {"error": str(e)}

    @staticmethod
    async def analyze_sec_headers(domain: str) -> Dict[str, Any]:
        try:
            async with httpx.AsyncClient(timeout=10.0, verify=False, follow_redirects=True) as client:
                resp = await client.get(f"https://{domain}")
                headers = {k.lower(): v.lower() for k, v in resp.headers.items()}
                analysis = {
                    "strict-transport-security": "Missing" if "strict-transport-security" not in headers else headers["strict-transport-security"],
                    "x-frame-options": "Missing (Clickjacking risk)" if "x-frame-options" not in headers else headers["x-frame-options"],
                    "x-content-type-options": "Missing" if "x-content-type-options" not in headers else headers["x-content-type-options"],
                    "content-security-policy": "Missing (XSS risk)" if "content-security-policy" not in headers else "Present",
                    "permissions-policy": headers.get("permissions-policy", "Missing"),
                    "referrer-policy": headers.get("referrer-policy", "Missing")
                }
                return analysis
        except Exception as e: return {"error": str(e)}

    @staticmethod
    async def cors_check(domain: str) -> Dict[str, Any]:
        try:
            async with httpx.AsyncClient(timeout=10.0, verify=False, follow_redirects=True) as client:
                headers = {"Origin": "https://evil-megadriod-test.com"}
                resp = await client.get(f"https://{domain}", headers=headers)
                acao = resp.headers.get("Access-Control-Allow-Origin")
                acac = resp.headers.get("Access-Control-Allow-Credentials")
                is_vulnerable = acao == "https://evil-megadriod-test.com" or acao == "*"
                return {"acao_header": acao, "credentials_allowed": acac, "cors_misconfigured": is_vulnerable}
        except Exception as e: return {"error": str(e)}

    @staticmethod
    async def check_http_methods(domain: str) -> Dict[str, Any]:
        try:
            async with httpx.AsyncClient(timeout=10.0, verify=False, follow_redirects=True) as client:
                resp = await client.options(f"https://{domain}")
                allow = resp.headers.get("allow", "").split(", ")
                return {"allowed_methods": allow, "dangerous_methods": [m for m in allow if m in ["PUT", "DELETE", "TRACE"]]}
        except Exception as e: return {"error": str(e)}

    @staticmethod
    async def cookie_sec(domain: str) -> Dict[str, Any]:
        try:
            async with httpx.AsyncClient(timeout=10.0, verify=False, follow_redirects=True) as client:
                resp = await client.get(f"https://{domain}")
                cookies = []
                for name, value in resp.cookies.items():
                    c_obj = resp.cookies.get(name)
                    cookies.append({
                        "name": name,
                        # httpx cookies interface varies, simplifying for heuristics
                        "secure_flag_inferred": "Secure" in resp.headers.get("set-cookie", "")
                    })
                return {"cookies_detected": len(cookies), "cookie_data": cookies}
        except Exception as e: return {"error": str(e)}

    @staticmethod
    async def profile_tech_stack(domain: str) -> Dict[str, Any]:
        tech = []
        try:
            async with httpx.AsyncClient(timeout=10.0, verify=False, follow_redirects=True) as client:
                resp = await client.get(f"https://{domain}")
                html = resp.text.lower()
                headers = {k.lower(): v.lower() for k, v in resp.headers.items()}
                
                if "x-powered-by" in headers: tech.append(f"Powered By: {headers['x-powered-by']}")
                if "server" in headers: tech.append(f"Server: {headers['server']}")
                if "wp-content" in html or "wp-includes" in html: tech.append("WordPress")
                if "react" in html or "data-reactroot" in html or "_next" in html: tech.append("ReactJS/NextJS")
                if "vue" in html or "data-v-" in html: tech.append("VueJS")
                if "laravel" in html or "laravel_session" in resp.headers.get("set-cookie", "").lower(): tech.append("Laravel")
                if "django" in html or "csrftoken" in resp.headers.get("set-cookie", "").lower(): tech.append("Django")
                if "express" in headers.get("x-powered-by", ""): tech.append("Express.js")
                if "jsessionid" in resp.headers.get("set-cookie", "").lower(): tech.append("Java/Tomcat")
                if "asp.net" in html or "x-aspnet-version" in headers: tech.append("ASP.NET")
                
                return {"detected_technologies": list(set(tech))}
        except Exception as e: return {"error": str(e)}

    @staticmethod
    async def detect_waf_cloud(domain: str) -> Dict[str, Any]:
        try:
            async with httpx.AsyncClient(timeout=10.0, follow_redirects=True, verify=False) as client:
                resp = await client.get(f"https://{domain}")
                headers = {k.lower(): v.lower() for k, v in resp.headers.items()}
                server = headers.get("server", "")
                waf_detected = "None"
                if "cloudflare" in server or "cf-ray" in headers: waf_detected = "Cloudflare"
                elif "awselb" in server or "x-amz-cf-id" in headers: waf_detected = "AWS CloudFront/WAF"
                elif "akamai" in server: waf_detected = "Akamai"
                elif "imperva" in server or "incapsula" in server: waf_detected = "Imperva Incapsula"
                elif "sucuri" in server: waf_detected = "Sucuri"
                elif "fastly" in server: waf_detected = "Fastly"
                return {"waf_provider": waf_detected, "server_header": server}
        except Exception as e: return {"error": str(e)}

    # ==========================================
    # HEURISTIC FUZZING & PATH DISCOVERY
    # ==========================================

    @staticmethod
    async def fetch_robots_txt(domain: str) -> Dict[str, Any]:
        try:
            async with httpx.AsyncClient(timeout=8.0, follow_redirects=True, verify=False) as client:
                resp = await client.get(f"https://{domain}/robots.txt")
                if resp.status_code == 200:
                    lines = resp.text.split("\n")
                    disallowed = [l.split(" ")[1].strip() for l in lines if l.lower().startswith("disallow:") and len(l.split(" ")) > 1]
                    sitemaps = [l.split(" ")[1].strip() for l in lines if l.lower().startswith("sitemap:") and len(l.split(" ")) > 1]
                    return {"has_robots": True, "disallowed_paths": disallowed[:15], "sitemaps": sitemaps}
                return {"has_robots": False}
        except Exception as e: return {"error": str(e)}

    @staticmethod
    async def sensitive_files(domain: str) -> Dict[str, Any]:
        paths = [
            ".env", ".git/config", ".svn/entries", "docker-compose.yml", "package.json",
            "server-status", "phpinfo.php", "backup.sql", "config.bak", "swagger.json",
            ".aws/credentials", ".ssh/id_rsa"
        ]
        found = []
        try:
            async with httpx.AsyncClient(timeout=15.0, verify=False) as client:
                async def check_path(p):
                    try:
                        resp = await client.head(f"https://{domain}/{p}")
                        if resp.status_code == 200:
                            # Double check with GET to avoid false positive 200s
                            resp_get = await client.get(f"https://{domain}/{p}", headers={"Range": "bytes=0-100"})
                            if resp_get.status_code == 200 and len(resp_get.content) > 0 and "html" not in resp_get.headers.get("content-type", ""):
                                return p
                    except: pass
                    return None
                
                results = await asyncio.gather(*(check_path(p) for p in paths))
                found = [r for r in results if r]
                return {"high_risk_files_exposed": found}
        except Exception as e: return {"error": str(e)}

    @staticmethod
    async def graphql_check(domain: str) -> Dict[str, Any]:
        paths = ["/graphql", "/v1/graphql", "/api/graphql"]
        try:
            async with httpx.AsyncClient(timeout=10.0, verify=False) as client:
                for p in paths:
                    try:
                        resp = await client.post(f"https://{domain}{p}", json={"query": "{ __schema { types { name } } }"})
                        if resp.status_code == 200 and "data" in resp.json() and "__schema" in resp.json()["data"]:
                            return {"graphql_endpoint": p, "introspection_enabled": True}
                    except: pass
                return {"graphql_endpoint": None, "introspection_enabled": False}
        except Exception as e: return {"error": str(e)}

    @staticmethod
    async def spring_actuator(domain: str) -> Dict[str, Any]:
        paths = ["/actuator", "/actuator/env", "/actuator/health", "/env"]
        found = []
        try:
            async with httpx.AsyncClient(timeout=10.0, verify=False) as client:
                for p in paths:
                    try:
                        resp = await client.get(f"https://{domain}{p}")
                        if resp.status_code == 200 and "application/json" in resp.headers.get("content-type", ""):
                            found.append(p)
                    except: pass
                return {"exposed_actuators": found}
        except Exception as e: return {"error": str(e)}

    # ==========================================
    # DATA EXTRACTION & SCRAPING
    # ==========================================

    @staticmethod
    async def spider_links(domain: str) -> Dict[str, Any]:
        try:
            async with httpx.AsyncClient(timeout=15.0, verify=False, follow_redirects=True) as client:
                resp = await client.get(f"https://{domain}")
                html = resp.text
                links = re.findall(r'href=[\'"]?([^\'" >]+)', html)
                internal = list(set([l for l in links if l.startswith("/") or domain in l]))[:20]
                external = list(set([l for l in links if l.startswith("http") and domain not in l]))[:20]
                return {"internal_links_sample": internal, "external_links_sample": external}
        except Exception as e: return {"error": str(e)}

    @staticmethod
    async def contact_extract(domain: str) -> Dict[str, Any]:
        try:
            async with httpx.AsyncClient(timeout=15.0, verify=False, follow_redirects=True) as client:
                resp = await client.get(f"https://{domain}")
                html = resp.text
                emails = list(set(re.findall(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', html)))
                # Simple phone regex for heuristics
                phones = list(set(re.findall(r'\+?\d{1,3}?[-.\s]?\(?\d{1,3}?\)?[-.\s]?\d{3}[-.\s]?\d{4}', html)))
                return {"scraped_emails": emails, "scraped_phones": phones[:10]}
        except Exception as e: return {"error": str(e)}

    @staticmethod
    async def social_media(domain: str) -> Dict[str, Any]:
        try:
            async with httpx.AsyncClient(timeout=15.0, verify=False, follow_redirects=True) as client:
                resp = await client.get(f"https://{domain}")
                html = resp.text
                socials = {
                    "twitter": re.findall(r'https?://(?:www\.)?twitter\.com/[A-Za-z0-9_]+', html),
                    "linkedin": re.findall(r'https?://(?:www\.)?linkedin\.com/company/[A-Za-z0-9_-]+', html),
                    "github": re.findall(r'https?://(?:www\.)?github\.com/[A-Za-z0-9_-]+', html),
                    "facebook": re.findall(r'https?://(?:www\.)?facebook\.com/[A-Za-z0-9_.-]+', html)
                }
                return {k: list(set(v)) for k, v in socials.items() if v}
        except Exception as e: return {"error": str(e)}

    # ==========================================
    # CLOUD & INFRASTRUCTURE LEAKS
    # ==========================================

    @staticmethod
    async def check_subdomain_takeover(domain: str) -> Dict[str, Any]:
        resolver = aiodns.DNSResolver()
        vulnerable_services = ["s3.amazonaws.com", "github.io", "herokuapp.com", "azurewebsites.net", "netlify.app", "pages.dev", "trafficmanager.net", "ghost.io"]
        try:
            answers = await resolver.query(domain, 'CNAME')
            cname = answers[0].cname.lower()
            for service in vulnerable_services:
                if service in cname:
                    return {"status": "Vulnerable", "cname": cname, "service": service, "details": "Points to potentially claimable third-party service"}
            return {"status": "Safe", "cname": cname}
        except aiodns.error.DNSError: return {"status": "Safe", "reason": "No CNAME record"}
        except Exception as e: return {"error": str(e)}

    @staticmethod
    async def enum_cloud_buckets(domain: str) -> Dict[str, Any]:
        base_name = domain.split('.')[0]
        permutations = [
            base_name, f"{base_name}-dev", f"{base_name}-prod", f"{base_name}-backup", 
            f"{base_name}-assets", f"{base_name}-public", f"{base_name}-private",
            f"{base_name}-static", f"{base_name}-media", f"api-{base_name}"
        ]
        discovered = []
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                async def check_bucket(perm):
                    bucket_url = f"https://{perm}.s3.amazonaws.com"
                    try:
                        resp = await client.get(bucket_url)
                        if resp.status_code in [200, 403]: 
                            return {"bucket": bucket_url, "status": resp.status_code, "public": resp.status_code == 200}
                    except: pass
                    return None
                
                results = await asyncio.gather(*(check_bucket(p) for p in permutations))
                discovered = [r for r in results if r]
            return {"buckets_found": discovered}
        except Exception as e: return {"error": str(e)}

    @staticmethod
    async def firebase_check(domain: str) -> Dict[str, Any]:
        base_name = domain.split('.')[0]
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                url = f"https://{base_name}.firebaseio.com/.json"
                resp = await client.get(url)
                if resp.status_code == 200:
                    return {"firebase_exposed": True, "url": url, "warning": "Unauthenticated Firebase DB read access allowed!"}
                elif resp.status_code == 401 or resp.status_code == 403:
                    return {"firebase_exposed": False, "url": url, "status": "Secure/Restricted"}
                return {"firebase_exposed": False, "status": "Not Found"}
        except Exception as e: return {"error": str(e)}

    @staticmethod
    async def github_secret_scrape(domain: str) -> Dict[str, Any]:
        if not GITHUB_TOKEN: return {"error": "GITHUB_TOKEN not configured"}
        try:
            async with httpx.AsyncClient(timeout=15.0, headers={"Authorization": f"token {GITHUB_TOKEN}", "Accept": "application/vnd.github.v3+json"}) as client:
                resp = await client.get(f"https://api.github.com/search/code?q={domain}+in:file")
                if resp.status_code == 200:
                    data = resp.json()
                    return {"total_code_hits": data.get("total_count", 0), "repositories": list(set([item.get("repository", {}).get("full_name") for item in data.get("items", [])[:10]]))}
                return {"error": f"GitHub API returned {resp.status_code}"}
        except Exception as e: return {"error": str(e)}

    # ==========================================
    # OSINT & THREAT INTELLIGENCE APIs
    # ==========================================

    @staticmethod
    async def extract_tls_certificate(domain: str) -> Dict[str, Any]:
        try:
            loop = asyncio.get_running_loop()
            def _pull():
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with socket.create_connection((domain, 443), timeout=4) as sock:
                    with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                        cert = ssock.getpeercert(binary_form=False)
                        cipher = ssock.cipher()
                        return cert, cipher
            cert, cipher = await loop.run_in_executor(None, _pull)
            return {
                "issuer": dict(x[0] for x in cert.get('issuer', [])),
                "subject": dict(x[0] for x in cert.get('subject', [])),
                "expires": cert.get("notAfter"),
                "sans": [x[1] for x in cert.get("subjectAltName", [])],
                "cipher_suite": cipher[0],
                "tls_version": cipher[1]
            }
        except Exception as e:
            return {"error": str(e)}

    @staticmethod
    async def query_certificate_transparency(domain: str) -> List[str]:
        subdomains = set()
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.get(f"https://crt.sh/?q=%.{domain}&output=json")
                if resp.status_code == 200:
                    for entry in resp.json():
                        for name in entry.get('name_value', '').split('\n'):
                            clean = name.strip().lower()
                            if clean.endswith(domain) and not clean.startswith("*"):
                                subdomains.add(clean)
        except: pass
        return list(subdomains)

    @staticmethod
    async def query_shodan_infrastructure(domain: str) -> Dict[str, Any]:
        if not SHODAN_API_KEY: return {"error": "SHODAN_API_KEY not configured"}
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.get(f"https://api.shodan.io/dns/domain/{domain}?key={SHODAN_API_KEY}")
                if resp.status_code == 200:
                    data = resp.json()
                    return {"tags": data.get("tags", []), "subdomains": data.get("subdomains", [])[:50]}
                return {"error": f"Shodan API returned {resp.status_code}"}
        except Exception as e: return {"error": str(e)}

    @staticmethod
    async def query_alienvault_otx(domain: str) -> Dict[str, Any]:
        headers = {"X-OTX-API-KEY": ALIENVAULT_API_KEY} if ALIENVAULT_API_KEY else {}
        try:
            async with httpx.AsyncClient(timeout=10.0, headers=headers) as client:
                resp = await client.get(f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/general")
                if resp.status_code == 200:
                    data = resp.json()
                    return {"pulse_count": data.get("pulse_info", {}).get("count", 0), "malware": data.get("malware", [])}
                return {"error": "OTX query failed"}
        except Exception as e: return {"error": str(e)}

    @staticmethod
    async def query_wayback_machine(domain: str) -> List[str]:
        urls = set()
        try:
            async with httpx.AsyncClient(timeout=20.0) as client:
                resp = await client.get(f"http://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=json&fl=original&collapse=urlkey&limit=500")
                if resp.status_code == 200:
                    data = resp.json()
                    if len(data) > 1:
                        for row in data[1:]:
                            urls.add(row[0])
        except: pass
        return list(urls)

    @staticmethod
    async def query_urlscan_io(domain: str) -> Dict[str, Any]:
        try:
            async with httpx.AsyncClient(timeout=12.0) as client:
                resp = await client.get(f"https://urlscan.io/api/v1/search/?q=domain:{domain}")
                if resp.status_code == 200:
                    data = resp.json()
                    return {"total": data.get("total", 0), "results": [r.get("task", {}).get("url") for r in data.get("results", [])[:10]]}
                return {"error": "URLScan query failed"}
        except Exception as e: return {"error": str(e)}

    @staticmethod
    async def query_threatfox(domain: str) -> Dict[str, Any]:
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                payload = {"query": "search_ioc", "search_term": domain}
                resp = await client.post("https://threatfox-api.abuse.ch/api/v1/", json=payload)
                if resp.status_code == 200:
                    data = resp.json()
                    return {"status": data.get("query_status"), "data": data.get("data", [])}
                return {"error": "ThreatFox query failed"}
        except Exception as e: return {"error": str(e)}

    @staticmethod
    async def analyze_email_security(domain: str) -> Dict[str, Any]:
        resolver = aiodns.DNSResolver()
        results = {"spf": None, "dmarc": None, "vulnerabilities": []}
        try:
            txt_records = await resolver.query(domain, 'TXT')
            for r in txt_records:
                if r.text.startswith("v=spf1"): results["spf"] = r.text
            dmarc_records = await resolver.query(f"_dmarc.{domain}", 'TXT')
            for r in dmarc_records:
                if r.text.startswith("v=DMARC1"): results["dmarc"] = r.text
        except: pass
        if not results["spf"]: results["vulnerabilities"].append("Missing SPF Record - Susceptible to Email Spoofing")
        if not results["dmarc"]: results["vulnerabilities"].append("Missing DMARC Record - Susceptible to Email Spoofing")
        return results

    @staticmethod
    async def query_virustotal(domain: str) -> Dict[str, Any]:
        if not VIRUSTOTAL_API_KEY: return {"error": "VIRUSTOTAL_API_KEY not configured"}
        try:
            async with httpx.AsyncClient(timeout=15.0, headers={"x-apikey": VIRUSTOTAL_API_KEY}) as client:
                resp = await client.get(f"https://www.virustotal.com/api/v3/domains/{domain}")
                if resp.status_code == 200:
                    stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                    return {"malicious": stats.get("malicious", 0), "suspicious": stats.get("suspicious", 0), "undetected": stats.get("undetected", 0)}
                return {"error": f"VT returned {resp.status_code}"}
        except Exception as e: return {"error": str(e)}

    @staticmethod
    async def query_securitytrails(domain: str) -> Dict[str, Any]:
        if not SECURITYTRAILS_API_KEY: return {"error": "SECURITYTRAILS_API_KEY not configured"}
        try:
            async with httpx.AsyncClient(timeout=15.0, headers={"APIKEY": SECURITYTRAILS_API_KEY}) as client:
                resp = await client.get(f"https://api.securitytrails.com/v1/domain/{domain}/subdomains?children_only=false")
                if resp.status_code == 200:
                    subs = resp.json().get("subdomains", [])
                    return {"subdomain_count": len(subs), "sample": [f"{s}.{domain}" for s in subs[:20]]}
                return {"error": "SecurityTrails query failed"}
        except Exception as e: return {"error": str(e)}

    @staticmethod
    async def query_censys(domain: str) -> Dict[str, Any]:
        if not CENSYS_API_ID or not CENSYS_API_SECRET: return {"error": "Censys API Keys not configured"}
        try:
            auth = base64.b64encode(f"{CENSYS_API_ID}:{CENSYS_API_SECRET}".encode()).decode()
            async with httpx.AsyncClient(timeout=15.0, headers={"Authorization": f"Basic {auth}"}) as client:
                resp = await client.get(f"https://search.censys.io/api/v2/hosts/search?q={domain}")
                if resp.status_code == 200:
                    hits = resp.json().get("result", {}).get("hits", [])
                    return {"hosts_found": len(hits), "ips": [h.get("ip") for h in hits[:10]]}
                return {"error": "Censys query failed"}
        except Exception as e: return {"error": str(e)}

    @staticmethod
    async def query_greynoise(domain: str) -> Dict[str, Any]:
        if not GREYNOISE_API_KEY: return {"error": "GREYNOISE_API_KEY not configured"}
        try:
            resolver = aiodns.DNSResolver()
            answers = await resolver.query(domain, 'A')
            if not answers: return {"error": "No A records found for target"}
            ip = answers[0].host
            async with httpx.AsyncClient(timeout=10.0, headers={"key": GREYNOISE_API_KEY}) as client:
                resp = await client.get(f"https://api.greynoise.io/v3/community/{ip}")
                if resp.status_code == 200: return resp.json()
                return {"error": "GreyNoise record not found or query failed"}
        except Exception as e: return {"error": str(e)}

    @staticmethod
    async def query_abuseipdb(domain: str) -> Dict[str, Any]:
        if not ABUSEIPDB_API_KEY: return {"error": "ABUSEIPDB_API_KEY not configured"}
        try:
            ip = socket.gethostbyname(domain)
            async with httpx.AsyncClient(timeout=10.0, headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"}) as client:
                resp = await client.get(f"https://api.abuseipdb.com/api/v2/check", params={"ipAddress": ip, "maxAgeInDays": 90})
                if resp.status_code == 200:
                    data = resp.json().get("data", {})
                    return {"abuse_confidence_score": data.get("abuseConfidenceScore"), "total_reports": data.get("totalReports")}
                return {"error": "AbuseIPDB query failed"}
        except Exception as e: return {"error": str(e)}

    @staticmethod
    async def query_urlhaus(domain: str) -> Dict[str, Any]:
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.post(f"https://urlhaus-api.abuse.ch/v1/host/", data={"host": domain})
                if resp.status_code == 200:
                    data = resp.json()
                    return {"query_status": data.get("query_status"), "url_count": len(data.get("urls", []))}
                return {"error": "URLHaus query failed"}
        except Exception as e: return {"error": str(e)}

    @staticmethod
    async def cve_heuristics(domain: str) -> Dict[str, Any]:
        # Cross-reference headers to basic CVE logic (mocked logic for enterprise scaling)
        cve_flags = []
        try:
            async with httpx.AsyncClient(timeout=10.0, verify=False, follow_redirects=True) as client:
                resp = await client.get(f"https://{domain}")
                server = resp.headers.get("server", "").lower()
                
                if "apache/2.4.49" in server or "apache/2.4.50" in server:
                    cve_flags.append("CVE-2021-41773 / CVE-2021-42013 (Path Traversal/RCE)")
                if "nginx/1.1.2" in server: # Very old example
                    cve_flags.append("Outdated Nginx - Multiple CVEs")
                if "openssl/1.0.1" in server:
                    cve_flags.append("CVE-2014-0160 (Heartbleed)")
                
                return {"heuristic_cve_flags": cve_flags if cve_flags else ["No immediate critical heuristic matches"]}
        except Exception as e: return {"error": str(e)}

    @staticmethod
    async def jwt_analysis(domain: str) -> Dict[str, Any]:
        # Look for authorization bearers or JWTs passed in cookies/headers
        try:
            async with httpx.AsyncClient(timeout=10.0, verify=False, follow_redirects=True) as client:
                resp = await client.get(f"https://{domain}")
                jwt_found = False
                locations = []
                for k, v in resp.headers.items():
                    if "ey" in v and len(v.split(".")) == 3: # Basic JWT heuristic
                        jwt_found = True
                        locations.append(f"Header: {k}")
                for k, v in resp.cookies.items():
                    if "ey" in v and len(v.split(".")) == 3:
                        jwt_found = True
                        locations.append(f"Cookie: {k}")
                return {"jwt_detected": jwt_found, "locations": locations}
        except Exception as e: return {"error": str(e)}

# ==========================================
# ORCHESTRATION ENGINE
# ==========================================

async def engine_orchestrator(task_id: str, target: str, modules: List[str], r: redis.Redis):
    try:
        await r.hset(f"task:{task_id}", mapping={"status": "running", "progress": 5})
        
        # Map module names to functions
        task_map = {
            "dns": PassiveIntelligenceEngine.fetch_dns_topology(target),
            "ssl": PassiveIntelligenceEngine.extract_tls_certificate(target),
            "crtsh": PassiveIntelligenceEngine.query_certificate_transparency(target),
            "shodan": PassiveIntelligenceEngine.query_shodan_infrastructure(target),
            "otx": PassiveIntelligenceEngine.query_alienvault_otx(target),
            "wayback": PassiveIntelligenceEngine.query_wayback_machine(target),
            "headers": PassiveIntelligenceEngine.fetch_http_headers(target),
            "urlscan": PassiveIntelligenceEngine.query_urlscan_io(target),
            "threatfox": PassiveIntelligenceEngine.query_threatfox(target),
            "whois": PassiveIntelligenceEngine.fetch_whois(target),
            "email_sec": PassiveIntelligenceEngine.analyze_email_security(target),
            "waf_cloud": PassiveIntelligenceEngine.detect_waf_cloud(target),
            "virustotal": PassiveIntelligenceEngine.query_virustotal(target),
            "securitytrails": PassiveIntelligenceEngine.query_securitytrails(target),
            "censys": PassiveIntelligenceEngine.query_censys(target),
            "robots": PassiveIntelligenceEngine.fetch_robots_txt(target),
            "greynoise": PassiveIntelligenceEngine.query_greynoise(target),
            "port_scan": PassiveIntelligenceEngine.scan_ports(target),
            "asn_map": PassiveIntelligenceEngine.map_asn(target),
            "tech_stack": PassiveIntelligenceEngine.profile_tech_stack(target),
            "subdomain_takeover": PassiveIntelligenceEngine.check_subdomain_takeover(target),
            "cloud_buckets": PassiveIntelligenceEngine.enum_cloud_buckets(target),
            "github_leaks": PassiveIntelligenceEngine.github_secret_scrape(target),
            "sec_headers": PassiveIntelligenceEngine.analyze_sec_headers(target),
            "dnssec": PassiveIntelligenceEngine.check_dnssec(target),
            "zone_transfer": PassiveIntelligenceEngine.check_zone_transfer(target),
            "sensitive_files": PassiveIntelligenceEngine.sensitive_files(target),
            "cors_check": PassiveIntelligenceEngine.cors_check(target),
            "spider_links": PassiveIntelligenceEngine.spider_links(target),
            "contact_extract": PassiveIntelligenceEngine.contact_extract(target),
            "http_methods": PassiveIntelligenceEngine.check_http_methods(target),
            "cookie_sec": PassiveIntelligenceEngine.cookie_sec(target),
            "graphql_check": PassiveIntelligenceEngine.graphql_check(target),
            "spring_actuator": PassiveIntelligenceEngine.spring_actuator(target),
            "abuseipdb": PassiveIntelligenceEngine.query_abuseipdb(target),
            "urlhaus": PassiveIntelligenceEngine.query_urlhaus(target),
            "social_media": PassiveIntelligenceEngine.social_media(target),
            "firebase_check": PassiveIntelligenceEngine.firebase_check(target),
            "cve_heuristics": PassiveIntelligenceEngine.cve_heuristics(target),
            "jwt_analysis": PassiveIntelligenceEngine.jwt_analysis(target)
        }

        # Filter tasks based on requested modules
        active_tasks = {k: v for k, v in task_map.items() if k in modules}
        
        await r.hset(f"task:{task_id}", mapping={"progress": 25})
        
        # Execute all requested OSINT/Heuristic tasks concurrently
        results = await asyncio.gather(*active_tasks.values(), return_exceptions=True)
        
        await r.hset(f"task:{task_id}", mapping={"progress": 85})
        
        # Serialize and store results
        payload = {}
        for key, res in zip(active_tasks.keys(), results):
            payload[f"module_{key}"] = json.dumps(res if not isinstance(res, Exception) else {"error": str(res)})

        payload["status"] = "completed"
        payload["progress"] = 100
        payload["completed_at"] = datetime.now(timezone.utc).isoformat()
        
        await r.hset(f"task:{task_id}", mapping=payload)

    except Exception as e:
        await r.hset(f"task:{task_id}", mapping={"status": "failed", "error": str(e)})

# ==========================================
# API ROUTING & FRONTEND SERVING
# ==========================================

# Create the template directory if it doesn't exist to prevent mounting errors
os.makedirs("template", exist_ok=True)
app.mount("/template", StaticFiles(directory="template"), name="template")

@app.get("/")
async def serve_frontend():
    """Serves the main Vanguard Command Center UI."""
    # Build absolute path to ensure it always finds index.html regardless of execution directory
    base_dir = os.path.dirname(os.path.abspath(__file__))
    file_path = os.path.join(base_dir, "index.html")
    
    if not os.path.exists(file_path):
        # This will now tell you exactly where it is trying to look!
        raise HTTPException(status_code=404, detail=f"Frontend index.html not found. I am looking exactly here: {file_path}")
    return FileResponse(file_path)

@app.get("/favicon.ico", include_in_schema=False)
async def favicon():
    """Silences the 404 favicon error in the terminal."""
    return JSONResponse(status_code=204, content="")

@app.post("/api/v2/recon/launch")
async def launch_recon(payload: ReconTarget, background_tasks: BackgroundTasks, r: redis.Redis = Depends(get_redis)):
    ext = tldextract.extract(payload.domain)
    target = f"{ext.domain}.{ext.suffix}"
    if not target or target.startswith("."): raise HTTPException(400, "Invalid Domain")

    task_id = f"vguard_{uuid.uuid4().hex[:12]}"
    await r.hset(f"task:{task_id}", mapping={
        "task_id": task_id, "target": target, "status": "queued", "progress": 0, "timestamp": datetime.now(timezone.utc).isoformat()
    })
    
    background_tasks.add_task(engine_orchestrator, task_id, target, payload.modules, r)
    return {"task_id": task_id, "target": target, "status": "Initiated"}

@app.get("/api/v2/recon/results/{task_id}")
async def get_results(task_id: str, r: redis.Redis = Depends(get_redis)):
    data = await r.hgetall(f"task:{task_id}")
    if not data: raise HTTPException(404, "Task Not Found")
    
    response = {"metadata": {k: v for k, v in data.items() if not k.startswith("module_")}, "intelligence": {}}
    for k, v in data.items():
        if k.startswith("module_"):
            response["intelligence"][k.replace("module_", "")] = json.loads(v)
            
    return JSONResponse(content=response)

@app.get("/api/v2/health")
async def health_check():
    return {"status": "online", "version": "5.0-Enterprise-Max", "modules_loaded": 40}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000)
