#!/usr/bin/env python3
"""Stateless cloud route health check & automatic failover.
Reads current active route from Secret Gist, verifies upstream health & purity,
and on failure screens/binds a clean US residential exit and PATCHes Secret Gist
while preserving existing uuid and path. Never logs tokens, hosts, or UUIDs."""
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

BASE = "https://api.bringyour.com"
URN_KEY = os.environ.get("URN_KEY_1", "").strip()
GIST_ID = os.environ.get("GIST_ID", "").strip()
GIST_TOKEN = os.environ.get("GIST_TOKEN", "").strip()
GIST_FILENAME = os.environ.get("GIST_FILENAME", "routes.json").strip()
LINE_ID = os.environ.get("LINE_ID", "us").strip()
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36"

DC_KEYWORDS = (
    "amazon", "google", "microsoft", "azure", "digitalocean", "ovh", "hetzner",
    "vultr", "linode", "akamai", "cloudflare", "oracle", "alibaba", "tencent",
    "contabo", "leaseweb", "choopa", "m247", "datacamp", "packethub", "cogent",
    "kuroit", "zesty", "limestone", "ionos", "ravnix", "tzulo", "octopus",
)

TARGET_CITIES = [
    "Austin", "Portland", "Houston", "Atlanta", "Dallas", "Denver", "Columbus",
    "Kansas City", "Salt Lake City", "Las Vegas", "Tampa", "Sacramento",
    "Cleveland", "Jacksonville", "Chicago", "Phoenix", "Seattle",
]


def ur_api(path, body=None, method="POST"):
    data = json.dumps(body).encode() if body is not None else None
    for attempt in range(3):
        req = urllib.request.Request(BASE + path, method=method)
        req.add_header("Content-Type", "application/json")
        req.add_header("Authorization", "Bearer " + URN_KEY)
        try:
            with urllib.request.urlopen(req, data=data, timeout=25) as r:
                return json.loads(r.read().decode())
        except urllib.error.HTTPError as e:
            try:
                return {"_http": e.code, **json.loads(e.read().decode())}
            except Exception:
                return {"_http": e.code}
        except Exception:
            time.sleep(2 * (attempt + 1))
    return {"_http": 0, "error": {"message": "network_error"}}


def gist_get():
    req = urllib.request.Request(
        f"https://api.github.com/gists/{GIST_ID}",
        headers={
            "Authorization": f"Bearer {GIST_TOKEN}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "site-sync",
        },
    )
    with urllib.request.urlopen(req, timeout=20) as r:
        data = json.loads(r.read().decode())
    content = data["files"][GIST_FILENAME]["content"]
    return json.loads(content)


def gist_patch(routes_obj):
    body = json.dumps({
        "files": {GIST_FILENAME: {"content": json.dumps(routes_obj, indent=2)}}
    }).encode()
    req = urllib.request.Request(
        f"https://api.github.com/gists/{GIST_ID}",
        data=body,
        method="PATCH",
        headers={
            "Authorization": f"Bearer {GIST_TOKEN}",
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
            "User-Agent": "site-sync",
        },
    )
    with urllib.request.urlopen(req, timeout=20) as r:
        return r.status


def probe_ippure_https(ur_host, ur_port, retries=3):
    """Probe active route via HTTPS subdomain proxy."""
    for i in range(retries):
        try:
            r = subprocess.run(
                ["curl", "-s", "-m", "20", "-x", f"https://{ur_host}:{ur_port}",
                 "https://my.ippure.com/v1/info"],
                capture_output=True, text=True, timeout=25,
            )
            if r.returncode == 0 and r.stdout.strip().startswith("{"):
                return json.loads(r.stdout)
        except Exception:
            pass
        if i < retries - 1:
            time.sleep(5)
    return None


def probe_ippure_http(host, port, tok, timeout=15):
    try:
        r = subprocess.run(
            ["curl", "-s", "-m", str(timeout),
             "--proxy", f"http://{host}:{port}",
             "--proxy-user", f"{tok}:",
             "https://my.ippure.com/v1/info"],
            capture_output=True, text=True, timeout=timeout + 5,
        )
        if r.returncode == 0 and r.stdout.strip().startswith("{"):
            return json.loads(r.stdout)
    except Exception:
        pass
    return None


def scamalytics_score(ip):
    try:
        req = urllib.request.Request(f"https://scamalytics.com/ip/{ip}", headers={"User-Agent": UA})
        html = urllib.request.urlopen(req, timeout=15).read().decode("utf-8", "ignore")
        m = re.search(r"Fraud Score:\s*(\d+)", html)
        return int(m.group(1)) if m else None
    except Exception:
        return None


def ip_api(ip):
    try:
        req = urllib.request.Request(
            f"http://ip-api.com/json/{ip}?fields=status,countryCode,isp,org,as,proxy,hosting",
            headers={"User-Agent": UA},
        )
        return json.loads(urllib.request.urlopen(req, timeout=12).read().decode())
    except Exception:
        return {}


def is_clean_us_residential(ipd):
    if not ipd or not ipd.get("ip"):
        return False
    if ipd.get("countryCode") != "US":
        return False
    if ipd.get("isResidential") is not True:
        return False
    fs = ipd.get("fraudScore")
    if fs is None or fs > 20:
        return False
    org = (ipd.get("asOrganization") or "").lower()
    if any(k in org for k in DC_KEYWORDS):
        return False
    return True


def cleanup_proxies():
    r = ur_api("/network/proxies", None, method="GET")
    for p in (r.get("proxies") or r.get("clients") or []):
        cid = p.get("client_id")
        if cid:
            ur_api("/network/remove-client", {"client_id": cid})
            time.sleep(2)


def find_and_bind_us(max_tests=45):
    seen, cands = set(), []
    for city in TARGET_CITIES:
        r = ur_api("/network/find-provider-locations", {"query": city})
        locs = [
            l for l in r.get("locations", [])
            if l.get("location_type") == "city" and l.get("name") == city
            and (l.get("provider_count") or 0) > 0
        ]
        if not locs:
            continue
        loc = max(locs, key=lambda l: l.get("provider_count") or 0)
        r2 = ur_api("/network/find-providers2", {
            "specs": [{"location_id": loc["location_id"]}],
            "count": 20, "rank_mode": "quality",
        })
        for p in r2.get("providers", []):
            cid = p["client_id"]
            if cid not in seen:
                seen.add(cid)
                cands.append(p)

    # Prefer Tier 3+ / residential bandwidth range first (skip high-bps VPS cluster at top)
    cands.sort(key=lambda p: (
        0 if (p.get("tier", 1) >= 3) else 1,
        p.get("estimated_bytes_per_second") or 0,
    ))
    print(f"ENUM_DONE total={len(cands)}", flush=True)

    cleanup_proxies()
    tested = 0
    for p in cands:
        if tested >= max_tests:
            break
        tested += 1
        time.sleep(13)
        r = ur_api("/network/auth-client", {
            "proxy_config": {"initial_device_state": {"location": {
                "connect_location_id": {"client_id": p["client_id"]}
            }}}
        })
        cid = r.get("client_id")
        if not cid or r.get("error"):
            continue
        pcr = r["proxy_config_result"]
        time.sleep(2)
        ipd = probe_ippure_http(pcr["proxy_host"], pcr["http_proxy_port"], pcr["auth_token"])
        if not is_clean_us_residential(ipd):
            ur_api("/network/remove-client", {"client_id": cid})
            continue
        # Confirm stability (2 more reads) + ip-api + Scamalytics
        ip1 = ipd["ip"]
        ipd2 = probe_ippure_http(pcr["proxy_host"], pcr["http_proxy_port"], pcr["auth_token"])
        if not ipd2 or ipd2.get("ip") != ip1:
            ur_api("/network/remove-client", {"client_id": cid})
            continue
        info = ip_api(ip1)
        if info.get("countryCode") != "US" or info.get("hosting") or info.get("proxy"):
            ur_api("/network/remove-client", {"client_id": cid})
            continue
        scam = scamalytics_score(ip1)
        if scam is not None and scam > 20:
            ur_api("/network/remove-client", {"client_id": cid})
            continue
        # Keep this bound proxy!
        return {
            "ur_host": f"{pcr['auth_token'].lower()}.{pcr['proxy_host']}",
            "ur_port": int(pcr["https_proxy_port"]),
            "fraud_score": ipd.get("fraudScore"),
            "scam": scam,
            "city": ipd.get("city"),
        }
    return None


def main():
    if not (URN_KEY and GIST_ID and GIST_TOKEN):
        print("SKIP missing required secrets (URN_KEY_1 / GIST_ID / GIST_TOKEN)")
        return

    routes = gist_get()
    line = (routes.get("lines") or {}).get(LINE_ID)
    if not line:
        print(f"SKIP line '{LINE_ID}' not found in Gist")
        return

    ipd = probe_ippure_https(line["ur_host"], line["ur_port"], retries=3)
    if is_clean_us_residential(ipd):
        print(f"HEALTHY line={LINE_ID} cc=US residential=True ippure={ipd.get('fraudScore')} city={ipd.get('city')}")
        return

    reason = "unreachable" if not ipd else f"dirty(cc={ipd.get('countryCode')},res={ipd.get('isResidential')},score={ipd.get('fraudScore')})"
    print(f"FAILOVER_START line={LINE_ID} reason={reason}", flush=True)

    bound = find_and_bind_us(max_tests=45)
    if not bound:
        print(f"ALL_DOWN line={LINE_ID} no clean US residential found; standards not lowered")
        return

    line["ur_host"] = bound["ur_host"]
    line["ur_port"] = bound["ur_port"]
    status = gist_patch(routes)
    print(f"FAILOVER_OK line={LINE_ID} city={bound['city']} ippure={bound['fraud_score']} scam={bound['scam']} gist_http={status}")


if __name__ == "__main__":
    main()
