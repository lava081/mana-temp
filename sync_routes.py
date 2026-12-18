#!/usr/bin/env python3
"""Stateless multi-account cloud route health check & ranked US failover.
Supports URN_KEY_1, URN_KEY_2, URN_KEY_3, ... (auto-discovered from env).
- URN_KEY_1 -> line 'us'  (/ws-us)  : #1 best available US residential exit
- URN_KEY_2 -> line 'us2' (/ws-us2) : #2 next-best distinct US residential exit
- URN_KEY_3 -> line 'us3' (/ws-us3) : #3 third-best distinct US residential exit
...and so on. Healthy active lines are kept untouched; only missing/dead/dirty
lines are bound from a shared ranked residential pool with strict IP/provider
deduplication. Never logs keys, tokens, hosts, or UUIDs."""
import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.request
import uuid

BASE = "https://api.bringyour.com"
GIST_ID = os.environ.get("GIST_ID", "").strip().rstrip("/").split("/")[-1]
GIST_TOKEN = os.environ.get("GIST_TOKEN", "").strip()
GIST_FILENAME = os.environ.get("GIST_FILENAME", "routes.json").strip()
CLASH_FILENAME = os.environ.get("CLASH_FILENAME", "clash.yaml").strip()
ENTRY_HOST = os.environ.get("ENTRY_HOST", "mana.lava081.cloudns.club").strip()
AIRPORT_SUB_URL = os.environ.get("AIRPORT_SUB_URL", "").strip()
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36"

ACCOUNT_PINNED_KEYWORDS = (
    "openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com",
    "claude.ai", "anthropic.com", "gemini.google.com", "aistudio.google.com",
    "x.com", "twitter.com", "twimg.com", "github.com", "githubusercontent.com",
    "stripe.com", "paypal.com", "ippure.com",
)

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


def discover_accounts():
    """Find all configured URN_KEY_1, URN_KEY_2, ... sorted by index."""
    accts = []
    for k, v in os.environ.items():
        m = re.fullmatch(r"URN_KEY_(\d+)", k)
        if m and v.strip():
            idx = int(m.group(1))
            line_id = "us" if idx == 1 else f"us{idx}"
            accts.append((idx, line_id, v.strip()))
    accts.sort(key=lambda x: x[0])
    return accts


def ur_api(urn_key, path, body=None, method="POST"):
    data = json.dumps(body).encode() if body is not None else None
    for attempt in range(3):
        req = urllib.request.Request(BASE + path, method=method)
        req.add_header("Content-Type", "application/json")
        req.add_header("Authorization", "Bearer " + urn_key)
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


def gist_get_all():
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
    files = data.get("files") or {}
    routes = json.loads(files[GIST_FILENAME]["content"])
    existing_clash = (files.get(CLASH_FILENAME) or {}).get("content", "")
    return routes, existing_clash


def build_clash_yaml(lines):
    """Build FlClash/mihomo YAML subscription from active lines (no upstream tokens).
    When AIRPORT_SUB_URL is set, splits traffic cleanly:
      - AI / X / GitHub / payment / risk-control -> 账号优选 (residential only, fail-closed REJECT)
      - General overseas & MATCH -> 日常高速 (airport proxy-provider url-test)
    """
    ordered = sorted(lines.items(), key=lambda kv: (0 if kv[0] == "us" else 1, kv[0]))
    names = []
    out = [
        "# free-home-line auto-synced Clash / FlClash (mihomo) subscription",
        f"# entry: {ENTRY_HOST}",
        "mixed-port: 7890",
        "allow-lan: false",
        "mode: rule",
        "log-level: info",
        "ipv6: false",
    ]
    if AIRPORT_SUB_URL:
        out += [
            "proxy-providers:",
            "  机场高速:",
            "    type: http",
            f'    url: "{AIRPORT_SUB_URL}"',
            "    path: ./providers/airport.yaml",
            "    interval: 3600",
            "    header:",
            "      User-Agent:",
            '        - "clash.meta"',
            "    health-check:",
            "      enable: true",
            "      url: https://www.gstatic.com/generate_204",
            "      interval: 300",
        ]
    out += ["proxies:"]
    for line_id, cfg in ordered:
        if not (cfg.get("uuid") and cfg.get("path")):
            continue
        label = "美国家宽-一号机" if line_id == "us" else f"美国家宽-{line_id.upper()}"
        names.append(label)
        out += [
            f'  - name: "{label}"',
            "    type: vless",
            f"    server: {ENTRY_HOST}",
            "    port: 443",
            f"    uuid: {cfg['uuid']}",
            "    tls: true",
            f"    servername: {ENTRY_HOST}",
            "    network: ws",
            "    ws-opts:",
            f"      path: {cfg['path']}",
            "      headers:",
            f"        Host: {ENTRY_HOST}",
            "    udp: false",
        ]
    out += [
        "proxy-groups:",
        "  - name: 账号优选",
        "    type: fallback",
        "    url: https://www.gstatic.com/generate_204",
        "    interval: 300",
        "    timeout: 6000",
        "    lazy: true",
        "    proxies:",
    ] + [f'      - "{n}"' for n in names] + [
        "      - REJECT",
    ]
    if AIRPORT_SUB_URL:
        out += [
            "  - name: 日常高速",
            "    type: url-test",
            "    url: https://www.gstatic.com/generate_204",
            "    interval: 300",
            "    tolerance: 80",
            "    lazy: true",
            '    exclude-filter: "(?i)剩余|流量|到期|过期|重置|官网|套餐|Traffic|Expire"',
            "    use:",
            "      - 机场高速",
            "  - name: 机场与流量",
            "    type: select",
            "    use:",
            "      - 机场高速",
        ]
    out += [
        "  - name: 全部家宽",
        "    type: select",
        "    proxies:",
    ] + [f'      - "{n}"' for n in names]

    rules_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules_base.txt")
    if os.path.exists(rules_file):
        raw_rules = [ln.strip() for ln in open(rules_file, encoding="utf-8")
                     if ln.strip() and not ln.strip().startswith("#")]
    else:
        raw_rules = [
            "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT",
            "AND,((NETWORK,UDP),(DST-PORT,3478)),REJECT",
            "AND,((NETWORK,UDP),(DST-PORT,19302)),REJECT",
            "GEOIP,CN,DIRECT",
            "MATCH,账号优选",
        ]

    adapted_rules = []
    for r in raw_rules:
        if AIRPORT_SUB_URL and r.endswith(",账号优选"):
            low = r.lower()
            if not any(kw in low for kw in ACCOUNT_PINNED_KEYWORDS):
                r = r[:-len(",账号优选")] + ",日常高速"
        adapted_rules.append(r)

    out += [
        "rules:",
        f"  - DOMAIN,{ENTRY_HOST},DIRECT",
    ] + [f"  - {r}" for r in adapted_rules]
    return "\n".join(out) + "\n"


def gist_patch(routes_obj):
    clash_yaml = build_clash_yaml(routes_obj.get("lines") or {})
    body = json.dumps({
        "files": {
            GIST_FILENAME: {"content": json.dumps(routes_obj, indent=2)},
            CLASH_FILENAME: {"content": clash_yaml},
        }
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


def cleanup_proxies(urn_key):
    r = ur_api(urn_key, "/network/proxies", None, method="GET")
    for p in (r.get("proxies") or r.get("clients") or []):
        cid = p.get("client_id")
        if cid:
            ur_api(urn_key, "/network/remove-client", {"client_id": cid})
            time.sleep(2)


def enum_us_candidates(urn_key):
    seen, cands = set(), []
    for city in TARGET_CITIES:
        r = ur_api(urn_key, "/network/find-provider-locations", {"query": city})
        locs = [
            l for l in r.get("locations", [])
            if l.get("location_type") == "city" and l.get("name") == city
            and (l.get("provider_count") or 0) > 0
        ]
        if not locs:
            continue
        loc = max(locs, key=lambda l: l.get("provider_count") or 0)
        r2 = ur_api(urn_key, "/network/find-providers2", {
            "specs": [{"location_id": loc["location_id"]}],
            "count": 20, "rank_mode": "quality",
        })
        for p in r2.get("providers", []):
            cid = p["client_id"]
            if cid not in seen:
                seen.add(cid)
                cands.append(p)
    # Tier 3+ highest-bandwidth residential peers first (skip Tier 1 VPSs & 0-bps dead peers)
    cands.sort(key=lambda p: (
        0 if (p.get("tier", 1) >= 3) else 1,
        -(p.get("estimated_bytes_per_second") or 0),
    ))
    return cands


def screen_ranked_pool(probe_key, cands, used_ips, want_count, max_tests=55):
    """Screen candidates using probe_key (one of the needing-bind accounts),
    collect up to want_count distinct clean US residential peers, and rank them
    from cleanest (#1) to next-cleanest (#2, #3, ...)."""
    cleanup_proxies(probe_key)
    found = []
    seen_ips = set(used_ips)
    tested = 0

    for p in cands:
        if tested >= max_tests or len(found) >= want_count:
            break
        tested += 1
        time.sleep(13)
        r = ur_api(probe_key, "/network/auth-client", {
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
        if not is_clean_us_residential(ipd) or ipd["ip"] in seen_ips:
            ur_api(probe_key, "/network/remove-client", {"client_id": cid})
            continue
        ip1 = ipd["ip"]
        ipd2 = probe_ippure_http(pcr["proxy_host"], pcr["http_proxy_port"], pcr["auth_token"])
        if not ipd2 or ipd2.get("ip") != ip1:
            ur_api(probe_key, "/network/remove-client", {"client_id": cid})
            continue
        info = ip_api(ip1)
        if info.get("countryCode") != "US" or info.get("hosting") or info.get("proxy"):
            ur_api(probe_key, "/network/remove-client", {"client_id": cid})
            continue
        scam = scamalytics_score(ip1)
        ur_api(probe_key, "/network/remove-client", {"client_id": cid})
        if scam is not None and scam > 20:
            continue

        seen_ips.add(ip1)
        found.append({
            "provider_client_id": p["client_id"],
            "ip": ip1,
            "fraud_score": ipd.get("fraudScore", 99),
            "scam": scam if scam is not None else 99,
            "est_bps": p.get("estimated_bytes_per_second") or 0,
            "city": ipd.get("city"),
        })
        print(f"CAND_PASS count={len(found)}/{want_count} city={ipd.get('city')} ippure={ipd.get('fraudScore')} scam={scam}", flush=True)

    # Rank: lowest IPPure fraud_score -> lowest Scamalytics -> highest est_bps
    found.sort(key=lambda x: (x["fraud_score"], x["scam"], -x["est_bps"]))
    return found


def bind_provider(urn_key, provider_client_id):
    cleanup_proxies(urn_key)
    time.sleep(13)
    r = ur_api(urn_key, "/network/auth-client", {
        "proxy_config": {"initial_device_state": {"location": {
            "connect_location_id": {"client_id": provider_client_id}
        }}}
    })
    cid = r.get("client_id")
    if not cid or r.get("error"):
        return None
    pcr = r["proxy_config_result"]
    time.sleep(2)
    ipd = probe_ippure_http(pcr["proxy_host"], pcr["http_proxy_port"], pcr["auth_token"])
    if not is_clean_us_residential(ipd):
        ur_api(urn_key, "/network/remove-client", {"client_id": cid})
        return None
    return {
        "ur_host": f"{pcr['auth_token'].lower()}.{pcr['proxy_host']}",
        "ur_port": int(pcr["https_proxy_port"]),
        "fraud_score": ipd.get("fraudScore"),
        "city": ipd.get("city"),
    }


def main():
    accts = discover_accounts()
    if not accts or not (GIST_ID and GIST_TOKEN):
        print("SKIP missing secrets (need URN_KEY_1..N, GIST_ID, GIST_TOKEN)")
        return

    routes, existing_clash = gist_get_all()
    lines = routes.setdefault("lines", {})

    used_ips = set()
    need_bind = []

    # 1. Check all configured accounts in order (1, 2, 3, ...)
    for idx, line_id, urn_key in accts:
        line = lines.get(line_id)
        if line and line.get("ur_host") and line.get("ur_port"):
            ipd = probe_ippure_https(line["ur_host"], line["ur_port"], retries=3)
            if is_clean_us_residential(ipd) and ipd["ip"] not in used_ips:
                used_ips.add(ipd["ip"])
                print(f"HEALTHY acct={idx} line={line_id} cc=US residential=True ippure={ipd.get('fraudScore')} city={ipd.get('city')}", flush=True)
                continue
            reason = "unreachable" if not ipd else (
                "duplicate_ip" if ipd.get("ip") in used_ips
                else f"dirty(cc={ipd.get('countryCode')},res={ipd.get('isResidential')},score={ipd.get('fraudScore')})"
            )
            print(f"NEED_FAILOVER acct={idx} line={line_id} reason={reason}", flush=True)
        else:
            print(f"NEED_INIT acct={idx} line={line_id}", flush=True)
        need_bind.append((idx, line_id, urn_key))

    if not need_bind:
        if lines and existing_clash != build_clash_yaml(lines):
            status = gist_patch(routes)
            print(f"CLASH_YAML_SYNCED http={status} total_lines={len(lines)}", flush=True)
        return

    # 2. Screen a shared ranked US residential pool for all accounts needing binding
    probe_key = need_bind[0][2]
    cands = enum_us_candidates(probe_key)
    print(f"ENUM_DONE total={len(cands)} need_bind={len(need_bind)}", flush=True)

    # Stop as soon as we have enough distinct clean residential candidates to fill all needing accounts
    want_count = len(need_bind)
    ranked = screen_ranked_pool(probe_key, cands, used_ips, want_count=want_count, max_tests=55)
    if not ranked:
        print("ALL_DOWN no clean US residential found; standards not lowered")
        if lines and existing_clash != build_clash_yaml(lines):
            status = gist_patch(routes)
            print(f"CLASH_YAML_SYNCED http={status} total_lines={len(lines)}", flush=True)
        return

    # 3. Assign ranked candidates in order: acct 1 gets best, acct 2 gets 2nd best, acct 3 gets 3rd best...
    changed = False
    pool_idx = 0
    for idx, line_id, urn_key in need_bind:
        bound = None
        chosen_meta = None
        while pool_idx < len(ranked):
            cand = ranked[pool_idx]
            pool_idx += 1
            b = bind_provider(urn_key, cand["provider_client_id"])
            if b:
                bound = b
                chosen_meta = cand
                break
        if not bound:
            print(f"BIND_FAILED acct={idx} line={line_id} pool_exhausted")
            continue

        existing = lines.get(line_id) or {}
        lines[line_id] = {
            "uuid": existing.get("uuid") or str(uuid.uuid4()),
            "path": existing.get("path") or f"/ws-{line_id}",
            "ur_host": bound["ur_host"],
            "ur_port": bound["ur_port"],
        }
        changed = True
        print(
            f"BOUND_OK acct={idx} line={line_id} rank={pool_idx} "
            f"city={bound['city']} ippure={bound['fraud_score']} scam={chosen_meta['scam']}",
            flush=True,
        )

    if changed or (lines and existing_clash != build_clash_yaml(lines)):
        status = gist_patch(routes)
        print(f"GIST_UPDATED http={status} total_lines={len(lines)}", flush=True)


if __name__ == "__main__":
    main()
