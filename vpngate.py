#!/usr/bin/env python3
"""
VPN Gate SSTP 节点检测流水线 (精简版)
=====================================
流程:
  1. 获取 VPN Gate 原始节点
  2. 只保留带 TCP 入口的 SSTP 节点
  3. 去重
  4. 并发调用检测 Worker
  5. 获取并合并优选域名与优选 API (Cloudflare 入口)
  6. 生成 public/data.json + public/index.html + public/nodes.txt
"""

import base64
import csv
import io
import json
import os
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from urllib.parse import quote, urlparse

import requests

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


def _env_float(name, default):
    """读取浮点型环境变量; 值非法时直接失败, 避免安全阈值被静默忽略。"""
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        print(f"[FATAL] 环境变量 {name}={raw!r} 不是合法数字", flush=True)
        sys.exit(1)


# ---------------------------------------------------------------------------
# 配置
# ---------------------------------------------------------------------------
REPO_DIR = os.path.dirname(os.path.abspath(__file__))

VPNGATE_API = os.environ.get("VPNGATE_API", "https://www.vpngate.net/api/iphone/")
VPNGATE_MIRROR = os.environ.get(
    "VPNGATE_MIRROR",
    "https://raw.githubusercontent.com/fdciabdul/Vpngate-Scraper-API/main/json/data.json",
)
WORKER_CHECK_URL = os.environ.get("CHECK_WORKER", "https://你的域名/check?sstp=vpn:vpn@")
CONCURRENCY = max(1, int(os.environ.get("CHECK_CONCURRENCY", "32")))
CHECK_TIMEOUT = float(os.environ.get("CHECK_TIMEOUT", "90"))
MAX_CHECK_NODES = int(os.environ.get("MAX_CHECK_NODES", "0"))
# 成功率下限 (0~1): 成功数/检测总数低于该值则拒绝发布, 保留上一版订阅。
# 默认 0 = 不启用 (与 README 一致)。建议 CI 设 0.2, 只拦灾难性全灭/近全灭。
MIN_SUCCESS_RATIO = _env_float("MIN_SUCCESS_RATIO", 0.0)
HTTP_TIMEOUT = int(os.environ.get("HTTP_TIMEOUT", "60"))
PUBLIC_DIR = os.environ.get("PUBLIC_DIR", os.path.join(REPO_DIR, "public"))
TEMPLATE_HTML = os.path.join(REPO_DIR, "web", "index.html")

DATA_CENTER_ORG_KEYWORDS = [
    "GOOGLE", "AMAZON", "AWS", "MICROSOFT", "OVH", "HETZNER", "DIGITALOCEAN",
    "AKAMAI", "CLOUDFLARE", "FASTLY", "RACKSPACE", "EQUINIX", "LINODE", "VULTR",
    "HURRICANE", "TENCENT", "ALIBABA", "ALIYUN", "LEASWEB",
]
RESIDENTIAL_ORG_KEYWORDS = [
    "NTT EAST", "NTT WEST", "NTT COMMUNICATIONS", "NTT BROADBAND", "KDDI", "DOCOMO",
    "SOFTBANK", "AU COMMUNICATIONS", "J:COM", "JCOM", "OCN", "BIGLOBE",
    "IIJ", "SEIKO", "CLEVER-NET", "AT&T", "COMCAST", "XFINITY", "VERIZON",
    "TELUS", "ROGERS", "BELL CANADA", "VODAFONE", "ORANGE", "DEUTSCHE TELEKOM",
    "BREEZE", "TIM S.P.A", "LIBERO", "FASTWEB", "FREE FRANCE", "BT OPEN",
]

COUNTRY_ZH = {
    "JP": "日本", "KR": "韩国", "US": "美国", "CA": "加拿大", "RU": "俄罗斯",
    "RO": "罗马尼亚", "TH": "泰国", "VN": "越南", "DE": "德国", "FR": "法国",
    "GB": "英国", "UK": "英国", "SG": "新加坡", "TW": "台湾", "HK": "香港",
    "CN": "中国", "AU": "澳大利亚", "NL": "荷兰", "SE": "瑞典", "CH": "瑞士",
    "IT": "意大利", "ES": "西班牙", "PL": "波兰", "IN": "印度", "BR": "巴西",
    "MX": "墨西哥", "ID": "印度尼西亚", "MY": "马来西亚", "PH": "菲律宾",
    "TR": "土耳其", "UA": "乌克兰", "CZ": "捷克", "GR": "希腊", "PT": "葡萄牙",
    "FI": "芬兰", "NO": "挪威", "DK": "丹麦", "IE": "爱尔兰", "BE": "比利时",
    "AT": "奥地利", "HU": "匈牙利", "AR": "阿根廷", "CL": "智利", "CO": "哥伦比亚",
    "NZ": "新西兰", "ZA": "南非", "IL": "以色列", "AE": "阿联酋", "SA": "沙特",
    "EG": "埃及", "HR": "克罗地亚", "BY": "白俄罗斯", "GD": "格林纳达",
    "LV": "拉脱维亚", "EE": "爱沙尼亚", "LT": "立陶宛", "SK": "斯洛伐克",
    "SI": "斯洛文尼亚", "BG": "保加利亚", "RS": "塞尔维亚", "GE": "格鲁吉亚",
    "MD": "摩尔多瓦", "AM": "亚美尼亚", "KZ": "哈萨克斯坦", "UZ": "乌兹别克斯坦",
    "MN": "蒙古", "NP": "尼泊尔", "LK": "斯里兰卡", "MM": "缅甸",
}

# 静态优选域名池
EDGE_HOSTS = [
    h.strip()
    for h in os.environ.get(
        "EDGE_HOSTS",
        "www.giannidelprete.it:443,jellyfin.roddy.eu.cc:443,store.ubi.com:443,cdn.204910.best:443,saas.sin.fan:443,www.leics.police.uk:443,www.shopify.com:443,"
        "saas.072159.xyz:443,tt.78607323.xyz:443,www.mfyx.cn:443,markmonitor.com:443,www.akasantech.com:443,cdn.7zz.cn:443,"
        "www.carousell.sg:443,prizepicks.com:443,constitution.congress.gov:443,www.mastervolt.com:443,login.rockwellautomation.com:443,www.gov.il:443,www.jp.pima.gov:443",
    ).split(",")
    if h.strip()
]

# 优选 API 地址配置 (支持逗号分隔多个，可配置在 GitHub Action Secret / Env 中)
OPTIMAL_API = os.environ.get("OPTIMAL_API", "https://cf.090227.xyz/ct?ips=6&port=443")

NODES_URL = os.environ.get("NODES_URL", "https://xxttao310.github.io/gate/nodes.txt")

# ---------------------------------------------------------------------------
# 日志
# ---------------------------------------------------------------------------
_section = None

def log(section, msg=""):
    global _section
    if section != _section:
        print(f"========== {section} ==========")
        _section = section
    if msg:
        print(msg, flush=True)

def die(msg):
    log("FATAL", f"[失败] {msg}")
    sys.exit(1)

# ---------------------------------------------------------------------------
# 数据抓取
# ---------------------------------------------------------------------------
def fetch_vpngate():
    try:
        log("VPN GATE", f"获取官方 API: {VPNGATE_API}")
        resp = requests.get(VPNGATE_API, timeout=HTTP_TIMEOUT, headers={"User-Agent": "Mozilla/5.0 (compatible; gate-checker)"})
        resp.raise_for_status()
        rows = parse_csv(resp.text)
        if rows:
            log("VPN GATE", f"主源(官方 API) 获取到 {len(rows)} 个原始节点")
            return rows, "vpngate.net/api/iphone"
        raise RuntimeError("官方 API 返回 0 行数据")
    except Exception as exc:
        log("VPN GATE", f"官方 API 获取失败: {exc}")

    try:
        log("VPN GATE", f"回退镜像: {VPNGATE_MIRROR}")
        resp = requests.get(VPNGATE_MIRROR, timeout=HTTP_TIMEOUT, headers={"User-Agent": "Mozilla/5.0"})
        resp.raise_for_status()
        rows = parse_mirror_json(resp.json())
        if rows:
            log("VPN GATE", f"回退源(镜像) 获取到 {len(rows)} 个原始节点")
            return rows, "github-mirror"
    except Exception as exc:
        log("VPN GATE", f"回退镜像也失败: {exc}")
    die("VPN Gate 官方 API 与回退镜像均不可用, 数据源完全失败")

def parse_csv(text):
    lines = [ln for ln in text.splitlines() if ln.strip()]
    header_idx = None
    for i, ln in enumerate(lines):
        if ln.lstrip("#").startswith("HostName"):
            header_idx = i
            break
    if header_idx is None:
        raise RuntimeError("找不到 CSV 表头行 (HostName)")

    header = lines[header_idx].lstrip("#").split(",")
    data_lines = lines[header_idx + 1:]
    idx = {}
    for col in ("hostname", "ip", "countrylong", "countryshort", "openvpn_configdata_base64", "score", "ping", "speed", "uptime", "numvpnsessions"):
        for i, h in enumerate(header):
            if h.strip().lstrip("*").lower() == col:
                idx[col] = i
                break
    if "openvpn_configdata_base64" not in idx:
        for i, h in enumerate(header):
            if "base64" in h.lower():
                idx["openvpn_configdata_base64"] = i
                break
    pos = {
        "hostname": idx.get("hostname", 0),
        "ip": idx.get("ip", 1),
        "countrylong": idx.get("countrylong", 5),
        "countryshort": idx.get("countryshort", 6),
        "openvpn_configdata_base64": idx.get("openvpn_configdata_base64", len(header) - 1),
        "score": idx.get("score"),
        "ping": idx.get("ping"),
        "speed": idx.get("speed"),
        "uptime": idx.get("uptime"),
        "numvpnsessions": idx.get("numvpnsessions"),
    }

    def _num(fields, p):
        if p is None or p >= len(fields):
            return None
        try:
            return float(fields[p].strip())
        except Exception:
            return None

    rows = []
    for ln in data_lines:
        fields = next(csv.reader(io.StringIO(ln)))
        if len(fields) < 7: continue
        host = fields[pos["hostname"]].strip()
        ip = fields[pos["ip"]].strip()
        if not host or not ip: continue
        rows.append({
            "host": host,
            "ip": ip,
            "country_long": fields[pos["countrylong"]].strip(),
            "country_short": fields[pos["countryshort"]].strip(),
            "config_b64": fields[pos["openvpn_configdata_base64"]].strip(),
            "score": _num(fields, pos["score"]),
            "ping": _num(fields, pos["ping"]),
            "speed": _num(fields, pos["speed"]),
            "uptime": _num(fields, pos["uptime"]),
            "sessions": _num(fields, pos["numvpnsessions"]),
        })
    return rows

def parse_mirror_json(data):
    servers = []
    items = data if isinstance(data, list) else [data]
    for item in items:
        if isinstance(item, dict) and isinstance(item.get("servers"), list):
            servers.extend(item["servers"])
        elif isinstance(item, dict):
            servers.append(item)
    rows = []
    for s in servers:
        host = str(s.get("hostname") or s.get("host") or "").strip()
        ip = str(s.get("ip") or "").strip()
        if not host or not ip: continue
        def _mnum(*keys):
            for k in keys:
                v = s.get(k)
                if v is None or v == "":
                    continue
                try:
                    return float(v)
                except Exception:
                    continue
            return None
        rows.append({
            "host": host,
            "ip": ip,
            "country_long": str(s.get("countrylong") or s.get("country_long") or s.get("country") or "").strip(),
            "country_short": str(s.get("countryshort") or s.get("country_short") or "").strip(),
            "config_b64": str(s.get("openvpn_configdata_base64") or s.get("config_b64") or "").strip(),
            "score": _mnum("score", "Score"),
            "ping": _mnum("ping", "Ping"),
            "speed": _mnum("speed", "Speed"),
            "uptime": _mnum("uptime", "Uptime"),
            "sessions": _mnum("numvpnsessions", "NumVpnSessions", "sessions"),
        })
    return rows

# ---------------------------------------------------------------------------
# 优选 API 获取与解析
# ---------------------------------------------------------------------------
def fetch_optimal_api_endpoints(api_urls_str):
    """
    拉取优选 API，解析如: 172.66.1.179:443#CF 电信优选 格式的内容
    提取出纯 'IP:端口' (例如 172.66.1.179:443)
    """
    if not api_urls_str.strip():
        return []
    
    endpoints = []
    urls = [u.strip() for u in api_urls_str.split(",") if u.strip()]
    for url in urls:
        try:
            log("OPTIMAL API", f"请求优选 API: {url}")
            resp = requests.get(url, timeout=15, headers={"User-Agent": "Mozilla/5.0"})
            if resp.status_code == 200:
                lines = resp.text.strip().splitlines()
                count = 0
                for line in lines:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    # 剥离 # 后的备注，提取 IP:端口
                    endpoint = line.split("#")[0].strip()
                    if endpoint:
                        # 补充缺失端口默认 443
                        if ":" not in endpoint:
                            endpoint = f"{endpoint}:443"
                        endpoints.append(endpoint)
                        count += 1
                log("OPTIMAL API", f"成功从 API 获取到 {count} 个优选端点")
            else:
                log("OPTIMAL API", f"API 返回状态码异常: {resp.status_code}")
        except Exception as e:
            log("OPTIMAL API", f"拉取优选 API 失败 ({url}): {e}")
    return endpoints

def get_combined_edge_hosts():
    """
    合并静态优选域名与优选 API 端点
    """
    # 1. 优先读取 HOSTS_ENTRY 或 EDGE_HOSTS
    _entry = os.environ.get("HOSTS_ENTRY", "").strip()
    static_hosts = [e.strip() for e in _entry.split(",") if e.strip()] if _entry else EDGE_HOSTS

    # 2. 拉取优选 API 端点
    api_hosts = fetch_optimal_api_endpoints(OPTIMAL_API)

    # 3. 合并与去重 (保留原始列表顺序)
    combined = []
    seen = set()
    for h in static_hosts + api_hosts:
        if h and h not in seen:
            seen.add(h)
            combined.append(h)

    log("EDGE POOL", f"汇总入口地址池: 静态域名 {len(static_hosts)} 个, API 获取 {len(api_hosts)} 个, 合并有效入口共 {len(combined)} 个")
    return combined if combined else EDGE_HOSTS

# ---------------------------------------------------------------------------
# 筛选 SSTP 节点
# ---------------------------------------------------------------------------
_PROTO_TCP_RE = re.compile(r"^proto\s+(tcp|tcp4|tcp6)\b", re.M)
_REMOTE_RE = re.compile(r"^remote\s+\S+\s+(\d+)", re.M)

def to_sstp_nodes(rows):
    nodes = []
    for r in rows:
        cfg = ""
        if r["config_b64"]:
            try:
                cfg = base64.b64decode(r["config_b64"], validate=False).decode("utf-8", "replace")
            except Exception:
                cfg = ""
        if not _PROTO_TCP_RE.search(cfg): continue
        m = _REMOTE_RE.search(cfg)
        if not m: continue
        port = int(m.group(1))
        if not (1 <= port <= 65535): continue
        host = r["host"]
        if not host.endswith(".opengw.net"):
            host = f"{host}.opengw.net"
        nodes.append({"host": host, "port": port, "ip": r["ip"], "country": r["country_long"], "country_code": r["country_short"],
                      "score": r.get("score"), "ping": r.get("ping"), "speed": r.get("speed"),
                      "uptime": r.get("uptime"), "sessions": r.get("sessions")})
    return nodes

def dedupe(nodes):
    seen = set()
    out = []
    for n in nodes:
        key = (n["host"].lower(), n["port"], "sstp")
        if key in seen: continue
        seen.add(key)
        out.append(n)
    return out

# ---------------------------------------------------------------------------
# 检测 Worker
# ---------------------------------------------------------------------------
def classify_network(host, exit_org, is_datacenter=None):
    if is_datacenter is True: return "datacenter"
    if is_datacenter is False: return "residential"
    org = (exit_org or "").upper()
    if org:
        if any(k in org for k in DATA_CENTER_ORG_KEYWORDS): return "datacenter"
        if any(k in org for k in RESIDENTIAL_ORG_KEYWORDS): return "residential"
    h = host.lower()
    if h.startswith("public-vpn"): return "datacenter"
    if re.match(r"^vpn\d{5,}", h) or re.match(r"^vpnv\d+", h): return "residential"
    return "unknown"

def check_one(node, session):
    url = WORKER_CHECK_URL + quote(f"{node['host']}:{node['port']}", safe="")
    out = dict(node)
    out["protocol"] = "sstp"
    out["link"] = f"sstp://vpn:vpn@{node['host']}:{node['port']}"
    out["status"] = "failed"
    out["checked_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    out["exit"] = None
    out["residential"] = "unknown"
    try:
        r = session.get(url, timeout=CHECK_TIMEOUT, headers={"User-Agent": "Mozilla/5.0 (gate-checker)"})
        if r.status_code != 200:
            out["error"] = f"HTTP {r.status_code}"
            out["worker_error"] = True
            return out
        j = r.json()
        ok = bool(j.get("success"))
        out["success"] = ok
        out["status"] = "success" if ok else "failed"
        out["latency_ms"] = j.get("responseTime")
        out["colo"] = j.get("colo")
        out["error"] = (None if ok else (j.get("error") or j.get("message") or "check failed"))
        exit_info = j.get("exit") or {}
        if exit_info:
            asn = exit_info.get("asn") or {}
            org = asn.get("org") or asn.get("name") or ""
            out["exit"] = {
                "ip": exit_info.get("ip"),
                "country": exit_info.get("country"),
                "country_code": exit_info.get("country_code"),
                "city": exit_info.get("city"),
                "continent": exit_info.get("continent"),
                "asn": asn.get("asn"),
                "org": org,
                "type": asn.get("type"),
                "is_datacenter": exit_info.get("is_datacenter"),
            }
            out["residential"] = classify_network(out["host"], org, exit_info.get("is_datacenter"))
        else:
            out["residential"] = classify_network(out["host"], None, None)
        return out
    except Exception as exc:
        out["error"] = f"{type(exc).__name__}: {exc}"
        out["worker_error"] = True
        return out

def check_all(nodes, session):
    results = []
    with ThreadPoolExecutor(max_workers=CONCURRENCY) as pool:
        futures = [pool.submit(check_one, n, session) for n in nodes]
        for fut in as_completed(futures):
            results.append(fut.result())
    return results

# ---------------------------------------------------------------------------
# 出口声誉 (脏 IP 过滤): ip-api 批量查 proxy/hosting, 判词缓存 REP_TTL_DAYS 天
# 原则: 声誉服务不可用时一律 fail-open (判 unknown), 绝不因新工序误杀整轮发布。
# 硬踢 (dirty, 不进 nodes.txt): 出口国与节点国不一致 (转出口/套娃铁证)。
# 软降 (demote): ip-api 标记 hosting (与机房分类互证), 只影响排序不踢。
# (ip-api 的 proxy 标记对公开 VPN 全池误报, 只记录不作判定; 案底分待 API key 接入。)
# ---------------------------------------------------------------------------
REP_CACHE_PATH = os.environ.get("REPUTATION_CACHE", os.path.join(REPO_DIR, "reputation_cache.json"))
REP_TTL_DAYS = _env_float("REPUTATION_TTL_DAYS", 7.0)
IPAPI_BATCH_URL = os.environ.get("IPAPI_BATCH_URL", "http://ip-api.com/batch?fields=status,query,proxy,hosting,mobile")

def _load_rep_cache():
    try:
        with open(REP_CACHE_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}

def _save_rep_cache(cache):
    try:
        with open(REP_CACHE_PATH, "w", encoding="utf-8") as f:
            json.dump(cache, f, ensure_ascii=False)
    except Exception as exc:
        log("REPUTATION", f"声誉缓存写入失败 (忽略): {exc}")

def _fetch_ipapi(ips):
    """批量查询 ip-api; 返回 {ip: {proxy, hosting, mobile}}; 失败返回 {} (fail-open)。"""
    out = {}
    for i in range(0, len(ips), 100):
        chunk = ips[i:i + 100]
        try:
            r = requests.post(IPAPI_BATCH_URL, json=chunk, timeout=30,
                              headers={"User-Agent": "Mozilla/5.0 (gate-checker)"})
            r.raise_for_status()
            for item in r.json():
                if isinstance(item, dict) and item.get("status") == "success" and item.get("query"):
                    out[item["query"]] = {
                        "proxy": bool(item.get("proxy")),
                        "hosting": bool(item.get("hosting")),
                        "mobile": bool(item.get("mobile")),
                    }
        except Exception as exc:
            log("REPUTATION", f"ip-api 批量查询失败 (本批跳过, fail-open): {exc}")
    return out

def apply_reputation(results):
    """给 success 节点标注 rep = {verdict: clean|dirty|unknown, reasons: [...]}。"""
    cache = _load_rep_cache()
    now = time.time()
    ttl = REP_TTL_DAYS * 86400
    targets = [r for r in results if r.get("success")]
    need = []
    seen = set()
    for n in targets:
        ip = (n.get("exit") or {}).get("ip") or n.get("ip")
        if not ip or ip in seen:
            continue
        seen.add(ip)
        ent = cache.get(ip)
        if not (isinstance(ent, dict) and now - float(ent.get("ts") or 0) < ttl):
            need.append(ip)
    fresh = _fetch_ipapi(need) if need else {}
    for ip, flags in fresh.items():
        cache[ip] = {"ts": now, **flags}
    if fresh:
        _save_rep_cache(cache)
    log("REPUTATION", f"声誉查询: 出口 IP {len(seen)} 个, 新查 {len(need)} 个, 命中 {len(fresh)} 个")

    dirty = 0
    for n in targets:
        exit_info = n.get("exit") or {}
        ip = exit_info.get("ip") or n.get("ip")
        reasons = []
        flags = cache.get(ip) if ip else None
        if not (isinstance(flags, dict) and now - float(flags.get("ts") or 0) < ttl):
            flags = None
        # 信号 1: 出口国 != 节点国 (转出口/套娃), 用现有数据判, 不依赖外部接口
        ec = (exit_info.get("country_code") or "").upper()
        nc = (n.get("country_code") or "").upper()
        if ec and nc and ec != nc:
            reasons.append("country_mismatch")
        # 注: ip-api 的 proxy 标记对 VPN Gate 不可用作硬踢依据 —— 全池都是公开 VPN
        # 端点, 实测连干净的韩国住宅节点也被标 proxy (2026-12-05 冒烟测试), 会误杀全池。
        # proxy 只记录在 rep 里供参考; 真正的案底分 (Scamalytics/AbuseIPDB) 需 API key,
        # 以后接入时在此追加信号即可。硬踢只认信号 1 这类铁证。
        if reasons:
            n["rep"] = {"verdict": "dirty", "reasons": reasons}
            dirty += 1
            continue
        if flags is None:
            n["rep"] = {"verdict": "unknown", "reasons": []}
        elif flags.get("hosting"):
            n["rep"] = {"verdict": "clean", "reasons": ["ipapi_hosting_demote"]}
        else:
            n["rep"] = {"verdict": "clean", "reasons": []}
        if flags:
            n["rep"]["proxy"] = bool(flags.get("proxy"))
            n["rep"]["hosting"] = bool(flags.get("hosting"))
            n["rep"]["mobile"] = bool(flags.get("mobile"))
    log("REPUTATION", f"声誉判定: 硬踢 dirty {dirty} 个 (不进订阅)")

# ---------------------------------------------------------------------------
# 生成数据
# ---------------------------------------------------------------------------

def _node_rank(n):
    """统一排序: 住宅 > 干净 > 人少 (会话数低) > 带宽大 (Speed) > 握手延迟低。"""
    res_rank = {"residential": 0, "unknown": 1, "datacenter": 2}.get(n.get("residential"), 1)
    rep = n.get("rep") or {}
    verdict = rep.get("verdict") or "unknown"
    rep_rank = {"clean": 0, "unknown": 1, "dirty": 2}.get(verdict, 1)
    if rep.get("reasons") and "ipapi_hosting_demote" in rep["reasons"]:
        rep_rank = max(rep_rank, 1)
    sessions = n.get("sessions")
    sessions_key = sessions if isinstance(sessions, (int, float)) else 10 ** 9
    speed = n.get("speed")
    speed_key = -(speed if isinstance(speed, (int, float)) else 0)
    latency = n.get("latency_ms")
    latency_key = latency if isinstance(latency, (int, float)) else 10 ** 9
    return (res_rank, rep_rank, sessions_key, speed_key, latency_key, n.get("host") or "")

def build_outputs(results, raw_count, sstp_count, source, duration_s=None):
    available = [r for r in results if r.get("success")]
    countries = {}
    for n in available:
        c = n["country"] or "未知"
        countries.setdefault(c, {"code": n["country_code"] or "?", "nodes": []})["nodes"].append(n)

    stats = {
        "raw_nodes": raw_count,
        "sstp_nodes": sstp_count,
        "checked": len(results),
        "success": len(available),
        "failed": len(results) - len(available),
        "countries": len(countries),
        "residential_est": sum(1 for n in available if n["residential"] == "residential"),
        "datacenter_est": sum(1 for n in available if n["residential"] == "datacenter"),
        "dirty_kicked": sum(1 for n in available if (n.get("rep") or {}).get("verdict") == "dirty"),
    }
    by_country = {}
    for name, grp in countries.items():
        grp["count"] = len(grp["nodes"])
        grp["residential"] = sum(1 for n in grp["nodes"] if n["residential"] == "residential")
        grp["datacenter"] = sum(1 for n in grp["nodes"] if n["residential"] == "datacenter")
        grp["nodes"].sort(key=_node_rank)
        grp["name"] = name
        by_country[name] = grp

    data = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "source": source,
        "duration_s": duration_s,
        "stats": stats,
        "countries": by_country,
        "available": available,
    }
    return data

def build_nodes_text(data, edge_hosts):
    """
    生成纯节点行版本 (无注释): 每行 = 入口地址#名字$sstp://...
    """
    countries = data["countries"]
    edge = edge_hosts
    lines = []
    idx = 0
    ordered = sorted(countries.items(), key=lambda kv: (-int(kv[1].get("count") or 0), str(kv[1].get("code") or kv[0])))
    for cname, grp in ordered:
        code = str(grp.get("code") or "?").upper()
        zh = COUNTRY_ZH.get(code) or (code if code and code != "?" else cname)
        nodes = sorted(
            (n for n in grp["nodes"] if (n.get("rep") or {}).get("verdict") != "dirty"),
            key=_node_rank,
        )
        res_nodes = [n for n in nodes if n.get("residential") == "residential"]
        dc_nodes = [n for n in nodes if n.get("residential") == "datacenter"]
        unk_nodes = [n for n in nodes if n.get("residential") not in ("residential", "datacenter")]
        for i, n in enumerate(res_nodes, 1):
            entry = edge[idx % len(edge)]
            idx += 1
            lines.append(f"{entry}#{zh}-住宅-{i:02d}$sstp://vpn:vpn@{n['host']}:{n['port']}")
        for i, n in enumerate(dc_nodes, 1):
            entry = edge[idx % len(edge)]
            idx += 1
            lines.append(f"{entry}#{zh}-机房-{i:02d}$sstp://vpn:vpn@{n['host']}:{n['port']}")
        for i, n in enumerate(unk_nodes, 1):
            entry = edge[idx % len(edge)]
            idx += 1
            lines.append(f"{entry}#{zh}-未知-{i:02d}$sstp://vpn:vpn@{n['host']}:{n['port']}")
    return "\n".join(lines) + "\n"

def write_outputs(data, edge_hosts):
    os.makedirs(PUBLIC_DIR, exist_ok=True)
    data_path = os.path.join(PUBLIC_DIR, "data.json")
    with open(data_path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1)

    html_path = os.path.join(PUBLIC_DIR, "index.html")
    if os.path.exists(TEMPLATE_HTML):
        with open(TEMPLATE_HTML, "r", encoding="utf-8") as f:
            html = f.read()
    else:
        html = (
            "<html><head><meta charset='utf-8'><title>VPN Gate SSTP 节点</title></head>"
            "<body><h1>VPN Gate SSTP 节点</h1><pre id='out'></pre></body>"
            "<script>fetch('data.json').then(r=>r.json()).then(d=>out.textContent=JSON.stringify(d.stats)).catch(e=>out.textContent='加载失败:'+e)</script></html>"
        )
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html)

    nodes_path = os.path.join(PUBLIC_DIR, "nodes.txt")
    with open(nodes_path, "w", encoding="utf-8") as f:
        f.write(build_nodes_text(data, edge_hosts))

    return data_path, html_path, nodes_path

# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def _rel(path):
    """日志用的相对路径; 跨盘/跨挂载点时退回绝对路径, 绝不让日志抛异常。"""
    try:
        return os.path.relpath(path, REPO_DIR)
    except Exception:
        return path

def main():
    session = requests.Session()
    rows, source = fetch_vpngate()
    raw_count = len(rows)
    if raw_count == 0:
        die("VPN Gate 返回 0 个原始节点 (数据源异常, 不允许生成空结果)")

    sstp_nodes = to_sstp_nodes(rows)
    sstp_count = len(sstp_nodes)
    if sstp_count == 0:
        die(f"从 {raw_count} 个原始节点中没有解析出任何 SSTP(TCP) 节点 — 数据格式可能已变化, 需要人工适配")
    uniq = dedupe(sstp_nodes)

    if MAX_CHECK_NODES > 0:
        uniq = uniq[:MAX_CHECK_NODES]

    log("VPN GATE", f"获取原始节点: {raw_count}")
    log("VPN GATE", f"SSTP 节点: {sstp_count}")
    log("VPN GATE", f"去重后: {len(uniq)}")

    log("CLOUDFLARE WORKER", f"提交检测: {len(uniq)} (并发 {CONCURRENCY}, 单请求超时 {CHECK_TIMEOUT}s)")
    t0 = time.time()
    results = check_all(uniq, session)
    elapsed = time.time() - t0

    success = [r for r in results if r.get("success")]
    failed = [r for r in results if not r.get("success")]
    worker_errors = [r for r in failed if r.get("worker_error")]

    log("CLOUDFLARE WORKER", f"检测成功: {len(success)}")
    log("CLOUDFLARE WORKER", f"检测失败: {len(failed)}" + (f" (其中 Worker 异常 {len(worker_errors)})" if worker_errors else ""))
    log("CLOUDFLARE WORKER", f"耗时: {elapsed:.1f}s")

    # ------------------------------------------------------------------
    # 发布闸门: 宁可本次失败、保留上一版好数据, 也绝不发布空/劣质订阅。
    # 三个闸门都在 write_outputs() 之前, die() 以非零码退出, 让 workflow 这一步明确失败。
    # ------------------------------------------------------------------
    checked = len(uniq)
    success_ratio = (len(success) / checked) if checked else 0.0

    # 闸门 1 (专用报错): 检测服务本身不可用, 与"节点全挂"区分开, 便于快速定位
    if checked and not success and len(worker_errors) == checked:
        die("Worker 全部请求异常, 检测服务不可用 — 本次运行判定失败 (不生成空结果)")

    # 闸门 2 (硬闸): 只要检测了节点却一个都没成功, 无论失败原因是什么, 一律不发布
    if checked and not success:
        die(
            f"检测 {checked} 个节点全部失败 (其中 Worker 异常 {len(worker_errors)} 个) "
            "— 拒绝发布空结果, 保留上一版订阅"
        )

    # 闸门 3 (成功率下限): 全灭之外的"近全灭"也拦掉, 阈值由 MIN_SUCCESS_RATIO 控制
    if checked and MIN_SUCCESS_RATIO > 0 and success_ratio < MIN_SUCCESS_RATIO:
        die(
            f"成功率 {success_ratio:.1%} ({len(success)}/{checked}) "
            f"低于阈值 {MIN_SUCCESS_RATIO:.1%} — 拒绝发布, 保留上一版订阅"
        )

    log(
        "RESULT",
        f"成功率: {success_ratio:.1%} ({len(success)}/{checked})"
        + (f" (阈值 {MIN_SUCCESS_RATIO:.1%})" if MIN_SUCCESS_RATIO > 0 else " (成功率阈值未启用)"),
    )

    apply_reputation(results)

    data = build_outputs(results, raw_count, sstp_count, source, duration_s=round(elapsed, 1))
    log("RESULT", f"可用节点: {len(success)}")
    log("RESULT", f"国家数量: {data['stats']['countries']}")

    # 动态拉取 API 并与静态优选域名混合
    edge_hosts = get_combined_edge_hosts()

    data_path, html_path, nodes_path = write_outputs(data, edge_hosts)
    log("WEBSITE", f"生成 {_rel(data_path)}")
    log("WEBSITE", f"生成 {_rel(html_path)}")
    log("WEBSITE", f"生成 {_rel(nodes_path)}")
    log("USAGE", f"自动轮换: 把 {NODES_URL} 填入 edgetunnel 后台「自定义优选IP」框 (一次配置, 之后自动更新)")
    log("WEBSITE", "完成 (GitHub Pages 部署由 workflow 执行)")

if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as exc:
        die(f"程序异常: {type(exc).__name__}: {exc}")
