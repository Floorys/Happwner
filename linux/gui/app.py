#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Happwner Desktop Client for Linux
Native GTK4 + Libadwaita client for Happ and v2RayTun subscription links.
Supports decryption, link conversion, bridge HTTP proxy, interactive server selection,
and selective downloading of server JSON configurations.
"""

import os
import sys
import json
import copy
import random
import string
import shutil
import threading
import subprocess
import urllib.parse
import base64
import re
from pathlib import Path

import gi
gi.require_version('Gtk', '4.0')
gi.require_version('Adw', '1')
from gi.repository import Gtk, Adw, GLib, Gio, Gdk

APP_ID = "com.happwner.desktop"
APP_NAME = "Happwner"
APP_VERSION = "1.5.0 (Linux)"
CONFIG_DIR = Path.home() / ".config" / "happwner"
HISTORY_FILE = CONFIG_DIR / "history.json"
SETTINGS_FILE = CONFIG_DIR / "settings.json"

DEFAULT_SETTINGS = {
    "bridge_port": 8166,
    "auto_start_bridge": False,
    "preferred_json_mode": "auto",  # auto, singbox, xray, servers
    "preferred_ua": "v2raytun/android",
    "theme": "dark",
    "hwid": ""
}

UA_PRESETS = [
    ("v2raytun/android · рекомендуется", "v2raytun/android"),
    ("Happ/4.6.0", "Happ/4.6.0"),
    ("INCY/3.7.0", "INCY/3.7.0"),
    ("Пользовательский User-Agent", "custom"),
]

def find_hpwnr_bin():
    """Locate the hpwnr binary."""
    if "HPWNR_BIN" in os.environ and os.path.exists(os.environ["HPWNR_BIN"]):
        return os.environ["HPWNR_BIN"]
    
    base_dir = Path(__file__).resolve().parent.parent
    local_candidates = [
        base_dir / "core" / "target" / "release" / "hpwnr",
        base_dir / "bin" / "hpwnr",
        base_dir / "hpwnr",
    ]
    for cand in local_candidates:
        if cand.exists() and os.access(cand, os.X_OK):
            return str(cand)

    which_path = shutil.which("hpwnr")
    if which_path:
        return which_path

    return str(base_dir / "core" / "target" / "release" / "hpwnr")


# --- Server Parsing & Selective Filtering Functions ---

def safe_b64decode(s):
    """Safely decode base64 string handling padding, urlsafe chars, and errors."""
    if not s:
        return ""
    s = s.strip()
    padded = s + "=" * (-len(s) % 4)
    return base64.b64decode(padded.replace("-", "+").replace("_", "/")).decode("utf-8", errors="ignore")


def parse_host_port(endpoint, default_port=443):
    """Extract (host, port) from endpoint string, handling IPv6 brackets and fallback port."""
    endpoint = endpoint.strip()
    if endpoint.startswith("["):
        idx = endpoint.rfind("]:")
        if idx != -1:
            try:
                return endpoint[1:idx], int(endpoint[idx + 2:])
            except (ValueError, TypeError):
                return endpoint[1:idx], default_port
        return endpoint.strip("[]"), default_port
    if ":" in endpoint:
        parts = endpoint.rsplit(":", 1)
        try:
            return parts[0], int(parts[1])
        except (ValueError, TypeError):
            return parts[0], default_port
    return endpoint, default_port


def uri_to_singbox_outbound(line):
    """
    Convert any proxy URI (vless, vmess, trojan, ss, hy2, tuic, socks, http, wg)
    into a valid, clean Sing-Box proxy outbound JSON dictionary.
    """
    line = line.strip()
    if not line:
        return None
    proto = line.split("://", 1)[0].lower() if "://" in line else "proxy"
    rest = line.split("://", 1)[1] if "://" in line else line

    tag = ""
    if "#" in rest:
        body, frag = rest.split("#", 1)
        tag = urllib.parse.unquote(frag).strip()
    else:
        body = rest

    # 1. VMess Base64 JSON
    if proto == "vmess":
        try:
            decoded = safe_b64decode(body)
            if decoded.startswith("{"):
                v = json.loads(decoded)
                srv = v.get("add", "")
                try:
                    port = int(v.get("port", 443))
                except (ValueError, TypeError):
                    port = 443
                server_tag = tag or v.get("ps", "") or f"VMESS {srv}:{port}"
                ob = {
                    "type": "vmess",
                    "tag": server_tag,
                    "server": srv,
                    "server_port": port,
                    "uuid": str(v.get("id", "")),
                    "security": v.get("scy") or "auto",
                    "alter_id": int(v.get("aid", 0))
                }
                if (v.get("tls") or "").lower() in ("tls", "reality"):
                    tls_obj = {
                        "enabled": True,
                        "server_name": v.get("sni") or v.get("host") or srv,
                        "insecure": False
                    }
                    if v.get("fp"):
                        tls_obj["utls"] = {"enabled": True, "fingerprint": v["fp"]}
                    if v.get("alpn"):
                        tls_obj["alpn"] = [a.strip() for a in v["alpn"].split(",") if a.strip()]
                    ob["tls"] = tls_obj

                net = (v.get("net") or "tcp").lower()
                if net in ("ws", "grpc", "http", "h2", "httpupgrade"):
                    t_obj = {"type": net}
                    if net == "ws":
                        if v.get("path"):
                            t_obj["path"] = v["path"]
                        if v.get("host"):
                            t_obj["headers"] = {"Host": v["host"]}
                    elif net == "grpc":
                        if v.get("path"):
                            t_obj["service_name"] = v["path"]
                    elif net in ("http", "h2"):
                        if v.get("path"):
                            t_obj["path"] = v["path"]
                        if v.get("host"):
                            t_obj["host"] = [h.strip() for h in v["host"].split(",") if h.strip()]
                    elif net == "httpupgrade":
                        t_obj["path"] = v.get("path") or "/"
                        if v.get("host"):
                            t_obj["host"] = v["host"]
                    ob["transport"] = t_obj
                return ob
        except Exception:
            pass

    # Standard URI structure: [userinfo@]host[:port][?query]
    query_str = ""
    if "?" in body:
        main_part, query_str = body.split("?", 1)
    else:
        main_part = body

    q = urllib.parse.parse_qs(query_str)
    def q_get(k, default=""):
        v = q.get(k)
        return v[0] if v else default

    userinfo = ""
    hostport = main_part
    if "@" in main_part:
        userinfo, hostport = main_part.split("@", 1)

    host, port = parse_host_port(hostport)
    server_tag = tag or f"{proto.upper()} {host}:{port}"

    # 2. VLESS
    if proto == "vless":
        ob = {
            "type": "vless",
            "tag": server_tag,
            "server": host,
            "server_port": port,
            "uuid": userinfo
        }
        flow = q_get("flow")
        if flow:
            ob["flow"] = flow
        sec = q_get("security", "").lower()
        if sec in ("tls", "reality"):
            sni = q_get("sni") or q_get("peer") or host
            insecure = q_get("insecure") in ("1", "true") or q_get("allowInsecure") in ("1", "true")
            tls_obj = {
                "enabled": True,
                "server_name": sni,
                "insecure": insecure
            }
            fp = q_get("fp")
            if fp:
                tls_obj["utls"] = {"enabled": True, "fingerprint": fp}
            alpn = q_get("alpn")
            if alpn:
                tls_obj["alpn"] = [a.strip() for a in alpn.split(",") if a.strip()]
            if sec == "reality":
                tls_obj["reality"] = {
                    "enabled": True,
                    "public_key": q_get("pbk"),
                    "short_id": q_get("sid", "")
                }
            ob["tls"] = tls_obj

        tr_type = q_get("type", "tcp").lower()
        if tr_type in ("ws", "grpc", "http", "h2", "httpupgrade"):
            t_obj = {"type": tr_type}
            if tr_type == "ws":
                if q_get("path"):
                    t_obj["path"] = q_get("path")
                if q_get("host"):
                    t_obj["headers"] = {"Host": q_get("host")}
            elif tr_type == "grpc":
                sn = q_get("serviceName") or q_get("path")
                if sn:
                    t_obj["service_name"] = sn
            elif tr_type in ("http", "h2"):
                if q_get("path"):
                    t_obj["path"] = q_get("path")
                if q_get("host"):
                    t_obj["host"] = [h.strip() for h in q_get("host").split(",") if h.strip()]
            elif tr_type == "httpupgrade":
                t_obj["path"] = q_get("path") or "/"
                if q_get("host"):
                    t_obj["host"] = q_get("host")
            ob["transport"] = t_obj
        return ob

    # 3. Trojan
    elif proto == "trojan":
        ob = {
            "type": "trojan",
            "tag": server_tag,
            "server": host,
            "server_port": port,
            "password": urllib.parse.unquote(userinfo)
        }
        sni = q_get("sni") or q_get("peer") or host
        insecure = q_get("insecure") in ("1", "true") or q_get("allowInsecure") in ("1", "true")
        tls_obj = {
            "enabled": True,
            "server_name": sni,
            "insecure": insecure
        }
        fp = q_get("fp")
        if fp:
            tls_obj["utls"] = {"enabled": True, "fingerprint": fp}
        alpn = q_get("alpn")
        if alpn:
            tls_obj["alpn"] = [a.strip() for a in alpn.split(",") if a.strip()]
        ob["tls"] = tls_obj

        tr_type = q_get("type", "tcp").lower()
        if tr_type in ("ws", "grpc", "http", "h2"):
            t_obj = {"type": tr_type}
            if tr_type == "ws":
                if q_get("path"):
                    t_obj["path"] = q_get("path")
                if q_get("host"):
                    t_obj["headers"] = {"Host": q_get("host")}
            elif tr_type == "grpc":
                sn = q_get("serviceName") or q_get("path")
                if sn:
                    t_obj["service_name"] = sn
            ob["transport"] = t_obj
        return ob

    # 4. Shadowsocks
    elif proto in ("ss", "shadowsocks"):
        method = "chacha20-ietf-poly1305"
        password = ""
        plugin = q_get("plugin")
        plugin_opts = ""
        if plugin and ";" in plugin:
            plugin, plugin_opts = plugin.split(";", 1)

        if userinfo:
            try:
                dec_u = safe_b64decode(userinfo)
                if ":" in dec_u:
                    method, password = dec_u.split(":", 1)
                else:
                    password = dec_u or userinfo
            except Exception:
                if ":" in userinfo:
                    method, password = userinfo.split(":", 1)
                else:
                    password = userinfo
        else:
            try:
                dec_main = safe_b64decode(main_part)
                if "@" in dec_main:
                    u_part, hp_part = dec_main.split("@", 1)
                    host, port = parse_host_port(hp_part, default_port=8388)
                    if ":" in u_part:
                        method, password = u_part.split(":", 1)
                    else:
                        password = u_part
            except Exception:
                pass

        ob = {
            "type": "shadowsocks",
            "tag": server_tag,
            "server": host,
            "server_port": port,
            "method": method,
            "password": password
        }
        if plugin:
            ob["plugin"] = plugin
            if plugin_opts:
                ob["plugin_opts"] = plugin_opts
        return ob

    # 5. Hysteria 2
    elif proto in ("hy2", "hysteria2"):
        ob = {
            "type": "hysteria2",
            "tag": server_tag,
            "server": host,
            "server_port": port,
            "password": urllib.parse.unquote(userinfo),
            "tls": {
                "enabled": True,
                "server_name": q_get("sni") or host,
                "insecure": q_get("insecure") in ("1", "true")
            }
        }
        alpn = q_get("alpn")
        if alpn:
            ob["tls"]["alpn"] = [a.strip() for a in alpn.split(",") if a.strip()]
        obfs = q_get("obfs")
        if obfs:
            ob["obfs"] = {
                "type": obfs,
                "password": q_get("obfs-password") or ""
            }
        return ob

    # 6. TUIC
    elif proto == "tuic":
        ob = {
            "type": "tuic",
            "tag": server_tag,
            "server": host,
            "server_port": port,
            "uuid": userinfo.split(":", 1)[0] if ":" in userinfo else userinfo,
            "password": userinfo.split(":", 1)[1] if ":" in userinfo else "",
            "congestion_control": q_get("congestion_control") or "bbr",
            "tls": {
                "enabled": True,
                "server_name": q_get("sni") or host
            }
        }
        alpn = q_get("alpn")
        if alpn:
            ob["tls"]["alpn"] = [a.strip() for a in alpn.split(",") if a.strip()]
        return ob

    # 7. SOCKS
    elif proto in ("socks", "socks5"):
        ob = {
            "type": "socks",
            "tag": server_tag,
            "server": host,
            "server_port": port
        }
        if userinfo:
            parts = userinfo.split(":", 1)
            ob["username"] = urllib.parse.unquote(parts[0])
            if len(parts) > 1:
                ob["password"] = urllib.parse.unquote(parts[1])
        return ob

    # 8. HTTP
    elif proto in ("http", "https"):
        ob = {
            "type": "http",
            "tag": server_tag,
            "server": host,
            "server_port": port
        }
        if userinfo:
            parts = userinfo.split(":", 1)
            ob["username"] = urllib.parse.unquote(parts[0])
            if len(parts) > 1:
                ob["password"] = urllib.parse.unquote(parts[1])
        if proto == "https":
            ob["tls"] = {"enabled": True, "server_name": q_get("sni") or host}
        return ob

    # 9. WireGuard
    elif proto in ("wireguard", "wg"):
        ob = {
            "type": "wireguard",
            "tag": server_tag,
            "server": host,
            "server_port": port,
            "private_key": userinfo,
            "peer_public_key": q_get("publickey") or q_get("pbk"),
            "local_address": [q_get("address")] if q_get("address") else ["10.0.0.2/32"]
        }
        if q_get("reserved"):
            try:
                ob["reserved"] = [int(x) for x in q_get("reserved").split(",")]
            except Exception:
                pass
        return ob

    # 10. Fallback for any other protocol
    return {
        "type": proto.lower(),
        "tag": server_tag,
        "server": host,
        "server_port": port
    }


def parse_single_uri(line):
    """Parse a single proxy URI into protocol, remarks/tag, endpoint, clean URI, and JSON outbound."""
    line = line.strip()
    if not line:
        return None
    proto = line.split("://", 1)[0].lower() if "://" in line else "proxy"
    rest = line.split("://", 1)[1] if "://" in line else line
    name = ""
    endpoint = ""

    if "#" in rest:
        body, frag = rest.split("#", 1)
        name = urllib.parse.unquote(frag).strip()
    else:
        body = rest

    if proto == "vmess":
        try:
            padded = body + "=" * (-len(body) % 4)
            vdata = json.loads(base64.b64decode(padded.replace("-", "+").replace("_", "/")).decode("utf-8", errors="ignore"))
            name = name or vdata.get("ps", "")
            endpoint = f"{vdata.get('add', '')}:{vdata.get('port', '')}"
        except Exception:
            pass
    elif "@" in body:
        at_part = body.split("@", 1)[1]
        endpoint = at_part.split("?")[0].split("/")[0]
    else:
        endpoint = body.split("?")[0].split("/")[0]

    if not name:
        name = f"{proto.upper()} {endpoint}"

    outbound = uri_to_singbox_outbound(line)
    if outbound and not outbound.get("tag"):
        outbound["tag"] = name

    return {
        "proto": proto.upper(),
        "name": name,
        "endpoint": endpoint,
        "uri": line,
        "selected": True,
        "outbound": outbound
    }


def process_hpwnr_output(stdout, stderr):
    """
    Cleans up stdout and stderr from hpwnr execution.
    If hpwnr wrote output to a file (indicated by 'saved to: <filename>' in stderr),
    automatically read that file into stdout and strip the message from stderr.
    """
    stdout = stdout or ""
    stderr = stderr or ""

    m = re.search(r"saved to:\s*([^\r\n]+)", stderr)
    if m:
        saved_path = m.group(1).strip()
        stderr = re.sub(r"saved to:\s*[^\r\n]+(\r?\n)?", "", stderr).strip()

        paths_to_check = [
            Path(saved_path),
            Path.cwd() / saved_path,
            Path.home() / saved_path,
        ]
        for p in paths_to_check:
            if p.is_file():
                try:
                    with open(p, "r", encoding="utf-8", errors="replace") as f:
                        file_content = f.read()
                    if file_content:
                        stdout = file_content
                    break
                except Exception:
                    pass

    return stdout, stderr


def is_html_content(content):
    """Check if the string content looks like an HTML document rather than proxy configs."""
    if not content or not isinstance(content, str):
        return False
    lower = content.strip().lower()
    return (
        lower.startswith("<!doctype html")
        or lower.startswith("<html")
        or "<html" in lower[:500]
        or "<head" in lower[:500]
        or "</html>" in lower
    )


def parse_servers_from_data(json_str, uris_str):
    """
    Extract individual proxy servers from both JSON config and URIs text.
    Returns a unified list of server dictionaries with complete JSON outbounds.
    """
    servers = []

    # 1. Parse URIs
    uri_items = []
    if uris_str:
        for line in uris_str.splitlines():
            item = parse_single_uri(line)
            if item:
                uri_items.append(item)

    # 2. Parse JSON
    json_data = None
    try:
        if json_str and json_str.strip():
            json_data = json.loads(json_str)
    except Exception:
        pass

    json_outbounds = []
    if isinstance(json_data, dict) and "outbounds" in json_data and isinstance(json_data["outbounds"], list):
        for ob in json_data["outbounds"]:
            if not isinstance(ob, dict):
                continue
            t = (ob.get("type") or ob.get("protocol") or "").lower()
            if t in ("direct", "block", "dns", "selector", "urltest", "freedom", "blackhole"):
                continue
            tag = ob.get("tag", "")
            endpoint = f"{ob.get('server', '')}:{ob.get('server_port', '')}"
            if not endpoint or endpoint == ":":
                # Check xray settings format
                vnext = ob.get("settings", {}).get("vnext", [])
                if vnext and isinstance(vnext, list) and len(vnext) > 0:
                    endpoint = f"{vnext[0].get('address', '')}:{vnext[0].get('port', '')}"
            json_outbounds.append({
                "proto": t.upper(),
                "name": tag,
                "endpoint": endpoint,
                "outbound": ob,
                "selected": True,
                "uri": ""
            })
    elif isinstance(json_data, list):
        for i, item in enumerate(json_data):
            if isinstance(item, dict):
                # Case A: Item is a full profile config (has remarks, or outbounds array, or routing)
                if "remarks" in item or ("outbounds" in item and isinstance(item["outbounds"], list)):
                    remarks = item.get("remarks") or item.get("tag") or f"Сервер {i+1}"
                    proto = "XRAY"
                    endpoint = ""
                    primary_ob = None
                    for ob in item.get("outbounds", []):
                        if not isinstance(ob, dict):
                            continue
                        p = (ob.get("protocol") or ob.get("type") or "").lower()
                        if p in ("direct", "block", "dns", "freedom", "blackhole"):
                            continue
                        primary_ob = ob
                        proto = p.upper()
                        vnext = ob.get("settings", {}).get("vnext", [])
                        if vnext and isinstance(vnext, list) and len(vnext) > 0:
                            endpoint = f"{vnext[0].get('address', '')}:{vnext[0].get('port', '')}"
                        elif ob.get("server"):
                            endpoint = f"{ob.get('server', '')}:{ob.get('server_port', '')}"
                        elif ob.get("settings", {}).get("servers"):
                            srvs = ob.get("settings", {}).get("servers", [])
                            if srvs:
                                endpoint = f"{srvs[0].get('address', '')}:{srvs[0].get('port', '')}"
                        break
                    
                    if not endpoint and "routing" in item and item["routing"].get("balancers"):
                        proto = "SMART"
                        endpoint = "Балансировщик"

                    json_outbounds.append({
                        "proto": proto,
                        "name": remarks,
                        "endpoint": endpoint,
                        "outbound": primary_ob or item,
                        "full_config": item,
                        "selected": True,
                        "uri": ""
                    })
                else:
                    # Case B: Item is a single outbound dict
                    t = (item.get("type") or item.get("protocol") or "").lower()
                    tag = item.get("tag", "") or item.get("remarks", "")
                    endpoint = f"{item.get('server', '')}:{item.get('server_port', '')}"
                    json_outbounds.append({
                        "proto": t.upper() or "PROXY",
                        "name": tag or f"Сервер {i+1}",
                        "endpoint": endpoint,
                        "outbound": item,
                        "full_config": None,
                        "selected": True,
                        "uri": ""
                    })
            elif isinstance(item, str):
                u_item = parse_single_uri(item)
                if u_item and not any(u["uri"] == item for u in uri_items):
                    uri_items.append(u_item)

    # 3. Merge by count or matching tags
    if json_outbounds and len(json_outbounds) == len(uri_items):
        for i, job in enumerate(json_outbounds):
            servers.append({
                "id": i,
                "name": job["name"] or uri_items[i]["name"],
                "proto": job["proto"] or uri_items[i]["proto"],
                "endpoint": job["endpoint"] or uri_items[i]["endpoint"],
                "uri": uri_items[i]["uri"],
                "outbound": job["outbound"] or uri_items[i].get("outbound"),
                "full_config": job.get("full_config"),
                "selected": True
            })
    elif uri_items and json_outbounds:
        for i, u in enumerate(uri_items):
            matching_job = next((job for job in json_outbounds if job["name"] == u["name"]), None)
            servers.append({
                "id": i,
                "name": u["name"],
                "proto": (matching_job["proto"] if matching_job else u["proto"]),
                "endpoint": (matching_job["endpoint"] if matching_job else u["endpoint"]),
                "uri": u["uri"],
                "outbound": (matching_job["outbound"] if matching_job else u.get("outbound")),
                "full_config": matching_job.get("full_config") if matching_job else None,
                "selected": True
            })
    elif json_outbounds:
        for i, job in enumerate(json_outbounds):
            servers.append({
                "id": i,
                "name": job["name"] or f"Сервер {i+1}",
                "proto": job["proto"],
                "endpoint": job["endpoint"],
                "uri": job.get("uri", ""),
                "outbound": job["outbound"],
                "full_config": job.get("full_config"),
                "selected": True
            })
    elif uri_items:
        for i, u in enumerate(uri_items):
            servers.append({
                "id": i,
                "name": u["name"],
                "proto": u["proto"],
                "endpoint": u["endpoint"],
                "uri": u["uri"],
                "outbound": u.get("outbound"),
                "full_config": None,
                "selected": True
            })

    return servers


def build_filtered_uris(servers):
    """Return newline-separated string of URIs for all selected servers."""
    return "\n".join([s["uri"] for s in servers if s.get("selected", True) and s.get("uri")])


def generate_singbox_config(outbounds):
    """Wrap outbounds into a complete, valid Sing-Box config with selectors and routing."""
    tag_list = [ob.get("tag") for ob in outbounds if isinstance(ob, dict) and ob.get("tag")]
    config = {
        "log": {
            "level": "info",
            "timestamp": True
        },
        "dns": {
            "servers": [
                {
                    "tag": "dns-remote",
                    "address": "https://1.1.1.1/dns-query",
                    "detour": "select" if tag_list else "direct"
                },
                {
                    "tag": "dns-direct",
                    "address": "local",
                    "detour": "direct"
                }
            ]
        },
        "inbounds": [
            {
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": 2080
            }
        ],
        "outbounds": [
            {
                "type": "selector",
                "tag": "select",
                "outbounds": tag_list + ["direct"] if tag_list else ["direct"]
            },
            *outbounds,
            {
                "type": "direct",
                "tag": "direct"
            },
            {
                "type": "block",
                "tag": "block"
            },
            {
                "type": "dns",
                "tag": "dns-out"
            }
        ],
        "route": {
            "auto_detect_interface": True,
            "final": "select" if tag_list else "direct",
            "rules": [
                {
                    "protocol": "dns",
                    "outbound": "dns-out"
                },
                {
                    "ip_is_private": True,
                    "outbound": "direct"
                }
            ]
        }
    }
    return config


def uri_to_xray_outbound(uri, tag="proxy"):
    """Convert a proxy URI into a standard Xray outbound dictionary."""
    if not uri or "://" not in uri:
        return {"tag": tag, "protocol": "freedom"}
    
    parsed = urllib.parse.urlparse(uri)
    proto = parsed.scheme.lower()
    host = parsed.hostname or ""
    port = parsed.port or 443
    userinfo = urllib.parse.unquote(parsed.username or "")
    q = urllib.parse.parse_qs(parsed.query)
    def q_get(k, default=""):
        return q.get(k, [default])[0]

    if proto == "vmess":
        try:
            b64_str = uri[len("vmess://"):].split("#")[0]
            padded = b64_str + "=" * (-len(b64_str) % 4)
            vdata = json.loads(base64.b64decode(padded.replace("-", "+").replace("_", "/")).decode("utf-8", errors="ignore"))
            v_host = vdata.get("add", host)
            v_port = int(vdata.get("port", port))
            v_id = vdata.get("id", userinfo)
            v_aid = int(vdata.get("aid", 0))
            v_net = vdata.get("net", "tcp")
            v_tls = vdata.get("tls", "none")
            ob = {
                "tag": tag,
                "protocol": "vmess",
                "settings": {
                    "vnext": [
                        {
                            "address": v_host,
                            "port": v_port,
                            "users": [{"id": v_id, "alterId": v_aid, "security": "auto"}]
                        }
                    ]
                },
                "streamSettings": {
                    "network": v_net,
                    "security": v_tls
                }
            }
            if v_tls == "tls":
                ob["streamSettings"]["tlsSettings"] = {
                    "serverName": vdata.get("sni") or vdata.get("host") or v_host
                }
            return ob
        except Exception:
            pass

    if proto == "vless":
        sec = q_get("security", "none")
        net = q_get("type", "tcp") or "tcp"
        ob = {
            "tag": tag,
            "protocol": "vless",
            "settings": {
                "vnext": [
                    {
                        "address": host,
                        "port": port,
                        "users": [
                            {
                                "id": userinfo,
                                "encryption": q_get("encryption", "none"),
                                "flow": q_get("flow", "")
                            }
                        ]
                    }
                ]
            },
            "streamSettings": {
                "network": net,
                "security": sec
            }
        }
        if sec == "reality":
            ob["streamSettings"]["realitySettings"] = {
                "show": False,
                "fingerprint": q_get("fp", "firefox"),
                "serverName": q_get("sni", host),
                "publicKey": q_get("pbk", ""),
                "shortId": q_get("sid", ""),
                "spiderX": q_get("spx", "")
            }
        elif sec == "tls":
            ob["streamSettings"]["tlsSettings"] = {
                "serverName": q_get("sni", host),
                "fingerprint": q_get("fp", "firefox"),
                "alpn": [x.strip() for x in q_get("alpn").split(",") if x.strip()] if q_get("alpn") else ["http/1.1"]
            }
        if net == "grpc":
            ob["streamSettings"]["grpcSettings"] = {"serviceName": q_get("serviceName", "")}
        elif net == "ws":
            ob["streamSettings"]["wsSettings"] = {"path": q_get("path", "/"), "headers": {"Host": q_get("host", host)}}
        elif net in ("xhttp", "splithttp"):
            ob["streamSettings"]["xhttpSettings"] = {"mode": q_get("mode", "auto"), "path": q_get("path", "/"), "host": q_get("host", host)}
        return ob

    elif proto == "trojan":
        ob = {
            "tag": tag,
            "protocol": "trojan",
            "settings": {
                "servers": [{"address": host, "port": port, "password": userinfo}]
            },
            "streamSettings": {
                "network": q_get("type", "tcp") or "tcp",
                "security": q_get("security", "tls") or "tls",
                "tlsSettings": {
                    "serverName": q_get("sni", host),
                    "fingerprint": q_get("fp", "firefox")
                }
            }
        }
        return ob

    elif proto in ("ss", "shadowsocks"):
        method = "chacha20-ietf-poly1305"
        password = ""
        rest = uri.split("://", 1)[1].split("#")[0]
        if "@" in rest:
            part = rest.split("@")[0]
            try:
                dec = base64.b64decode(part + "=" * (-len(part) % 4)).decode("utf-8")
                if ":" in dec:
                    method, password = dec.split(":", 1)
            except Exception:
                if ":" in part:
                    method, password = part.split(":", 1)
        ob = {
            "tag": tag,
            "protocol": "shadowsocks",
            "settings": {
                "servers": [{"address": host, "port": port, "method": method, "password": password}]
            },
            "streamSettings": {"network": "tcp", "security": "none"}
        }
        return ob

    return {
        "tag": tag,
        "protocol": proto,
        "settings": {"servers": [{"address": host, "port": port}]}
    }


def server_to_happ_profile(server):
    """
    Generate a complete Happ / Xray configuration profile for a server dictionary.
    Includes dns, log, routing, inbounds, outbounds, and remarks.
    """
    name = server.get("name") or "Proxy Server"
    uri = server.get("uri", "")
    
    outbound = server.get("outbound")
    xray_ob = None
    if outbound and isinstance(outbound, dict) and "protocol" in outbound:
        xray_ob = copy.deepcopy(outbound)
        xray_ob["tag"] = "proxy"
    elif uri:
        xray_ob = uri_to_xray_outbound(uri, tag="proxy")
    
    if not xray_ob:
        xray_ob = {
            "tag": "proxy",
            "protocol": (server.get("proto") or "vless").lower(),
            "settings": {},
            "streamSettings": {"network": "tcp", "security": "none"}
        }

    return {
        "dns": {
            "servers": ["1.1.1.1", "1.0.0.1", "8.8.8.8"],
            "queryStrategy": "UseIPv4"
        },
        "log": {
            "loglevel": "warning"
        },
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": [
                {"port": "53", "type": "field", "inboundTag": ["socks", "http"], "outboundTag": "proxy"},
                {"type": "field", "protocol": ["bittorrent"], "outboundTag": "block"},
                {
                    "ip": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "::1/128", "fc00::/7", "fe80::/10"],
                    "type": "field",
                    "outboundTag": "direct"
                },
                {"type": "field", "network": "tcp,udp", "outboundTag": "proxy"}
            ]
        },
        "inbounds": [
            {
                "tag": "socks",
                "port": 10808,
                "listen": "127.0.0.1",
                "protocol": "socks",
                "settings": {"udp": True, "auth": "noauth"},
                "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]}
            },
            {
                "tag": "http",
                "port": 10809,
                "listen": "127.0.0.1",
                "protocol": "http",
                "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]}
            }
        ],
        "outbounds": [
            xray_ob,
            {"tag": "block", "protocol": "blackhole"},
            {"tag": "direct", "protocol": "freedom"}
        ],
        "remarks": name
    }


def build_filtered_json(base_json_str, servers, mode="auto"):
    """
    Construct a clean JSON configuration containing only the selected servers.
    By default outputs a valid JSON array of configurations [ config_1, config_2, ... ]
    where each configuration profile contains its remarks, dns, inbounds, outbounds, routing.
    This matches the native Happ / v2RayTun configuration array format.
    """
    selected_servers = [s for s in servers if s.get("selected", True)]
    selected_names = {s["name"] for s in selected_servers if s.get("name")}

    # Mode "servers": explicitly return only the bare array of server outbound objects
    if mode == "servers":
        outbounds = []
        for s in selected_servers:
            ob = s.get("outbound")
            if not ob and s.get("uri"):
                ob = uri_to_singbox_outbound(s["uri"])
            if ob:
                outbounds.append(ob)
        return json.dumps(outbounds, indent=2, ensure_ascii=False)

    # Mode "singbox": single Sing-Box config with selector
    if mode == "singbox":
        outbounds = []
        for s in selected_servers:
            ob = s.get("outbound")
            if not ob and s.get("uri"):
                ob = uri_to_singbox_outbound(s["uri"])
            if ob:
                outbounds.append(ob)
        cfg = generate_singbox_config(outbounds)
        return json.dumps(cfg, indent=2, ensure_ascii=False)

    base_data = None
    try:
        if base_json_str and base_json_str.strip():
            base_data = json.loads(base_json_str)
    except Exception:
        pass

    # If base_data was a single Sing-Box or Xray config DICT with outbounds (not a list):
    if isinstance(base_data, dict) and "outbounds" in base_data and isinstance(base_data["outbounds"], list):
        new_data = copy.deepcopy(base_data)
        new_outbounds = []
        existing_tags_added = set()

        for ob in new_data["outbounds"]:
            if not isinstance(ob, dict):
                continue
            t = (ob.get("type") or ob.get("protocol") or "").lower()
            tag = ob.get("tag", "")

            if t in ("direct", "block", "dns", "freedom", "blackhole"):
                new_outbounds.append(ob)
            elif t in ("selector", "urltest"):
                current_obs = ob.get("outbounds", [])
                filtered_obs = [o for o in current_obs if o in ("direct", "block") or o in selected_names]
                if not filtered_obs:
                    filtered_obs = [s["name"] for s in selected_servers if s.get("name")] or ["direct"]
                ob["outbounds"] = filtered_obs
                new_outbounds.append(ob)
            elif tag in selected_names:
                new_outbounds.append(ob)
                existing_tags_added.add(tag)

        new_data["outbounds"] = new_outbounds
        return json.dumps(new_data, indent=2, ensure_ascii=False)

    # Default Mode ("auto", "xray", Happ):
    # Output a JSON array of configuration profiles: [ config_1, config_2, ... ]
    configs_array = []

    # If base_data was a JSON array of configuration profiles (the native Happ format)
    if isinstance(base_data, list):
        for cfg in base_data:
            if isinstance(cfg, dict):
                r = cfg.get("remarks") or cfg.get("tag")
                if r in selected_names:
                    configs_array.append(copy.deepcopy(cfg))

    # If base was not an array of configs or some selected servers were not matched,
    # collect full_config from selected_servers or generate a complete config profile
    if not configs_array:
        for s in selected_servers:
            if s.get("full_config"):
                configs_array.append(copy.deepcopy(s["full_config"]))
            else:
                configs_array.append(server_to_happ_profile(s))

    # Ensure all selected servers are included
    existing_remarks = {c.get("remarks") for c in configs_array if c.get("remarks")}
    for s in selected_servers:
        if s["name"] not in existing_remarks:
            if s.get("full_config"):
                configs_array.append(copy.deepcopy(s["full_config"]))
            else:
                configs_array.append(server_to_happ_profile(s))
            existing_remarks.add(s["name"])

    return json.dumps(configs_array, indent=2, ensure_ascii=False)


# --- Application Window ---

class HappwnerApp(Adw.Application):
    def __init__(self):
        super().__init__(
            application_id=APP_ID,
            flags=Gio.ApplicationFlags.HANDLES_COMMAND_LINE
        )
        self.window = None
        self.hpwnr_bin = find_hpwnr_bin()
        self.settings = self.load_settings()
        self.history = self.load_history()
        self.bridge_process = None

        self.connect("startup", self.on_startup)
        self.connect("activate", self.on_activate)
        self.connect("command-line", self.on_command_line)

    def on_startup(self, app):
        self.style_manager = Adw.StyleManager.get_default()
        self.apply_theme()
        self.style_manager.connect("notify::dark", lambda *_: self.load_custom_css())
        self.load_custom_css()

    def on_activate(self, app):
        if not self.window:
            self.window = HappwnerWindow(application=self)
        self.window.present()

    def on_command_line(self, app, command_line):
        args = command_line.get_arguments()
        if not self.window:
            self.window = HappwnerWindow(application=self)
        self.window.present()

        if len(args) > 1:
            raw_target = args[1].strip()
            if raw_target:
                GLib.idle_add(self.window.handle_incoming_url, raw_target)
        return 0

    def apply_theme(self):
        schemes = {
            "dark": Adw.ColorScheme.FORCE_DARK,
            "light": Adw.ColorScheme.FORCE_LIGHT,
            "system": Adw.ColorScheme.DEFAULT,
        }
        self.style_manager.set_color_scheme(schemes.get(self.settings.get("theme"), Adw.ColorScheme.DEFAULT))

    def load_custom_css(self):
        # Named colors keep every surface and status readable in either theme.
        dark = self.style_manager.get_dark()
        colors = {
            "happ_bg": ("#16131e", "#f5f3fa"),
            "happ_surface": ("#211c2c", "#ffffff"),
            "happ_input": ("#2b2538", "#eeebf5"),
            "happ_border": ("#393045", "#e2dcea"),
            "happ_fg": ("#f2edf9", "#272033"),
            "happ_muted": ("#b1a7c1", "#6c617b"),
            "happ_accent": ("#c5afff", "#6941c6"),
            "happ_output": ("#19151f", "#f8f6fc"),
            "happ_blue": ("#9ccaff", "#2464a4"),
            "happ_green": ("#93d8b0", "#21754a"),
            "happ_orange": ("#edc38d", "#935815"),
            "happ_pink": ("#e9a6ca", "#a03872"),
            "accent_bg_color": ("#8252df", "#7544cf"),
            "accent_fg_color": ("#ffffff", "#ffffff"),
            "accent_color": ("#c5afff", "#6941c6"),
        }
        palette = "\n".join(f"@define-color {name} {values[0 if dark else 1]};" for name, values in colors.items())
        css_data = palette + "\n" + Path(__file__).with_name("style.css").read_text(encoding="utf-8")
        if not hasattr(self, "css_provider"):
            self.css_provider = Gtk.CssProvider()
            Gtk.StyleContext.add_provider_for_display(
                Gdk.Display.get_default(), self.css_provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
            )
        self.css_provider.load_from_data(css_data.encode("utf-8"))

    def load_settings(self):
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        res = DEFAULT_SETTINGS.copy()
        if SETTINGS_FILE.exists():
            try:
                with open(SETTINGS_FILE, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    res.update(data)
            except Exception:
                pass
        # Upgrade old default Happ/4.6.0 to v2raytun/android for universal compatibility with panels
        if res.get("preferred_ua") == "Happ/4.6.0":
            res["preferred_ua"] = "v2raytun/android"
        return res

    def save_settings(self):
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        try:
            with open(SETTINGS_FILE, "w", encoding="utf-8") as f:
                json.dump(self.settings, f, indent=2, ensure_ascii=False)
        except Exception as e:
            print(f"Failed to save settings: {e}", file=sys.stderr)

    def load_history(self):
        if HISTORY_FILE.exists():
            try:
                with open(HISTORY_FILE, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                pass
        return []

    def save_history(self):
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        try:
            with open(HISTORY_FILE, "w", encoding="utf-8") as f:
                json.dump(self.history[:50], f, indent=2, ensure_ascii=False)
        except Exception:
            pass

    def add_to_history(self, url, hwid, ua):
        if not url:
            return
        entry = {"url": url, "hwid": hwid, "ua": ua, "time": GLib.DateTime.new_now_local().format("%d.%m %H:%M")}
        self.history = [h for h in self.history if h.get("url") != url]
        self.history.insert(0, entry)
        self.save_history()
        if self.window:
            self.window.update_history_ui()


class HappwnerWindow(Adw.ApplicationWindow):
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.app = self.get_application()
        self.set_title("Happwner")
        self.set_default_size(960, 900)
        self.set_icon_name("happwner")
        self.add_css_class("happ-window")

        self.loading = False
        self.servers = []
        self.last_fetched_raw_json = ""
        self.last_fetched_raw_uris = ""
        self.last_fetched_uris = ""
        self.last_fetched_json = ""

        self.setup_ui()
        self.check_bridge_status()

    @staticmethod
    def action_button(label, icon_name, callback, css_class=None):
        button = Gtk.Button()
        content = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8, halign=Gtk.Align.CENTER)
        content.append(Gtk.Image.new_from_icon_name(icon_name))
        content.append(Gtk.Label(label=label))
        button.set_child(content)
        button.add_css_class("happ-action-btn")
        if css_class:
            button.add_css_class(css_class)
        button.connect("clicked", callback)
        return button

    @staticmethod
    def field_label(text, widget):
        label = Gtk.Label(label=text, xalign=0)
        label.add_css_class("happ-field-label")
        label.set_mnemonic_widget(widget)
        widget.update_property([Gtk.AccessibleProperty.LABEL], [text])
        return label

    @staticmethod
    def output_page(scroll, view, description):
        overlay = Gtk.Overlay()
        overlay.set_child(scroll)
        hint = Gtk.Label(label=description, wrap=True, justify=Gtk.Justification.CENTER,
                         halign=Gtk.Align.CENTER, valign=Gtk.Align.CENTER)
        hint.set_max_width_chars(42)
        hint.set_margin_start(24)
        hint.set_margin_end(24)
        hint.set_can_target(False)
        hint.add_css_class("happ-muted")
        overlay.add_overlay(hint)
        view.get_buffer().connect("changed", lambda buf: hint.set_visible(buf.get_char_count() == 0))
        return overlay

    def setup_ui(self):
        self.toast_overlay = Adw.ToastOverlay()
        self.set_content(self.toast_overlay)

        main_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self.toast_overlay.set_child(main_box)

        # 1. Header Bar
        header = Adw.HeaderBar()
        title_widget = Adw.WindowTitle(title="Happwner", subtitle="Подписки и конфигурации")
        header.set_title_widget(title_widget)

        # Bridge status badge in header
        self.bridge_badge = Gtk.Label(label="Мост выключен", valign=Gtk.Align.CENTER)
        self.bridge_badge.add_css_class("happ-bridge-inactive")
        self.bridge_badge.set_margin_end(8)
        header.pack_start(self.bridge_badge)

        # Settings button
        btn_settings = Gtk.Button(icon_name="emblem-system-symbolic")
        btn_settings.set_tooltip_text("Настройки")
        btn_settings.connect("clicked", self.on_open_settings)
        header.pack_end(btn_settings)

        # About button
        btn_about = Gtk.Button(icon_name="help-about-symbolic")
        btn_about.set_tooltip_text("О программе")
        btn_about.connect("clicked", self.on_open_about)
        header.pack_end(btn_about)

        main_box.append(header)

        # 2. Main Scrollable Area with Clamp
        scrolled = Gtk.ScrolledWindow()
        scrolled.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scrolled.set_vexpand(True)
        scrolled.set_hexpand(True)
        main_box.append(scrolled)

        clamp = Adw.Clamp()
        clamp.set_maximum_size(960)
        clamp.set_tightening_threshold(720)
        clamp.set_margin_top(24)
        clamp.set_margin_bottom(24)
        clamp.set_margin_start(24)
        clamp.set_margin_end(24)
        scrolled.set_child(clamp)

        content_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
        clamp.set_child(content_box)

        intro = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=16)
        intro.set_margin_bottom(4)
        brand_icon = Gtk.Image.new_from_icon_name("network-workgroup-symbolic")
        brand_icon.set_pixel_size(28)
        brand_icon.add_css_class("happ-brand-icon")
        intro.append(brand_icon)
        intro_text = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4, valign=Gtk.Align.CENTER)
        title = Gtk.Label(label="Управление подписками", xalign=0)
        title.add_css_class("happ-title")
        title.set_wrap(True)
        intro_text.append(title)
        subtitle = Gtk.Label(label="Ваша ссылка → нужные серверы → готовый конфиг", xalign=0, wrap=True)
        subtitle.add_css_class("happ-subtitle")
        intro_text.append(subtitle)
        intro.append(intro_text)
        content_box.append(intro)

        # Card 1: Subscription Inputs
        card_inputs = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        card_inputs.add_css_class("card-custom")

        lbl_sec1 = Gtk.Label(label="Ссылка на подписку", xalign=0)
        lbl_sec1.add_css_class("happ-section-title")
        card_inputs.append(lbl_sec1)

        # URL Entry
        url_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.entry_url = Gtk.Entry()
        self.entry_url.set_hexpand(True)
        self.entry_url.set_placeholder_text("https://… · happ://crypt… · v2raytun://…")
        self.entry_url.update_property([Gtk.AccessibleProperty.LABEL], ["Ссылка на подписку"])
        self.entry_url.connect("changed", self.on_url_changed)
        self.entry_url.connect("activate", self.on_fetch_profiles_clicked)

        btn_paste_url = self.action_button("Вставить", "edit-paste-symbolic", self.on_paste_url)
        btn_paste_url.set_tooltip_text("Вставить ссылку из буфера обмена")

        self.btn_decrypt_url = Gtk.Button(icon_name="dialog-password-symbolic")
        self.btn_decrypt_url.set_tooltip_text("Расшифровать ссылку")
        self.btn_decrypt_url.set_visible(False)
        self.btn_decrypt_url.connect("clicked", self.on_decrypt_clicked)

        self.entry_url.set_icon_from_icon_name(Gtk.EntryIconPosition.SECONDARY, "edit-clear-symbolic")
        self.entry_url.set_icon_tooltip_text(Gtk.EntryIconPosition.SECONDARY, "Очистить ссылку")
        self.entry_url.connect("icon-release", lambda entry, _: entry.set_text(""))

        url_box.append(self.entry_url)
        url_box.append(btn_paste_url)
        url_box.append(self.btn_decrypt_url)
        card_inputs.append(url_box)

        advanced = Gtk.Expander(label="Параметры запроса · HWID и User-Agent")
        advanced.add_css_class("happ-advanced")
        advanced.set_expanded(bool(self.app.settings.get("hwid")) or
                              self.app.settings.get("preferred_ua", "v2raytun/android") != "v2raytun/android")
        advanced_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, margin_top=12)
        advanced.set_child(advanced_box)
        card_inputs.append(advanced)

        # HWID Entry
        hwid_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        self.entry_hwid = Gtk.Entry()
        self.entry_hwid.set_hexpand(True)
        self.entry_hwid.set_placeholder_text("Необязательно · идентификатор устройства")
        advanced_box.append(self.field_label("HWID", self.entry_hwid))
        saved_hwid = self.app.settings.get("hwid", "")
        if saved_hwid:
            self.entry_hwid.set_text(saved_hwid)

        btn_gen_hwid = Gtk.Button(icon_name="view-refresh-symbolic")
        btn_gen_hwid.set_tooltip_text("Сгенерировать случайный HWID")
        btn_gen_hwid.connect("clicked", self.on_generate_hwid)

        btn_copy_hwid = Gtk.Button(icon_name="edit-copy-symbolic")
        btn_copy_hwid.set_tooltip_text("Скопировать HWID")
        btn_copy_hwid.connect("clicked", self.on_copy_hwid)

        btn_clear_hwid = Gtk.Button(icon_name="edit-clear-symbolic")
        btn_clear_hwid.set_tooltip_text("Очистить HWID")
        btn_clear_hwid.connect("clicked", lambda _: self.entry_hwid.set_text(""))

        hwid_box.append(self.entry_hwid)
        hwid_box.append(btn_gen_hwid)
        hwid_box.append(btn_copy_hwid)
        hwid_box.append(btn_clear_hwid)
        advanced_box.append(hwid_box)

        # User-Agent Row
        ua_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self.combo_ua = Gtk.DropDown.new_from_strings([p[0] for p in UA_PRESETS])
        advanced_box.append(self.field_label("User-Agent", self.combo_ua))

        current_ua = self.app.settings.get("preferred_ua", "v2raytun/android")
        selected_idx = len(UA_PRESETS) - 1
        for i, (name, val) in enumerate(UA_PRESETS):
            if val == current_ua:
                selected_idx = i
                break
        self.combo_ua.set_selected(selected_idx)

        self.entry_ua = Gtk.Entry()
        self.entry_ua.set_hexpand(True)
        self.entry_ua.set_text(current_ua)
        self.entry_ua.set_placeholder_text("Пользовательский User-Agent")
        self.entry_ua.update_property([Gtk.AccessibleProperty.LABEL], ["Пользовательский User-Agent"])
        self.entry_ua.set_visible(UA_PRESETS[selected_idx][1] == "custom")
        self.combo_ua.connect("notify::selected", self.on_ua_preset_changed)

        ua_box.append(self.combo_ua)
        ua_box.append(self.entry_ua)
        advanced_box.append(ua_box)

        content_box.append(card_inputs)

        # Card 2: Action Buttons
        card_actions = Gtk.FlowBox()
        card_actions.set_selection_mode(Gtk.SelectionMode.NONE)
        card_actions.set_homogeneous(True)
        card_actions.set_min_children_per_line(2)
        card_actions.set_max_children_per_line(4)
        card_actions.set_column_spacing(8)
        card_actions.set_row_spacing(8)
        card_actions.add_css_class("happ-actions")

        # 1. Profiles Button (Fetch & Populate Servers with Selection)
        self.btn_fetch_profiles = self.action_button("Загрузить профили", "folder-download-symbolic", self.on_fetch_profiles_clicked, "happ-accent-btn")
        self.btn_fetch_profiles.set_tooltip_text("Загрузить список серверов для выбора и экспорта")
        card_actions.append(self.btn_fetch_profiles)

        # 2. Download JSON Button
        self.btn_download_json = self.action_button("Скачать JSON", "document-save-symbolic", self.on_download_selected_json_clicked, "happ-json-btn")
        self.btn_download_json.set_tooltip_text("Сохранить выбранные серверы в JSON файл")
        card_actions.append(self.btn_download_json)

        # 3. Subscription Button (Bridge Link)
        self.btn_copy_bridge = self.action_button("Ссылка Моста", "insert-link-symbolic", self.on_copy_bridge_url)
        self.btn_copy_bridge.set_tooltip_text("Скопировать ссылку Моста (127.0.0.1:8166) для добавления в NekoBox, Hiddify и др.")
        card_actions.append(self.btn_copy_bridge)

        # 4. Bridge Toggle
        self.btn_toggle_bridge = self.action_button("Запустить Мост", "media-playback-start-symbolic", self.on_toggle_bridge_clicked)
        self.btn_toggle_bridge.set_tooltip_text("Запустить или остановить локальную службу Моста (127.0.0.1:8166)")
        card_actions.append(self.btn_toggle_bridge)

        content_box.append(card_actions)

        # Spinner & Progress Bar
        self.loading_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self.loading_box.set_visible(False)
        loading_label = Gtk.Label(label="Получаем подписку и подготавливаем конфигурации…", xalign=0, wrap=True)
        loading_label.add_css_class("happ-muted")
        self.loading_box.append(loading_label)
        self.progress_bar = Gtk.ProgressBar()
        self.progress_bar.set_pulse_step(0.1)
        self.loading_box.append(self.progress_bar)
        content_box.append(self.loading_box)

        # Card 3: Results View
        card_results = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        card_results.add_css_class("card-custom")

        res_header = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        lbl_res_title = Gtk.Label(label="Серверы и экспорт", xalign=0)
        lbl_res_title.add_css_class("happ-section-title")
        res_header.append(lbl_res_title)

        self.lbl_stats = Gtk.Label(label="", xalign=0)
        self.lbl_stats.add_css_class("happ-muted")
        res_header.append(self.lbl_stats)

        # Switcher Tabs
        res_header.append(Gtk.Box(hexpand=True))
        self.lbl_selected_counter = Gtk.Label(label="Выбрано 0 из 0", valign=Gtk.Align.CENTER)
        self.lbl_selected_counter.add_css_class("happ-counter-badge")
        res_header.append(self.lbl_selected_counter)
        card_results.append(res_header)
        self.stack_switcher = Gtk.StackSwitcher()
        self.stack_switcher.set_hexpand(True)
        self.stack_switcher.add_css_class("happ-tabs")
        card_results.append(self.stack_switcher)

        # Stack with 4 Pages: Server Selection, URIs, Server JSON, Diagnostic Log
        self.result_stack = Gtk.Stack()
        self.result_stack.set_transition_type(Gtk.StackTransitionType.SLIDE_LEFT_RIGHT)
        self.result_stack.set_transition_duration(180)
        self.result_stack.set_vhomogeneous(False)
        self.stack_switcher.set_stack(self.result_stack)

        # --- Page 1: Server Selection (Checkboxes, Search & Download) ---
        page_servers = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        page_servers.set_margin_top(4)

        # Search Bar + Counter
        search_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.search_box = search_box
        self.search_servers = Gtk.SearchEntry()
        self.search_servers.set_hexpand(True)
        self.search_servers.set_placeholder_text("Название, адрес или протокол…")
        self.search_servers.update_property([Gtk.AccessibleProperty.LABEL], ["Поиск серверов"])
        self.search_servers.connect("search-changed", self.on_search_servers_changed)
        search_box.append(self.search_servers)

        page_servers.append(search_box)

        # Bulk Selection & Quick Action Controls
        controls_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        
        btn_sel_all = Gtk.Button(label="Выбрать все")
        btn_sel_all.add_css_class("flat")
        btn_sel_all.set_tooltip_text("Выбрать все серверы в списке")
        btn_sel_all.connect("clicked", lambda _: self.set_all_servers_selected(True))
        controls_box.append(btn_sel_all)

        btn_desel_all = Gtk.Button(label="Снять выбор")
        btn_desel_all.add_css_class("flat")
        btn_desel_all.set_tooltip_text("Снять выбор со всех серверов")
        btn_desel_all.connect("clicked", lambda _: self.set_all_servers_selected(False))
        controls_box.append(btn_desel_all)

        btn_invert = Gtk.Button(label="Инвертировать")
        btn_invert.add_css_class("flat")
        btn_invert.set_tooltip_text("Инвертировать выбранные серверы")
        btn_invert.connect("clicked", lambda _: self.invert_servers_selection())
        controls_box.append(btn_invert)

        controls_box.append(Gtk.Box(hexpand=True))

        self.selection_controls = controls_box
        self.selection_controls.set_sensitive(False)
        page_servers.append(controls_box)

        # Scrolled List of Servers
        scrolled_servers = Gtk.ScrolledWindow()
        scrolled_servers.set_min_content_height(240)
        scrolled_servers.set_max_content_height(420)
        scrolled_servers.set_vexpand(True)
        scrolled_servers.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)

        self.servers_list_box = Gtk.ListBox()
        self.servers_list_box.set_selection_mode(Gtk.SelectionMode.NONE)
        self.servers_list_box.add_css_class("boxed-list")
        self.servers_list_box.set_filter_func(self._server_filter_func)
        scrolled_servers.set_child(self.servers_list_box)
        self.servers_content = Gtk.Stack()
        self.servers_content.set_transition_type(Gtk.StackTransitionType.CROSSFADE)
        self.servers_content.set_vhomogeneous(False)
        self.servers_content.add_named(scrolled_servers, "list")
        empty_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10, valign=Gtk.Align.CENTER)
        empty_box.set_margin_top(20)
        empty_box.set_margin_bottom(20)
        self.empty_icon = Gtk.Image.new_from_icon_name("network-server-symbolic")
        self.empty_icon.set_pixel_size(28)
        self.empty_icon.set_halign(Gtk.Align.CENTER)
        self.empty_icon.add_css_class("happ-empty-icon")
        empty_box.append(self.empty_icon)
        self.empty_title = Gtk.Label()
        self.empty_title.add_css_class("happ-empty-title")
        empty_box.append(self.empty_title)
        self.empty_description = Gtk.Label(wrap=True, justify=Gtk.Justification.CENTER, halign=Gtk.Align.CENTER)
        self.empty_description.set_max_width_chars(48)
        self.empty_description.add_css_class("happ-muted")
        empty_box.append(self.empty_description)
        self.empty_action = Gtk.Button(label="Вставить ссылку", halign=Gtk.Align.CENTER)
        self.empty_action.add_css_class("happ-json-btn")
        self.empty_action.connect("clicked", self.on_empty_action)
        empty_box.append(self.empty_action)
        self.servers_content.add_named(empty_box, "empty")
        page_servers.append(self.servers_content)
        self.result_stack.add_titled(page_servers, "servers", "Серверы")

        # --- Page 2: URIs ---
        scrolled_uris = Gtk.ScrolledWindow()
        scrolled_uris.set_min_content_height(260)
        scrolled_uris.set_max_content_height(420)
        self.view_uris = Gtk.TextView()
        self.view_uris.set_monospace(True)
        self.view_uris.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
        self.view_uris.add_css_class("happ-output-view")
        scrolled_uris.set_child(self.view_uris)
        self.result_stack.add_titled(self.output_page(scrolled_uris, self.view_uris, "Здесь появятся URI-ссылки выбранных серверов."), "uris", "URI-ссылки")

        # --- Page 3: JSON ---
        scrolled_json = Gtk.ScrolledWindow()
        scrolled_json.set_min_content_height(260)
        scrolled_json.set_max_content_height(420)
        self.view_json = Gtk.TextView()
        self.view_json.set_monospace(True)
        self.view_json.set_wrap_mode(Gtk.WrapMode.NONE)
        self.view_json.add_css_class("happ-output-view")
        scrolled_json.set_child(self.view_json)
        self.result_stack.add_titled(self.output_page(scrolled_json, self.view_json, "Здесь появится JSON-конфигурация выбранных серверов."), "json", "JSON")

        # --- Page 4: Logs ---
        scrolled_log = Gtk.ScrolledWindow()
        scrolled_log.set_min_content_height(260)
        scrolled_log.set_max_content_height(420)
        self.view_log = Gtk.TextView()
        self.view_log.set_monospace(True)
        self.view_log.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
        self.view_log.add_css_class("happ-output-view")
        scrolled_log.set_child(self.view_log)
        self.result_stack.add_titled(self.output_page(scrolled_log, self.view_log, "Запросы, результаты и подробности ошибок появятся здесь."), "log", "Журнал")
        tab = self.stack_switcher.get_first_child()
        while tab:
            tab.set_hexpand(True)
            tab = tab.get_next_sibling()

        for view, scroll in ((self.view_uris, scrolled_uris), (self.view_json, scrolled_json), (self.view_log, scrolled_log)):
            view.set_editable(False)
            view.set_top_margin(14)
            view.set_bottom_margin(14)
            view.set_left_margin(14)
            view.set_right_margin(14)
            view.set_pixels_above_lines(2)
            scroll.add_css_class("happ-output-frame")
            view.get_buffer().connect("changed", lambda *_: self.update_output_actions())

        card_results.append(self.result_stack)

        # Output Actions Bar
        output_actions = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.output_actions = output_actions
        
        btn_copy_active = self.action_button("Копировать", "edit-copy-symbolic", self.on_copy_current_output)
        btn_copy_active.set_tooltip_text("Скопировать содержимое активной вкладки")
        self.btn_copy_active = btn_copy_active
        output_actions.append(btn_copy_active)

        # Quick Export for Happ Popover Menu
        popover_happ = Gtk.Popover()
        pop_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        pop_box.set_margin_top(8)
        pop_box.set_margin_bottom(8)
        pop_box.set_margin_start(8)
        pop_box.set_margin_end(8)

        btn_opt_json = Gtk.Button(label="Копировать JSON выбранных серверов")
        btn_opt_json.add_css_class("flat")
        btn_opt_json.set_tooltip_text("Скопировать полный JSON конфиг Sing-Box для импорта файла/JSON в Happ или Sing-Box")
        btn_opt_json.connect("clicked", lambda _: (self.copy_singbox_json(), popover_happ.popdown()))
        pop_box.append(btn_opt_json)

        btn_opt_uris = Gtk.Button(label="Копировать URI-ссылки")
        btn_opt_uris.add_css_class("flat")
        btn_opt_uris.set_tooltip_text("Скопировать ссылки выбранных серверов (vless://...) для добавления из буфера в Happ")
        btn_opt_uris.connect("clicked", lambda _: (self.copy_uris(), popover_happ.popdown()))
        pop_box.append(btn_opt_uris)

        btn_opt_bridge = Gtk.Button(label="Копировать ссылку Моста")
        btn_opt_bridge.add_css_class("flat")
        btn_opt_bridge.set_tooltip_text("Скопировать локальную ссылку Моста для добавления подписки в Happ с авто-обновлением")
        btn_opt_bridge.connect("clicked", lambda _: (self.on_copy_bridge_url(None), popover_happ.popdown()))
        pop_box.append(btn_opt_bridge)

        popover_happ.set_child(pop_box)
        btn_export_happ = Gtk.MenuButton()
        btn_export_happ.set_label("Экспорт для клиента")
        self.btn_export_happ = btn_export_happ
        btn_export_happ.set_popover(popover_happ)
        btn_export_happ.set_tooltip_text("Экспорт выбранных серверов в форматах, совместимых с Happ и другими клиентами")
        output_actions.append(btn_export_happ)

        btn_save_file = self.action_button("Сохранить", "document-save-symbolic", self.on_save_current_output)
        btn_save_file.set_tooltip_text("Сохранить содержимое активной вкладки в файл")
        self.btn_save_file = btn_save_file
        output_actions.append(btn_save_file)

        output_actions.append(Gtk.Box(hexpand=True))

        btn_clear_output = Gtk.Button(icon_name="edit-clear-all-symbolic")
        btn_clear_output.add_css_class("flat")
        btn_clear_output.set_tooltip_text("Очистить все загруженные результаты")
        btn_clear_output.connect("clicked", self.on_clear_output)
        self.btn_clear_output = btn_clear_output
        output_actions.append(btn_clear_output)

        card_results.append(output_actions)
        content_box.append(card_results)
        self.result_stack.connect("notify::visible-child-name", lambda *_: self.update_output_actions())
        self._show_empty_servers_placeholder()

        # Card 4: History
        card_history = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        card_history.add_css_class("card-custom")

        hist_header = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        lbl_hist_title = Gtk.Label(label="История ссылок", xalign=0)
        lbl_hist_title.add_css_class("happ-section-title")
        hist_header.append(lbl_hist_title)

        hist_header.append(Gtk.Box(hexpand=True))
        btn_clear_hist = Gtk.Button(icon_name="user-trash-symbolic")
        btn_clear_hist.add_css_class("flat")
        btn_clear_hist.set_tooltip_text("Очистить историю")
        self.btn_clear_hist = btn_clear_hist
        btn_clear_hist.connect("clicked", self.on_clear_history)
        hist_header.append(btn_clear_hist)
        card_history.append(hist_header)

        self.history_list_box = Gtk.ListBox()
        self.history_list_box.set_selection_mode(Gtk.SelectionMode.NONE)
        self.history_list_box.add_css_class("boxed-list")
        card_history.append(self.history_list_box)

        content_box.append(card_history)
        self.update_history_ui()
        self.on_url_changed(self.entry_url)
        self.update_output_actions()

    # --- UI Callbacks & Logic ---

    def _show_empty_servers_placeholder(self):
        while child := self.servers_list_box.get_first_child():
            self.servers_list_box.remove(child)
        self.set_empty_state("initial", "network-server-symbolic", "Всё начинается со ссылки",
                             "Добавьте подписку и нажмите «Загрузить профили».\nЗатем выберите серверы для экспорта.", "Вставить ссылку")
        self.update_selection_counter()

    def set_empty_state(self, state, icon, title, description, action=None):
        self.empty_state = state
        self.empty_icon.set_from_icon_name(icon)
        self.empty_title.set_text(title)
        self.empty_description.set_text(description)
        self.empty_action.set_visible(action is not None)
        if action:
            self.empty_action.set_label(action)
        self.servers_content.set_visible_child_name("empty")

    def on_empty_action(self, _):
        if self.empty_state == "search":
            self.search_servers.set_text("")
            self.on_search_servers_changed(self.search_servers)
        elif self.empty_state == "error":
            self.run_fetch_and_convert()
        else:
            self.entry_url.grab_focus()
            self.on_paste_url(None)

    def update_output_actions(self):
        if not hasattr(self, "btn_copy_active"):
            return
        selected = any(s.get("selected", True) for s in self.servers)
        page = self.result_stack.get_visible_child_name()
        buffers = {"uris": self.view_uris.get_buffer(), "json": self.view_json.get_buffer(), "log": self.view_log.get_buffer()}
        has_output = buffers[page].get_char_count() > 0 if page in buffers else bool(build_filtered_uris(self.servers))
        if self.servers and page != "log" and not selected:
            has_output = False
        ready = not self.loading
        self.btn_copy_active.set_sensitive(ready and has_output)
        self.btn_save_file.set_sensitive(ready and (selected if page == "servers" else has_output))
        self.btn_export_happ.set_sensitive(ready and selected)
        self.btn_clear_output.set_sensitive(ready and (bool(self.servers) or any(b.get_char_count() for b in buffers.values())))
        self.output_actions.set_visible(bool(self.servers) or any(b.get_char_count() for b in buffers.values()))
        self.selection_controls.set_sensitive(ready and bool(self.servers))
        self.selection_controls.set_visible(bool(self.servers))
        self.search_servers.set_sensitive(ready and bool(self.servers))
        self.search_box.set_visible(bool(self.servers))
        has_url = bool(self.entry_url.get_text().strip())
        self.btn_fetch_profiles.set_sensitive(ready)
        self.btn_copy_bridge.set_sensitive(ready and has_url)
        self.btn_download_json.set_sensitive(ready and (selected or (not self.servers and has_url)))

    def on_url_changed(self, entry):
        text = entry.get_text().strip()
        is_encrypted = (
            text.startswith("happ://crypt") or
            text.startswith("v2raytun://crypt") or
            text.startswith("happ://add/") or
            text.startswith("v2raytun://import/") or
            text.startswith("incy://")
        )
        self.btn_decrypt_url.set_visible(is_encrypted)
        self.entry_url.set_icon_sensitive(Gtk.EntryIconPosition.SECONDARY, bool(text))
        self.update_output_actions()

    def on_paste_url(self, _):
        clipboard = Gdk.Display.get_default().get_clipboard()
        clipboard.read_text_async(None, self._on_clipboard_pasted)

    def _on_clipboard_pasted(self, clipboard, result):
        try:
            text = clipboard.read_text_finish(result)
            if text:
                self.entry_url.set_text(text.strip())
        except Exception:
            pass

    def on_copy_hwid(self, _):
        hwid = self.entry_hwid.get_text().strip()
        if hwid:
            Gdk.Display.get_default().get_clipboard().set(hwid)
            self.show_toast("HWID скопирован в буфер обмена")

    def on_generate_hwid(self, _):
        hex_digits = string.hexdigits.lower()[:16]
        new_hwid = ''.join(random.choice(hex_digits) for _ in range(16))
        self.entry_hwid.set_text(new_hwid)
        self.app.settings["hwid"] = new_hwid
        self.app.save_settings()
        self.show_toast(f"Сгенерирован новый HWID: {new_hwid}")

    def on_ua_preset_changed(self, dropdown, _):
        idx = dropdown.get_selected()
        if idx < len(UA_PRESETS):
            val = UA_PRESETS[idx][1]
            if val != "custom":
                self.entry_ua.set_text(val)
            self.entry_ua.set_visible(val == "custom")

    def on_decrypt_clicked(self, _):
        url = self.entry_url.get_text().strip()
        if not url:
            self.show_toast("Введите ссылку для расшифровки")
            return

        def work():
            cmd = [self.app.hpwnr_bin, "decrypt", url]
            try:
                p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=10)
                if p.returncode == 0:
                    dec = p.stdout.strip()
                    GLib.idle_add(self._on_decrypt_done, dec)
                else:
                    GLib.idle_add(self._on_decrypt_err, p.stderr.strip())
            except Exception as e:
                GLib.idle_add(self._on_decrypt_err, str(e))

        threading.Thread(target=work, daemon=True).start()

    def _on_decrypt_done(self, dec_url):
        self.entry_url.set_text(dec_url)
        self.show_toast("Ссылка успешно расшифрована!")
        self.append_log(f"Расшифрована ссылка:\n-> {dec_url}\n")

    def _on_decrypt_err(self, err):
        self.show_toast(f"Ошибка расшифровки: {err}")
        self.append_log(f"Ошибка расшифровки: {err}\n")

    # --- Incoming Browser / Scheme URL Handling ---

    def handle_incoming_url(self, raw_url):
        raw_url = raw_url.strip()
        if not raw_url:
            return

        # Unwrap custom happwner:// scheme if passed
        if raw_url.startswith("happwner://"):
            sub = raw_url[len("happwner://"):]
            if sub.startswith("http://") or sub.startswith("https://") or "://" in sub:
                raw_url = sub
            elif sub.startswith("add/") or sub.startswith("import/"):
                raw_url = sub.split("/", 1)[1]
                raw_url = urllib.parse.unquote(raw_url)

        self.entry_url.set_text(raw_url)
        self.show_toast("Получена ссылка из браузера!")
        self.append_log(f"Входящая ссылка из браузера:\n-> {raw_url}\n")

        lower = raw_url.lower()
        if lower.startswith("happ://") or lower.startswith("v2raytun://") or lower.startswith("incy://"):
            self.show_toast("Расшифровка входящей ссылки...")
            def work():
                cmd = [self.app.hpwnr_bin, "decrypt", raw_url]
                try:
                    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=10)
                    out, err = process_hpwnr_output(p.stdout, p.stderr)
                    if p.returncode == 0 and out.strip():
                        dec_url = out.strip()
                        GLib.idle_add(self._on_incoming_decrypt_done, dec_url)
                    else:
                        GLib.idle_add(self._on_incoming_fetch, raw_url)
                except Exception:
                    GLib.idle_add(self._on_incoming_fetch, raw_url)
            threading.Thread(target=work, daemon=True).start()
        elif lower.startswith("http://") or lower.startswith("https://"):
            self.run_fetch_and_convert()

    def _on_incoming_decrypt_done(self, dec_url):
        self.entry_url.set_text(dec_url)
        self.show_toast("Ссылка успешно расшифрована! Загружаем серверы...")
        self.append_log(f"Расшифрована входящая ссылка:\n-> {dec_url}\n")
        self.run_fetch_and_convert()

    def _on_incoming_fetch(self, url):
        self.run_fetch_and_convert()

    # --- Fetching & Selective Server Management ---

    def on_fetch_profiles_clicked(self, _):
        self.run_fetch_and_convert()

    def run_fetch_and_convert(self, on_finish_action=None):
        if self.loading:
            return
        url = self.entry_url.get_text().strip()
        hwid = self.entry_hwid.get_text().strip()
        ua = self.entry_ua.get_text().strip()

        if not url:
            self.entry_url.grab_focus()
            self.show_toast("Введите ссылку на подписку")
            return

        self.app.add_to_history(url, hwid, ua)
        self.app.settings["hwid"] = hwid
        self.app.settings["preferred_ua"] = ua
        self.app.save_settings()

        self.start_loading()
        self.append_log(f"Запрос подписки: {url}\nHWID: {hwid or '(none)'}, UA: {ua or '(none)'}\n")

        def work():
            # 1. Fetch JSON
            jmode = self.app.settings.get("preferred_json_mode", "auto")
            mode_flag = "json"
            if jmode == "singbox":
                mode_flag = "json-sb"
            elif jmode == "xray":
                mode_flag = "json-xray"
            elif jmode == "servers":
                mode_flag = "json-servers"

            def fetch_single(mode, ua_to_use):
                cmd = [self.app.hpwnr_bin, url, mode, "stdout"]
                if hwid:
                    cmd.extend(["hwid", hwid])
                if ua_to_use:
                    cmd.extend(["ua", ua_to_use])
                try:
                    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30)
                    return process_hpwnr_output(p.stdout, p.stderr)
                except Exception as e:
                    return "", str(e)

            current_ua = ua
            json_output, json_err = fetch_single(mode_flag, current_ua)
            uris_output, uris_err = fetch_single("uri", current_ua)

            # Check if server returned an HTML web page instead of configs
            if is_html_content(json_output) or is_html_content(uris_output):
                html_combined = (json_output if is_html_content(json_output) else "") + "\n" + (uris_output if is_html_content(uris_output) else "")
                
                # Check for direct proxy URI links embedded in HTML
                direct_proxies = re.findall(
                    r'(?:vless|vmess|trojan|ss|hy2|hysteria2|tuic|socks5?|http|wireguard|wg)://[^\s"\'<>]+',
                    html_combined
                )
                if direct_proxies:
                    uris_output = "\n".join(direct_proxies)
                    json_output = ""
                    json_err = ""
                    uris_err = ""
                else:
                    # If HTML page returned and UA wasn't v2raytun, auto-fallback to v2raytun/android
                    if current_ua not in ("v2raytun", "v2raytun/android"):
                        GLib.idle_add(self.append_log, "[Auto-fallback] Провайдер вернул HTML-страницу (веб-интерфейс). Повторяем запрос с User-Agent 'v2raytun/android'...\n")
                        json_output, json_err = fetch_single(mode_flag, "v2raytun/android")
                        uris_output, uris_err = fetch_single("uri", "v2raytun/android")
                        if not is_html_content(json_output) and not is_html_content(uris_output):
                            GLib.idle_add(self.append_log, "[Auto-fallback] Успешно получена подписка через 'v2raytun/android'!\n")
                        else:
                            json_err = "Провайдер вернул HTML-страницу вместо подписки. Проверьте правильность ссылки."

            GLib.idle_add(self._on_fetch_complete, json_output, json_err, uris_output, uris_err, on_finish_action)

        threading.Thread(target=work, daemon=True).start()

    def _on_fetch_complete(self, json_output, json_err, uris_output, uris_err, on_finish_action):
        self.stop_loading()
        self.last_fetched_raw_json = json_output or ""
        self.last_fetched_raw_uris = uris_output or ""

        # Parse servers from fetched responses
        self.servers = parse_servers_from_data(json_output, uris_output)

        if self.servers:
            self.populate_servers_ui()
            self.update_filtered_views()
            self.result_stack.set_visible_child_name("servers")
            total = len(self.servers)
            self.show_toast(f"Загружено серверов: {total}. Отметьте нужные галочками.")
            self.append_log(f"Успешно получено {total} серверов.\n")
            if on_finish_action == "prompt_save_json":
                self.on_download_selected_json_clicked()
        else:
            self._show_empty_servers_placeholder()
            self.last_fetched_json = ""
            self.last_fetched_uris = ""
            self.view_uris.get_buffer().set_text("")
            self.view_json.get_buffer().set_text("")
            if uris_output and not is_html_content(uris_output):
                self.view_uris.get_buffer().set_text(uris_output.strip())
                self.last_fetched_uris = uris_output.strip()
                self.result_stack.set_visible_child_name("uris")
            if json_output and not is_html_content(json_output):
                self.view_json.get_buffer().set_text(json_output.strip())
                self.last_fetched_json = json_output.strip()

            if is_html_content(json_output) or is_html_content(uris_output):
                self.show_toast("Ошибка: сервер вернул веб-страницу (HTML) вместо подписки")
            elif json_err:
                self.show_toast(f"Ошибка получения: {json_err.strip()}")
            elif uris_err:
                self.show_toast(f"Ошибка получения: {uris_err.strip()}")
            else:
                self.show_toast("Не удалось распознать серверы в ответе")
            self.set_empty_state("error", "dialog-warning-symbolic", "Не удалось загрузить серверы",
                                 "Проверьте ссылку и параметры запроса. Подробности доступны во вкладке «Журнал».", "Повторить запрос")

        if json_err:
            self.append_log(f"[JSON Error]: {json_err}\n")
        if uris_err:
            self.append_log(f"[URI Error]: {uris_err}\n")
        self.update_output_actions()

    def populate_servers_ui(self):
        """Populate the interactive Gtk.ListBox with checkable server rows."""
        while child := self.servers_list_box.get_first_child():
            self.servers_list_box.remove(child)

        for s in self.servers:
            row = Adw.ActionRow()
            row._server = s
            row.set_use_markup(False)
            row.set_title(s["name"])
            row.set_title_lines(1)
            row.set_subtitle_lines(1)
            row.set_tooltip_text(s["name"])
            if s.get("selected", True):
                row.add_css_class("server-selected")
            s["_row"] = row

            sub = f"{s['endpoint']}" if s.get("endpoint") else ""
            row.set_subtitle(sub)

            # Prefix: CheckButton + Protocol Badge
            prefix_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            chk = Gtk.CheckButton()
            chk.set_valign(Gtk.Align.CENTER)
            chk.update_property([Gtk.AccessibleProperty.LABEL], [f"Выбрать {s['name']}"])
            chk.set_active(s.get("selected", True))

            def make_toggle(server_ref):
                return lambda btn: self.on_server_checkbox_toggled(server_ref, btn.get_active())
            chk.connect("toggled", make_toggle(s))
            s["_checkbox"] = chk

            lbl_badge = Gtk.Label(label=s["proto"])
            lbl_badge.set_valign(Gtk.Align.CENTER)
            lbl_badge.add_css_class("proto-badge")
            lbl_badge.add_css_class(f"proto-{s['proto'].lower()}")
            prefix_box.append(chk)
            prefix_box.append(lbl_badge)

            row.add_prefix(prefix_box)
            row.set_activatable_widget(chk)

            # Suffix: Individual copy URI button
            if s.get("uri"):
                btn_copy_one = Gtk.Button(icon_name="edit-copy-symbolic")
                btn_copy_one.set_valign(Gtk.Align.CENTER)
                btn_copy_one.add_css_class("flat")
                btn_copy_one.set_tooltip_text("Скопировать ссылку этого сервера")
                uri_val = s["uri"]
                btn_copy_one.connect("clicked", lambda _, u=uri_val: self._copy_single_uri(u))
                row.add_suffix(btn_copy_one)

            self.servers_list_box.append(row)

        self.update_selection_counter()
        self.on_search_servers_changed(self.search_servers)

    def _copy_single_uri(self, uri):
        Gdk.Display.get_default().get_clipboard().set(uri)
        self.show_toast("Ссылка сервера скопирована")

    def on_server_checkbox_toggled(self, server, is_active):
        server["selected"] = is_active
        row = server.get("_row")
        if row:
            if is_active:
                row.add_css_class("server-selected")
            else:
                row.remove_css_class("server-selected")
        self.update_selection_counter()
        self.update_filtered_views()

    def update_selection_counter(self):
        total = len(self.servers)
        selected = sum(1 for s in self.servers if s.get("selected", True))
        self.lbl_selected_counter.set_text(f"Выбрано {selected} из {total}")
        self.lbl_selected_counter.set_visible(total > 0)
        self.lbl_stats.set_text(f"· {total}" if total else "")
        self.update_output_actions()

    def update_filtered_views(self):
        """Update both URIs view and JSON view to reflect only currently selected servers."""
        filtered_uris = build_filtered_uris(self.servers)
        self.last_fetched_uris = filtered_uris
        self.view_uris.get_buffer().set_text(filtered_uris)

        jmode = self.app.settings.get("preferred_json_mode", "auto")
        filtered_json = build_filtered_json(self.last_fetched_raw_json, self.servers, mode=jmode)
        self.last_fetched_json = filtered_json
        self.view_json.get_buffer().set_text(filtered_json)

    def set_all_servers_selected(self, select_all):
        for s in self.servers:
            s["selected"] = select_all
            chk = s.get("_checkbox")
            if chk:
                chk.set_active(select_all)
        self.update_selection_counter()
        self.update_filtered_views()

    def invert_servers_selection(self):
        for s in self.servers:
            new_val = not s.get("selected", True)
            s["selected"] = new_val
            chk = s.get("_checkbox")
            if chk:
                chk.set_active(new_val)
        self.update_selection_counter()
        self.update_filtered_views()

    def on_search_servers_changed(self, entry):
        self.servers_list_box.invalidate_filter()
        if self.loading or not self.servers:
            return
        if any(self._server_filter_func(s["_row"]) for s in self.servers):
            self.servers_content.set_visible_child_name("list")
        else:
            self.set_empty_state("search", "system-search-symbolic", "Ничего не найдено",
                                 "Попробуйте другое название, адрес или протокол. Выбор серверов сохранён.", "Сбросить поиск")

    def _server_filter_func(self, row):
        if not hasattr(row, "_server"):
            return True
        query = self.search_servers.get_text().strip().lower()
        if not query:
            return True
        s = row._server
        name = (s.get("name") or "").lower()
        proto = (s.get("proto") or "").lower()
        endpoint = (s.get("endpoint") or "").lower()
        return (query in name) or (query in proto) or (query in endpoint)

    # --- Selective JSON Download ---

    def on_download_selected_json_clicked(self, _=None):
        """Save the chosen servers into a JSON file."""
        if not self.servers:
            url = self.entry_url.get_text().strip()
            if not url:
                self.show_toast("Сначала введите ссылку на подписку")
                return
            self.show_toast("Загружаем подписку перед сохранением...")
            self.run_fetch_and_convert(on_finish_action="prompt_save_json")
            return

        selected_count = sum(1 for s in self.servers if s.get("selected", True))
        if selected_count == 0:
            self.show_toast("Не выбран ни один сервер! Отметьте нужные галочками.")
            return

        dialog = Gtk.FileChooserNative(
            title=f"Сохранить {selected_count} выбранных серверов в JSON",
            transient_for=self,
            action=Gtk.FileChooserAction.SAVE,
            accept_label="Сохранить",
            cancel_label="Отмена"
        )
        dialog.set_current_name("selected_servers.json")

        json_filter = Gtk.FileFilter()
        json_filter.set_name("JSON файлы (*.json)")
        json_filter.add_pattern("*.json")
        dialog.add_filter(json_filter)

        all_filter = Gtk.FileFilter()
        all_filter.set_name("Все файлы")
        all_filter.add_pattern("*")
        dialog.add_filter(all_filter)

        def on_dialog_response(dialog, response):
            if response == Gtk.ResponseType.ACCEPT:
                gfile = dialog.get_file()
                if gfile:
                    save_path = gfile.get_path()
                    jmode = self.app.settings.get("preferred_json_mode", "auto")
                    content = build_filtered_json(self.last_fetched_raw_json, self.servers, mode=jmode)
                    try:
                        with open(save_path, "w", encoding="utf-8") as f:
                            f.write(content)
                        self.show_toast(f"Сохранено {selected_count} серверов в:\n{save_path}")
                        self.append_log(f"Успешно сохранен JSON ({selected_count} серв.): {save_path}\n")
                        self.result_stack.set_visible_child_name("json")
                    except Exception as e:
                        self.show_toast(f"Ошибка записи: {e}")
                        self.append_log(f"Ошибка записи: {e}\n")

        dialog.connect("response", on_dialog_response)
        dialog.show()

    # --- Bridge Proxy Service ---

    def on_copy_bridge_url(self, _):
        url = self.entry_url.get_text().strip()
        if not url:
            self.show_toast("Сначала введите ссылку на подписку")
            return

        hwid = self.entry_hwid.get_text().strip()
        ua = self.entry_ua.get_text().strip()
        port = self.app.settings.get("bridge_port", 8166)

        encoded_url = urllib.parse.quote(url, safe="")
        encoded_hwid = urllib.parse.quote(hwid, safe="")
        encoded_ua = urllib.parse.quote(ua, safe="")

        bridge_url = f"http://127.0.0.1:{port}/url={encoded_url}&hwid={encoded_hwid}&ua={encoded_ua}"
        Gdk.Display.get_default().get_clipboard().set(bridge_url)
        self.show_toast("Ссылка Моста скопирована! Вставьте её в NekoBox, Hiddify и т.д.")
        self.append_log(f"Скопирована ссылка Моста:\n{bridge_url}\n")

        if not self.is_bridge_running():
            self.start_bridge_service()

    def on_toggle_bridge_clicked(self, _):
        if self.is_bridge_running():
            self.stop_bridge_service()
        else:
            self.start_bridge_service()

    def is_bridge_running(self):
        port = self.app.settings.get("bridge_port", 8166)
        import socket
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.5)
            return s.connect_ex(('127.0.0.1', port)) == 0

    def start_bridge_service(self):
        port = self.app.settings.get("bridge_port", 8166)
        if self.is_bridge_running():
            self.update_bridge_ui(True)
            self.show_toast(f"Мост уже работает на порту {port}")
            return

        try:
            cmd = [self.app.hpwnr_bin, "bridge", str(port)]
            self.app.bridge_process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True
            )
            GLib.timeout_add(800, self.check_bridge_status)
            self.show_toast(f"Мост запущен на 127.0.0.1:{port}")
            self.append_log(f"Запущен локальный HTTP-прокси Мост на 127.0.0.1:{port}\n")
        except Exception as e:
            self.show_toast(f"Не удалось запустить Мост: {e}")

    def stop_bridge_service(self):
        if self.app.bridge_process:
            self.app.bridge_process.terminate()
            self.app.bridge_process = None
        self.update_bridge_ui(False)
        self.show_toast("Служба Моста остановлена")
        self.append_log("Служба Моста остановлена.\n")

    def check_bridge_status(self):
        active = self.is_bridge_running()
        self.update_bridge_ui(active)
        return False

    def update_bridge_ui(self, active):
        port = self.app.settings.get("bridge_port", 8166)
        button_content = self.btn_toggle_bridge.get_child()
        icon = button_content.get_first_child()
        label = button_content.get_last_child()
        if active:
            self.bridge_badge.set_text("Мост работает")
            self.bridge_badge.set_tooltip_text(f"Локальный HTTP-прокси · 127.0.0.1:{port}")
            self.bridge_badge.remove_css_class("happ-bridge-inactive")
            self.bridge_badge.add_css_class("happ-bridge-active")
            label.set_text("Остановить Мост")
            icon.set_from_icon_name("media-playback-stop-symbolic")
        else:
            self.bridge_badge.set_text("Мост выключен")
            self.bridge_badge.set_tooltip_text("Запустите Мост для обновления подписки в другом клиенте")
            self.bridge_badge.remove_css_class("happ-bridge-active")
            self.bridge_badge.add_css_class("happ-bridge-inactive")
            label.set_text("Запустить Мост")
            icon.set_from_icon_name("media-playback-start-symbolic")

    # --- Output & Clipboard Helpers ---

    def on_copy_current_output(self, _):
        cur_tab = self.result_stack.get_visible_child_name()
        buf = None
        if cur_tab == "servers":
            text = build_filtered_uris(self.servers)
            if text:
                Gdk.Display.get_default().get_clipboard().set(text)
                count = sum(1 for s in self.servers if s.get("selected", True))
                self.show_toast(f"Скопировано {count} ссылок выбранных серверов")
            return
        elif cur_tab == "uris":
            buf = self.view_uris.get_buffer()
        elif cur_tab == "json":
            buf = self.view_json.get_buffer()
        elif cur_tab == "log":
            buf = self.view_log.get_buffer()

        if buf:
            text = buf.get_text(buf.get_start_iter(), buf.get_end_iter(), True)
            if text:
                Gdk.Display.get_default().get_clipboard().set(text)
                self.show_toast("Скопировано в буфер обмена")

    def copy_singbox_json(self):
        jmode = self.app.settings.get("preferred_json_mode", "auto")
        content = build_filtered_json(self.last_fetched_raw_json, self.servers, mode=jmode)
        if content:
            Gdk.Display.get_default().get_clipboard().set(content)
            count = sum(1 for s in self.servers if s.get("selected", True))
            self.show_toast(f"JSON скопирован · серверов: {count}")
            self.append_log(f"Скопирован JSON ({count} выбранных серверов), формат: {jmode}\n")

    def copy_uris(self):
        text = build_filtered_uris(self.servers)
        if text:
            Gdk.Display.get_default().get_clipboard().set(text)
            count = sum(1 for s in self.servers if s.get("selected", True))
            self.show_toast(f"Скопировано {count} ссылок серверов для буфера Happ")
            self.append_log(f"Скопировано {count} URI-ссылок выбранных серверов\n")

    def on_save_current_output(self, _):
        cur_tab = self.result_stack.get_visible_child_name()
        if cur_tab == "servers" or (cur_tab == "json" and self.servers):
            self.on_download_selected_json_clicked()
            return

        default_name = {"json": "subscription.json", "log": "happwner.log"}.get(cur_tab, "subscription.txt")
        buf = {"uris": self.view_uris, "json": self.view_json, "log": self.view_log}[cur_tab].get_buffer()
        text = buf.get_text(buf.get_start_iter(), buf.get_end_iter(), True)
        dialog = Gtk.FileChooserNative(
            title="Сохранить результат в файл",
            transient_for=self,
            action=Gtk.FileChooserAction.SAVE,
            accept_label="Сохранить",
            cancel_label="Отмена"
        )
        dialog.set_current_name(default_name)

        def on_resp(d, resp):
            if resp == Gtk.ResponseType.ACCEPT:
                gfile = d.get_file()
                if gfile:
                    try:
                        with open(gfile.get_path(), "w", encoding="utf-8") as f:
                            f.write(text)
                        self.show_toast(f"Сохранено: {gfile.get_path()}")
                    except Exception as e:
                        self.show_toast(f"Ошибка сохранения: {e}")

        dialog.connect("response", on_resp)
        dialog.show()

    def on_clear_output(self, _):
        self.servers = []
        self.last_fetched_raw_json = ""
        self.last_fetched_raw_uris = ""
        self.last_fetched_json = ""
        self.last_fetched_uris = ""
        self.search_servers.set_text("")
        self._show_empty_servers_placeholder()
        self.view_uris.get_buffer().set_text("")
        self.view_json.get_buffer().set_text("")
        self.view_log.get_buffer().set_text("")
        self.lbl_stats.set_text("")
        self.result_stack.set_visible_child_name("servers")
        self.update_output_actions()
        self.show_toast("Результаты очищены")

    def append_log(self, text):
        buf = self.view_log.get_buffer()
        end = buf.get_end_iter()
        buf.insert(end, text)

    def start_loading(self):
        self.loading = True
        self.loading_box.set_visible(True)
        self.btn_fetch_profiles.get_child().get_last_child().set_text("Загружаем…")
        self.set_empty_state("loading", "folder-download-symbolic", "Загружаем серверы",
                             "Получаем профили и подготавливаем URI-ссылки и JSON для экспорта.")
        self.result_stack.set_visible_child_name("servers")
        self.update_output_actions()
        self._pulse_id = GLib.timeout_add(100, self._on_pulse)

    def _on_pulse(self):
        self.progress_bar.pulse()
        return True

    def stop_loading(self):
        if hasattr(self, '_pulse_id') and self._pulse_id:
            GLib.source_remove(self._pulse_id)
            self._pulse_id = None
        self.loading = False
        self.loading_box.set_visible(False)
        self.btn_fetch_profiles.get_child().get_last_child().set_text("Загрузить профили")
        self.update_output_actions()

    def show_toast(self, message):
        toast = Adw.Toast.new(message)
        toast.set_timeout(3)
        if hasattr(self, 'toast_overlay'):
            self.toast_overlay.add_toast(toast)
        else:
            print(f"[Toast]: {message}")

    # --- History UI ---

    def update_history_ui(self):
        self.btn_clear_hist.set_sensitive(bool(self.app.history))
        while child := self.history_list_box.get_first_child():
            self.history_list_box.remove(child)

        if not self.app.history:
            empty_row = Adw.ActionRow(title="История пуста")
            empty_row.set_subtitle("Здесь появятся ранее использованные подписки")
            empty_row.add_prefix(Gtk.Image.new_from_icon_name("document-open-recent-symbolic"))
            self.history_list_box.append(empty_row)
            return

        for item in self.app.history[:10]:
            row = Adw.ActionRow()
            row.set_use_markup(False)
            url = item.get("url", "")
            time_str = item.get("time", "")
            parsed = urllib.parse.urlparse(url)
            row.set_title(parsed.hostname or "Зашифрованная подписка")
            row.set_subtitle(f"{time_str} · {url}")
            row.set_subtitle_lines(1)
            row.set_tooltip_text(url)
            row.add_prefix(Gtk.Image.new_from_icon_name("insert-link-symbolic"))
            row.set_activatable(True)

            def make_click_handler(u, h, a):
                return lambda _: self._load_history_item(u, h, a)

            btn_load = Gtk.Button(icon_name="document-open-symbolic")
            btn_load.set_valign(Gtk.Align.CENTER)
            btn_load.add_css_class("flat")
            btn_load.set_tooltip_text("Загрузить эту подписку")
            btn_load.connect("clicked", make_click_handler(url, item.get("hwid", ""), item.get("ua", "")))
            row.add_suffix(btn_load)
            row.set_activatable_widget(btn_load)

            self.history_list_box.append(row)

    def _load_history_item(self, url, hwid, ua):
        self.entry_url.set_text(url)
        self.entry_hwid.set_text(hwid)
        if ua:
            idx = next((i for i, (_, value) in enumerate(UA_PRESETS) if value == ua), len(UA_PRESETS) - 1)
            self.combo_ua.set_selected(idx)
            self.entry_ua.set_text(ua)
        self.show_toast("Параметры подписки восстановлены из истории")

    def on_clear_history(self, _):
        self.app.history.clear()
        self.app.save_history()
        self.update_history_ui()
        self.show_toast("История очищена")

    # --- Dialogs ---

    def on_open_settings(self, _):
        dialog = Adw.PreferencesWindow(transient_for=self)
        dialog.set_title("Настройки Happwner")
        dialog.set_modal(True)
        dialog.set_default_size(660, 620)

        page = Adw.PreferencesPage()
        dialog.add(page)

        grp_appearance = Adw.PreferencesGroup(title="Внешний вид")
        row_theme = Adw.ComboRow(title="Тема оформления", subtitle="Фиолетовый акцент в светлой и тёмной теме")
        row_theme.set_model(Gtk.StringList.new(["Как в системе", "Светлая", "Тёмная"]))
        themes = ["system", "light", "dark"]
        row_theme.set_selected(themes.index(self.app.settings.get("theme")) if self.app.settings.get("theme") in themes else 0)

        def on_theme_changed(row, _):
            self.app.settings["theme"] = themes[row.get_selected()]
            self.app.apply_theme()
            self.app.save_settings()

        row_theme.connect("notify::selected", on_theme_changed)
        grp_appearance.add(row_theme)
        page.add(grp_appearance)

        # Bridge Group
        grp_bridge = Adw.PreferencesGroup(title="Мост подписок", description="Локальный HTTP-прокси для обновления подписок в других клиентах")
        row_port = Adw.EntryRow(title="Порт Моста")
        row_port.set_text(str(self.app.settings.get("bridge_port", 8166)))
        grp_bridge.add(row_port)
        page.add(grp_bridge)

        # JSON Export Group
        grp_json = Adw.PreferencesGroup(title="Формат скачивания и копирования JSON")
        row_json_mode = Adw.ComboRow(title="Формат JSON конфига")
        row_json_mode.set_subtitle("Применяется при сохранении и копировании выбранных серверов")
        row_json_mode.set_model(Gtk.StringList.new([
            "Автоопределение",
            "Sing-Box",
            "Xray",
            "Массив серверов",
        ]))
        cur_mode = self.app.settings.get("preferred_json_mode", "auto")
        mode_idx = {"auto": 0, "singbox": 1, "xray": 2, "servers": 3}.get(cur_mode, 0)
        row_json_mode.set_selected(mode_idx)
        grp_json.add(row_json_mode)
        page.add(grp_json)

        def on_close():
            try:
                p = int(row_port.get_text().strip())
                self.app.settings["bridge_port"] = p
            except ValueError:
                pass
            sel = row_json_mode.get_selected()
            self.app.settings["preferred_json_mode"] = ["auto", "singbox", "xray", "servers"][sel]
            self.app.save_settings()
            self.check_bridge_status()
            if self.servers:
                self.update_filtered_views()

        dialog.connect("close-request", lambda _: on_close())
        dialog.present()

    def on_open_about(self, _):
        about = Adw.AboutDialog()
        about.set_application_name("Happwner")
        about.set_application_icon("happwner")
        about.set_version(APP_VERSION)
        about.set_developer_name("Omegaplex & slavrom21 (Linux Client)")
        about.set_comments(
            "Клиент дешифровки, конвертации и выборочного экспорта подписок Happ и v2RayTun под Linux (Arch).\n\n"
            "Включает расшифровку ссылок (crypt1-5, v2raytun), декодирование AES-128-GCM, "
            "интерактивный выбор серверов галочками, конвертацию в URI-ссылки и sing-box, "
            "службу Моста (127.0.0.1:8166) и скачивание выбранных серверов в JSON."
        )
        about.set_website("https://github.com/Omegaplexx/Happwner")
        about.set_issue_url("https://github.com/Omegaplexx/Happwner/issues")
        about.present(self)


def main():
    app = HappwnerApp()
    return app.run(sys.argv)

if __name__ == "__main__":
    sys.exit(main())
