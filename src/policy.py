# -*- coding: utf-8 -*-
"""PortFleet policy.py - shared source classification, firewall, and IP list engine.

Used by redirector (WinDivert layer), relay_server (relay control and mapped ports),
and admin (validation and status reporting) to enforce a single consistent policy:
  - Source network classes: local (loopback / self-access), lan (RFC1918 / link-local / ULA), wan (others)
  - Global firewall: off | blacklist | whitelist (IPv4 / IPv6 single IP or CIDR)
  - Per-port reach modes: intranet (local only) | lan (local + LAN) | internet (all)
  - Extended IP list matching: single IP, CIDR, IPv4 range (a-b), IPv4 wildcard (a.b.c.*)
"""
import ipaddress

DEFAULT_NET_CLASSES = {
    'local': ['127.0.0.0/8', '::1/128'],
    'lan': ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16', 'fc00::/7', 'fe80::/10'],
    'wan': [],
}

REACH_MODES = ('intranet', 'lan', 'internet')
SCOPE_CLASSES = ('local', 'lan', 'wan')


def normalize_ip(ip):
    """Normalize an IP string: strip whitespace/brackets and unwrap IPv4-mapped IPv6."""
    if not ip:
        return ''
    s = str(ip).strip()
    if s.startswith('[') and s.endswith(']'):
        s = s[1:-1].strip()
    if s.lower().startswith('::ffff:'):
        try:
            return str(ipaddress.IPv4Address(s[7:]))
        except ValueError:
            pass
    try:
        addr = ipaddress.ip_address(s)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
            return str(addr.ipv4_mapped)
        return str(addr)
    except ValueError:
        return s


def parse_nets(entries):
    """Parse a list of IP/CIDR strings into ipaddress network objects; ignore invalid entries."""
    nets = []
    for s in entries or []:
        try:
            nets.append(ipaddress.ip_network(str(s).strip(), strict=False))
        except Exception:
            continue
    return nets


def resolve_net_classes(custom=None):
    """Resolve {local, lan, wan} parsed network lists from optional config overrides."""
    custom = custom if isinstance(custom, dict) else {}
    nets = {}
    for cls in SCOPE_CLASSES:
        raw = custom[cls] if isinstance(custom.get(cls), list) else DEFAULT_NET_CLASSES[cls]
        nets[cls] = parse_nets(raw)
    return nets


def src_class(src, dst, net_classes, extra=None):
    """Classify a connection source IP into 'local', 'lan', or 'wan'."""
    src_n = normalize_ip(src)
    dst_n = normalize_ip(dst)
    if src_n and dst_n and src_n == dst_n:
        return 'local'
    try:
        ip = ipaddress.ip_address(src_n)
    except Exception:
        return 'wan'
    for name in ('local', 'lan'):
        if any(ip in n for n in net_classes.get(name, [])):
            return name
        if extra and any(ip in n for n in extra.get(name, [])):
            return name
    return 'wan'


def firewall_decision(mode, nets, src):
    """Evaluate global firewall policy.

    Returns (allow, listed):
      - off: (True, False)
      - blacklist: listed IPs are dropped, all others pass
      - whitelist: listed IPs pass, all others (including loopback) are dropped
    """
    if mode not in ('blacklist', 'whitelist'):
        return True, False
    src_n = normalize_ip(src)
    try:
        ip = ipaddress.ip_address(src_n)
        listed = any(ip in n for n in nets)
    except Exception:
        listed = False
    if mode == 'blacklist':
        return (not listed), listed
    return listed, listed


def reach_mode_to_scope(mode):
    """Map a nested reach mode string (intranet/lan/internet) to a {local, lan, wan} decision dict."""
    m = (mode or 'internet').strip().lower()
    if m == 'intranet' or m == 'local':
        return {'local': True, 'lan': False, 'wan': False}
    if m == 'lan':
        return {'local': True, 'lan': True, 'wan': False}
    return {'local': True, 'lan': True, 'wan': True}


def scope_to_reach_mode(scope):
    """Derive the highest enabled reach mode string from a {local, lan, wan} scope dict."""
    if not isinstance(scope, dict):
        return 'internet'
    wan_ok = scope.get('wan') in ('takeover', 'allow', True)
    lan_ok = scope.get('lan') in ('takeover', 'allow', True)
    if wan_ok:
        return 'internet'
    if lan_ok:
        return 'lan'
    return 'intranet'


def relay_source_allowed(src, dst, reach_mode_or_scope, net_classes=None, extra=None):
    """Check whether a connection (src -> dst) is allowed by a relay reach policy.

    Accepts either a reach mode string ('intranet' | 'lan' | 'internet') or a
    scope dict ({local: bool|'allow'|'deny', ...}). Returns (allowed, src_cls).
    """
    nets = net_classes if isinstance(net_classes, dict) and 'local' in net_classes else resolve_net_classes()
    cls = src_class(src, dst, nets, extra)
    if isinstance(reach_mode_or_scope, dict):
        val = reach_mode_or_scope.get(cls)
        if isinstance(val, bool):
            return val, cls
        return val in ('takeover', 'allow'), cls
    m = (reach_mode_or_scope or 'internet').strip().lower()
    if m in ('intranet', 'local'):
        return cls == 'local', cls
    if m == 'lan':
        return cls in ('local', 'lan'), cls
    return True, cls


def _match_single_pattern(ip, pattern):
    pat = str(pattern or '').strip()
    if not pat:
        return False
    ip_n = normalize_ip(ip)
    # IPv4 range: a-b
    if '-' in pat and '/' not in pat and '*' not in pat:
        try:
            a_s, b_s = pat.split('-', 1)
            a_ip = ipaddress.IPv4Address(normalize_ip(a_s))
            b_ip = ipaddress.IPv4Address(normalize_ip(b_s))
            cur = ipaddress.IPv4Address(ip_n)
            return int(a_ip) <= int(cur) <= int(b_ip)
        except Exception:
            return False
    # Exact IP match
    if '/' not in pat and '*' not in pat:
        try:
            return ipaddress.ip_address(ip_n) == ipaddress.ip_address(normalize_ip(pat))
        except Exception:
            return ip_n == pat
    # CIDR (IPv4 / IPv6)
    if '/' in pat:
        try:
            cur = ipaddress.ip_address(ip_n)
            net = ipaddress.ip_network(pat, strict=False)
            return cur in net
        except Exception:
            return False
    # IPv4 wildcard: a.b.c.*
    if '*' in pat:
        p_parts = pat.split('.')
        try:
            cur = ipaddress.IPv4Address(ip_n)
        except Exception:
            return False
        i_parts = str(cur).split('.')
        if len(p_parts) != 4 or len(i_parts) != 4:
            return False
        return all(p == '*' or p == i for p, i in zip(p_parts, i_parts))
    return False


def parse_ip_list(raw):
    """Parse comma/newline/semicolon separated IP patterns into a list."""
    if isinstance(raw, list):
        items = raw
    else:
        import re
        items = re.split(r'[\s,;]+', str(raw or ''))
    return [str(x).strip() for x in items if str(x).strip()]


def ip_list_allowed(ip, whitelist='', blacklist=''):
    """Check whether an IP passes per-endpoint whitelist/blacklist rules.

    Blacklist takes precedence; empty whitelist allows all IPs.
    """
    ip_n = normalize_ip(ip)
    if not ip_n:
        return False
    bl = parse_ip_list(blacklist)
    for pat in bl:
        if _match_single_pattern(ip_n, pat):
            return False
    wl = parse_ip_list(whitelist)
    if not wl:
        return True
    return any(_match_single_pattern(ip_n, pat) for pat in wl)
