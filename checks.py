#!/usr/bin/env python3
# checks.py - v0.2: deterministic risk checks on a parsed FortiGate config (no LLM).
# Usage: python checks.py samples/fortigate-lab.conf            -> readable report
#        python checks.py samples/fortigate-lab.conf --json     -> JSON (input for v0.3)

import json                                    # to print findings as JSON
import sys                                     # command-line arguments
from pathlib import Path                       # file reading
from fortigate_parser import parse_fortigate, get_policies   # reuse the v0.1 parser

# Trust level of each zone (interface). Higher = more sensitive. Adjust per network.
ZONE_TRUST = {"wan1": 0, "guest": 0, "dmz": 1, "lan": 2, "srv": 3, "mgmt": 4}
ADMIN_PROTOCOLS = {"http", "https", "ssh", "telnet", "snmp"}  # firewall admin access methods
INSECURE_PORTS = {23: ("Telnet", "high"), 21: ("FTP", "high"), 161: ("SNMP", "medium")}  # cleartext protocols
BUILTIN_SERVICE_PORTS = {"TELNET": 23, "FTP": 21, "SNMP": 161}  # FortiGate predefined service names


# Fix templates (v0.3.2): safe, generic recommendations. Never suggest 'all' or 'ALL' as a fix.
FIX_ANY_ANY = ("Replace 'all' in srcaddr and dstaddr with address objects for only the hosts or networks "
               "that need this access, and replace service ALL with the specific services required.")
FIX_ALL_SERVICES = "Replace service ALL with only the services this traffic actually needs (for example HTTPS)."
FIX_UNTRUSTED = ("Limit this rule to specific source and destination address objects and only the required "
                 "services. If the access is not needed, set action deny or delete the rule.")
FIX_MGMT_POLICY = ("Delete this rule or set action deny. Reach the management network only through a VPN "
                   "from trusted admin machines.")
FIX_INSECURE = {
    "Telnet": "Replace Telnet with SSH on the target devices, then remove the Telnet service from this rule.",
    "FTP": "Replace FTP with SFTP or FTPS, then remove the FTP service from this rule.",
    "SNMP": "Use SNMPv3 (encrypted and authenticated) and limit this rule to the monitoring server's address.",
}
FIX_LOGGING = "Add 'set logtraffic all' to this policy (or 'set logtraffic utm' to log only security events)."
FIX_DISABLED = "Delete the policy if it is no longer needed, or document why it is kept."


# ---------- small helpers ----------
def vals(p, key, default):
    """Values of a setting as a list, or FortiGate's default if the line is missing."""
    return p.get(key, default)


def is_enabled(p):
    return vals(p, "status", ["enable"]) != ["disable"]   # missing status = enabled (default)


def is_accept(p):
    return vals(p, "action", ["deny"])[0] == "accept"      # missing action = deny (default)


def finding(check, severity, p, detail, evidence_keys, fix):
    """Build one finding as a dict. Evidence = the exact settings that triggered it.
    v0.3.2: the fix is a fixed, tested template written here in Python, never by the LLM."""
    return {
        "check": check,                                     # which check found it
        "severity": severity,                               # critical / high / medium / low / info
        "policy_id": p.get("id") if p else None,            # None for non-policy findings
        "policy_name": vals(p, "name", [""])[0] if p else None,
        "detail": detail,                                   # one plain sentence
        "evidence": {k: p.get(k) for k in evidence_keys} if p else {},  # settings as parsed
        "fix": fix,                                         # deterministic, safe recommendation
    }


def service_ports(conf):
    """Map each custom service name to the set of ports it uses, e.g. 'TELNET_23' -> {23}."""
    ports = {}
    for name, svc in conf.get("firewall service custom", {}).items():
        found = set()
        for key in ("tcp-portrange", "udp-portrange"):
            for rng in svc.get(key, []):                    # e.g. '9000-9100' or '23'
                start, _, end = rng.split(":")[0].partition("-")   # drop source-port part, split range
                found.update(range(int(start), int(end or start) + 1))
        ports[name] = found
    for name, port in BUILTIN_SERVICE_PORTS.items():
        ports.setdefault(name, {port})
    return ports


def covers(a, b, wildcard):
    """True if values a include everything in values b (wildcard like 'all' covers anything)."""
    return wildcard in a or set(b) <= set(a)


# ---------- the checks: each returns a list of findings ----------
def check_any_any(policies):
    out = []
    for p in policies:
        if is_enabled(p) and is_accept(p) and "all" in vals(p, "srcaddr", []) and "all" in vals(p, "dstaddr", []):
            sev = "critical" if "ALL" in vals(p, "service", []) else "high"
            out.append(finding("any_any", sev, p, "Allows any source to any destination.",
                               ["srcintf", "dstintf", "srcaddr", "dstaddr", "service"], FIX_ANY_ANY))
    return out


def check_all_services(policies):
    out = []
    for p in policies:
        if is_enabled(p) and is_accept(p) and "ALL" in vals(p, "service", []):
            out.append(finding("all_services", "high", p, "Allows every service/port instead of specific ones.",
                               ["srcintf", "dstintf", "service"], FIX_ALL_SERVICES))
    return out


def check_untrusted_to_trusted(policies):
    out = []
    for p in policies:
        if not (is_enabled(p) and is_accept(p)):
            continue
        for s in vals(p, "srcintf", []):
            for d in vals(p, "dstintf", []):
                ts, td = ZONE_TRUST.get(s), ZONE_TRUST.get(d)
                # flag: from internet/guest/dmz into a more trusted zone, or anything into mgmt
                # (lan -> srv is normal business traffic, so it is not flagged)
                if ts is not None and td is not None and ts < td and (ts <= 1 or d == "mgmt"):
                    sev = "high" if ts == 0 else "medium"   # from internet/guest = high
                    out.append(finding("untrusted_to_trusted", sev, p,
                                       f"Allows traffic from less trusted zone '{s}' into more trusted zone '{d}'.",
                                       ["srcintf", "dstintf", "srcaddr", "dstaddr", "service"], FIX_UNTRUSTED))
    return out


def check_exposed_management(conf, policies):
    out = []
    for name, iface in conf.get("system interface", {}).items():   # admin access on the firewall itself
        exposed = ADMIN_PROTOCOLS & set(iface.get("allowaccess", []))
        if ZONE_TRUST.get(name) == 0 and exposed:
            f = finding("exposed_management", "critical", None,
                        f"Interface '{name}' (untrusted zone) allows firewall admin access: {', '.join(sorted(exposed))}.", [],
                        f"On interface '{name}', remove {', '.join(sorted(exposed))} from allowaccess (keep only ping, "
                        "or nothing). Manage the firewall from the mgmt network or over a VPN.")
            f["evidence"] = {"interface": name, "allowaccess": iface.get("allowaccess")}
            out.append(f)
    for p in policies:                                               # policies into the management zone
        if is_enabled(p) and is_accept(p) and "mgmt" in vals(p, "dstintf", []) \
                and any(ZONE_TRUST.get(s) == 0 for s in vals(p, "srcintf", [])):
            out.append(finding("exposed_management", "critical", p,
                               "Allows the internet/guest zone into the management network.",
                               ["srcintf", "dstintf", "srcaddr", "service"], FIX_MGMT_POLICY))
    return out


def check_insecure_services(conf, policies):
    out, ports = [], service_ports(conf)
    for p in policies:
        if not (is_enabled(p) and is_accept(p)):
            continue
        for svc in vals(p, "service", []):
            for port, (proto, sev) in INSECURE_PORTS.items():
                if port in ports.get(svc, set()):
                    out.append(finding("insecure_service", sev, p,
                                       f"Allows {proto} (port {port}), which sends data and passwords in cleartext.",
                                       ["srcintf", "dstintf", "service"], FIX_INSECURE[proto]))
    return out


def check_logging_disabled(policies):
    out = []
    for p in policies:
        if is_enabled(p) and is_accept(p) and vals(p, "logtraffic", ["utm"]) == ["disable"]:   # default = utm
            out.append(finding("logging_disabled", "medium", p, "Traffic allowed by this policy is not logged.",
                               ["logtraffic"], FIX_LOGGING))
    return out


def check_shadowed(policies):
    out, active = [], [p for p in policies if is_enabled(p)]    # file order = evaluation order
    for i, b in enumerate(active):
        for a in active[:i]:                                     # every policy above b
            if (covers(vals(a, "srcintf", []), vals(b, "srcintf", []), "any") and
                    covers(vals(a, "dstintf", []), vals(b, "dstintf", []), "any") and
                    covers(vals(a, "srcaddr", []), vals(b, "srcaddr", []), "all") and
                    covers(vals(a, "dstaddr", []), vals(b, "dstaddr", []), "all") and
                    covers(vals(a, "service", []), vals(b, "service", []), "ALL")):
                out.append(finding("shadowed", "medium", b,
                                   f"Can never match: policy {a['id']} above it already catches all its traffic.",
                                   ["srcintf", "dstintf", "srcaddr", "dstaddr", "service"],
                                   f"Delete this policy, or move it above policy {a['id']} if it was meant to apply first."))
                break                                            # one shadowing policy is enough
    return out


def check_unused_objects(conf, policies):
    used = set()
    for p in policies:
        for key in ("srcaddr", "dstaddr", "service"):
            used.update(vals(p, key, []))
    groups = conf.get("firewall addrgrp", {})
    changed = True
    while changed:                                     # repeat until nothing new is found (a used group can contain another group)
        changed = False
        for gname, grp in groups.items():
            if gname in used:                          # only members of groups that are themselves used count as used
                new = set(grp.get("member", [])) - used    # members not yet in the used set
                if new:
                    used.update(new)
                    changed = True
    out = []
    for section, kind in (("firewall address", "address"), ("firewall addrgrp", "address group"),
                          ("firewall service custom", "service")):
        for name in conf.get(section, {}):
            if name != "all" and name not in used:
                f = finding("unused_object", "low", None, f"Unused {kind} '{name}' is defined but never referenced.", [],
                            f"Delete the unused {kind} '{name}' after confirming nothing else relies on it.")
                f["evidence"] = {"object": name, "type": kind}
                out.append(f)
    return out


def check_disabled(policies):
    return [finding("disabled_policy", "info", p, "Policy is disabled: clutter, review or delete.", ["status"], FIX_DISABLED)
            for p in policies if not is_enabled(p)]


def run_all_checks(conf):
    """Run every check and return all findings, most severe first."""
    policies = get_policies(conf)
    findings = (check_any_any(policies) + check_all_services(policies) + check_untrusted_to_trusted(policies)
                + check_exposed_management(conf, policies) + check_insecure_services(conf, policies)
                + check_logging_disabled(policies) + check_shadowed(policies)
                + check_unused_objects(conf, policies) + check_disabled(policies))
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    return sorted(findings, key=lambda f: order[f["severity"]])   # stable sort keeps check order within a level


def main():
    conf = parse_fortigate(Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace"))
    findings = run_all_checks(conf)
    if "--json" in sys.argv:
        print(json.dumps(findings, indent=2))
        return
    for f in findings:
        where = f"policy {f['policy_id']:>3} {f['policy_name']}" if f["policy_id"] else "config"
        print(f"[{f['severity'].upper():8}] {f['check']:22} {where}: {f['detail']}")
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    print(f"\nTotal: {len(findings)} findings  " + "  ".join(f"{k}={v}" for k, v in counts.items()))


if __name__ == "__main__":
    main()
