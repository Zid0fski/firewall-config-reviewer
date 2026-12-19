# tests/test_checks.py - unit tests for the v0.2 checks. Run: python -m pytest
# Each test feeds a tiny config with a known risk and checks the right finding comes out.

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))   # let tests import files from the repo root

from fortigate_parser import parse_fortigate                       # v0.1 parser
from checks import run_all_checks                                  # v0.2 checks


def findings_for(policies_text, extra=""):
    """Wrap policy lines in a minimal config, parse it, run all checks, return the findings."""
    conf = parse_fortigate(extra + "config firewall policy\n" + policies_text + "end\n")
    return run_all_checks(conf)


def checks_hit(findings, policy_id):
    """Names of the checks that flagged a given policy."""
    return {f["check"] for f in findings if f["policy_id"] == policy_id}


def test_any_any_with_missing_status_is_flagged():
    # no 'set status' line = enabled by default -> must still be flagged (the silent false-negative bug)
    f = findings_for('edit 1\nset srcintf "lan"\nset dstintf "wan1"\nset action accept\n'
                     'set srcaddr "all"\nset dstaddr "all"\nset service "ALL"\nnext\n')
    assert "any_any" in checks_hit(f, "1")


def test_disabled_any_any_is_not_an_active_risk():
    f = findings_for('edit 1\nset action accept\nset srcaddr "all"\nset dstaddr "all"\n'
                     'set service "ALL"\nset status disable\nnext\n')
    assert checks_hit(f, "1") == {"disabled_policy"}             # only reported as clutter


def test_missing_action_means_deny():
    # FortiGate default action is deny: a policy without 'set action' allows nothing
    f = findings_for('edit 1\nset srcaddr "all"\nset dstaddr "all"\nset service "ALL"\nnext\n')
    assert "any_any" not in checks_hit(f, "1")


def test_mixed_source_with_all_is_caught():
    # membership, not equality: ["N_LAN", "all"] still contains "all"
    f = findings_for('edit 7\nset action accept\nset srcaddr "N_LAN" "all"\nset dstaddr "all"\n'
                     'set service "HTTP"\nnext\n')
    assert "any_any" in checks_hit(f, "7")


def test_shadowed_policy_detected_by_position():
    f = findings_for('edit 9\nset srcintf "lan"\nset dstintf "wan1"\nset action accept\n'
                     'set srcaddr "all"\nset dstaddr "all"\nset service "ALL"\nnext\n'
                     'edit 2\nset srcintf "lan"\nset dstintf "wan1"\nset action accept\n'
                     'set srcaddr "N_LAN"\nset dstaddr "all"\nset service "HTTPS"\nnext\n')
    assert "shadowed" in checks_hit(f, "2")                      # 2 is below 9 in the file, so 9 catches it first
    assert "shadowed" not in checks_hit(f, "9")


def test_wan_admin_access_flagged():
    iface = 'config system interface\nedit "wan1"\nset allowaccess ping https ssh\nnext\nend\n'
    f = findings_for("", extra=iface)
    assert any(x["check"] == "exposed_management" for x in f)


def test_logging_default_is_not_flagged():
    # no 'set logtraffic' line = default (utm), not disabled
    f = findings_for('edit 3\nset srcintf "lan"\nset dstintf "dmz"\nset action accept\n'
                     'set srcaddr "N_LAN"\nset dstaddr "N_DMZ"\nset service "HTTPS"\nnext\n')
    assert "logging_disabled" not in checks_hit(f, "3")


def test_telnet_custom_service_flagged():
    svc = 'config firewall service custom\nedit "MY_TEL"\nset tcp-portrange 23\nnext\nend\n'
    f = findings_for('edit 4\nset srcintf "lan"\nset dstintf "srv"\nset action accept\n'
                     'set srcaddr "N_LAN"\nset dstaddr "N_SRV"\nset service "MY_TEL"\nnext\n', extra=svc)
    assert "insecure_service" in checks_hit(f, "4")             # detected by port, not by name


def test_member_of_unused_group_is_unused():
    # an address used only inside a group that nothing uses is effectively unused
    objs = ('config firewall address\nedit "H_OLD_01"\nset subnet 10.0.0.1 255.255.255.255\nnext\nend\n'
            'config firewall addrgrp\nedit "G_DEAD"\nset member "H_OLD_01"\nnext\nend\n')
    f = findings_for('edit 1\nset action accept\nset srcaddr "all"\nset dstaddr "all"\nset service "HTTP"\nnext\n', extra=objs)
    unused = {x["evidence"].get("object") for x in f if x["check"] == "unused_object"}
    assert {"H_OLD_01", "G_DEAD"} <= unused


def test_every_finding_has_a_safe_fix():
    # v0.3.2: fixes come from Python templates; none may recommend opening everything
    conf = parse_fortigate((Path(__file__).resolve().parent.parent / "samples" / "fortigate-lab.conf").read_text())
    for f in run_all_checks(conf):
        assert f["fix"].strip()                                        # every finding has a fix
        assert "service to 'ALL'" not in f["fix"] and "to 'all'" not in f["fix"]   # never "open everything"


def test_logging_fix_uses_a_real_fortigate_value():
    f = findings_for('edit 5\nset action accept\nset srcaddr "N_LAN"\nset dstaddr "N_SRV"\n'
                     'set service "HTTPS"\nset logtraffic disable\nnext\n')
    fix = [x["fix"] for x in f if x["check"] == "logging_disabled"][0]
    assert "set logtraffic all" in fix                                 # not the invented 'enable'
