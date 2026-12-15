#!/usr/bin/env python3
# fortigate_parser.py - v0.1: turn a FortiGate config export into Python dictionaries (no LLM).
# Usage: python fortigate_parser.py samples/fortigate-lab.conf

import shlex                                   # splits a line into words, respecting "quoted strings"
import sys                                     # sys.argv = the words typed on the command line
from pathlib import Path                       # file reading


def parse_fortigate(text):
    """Parse FortiGate config text into nested dictionaries. Every 'set' value is stored as a list."""
    root = {}                                  # the whole config ends up in here
    stack = [root]                             # stack[-1] = the block we are currently inside
    for number, raw in enumerate(text.splitlines(), start=1):   # go line by line, counting from 1
        line = raw.strip()                     # remove indentation and trailing spaces
        if not line or line.startswith("#"):   # skip empty lines and header comments
            continue
        try:
            words = shlex.split(line)          # 'set srcaddr "all" "N_LAN"' -> ['set', 'srcaddr', 'all', 'N_LAN']
        except ValueError:                     # a line with an unclosed quote
            print(f"[WARN] line {number}: could not split, skipped: {line}")
            continue
        cmd = words[0]                         # first word decides what the line does
        if cmd == "config":                    # 'config firewall policy' -> open a new block
            block = {}
            stack[-1][" ".join(words[1:])] = block   # store it under its name, e.g. "firewall policy"
            stack.append(block)                # we are now inside it
        elif cmd == "edit":                    # 'edit 1' or 'edit "wan1"' -> open one entry
            entry = {}
            stack[-1][words[1]] = entry        # store it under its id or name
            stack.append(entry)                # we are now inside the entry
        elif cmd == "set":                     # 'set action accept' -> a setting of the current block
            stack[-1][words[1]] = words[2:]    # always a list: ['accept'], or ['all', 'N_LAN']
        elif cmd in ("next", "end"):           # close the current entry or block
            if len(stack) > 1:                 # never close the root
                stack.pop()
    return root


def get_policies(conf):
    """Return the firewall policies as a list of dicts, each with its 'id' added."""
    policies = []
    for pid, settings in conf.get("firewall policy", {}).items():   # pid = "1", "2", ...
        policy = {"id": pid}                   # start with the policy id
        policy.update(settings)                # add all its settings
        policies.append(policy)
    return policies


def main():
    text = Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")   # load the config file
    conf = parse_fortigate(text)               # parse it

    print("=== Sections and entry counts ===")
    for section, content in conf.items():      # e.g. "firewall policy" -> {...}
        print(f"{section:30} {len(content):3}")

    print("\n=== Firewall policies ===")
    for p in get_policies(conf):
        src = ",".join(p.get("srcintf", []))   # list -> "lan"
        dst = ",".join(p.get("dstintf", []))
        action = p.get("action", ["?"])[0]     # first (only) value of the list
        services = ",".join(p.get("service", []))
        status = p.get("status", ["enable"])[0]   # FortiGate omits 'status' when enabled (default)
        print(f"{p['id']:>3}  {src:>6} -> {dst:<6} {action:<7} {status:<8} {services}")


if __name__ == "__main__":
    main()
