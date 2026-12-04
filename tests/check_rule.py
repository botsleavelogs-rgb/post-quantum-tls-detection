#!/usr/bin/env python3
"""Runs the logic of the Sigma rule in ../rules against the dummy ssl.log in this folder.
This is a small stand-in for this one rule (established, contains, exact list), not a Sigma engine.
Needs PyYAML:  python3 tests/check_rule.py"""
import json, pathlib, yaml

here = pathlib.Path(__file__).parent
rule = yaml.safe_load((here.parent / "rules" / "zeek_ssl_tls_no_post_quantum_key_exchange.yml").read_text())
det = rule["detection"]
want_established = det["selection"]["established"]
good_part = det["filter_main_post_quantum"]["curve|contains"].lower()
old_names = {n.lower() for n in det["filter_optional_old_zeek_names"]["curve"]}

def matches(event):
    if event.get("established") is not want_established:      # selection
        return False
    curve = (event.get("curve") or "").lower()                 # a missing curve is an empty string here
    return not (good_part in curve or curve in old_names)      # not 1 of filter_*

events = [json.loads(line) for line in (here / "zeek_ssl_sample.log").read_text().splitlines() if line.strip()]
hits = [e for e in events if matches(e)]
servers = {}
for e in hits:
    key = (e["server_name"], e.get("version", "-"), e.get("curve", "(no curve)"))
    servers[key] = servers.get(key, 0) + 1

print(f"{len(events)} sessions, {sum(e['established'] for e in events)} established, {len(hits)} match the rule, {len(servers)} servers")
for (name, version, curve), n in sorted(servers.items(), key=lambda kv: -kv[1]):
    print(f"  {n:>2}  {name:<28} {version:<7} {curve}")
assert (len(events), len(hits), len(servers)) == (81, 29, 5), "expected 81 sessions, 29 matches, 5 servers"
print("OK")
