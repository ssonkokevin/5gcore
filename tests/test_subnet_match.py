import yaml, os, ipaddress, sys
from pathlib import Path

def test_smf_pool_matches_upf_subnet():
    smf_cfg = yaml.safe_load(Path("smf/config/smf.yaml").read_text())
    smf_cidr = smf_cfg["smf"]["ip_pools"][0]["cidr"] if "ip_pools" in smf_cfg["smf"] else smf_cfg["ip_pools"]["default-ipv4"]["cidr"]
    # simpler: search
    import re
    text = Path("smf/config/smf.yaml").read_text()
    m = re.search(r'cidr:\s*"([^"]+)"', text)
    smf_cidr = m.group(1)
    upf_default = "10.61.0.0/16"
    assert smf_cidr == upf_default, f"SMF pool {smf_cidr} != UPF subnet {upf_default}"
