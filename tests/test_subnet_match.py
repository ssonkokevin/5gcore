"""Test that SMF IP pool and UPF subnet match."""

import re
from pathlib import Path


def test_smf_pool_matches_upf_subnet():
    # Read SMF pool from smf/config/smf.yaml
    smf_yaml = Path("smf/config/smf.yaml").read_text()
    m = re.search(r'cidr:\s*"([^"]+)"', smf_yaml)
    assert m, "SMF pool cidr not found"
    smf_cidr = m.group(1)

    # Read UPF default from upf/src/upf_server.py
    upf_src = Path("upf/src/upf_server.py").read_text()
    m = re.search(r'os\.getenv\("UPF_UE_SUBNET",\s*"([^"]+)"\)', upf_src)
    assert m, "UPF_UE_SUBNET default not found in upf_server.py"
    upf_default = m.group(1)

    # Read UPF_UE_SUBNET from docker-compose.yml
    compose = Path("docker-compose.yml").read_text()
    m = re.search(r'UPF_UE_SUBNET=\$\{UPF_UE_SUBNET:-([^}]+)\}', compose)
    assert m, "UPF_UE_SUBNET not found in docker-compose.yml"
    compose_default = m.group(1)

    assert smf_cidr == upf_default, (
        f"SMF pool {smf_cidr} != UPF default {upf_default}")
    assert smf_cidr == compose_default, (
        f"SMF pool {smf_cidr} != compose default {compose_default}")
