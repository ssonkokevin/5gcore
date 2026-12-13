#!/usr/bin/env python3
"""Bulk-import SA SIM subscribers (and optional static UE IPs) into UDM.

Uploads a CSV to the UDM batch endpoint (POST /subscribers/batch),
which upserts tbl_subscriber + tbl_5g_subscription + tbl_apn_profile
per row. Standard library only, so it runs on the VM host with plain
python3 — no pip installs needed.

CSV columns (see scripts/subscribers_template.csv):
    imsi,msisdn,ki,opc,dnn,static_ipv4,ambr_ul,ambr_dl

IP assignment precedence (same rule the UDM applies):
    1. explicit static_ipv4 column          -> static
    2. --assign-static-from START_IP        -> static, sequential in row order
    3. ipv4_addr_alloc column               -> static|dynamic|dhcp
    4. otherwise                            -> dynamic (lowest free pool IP)

Examples:
    # validate only, show the resolved per-row plan
    python3 scripts/import_subscribers.py --csv subs.csv --dry-run

    # dynamic subscribers only
    python3 scripts/import_subscribers.py --csv subs.csv

    # sequential static IPs 10.60.1.10, .11, ... for rows without one
    python3 scripts/import_subscribers.py --csv subs.csv \
        --assign-static-from 10.60.1.10

    # against the compose UDM from the VM host (published host port)
    python3 scripts/import_subscribers.py --csv subs.csv \
        --url http://127.0.0.1:8007
"""

import argparse
import csv
import ipaddress
import json
import sys
import urllib.request
import uuid
from pathlib import Path


def load_rows(path):
    with open(path, newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        if reader.fieldnames is None or "imsi" not in reader.fieldnames:
            raise ValueError("CSV must have an 'imsi' column")
        rows = []
        for raw in reader:
            rows.append({
                key: ((value.strip() or None) if isinstance(value, str) else None)
                for key, value in raw.items()
                if key
            })
        return rows


def validate_rows(rows):
    """Return a list of human-readable problems (empty when clean)."""
    problems = []
    seen_imsis = set()
    seen_statics = {}
    for idx, row in enumerate(rows, start=2):
        imsi = row.get("imsi") or ""
        if len(imsi) != 15 or not imsi.isdigit():
            problems.append(f"row {idx}: imsi {imsi!r} is not 15 digits")
        elif imsi in seen_imsis:
            problems.append(f"row {idx}: duplicate imsi {imsi}")
        seen_imsis.add(imsi)
        static = row.get("static_ipv4")
        if static:
            try:
                canonical = str(ipaddress.IPv4Address(static))
            except ValueError:
                problems.append(f"row {idx}: static_ipv4 {static!r} is not an IPv4 address")
                continue
            if canonical in seen_statics:
                problems.append(
                    f"row {idx}: static_ipv4 {canonical} already used by row {seen_statics[canonical]}")
            seen_statics[canonical] = idx
    return problems


def resolve_preview(rows, default_dnn="internet", assign_static_from=None):
    """Mirror the UDM assignment rule locally for --dry-run display."""
    sequential_next = (
        int(ipaddress.IPv4Address(assign_static_from)) if assign_static_from else None
    )
    taken = set()
    for row in rows:
        if row.get("static_ipv4"):
            try:
                taken.add(str(ipaddress.IPv4Address(row["static_ipv4"])))
            except ValueError:
                pass
    plan = []
    for row in rows:
        dnn = row.get("dnn") or row.get("apn") or default_dnn
        static = row.get("static_ipv4") or None
        mode = (row.get("ipv4_addr_alloc") or "").strip().lower()
        if static:
            static = str(ipaddress.IPv4Address(static))
            mode = "static"
        elif sequential_next is not None:
            while str(ipaddress.IPv4Address(sequential_next)) in taken:
                sequential_next += 1
            static = str(ipaddress.IPv4Address(sequential_next))
            sequential_next += 1
            mode = "static"
        elif mode == "static":
            raise ValueError("ipv4_addr_alloc=static requires static_ipv4")
        elif mode not in ("dynamic", "dhcp"):
            mode = "dynamic"
        plan.append({
            "imsi": row.get("imsi"),
            "dnn": dnn,
            "ipv4_addr_alloc": mode,
            "static_ipv4": static,
        })
    return plan


def build_multipart(file_bytes, filename, fields):
    boundary = "----5gcore-" + uuid.uuid4().hex
    chunks = []
    for name, value in (fields or {}).items():
        if value in (None, ""):
            continue
        chunks.append(
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{name}"\r\n\r\n'
            f"{value}\r\n".encode("utf-8")
        )
    chunks.append(
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
        "Content-Type: text/csv\r\n\r\n".encode("utf-8")
    )
    chunks.append(file_bytes)
    chunks.append(f"\r\n--{boundary}--\r\n".encode("utf-8"))
    return b"".join(chunks), f"multipart/form-data; boundary={boundary}"


def post_batch(base_url, csv_path, fields):
    path = Path(csv_path)
    body, content_type = build_multipart(path.read_bytes(), path.name, fields)
    request = urllib.request.Request(
        base_url.rstrip("/") + "/subscribers/batch",
        data=body,
        headers={"Content-Type": content_type},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=300) as response:
        return json.loads(response.read().decode("utf-8"))


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Bulk-import SA subscribers (+ optional static IPs) into UDM.")
    parser.add_argument("--csv", required=True, help="subscriber CSV file")
    parser.add_argument("--url", default="http://127.0.0.1:8007",
                        help="UDM base URL (default: http://127.0.0.1:8007, the "
                             "published CUSTOM_UDM_HOST_PORT; use :8080 in-container)")
    parser.add_argument("--dnn", default="internet",
                        help="DNN/APN for rows without one (default: internet)")
    parser.add_argument("--assign-static-from", default=None,
                        help="first IPv4 for sequential static assignment")
    parser.add_argument("--default-ki", default=None)
    parser.add_argument("--default-op", default=None,
                        help="OP; UDM derives OPc from OP+K when OPc is absent")
    parser.add_argument("--default-k", default=None)
    parser.add_argument("--dry-run", action="store_true",
                        help="validate and print the resolved plan; do not upload")
    args = parser.parse_args(argv)

    try:
        rows = load_rows(args.csv)
    except (OSError, ValueError) as exc:
        print(f"[import] {exc}", file=sys.stderr)
        return 2

    problems = validate_rows(rows)
    if problems:
        for problem in problems:
            print(f"[import] {problem}", file=sys.stderr)
        return 2

    try:
        plan = resolve_preview(rows, args.dnn, args.assign_static_from)
    except ValueError as exc:
        print(f"[import] {exc}", file=sys.stderr)
        return 2

    for entry in plan:
        print("[import] {imsi} dnn={dnn} alloc={ipv4_addr_alloc} "
              "static_ipv4={static_ipv4}".format(**entry))

    if args.dry_run:
        print(f"[import] dry-run OK: {len(plan)} row(s), nothing uploaded")
        return 0

    fields = {
        "default_dnn": args.dnn,
        "assign_static_from": args.assign_static_from,
        "default_ki": args.default_ki,
        "default_op": args.default_op,
        "default_k": args.default_k,
    }
    try:
        result = post_batch(args.url, args.csv, fields)
    except (OSError, ValueError) as exc:
        print(f"[import] upload failed: {exc}", file=sys.stderr)
        return 1

    print("[import] UDM response: " + json.dumps(result))
    return 0 if result.get("failed_records", 0) == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
