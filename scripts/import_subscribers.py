#!/usr/bin/env python3
"""Bulk-provision subscribers into UDM — two separate uploads.

Standard library only, so it runs on the VM host with plain python3.

Mode auc (default) — AuC authentication data:
    Uploads a CSV to POST /subscribers/batch, which upserts
    tbl_subscriber credentials (k/ki/op/opc) and ensures a 5G
    subscription + default dynamic APN profile. It never touches an
    existing static-IP assignment, and columns absent from the file
    never null existing credential values.
    Columns (see scripts/subscribers_template.csv):
        imsi,msisdn,k,ki,op,opc,dnn,ambr_ul,ambr_dl

Mode static-ips — UE IP assignment:
    Uploads a CSV to POST /subscribers/batch-static-ips, which writes
    only the APN profile IP allocation for IMSIs that already exist
    (upload AuC data first). Credentials are never touched.
    Columns (see scripts/static_ips_template.csv):
        imsi,static_ipv4,dnn,ipv4_addr_alloc
    Assignment precedence (same rule the UDM applies):
        1. explicit static_ipv4 column          -> static
        2. --assign-static-from START_IP        -> static, sequential in row order
        3. ipv4_addr_alloc column               -> static|dynamic|dhcp
        4. otherwise                            -> dynamic (clears static)

Examples:
    # 1) AuC data first
    python3 scripts/import_subscribers.py --mode auc \
        --csv scripts/subscribers_template.csv

    # 2) then static-IP assignments
    python3 scripts/import_subscribers.py --mode static-ips \
        --csv scripts/static_ips_template.csv

    # validate only, show the resolved static-IP plan
    python3 scripts/import_subscribers.py --mode static-ips \
        --csv my_static.csv --dry-run

    # sequential static IPs 10.60.1.10, .11, ... for rows without one
    python3 scripts/import_subscribers.py --mode static-ips \
        --csv my_static.csv --assign-static-from 10.60.1.10

    # also reserve the static IPs in the SMF (recommended: prevents a
    # dynamic UE from taking a reserved static address before its
    # owner first attaches). In-container example:
    python3 scripts/import_subscribers.py --mode static-ips \
        --csv my_static.csv --url http://custom-udm:8080 \
        --smf-url http://custom-smf:7777

    # against the compose UDM from the VM host (published host port)
    python3 scripts/import_subscribers.py --mode auc \
        --csv subs.csv --url http://127.0.0.1:8007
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


def post_batch(base_url, csv_path, fields, endpoint="/subscribers/batch"):
    path = Path(csv_path)
    body, content_type = build_multipart(path.read_bytes(), path.name, fields)
    request = urllib.request.Request(
        base_url.rstrip("/") + endpoint,
        data=body,
        headers={"Content-Type": content_type},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=300) as response:
        return json.loads(response.read().decode("utf-8"))


def post_json(url, payload, timeout=30):
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def push_reservations(plan, smf_url, post_json_fn=None):
    """Register each static assignment with the SMF so its dynamic
    allocator can never hand the address to another UE. Returns a
    list of failure strings (empty when every push succeeded)."""
    post_json_fn = post_json_fn or post_json
    failures = []
    for entry in plan:
        if not entry.get("static_ipv4"):
            continue
        payload = {
            "imsi": entry.get("imsi"),
            "dnn": entry.get("dnn"),
            "static_ipv4": entry["static_ipv4"],
        }
        try:
            result = post_json_fn(
                smf_url.rstrip("/") + "/admin/ip-reservations", payload)
            print("[import] SMF reservation {static_ipv4} for {imsi}: {result}".format(
                result=json.dumps(result), **payload))
        except Exception as exc:  # operator must see and retry/fix
            failures.append(
                f"{entry.get('imsi')} static_ipv4={entry['static_ipv4']}: {exc}")
    return failures


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Bulk-provision UDM subscribers: AuC credentials (--mode auc) "
                    "or static-IP assignments (--mode static-ips).")
    parser.add_argument("--mode", choices=("auc", "static-ips"), default="auc",
                        help="auc: credentials upload (default); "
                             "static-ips: IMSI->IP assignment upload")
    parser.add_argument("--csv", required=True, help="CSV file for the chosen mode")
    parser.add_argument("--url", default="http://127.0.0.1:8007",
                        help="UDM base URL (default: http://127.0.0.1:8007, the "
                             "published CUSTOM_UDM_HOST_PORT; use :8080 in-container)")
    parser.add_argument("--dnn", default="internet",
                        help="DNN/APN for rows without one (default: internet)")
    parser.add_argument("--assign-static-from", default=None,
                        help="static-ips mode: first IPv4 for sequential static assignment")
    parser.add_argument("--smf-url", default=None,
                        help="static-ips mode: SMF base URL; after a successful "
                             "UDM upload, push each static assignment to "
                             "POST /admin/ip-reservations so the SMF reserves "
                             "it against dynamic allocation "
                             "(http://custom-smf:7777 in-container)")
    parser.add_argument("--default-ki", default=None, help="auc mode only")
    parser.add_argument("--default-op", default=None,
                        help="auc mode only; OP; UDM derives OPc from OP+K when OPc is absent")
    parser.add_argument("--default-k", default=None, help="auc mode only")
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

    if args.mode == "static-ips":
        try:
            plan = resolve_preview(rows, args.dnn, args.assign_static_from)
        except ValueError as exc:
            print(f"[import] {exc}", file=sys.stderr)
            return 2
        for entry in plan:
            print("[import] {imsi} dnn={dnn} alloc={ipv4_addr_alloc} "
                  "static_ipv4={static_ipv4}".format(**entry))
        endpoint = "/subscribers/batch-static-ips"
        fields = {
            "default_dnn": args.dnn,
            "assign_static_from": args.assign_static_from,
        }
    else:
        for row in rows:
            dnn = row.get("dnn") or row.get("apn") or args.dnn
            print(f"[import] {row.get('imsi')} dnn={dnn} (AuC credentials)")
        endpoint = "/subscribers/batch"
        fields = {
            "default_dnn": args.dnn,
            "default_ki": args.default_ki,
            "default_op": args.default_op,
            "default_k": args.default_k,
        }

    if args.dry_run:
        print(f"[import] dry-run OK ({args.mode}): {len(rows)} row(s), nothing uploaded")
        return 0

    try:
        result = post_batch(args.url, args.csv, fields, endpoint=endpoint)
    except (OSError, ValueError) as exc:
        print(f"[import] upload failed: {exc}", file=sys.stderr)
        return 1

    print("[import] UDM response: " + json.dumps(result))

    if args.mode == "static-ips" and args.smf_url and result.get("failed_records", 0) == 0:
        failures = push_reservations(plan, args.smf_url)
        for failure in failures:
            print(f"[import] SMF reservation FAILED: {failure}", file=sys.stderr)
        if failures:
            print("[import] UDM updated but SMF reservations incomplete; "
                  "retry with --smf-url or POST /admin/ip-reservations/seed",
                  file=sys.stderr)
            return 1

    return 0 if result.get("failed_records", 0) == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
