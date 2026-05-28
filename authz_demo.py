#!/usr/bin/env python3
"""
authz_demo.py — End-to-end ReBAC / AuthZ demo script
======================================================

What this script does
---------------------
1. Starts a local ReBAC gRPC server (pure Python, no Docker needed)
2. Verifies the server is healthy
3. Writes a schema that models a document resource with concentric permissions:
       Manage ⊇ Edit ⊇ View
4. Seeds actors / groups / relationships:
       Alice  → owner   (Manage)
       Bob    → writer  (Edit)
       Carol  → member of foo-group → foo-group has viewer (View)
       Dave   → member of bar-group → bar-group is member of foo-group (nested, View)
       Edwina → no relationships    (no access)
5. Checks every (actor × permission) combination and prints a results table
6. Shuts the server down

Requirements
------------
    pip install authzed
    Python 3.8+

Usage
-----
    python authz_demo.py

The script is self-contained and has no external service dependencies.
It works on macOS and Linux (any x86-64 or arm64 system with Python).
"""

from __future__ import annotations

import os
import sys
import time
import signal
import subprocess
import textwrap
from typing import List, Tuple

import grpc
from authzed.api.v1 import (
    InsecureClient,
    WriteSchemaRequest,
    WriteRelationshipsRequest,
    CheckPermissionRequest,
    CheckPermissionResponse,
    Relationship,
    RelationshipUpdate,
    ObjectReference,
    SubjectReference,
    Consistency,
    ZedToken,
)

# ─────────────────────────────────────────────────────────────────────────────
# Configuration
# ─────────────────────────────────────────────────────────────────────────────

GRPC_PORT   = 50051
GRPC_TARGET = f"localhost:{GRPC_PORT}"
SERVER_SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rebac_server.py")

RESOURCE_TYPE = "document"
RESOURCE_ID   = "secret-plan"

ACTORS = ["alice", "bob", "carol", "dave", "edwina"]
PERMISSIONS = ["manage", "edit", "view"]

# ─────────────────────────────────────────────────────────────────────────────
# Schema
# ─────────────────────────────────────────────────────────────────────────────

SCHEMA = textwrap.dedent("""
    /** ReBAC demo schema **/
    definition user {}

    definition group {
        /** member can be a user OR another group#member (nested groups) **/
        relation member: user | group#member
    }

    definition document {
        /** direct relations **/
        relation owner:  user
        relation writer: user
        relation viewer: user | group#member

        /** concentric permission hierarchy: Manage ⊇ Edit ⊇ View **/
        permission manage = owner
        permission edit   = writer + manage
        permission view   = viewer + edit
    }
""")

# ─────────────────────────────────────────────────────────────────────────────
# Helpers — pretty printing
# ─────────────────────────────────────────────────────────────────────────────

GREEN  = "\033[92m"
RED    = "\033[91m"
YELLOW = "\033[93m"
BOLD   = "\033[1m"
RESET  = "\033[0m"
CHECK  = "✓"
CROSS  = "✗"


def header(text: str):
    width = 70
    print(f"\n{BOLD}{'─' * width}{RESET}")
    print(f"{BOLD}  {text}{RESET}")
    print(f"{BOLD}{'─' * width}{RESET}")


def ok(msg: str):
    print(f"  {GREEN}{CHECK}{RESET}  {msg}")


def fail(msg: str):
    print(f"  {RED}{CROSS}{RESET}  {msg}")
    sys.exit(1)


def info(msg: str):
    print(f"  {YELLOW}→{RESET}  {msg}")


# ─────────────────────────────────────────────────────────────────────────────
# Step 1 – Start the server
# ─────────────────────────────────────────────────────────────────────────────

def start_server() -> subprocess.Popen:
    header("Step 1 — Starting ReBAC gRPC server")
    info(f"Launching {SERVER_SCRIPT} on port {GRPC_PORT}")

    proc = subprocess.Popen(
        [sys.executable, SERVER_SCRIPT, str(GRPC_PORT)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )

    # Give it up to 5 seconds to start
    deadline = time.time() + 5.0
    started = False
    while time.time() < deadline:
        try:
            ch = grpc.insecure_channel(GRPC_TARGET)
            grpc.channel_ready_future(ch).result(timeout=1)
            ch.close()
            started = True
            break
        except grpc.FutureTimeoutError:
            time.sleep(0.25)

    if proc.poll() is not None:
        out = proc.stdout.read()
        fail(f"Server exited early:\n{out}")

    if not started:
        proc.terminate()
        fail(f"Server did not become ready within 5 s on {GRPC_TARGET}")

    ok(f"Server is up on {GRPC_TARGET} (pid {proc.pid})")
    return proc


# ─────────────────────────────────────────────────────────────────────────────
# Step 2 – Verify health (channel connectivity)
# ─────────────────────────────────────────────────────────────────────────────

def verify_health():
    header("Step 2 — Verifying server health")
    try:
        ch = grpc.insecure_channel(GRPC_TARGET)
        grpc.channel_ready_future(ch).result(timeout=3)
        ch.close()
        ok(f"gRPC channel ready on {GRPC_TARGET}")
    except Exception as exc:
        fail(f"Health check failed: {exc}")


# ─────────────────────────────────────────────────────────────────────────────
# Step 3 – Write schema + relationships
# ─────────────────────────────────────────────────────────────────────────────

def _obj(type_: str, id_: str) -> ObjectReference:
    return ObjectReference(object_type=type_, object_id=id_)


def _subject(type_: str, id_: str, relation: str = "") -> SubjectReference:
    return SubjectReference(object=_obj(type_, id_), optional_relation=relation)


def _update(
    resource_type: str,
    resource_id: str,
    relation: str,
    subject_type: str,
    subject_id: str,
    subject_relation: str = "",
) -> RelationshipUpdate:
    return RelationshipUpdate(
        operation=RelationshipUpdate.OPERATION_TOUCH,
        relationship=Relationship(
            resource=_obj(resource_type, resource_id),
            relation=relation,
            subject=_subject(subject_type, subject_id, subject_relation),
        ),
    )


def write_schema_and_relationships(client: InsecureClient) -> ZedToken:
    header("Step 3 — Writing schema and relationships")

    # ── Schema ──────────────────────────────────────────────────────────────
    info("Writing schema …")
    schema_resp = client.WriteSchema(WriteSchemaRequest(schema=SCHEMA))
    ok(f"Schema written (token: {schema_resp.written_at.token})")

    # ── Relationships ────────────────────────────────────────────────────────
    # Actor / resource model:
    #
    #   document:secret-plan
    #     ├─ owner   → user:alice
    #     ├─ writer  → user:bob
    #     └─ viewer  → group:foo-group#member
    #
    #   group:foo-group
    #     ├─ member → user:carol
    #     └─ member → group:bar-group#member   ← nested group
    #
    #   group:bar-group
    #     └─ member → user:dave
    #
    #   user:edwina  (no relationships — no access)

    rel_descriptions = [
        ("Alice  → owner   on document",         "document", RESOURCE_ID, "owner",  "user",  "alice",     ""),
        ("Bob    → writer  on document",          "document", RESOURCE_ID, "writer", "user",  "bob",       ""),
        ("foo-group → viewer on document",        "document", RESOURCE_ID, "viewer", "group", "foo-group", "member"),
        ("Carol  → member of foo-group",          "group",    "foo-group", "member", "user",  "carol",     ""),
        ("bar-group → member of foo-group",       "group",    "foo-group", "member", "group", "bar-group", "member"),
        ("Dave   → member of bar-group",          "group",    "bar-group", "member", "user",  "dave",      ""),
    ]

    updates = []
    for desc, *args in rel_descriptions:
        info(desc)
        updates.append(_update(*args))

    rel_resp = client.WriteRelationships(WriteRelationshipsRequest(updates=updates))
    ok(f"Relationships written (token: {rel_resp.written_at.token})")
    return rel_resp.written_at


# ─────────────────────────────────────────────────────────────────────────────
# Step 4 – Check permissions
# ─────────────────────────────────────────────────────────────────────────────

# Ground-truth expectations
# True  → should have permission
# False → should NOT have permission
EXPECTED: dict[Tuple[str, str], bool] = {
    # Alice: owner → Manage (and by implication Edit + View)
    ("alice",  "manage"): True,
    ("alice",  "edit"):   True,
    ("alice",  "view"):   True,
    # Bob: writer → Edit (and by implication View, but NOT Manage)
    ("bob",    "manage"): False,
    ("bob",    "edit"):   True,
    ("bob",    "view"):   True,
    # Carol: member of foo-group which is viewer → View only
    ("carol",  "manage"): False,
    ("carol",  "edit"):   False,
    ("carol",  "view"):   True,
    # Dave: member of bar-group ⊂ foo-group (nested) → View only
    ("dave",   "manage"): False,
    ("dave",   "edit"):   False,
    ("dave",   "view"):   True,
    # Edwina: no relationships → no access
    ("edwina", "manage"): False,
    ("edwina", "edit"):   False,
    ("edwina", "view"):   False,
}


def check_permissions(client: InsecureClient, token: ZedToken):
    header("Step 4 — Checking permissions")

    # Column widths
    col_actor = 8
    col_perm  = 8
    col_result = 10
    col_expect = 10
    col_status = 8

    # Table header
    print()
    print(f"  {'Actor':<{col_actor}}  {'Perm':<{col_perm}}  "
          f"{'Result':<{col_result}}  {'Expected':<{col_expect}}  {'Status':<{col_status}}")
    print(f"  {'─'*col_actor}  {'─'*col_perm}  "
          f"{'─'*col_result}  {'─'*col_expect}  {'─'*col_status}")

    results: List[Tuple[str, str, bool, bool, bool]] = []

    for actor in ACTORS:
        for permission in PERMISSIONS:
            req = CheckPermissionRequest(
                consistency=Consistency(at_least_as_fresh=token),
                resource=_obj(RESOURCE_TYPE, RESOURCE_ID),
                permission=permission,
                subject=_subject("user", actor),
            )
            resp = client.CheckPermission(req)
            has_perm = (
                resp.permissionship
                == CheckPermissionResponse.PERMISSIONSHIP_HAS_PERMISSION
            )
            expected = EXPECTED[(actor, permission)]
            correct  = has_perm == expected

            results.append((actor, permission, has_perm, expected, correct))

            res_str = f"{GREEN}ALLOW{RESET}" if has_perm else f"{RED}DENY {RESET}"
            exp_str = "ALLOW" if expected else "DENY "
            status  = (f"{GREEN}{CHECK} PASS{RESET}"
                       if correct
                       else f"{RED}{CROSS} FAIL{RESET}")

            print(f"  {actor:<{col_actor}}  {permission:<{col_perm}}  "
                  f"{res_str:<{col_result+len(GREEN)+len(RESET)}}  "
                  f"{exp_str:<{col_expect}}  {status}")

    print()

    total   = len(results)
    passed  = sum(1 for *_, ok_ in results if ok_)
    failed  = total - passed

    if failed == 0:
        ok(f"All {total} permission checks passed — results match expectations exactly.")
    else:
        fail(f"{failed}/{total} checks did not match expectations — see table above.")


# ─────────────────────────────────────────────────────────────────────────────
# Step 5 – Tear down
# ─────────────────────────────────────────────────────────────────────────────

def teardown(proc: subprocess.Popen):
    header("Step 5 — Tearing down")
    info(f"Terminating server process (pid {proc.pid}) …")
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    ok("Server stopped.")


# ─────────────────────────────────────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────────────────────────────────────

def main():
    print(f"\n{BOLD}{'═' * 70}{RESET}")
    print(f"{BOLD}  Local ReBAC AuthZ Demo  —  Relationship-Based Access Control{RESET}")
    print(f"{BOLD}{'═' * 70}{RESET}")
    print(f"""
  Resource : {RESOURCE_TYPE}:{RESOURCE_ID}
  Actors   : {', '.join(ACTORS)}
  Perms    : {' ⊇ '.join(PERMISSIONS)}   (concentric sets)
  Transport: gRPC (insecure) on {GRPC_TARGET}
""")

    proc = None
    try:
        # ── 1. Start server
        proc = start_server()

        # ── 2. Health check
        verify_health()

        # ── 3. Connect client + seed data
        client = InsecureClient(GRPC_TARGET, token="local-dev")
        token  = write_schema_and_relationships(client)

        # ── 4. Run permission checks
        check_permissions(client, token)

    except KeyboardInterrupt:
        print("\n  Interrupted.")
    finally:
        # ── 5. Always tear down
        if proc:
            teardown(proc)

    print(f"\n{BOLD}{'═' * 70}{RESET}")
    print(f"{BOLD}  Demo complete.{RESET}")
    print(f"{BOLD}{'═' * 70}{RESET}\n")


if __name__ == "__main__":
    main()
