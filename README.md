# Local ReBAC AuthZ System

A self-contained, locally-runnable **Relationship-Based Access Control (ReBAC)**
prototype that uses **gRPC** as its transport layer.

## Architecture

```
authz_demo.py          ← end-to-end script (entry point)
rebac_server.py        ← pure-Python gRPC ReBAC server
```

No Docker, no external services. Everything runs in a single Python process
pair and works on **macOS** and **Linux** (x86-64 and arm64).

---

## Requirements

```bash
pip install authzed       # SpiceDB-compatible gRPC client SDK
```

Python 3.8+ is sufficient.

---

## Usage

```bash
python authz_demo.py
```

That single command runs the full end-to-end flow (see below) and exits cleanly.

---

## What the demo does

### Step 1 — Start server
`authz_demo.py` spawns `rebac_server.py` as a subprocess and waits for the
gRPC port to become ready (timeout: 5 s).

### Step 2 — Health check
Verifies the gRPC channel is reachable.

### Step 3 — Write schema + relationships

**Schema** (SpiceDB DSL):

```
definition user {}

definition group {
    relation member: user | group#member
}

definition document {
    relation owner:  user
    relation writer: user
    relation viewer: user | group#member

    permission manage = owner
    permission edit   = writer + manage
    permission view   = viewer + edit
}
```

**Permission hierarchy (concentric sets):**

```
Manage ⊇ Edit ⊇ View
```

**Relationships seeded:**

| Actor / Group | Relation                          | Effect            |
|---------------|-----------------------------------|-------------------|
| Alice         | `owner` on document               | Manage + Edit + View |
| Bob           | `writer` on document              | Edit + View       |
| foo-group     | `viewer` on document (group#member) | View (for members) |
| Carol         | `member` of foo-group             | View (via group)  |
| bar-group     | `member` of foo-group (nested)    | View (for bar-group members) |
| Dave          | `member` of bar-group             | View (via nested group) |
| Edwina        | *(none)*                          | No access         |

### Step 4 — Permission checks

Every `(actor × permission)` combination is checked (5 actors × 3 permissions
= **15 checks**) and validated against expected outcomes:

| Actor  | manage | edit | view |
|--------|--------|------|------|
| Alice  | ✓      | ✓    | ✓    |
| Bob    | ✗      | ✓    | ✓    |
| Carol  | ✗      | ✗    | ✓    |
| Dave   | ✗      | ✗    | ✓    |
| Edwina | ✗      | ✗    | ✗    |

### Step 5 — Tear down
The server subprocess is terminated gracefully (SIGTERM → SIGKILL fallback).

---

## How the ReBAC engine works (`rebac_server.py`)

The engine is implemented entirely in Python with zero external dependencies
beyond `authzed` (for the gRPC proto types):

1. **Schema parser** — tokenises the SpiceDB DSL, extracts `relation` and
   `permission` declarations, and computes the transitive implication graph
   (Manage → Edit → View).

2. **In-memory relationship store** — a dict keyed on
   `(resource_type, resource_id, relation, subject_type, subject_id, subject_relation)`.

3. **Permission checker** — recursive DFS that:
   - Resolves direct actor→resource relationships
   - Expands `group#member` references via BFS through nested groups
   - Propagates the permission hierarchy (if you have `edit`, you also have `view`)

4. **gRPC servicers** — thin wrappers over the engine, implementing:
   - `SchemaService.WriteSchema`
   - `PermissionsService.WriteRelationships`
   - `PermissionsService.CheckPermission`

---

## CI integration

The script exits with code `0` on success and `1` on any failure, making it
drop-in compatible with any CI pipeline:

```yaml
# GitHub Actions example
- name: Run AuthZ checks
  run: python authz_demo.py
```
