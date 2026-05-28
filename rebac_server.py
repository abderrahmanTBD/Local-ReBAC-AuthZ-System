"""
rebac_server.py — Pure-Python ReBAC gRPC server (SpiceDB-compatible subset)

Implements:
  - SchemaService  : WriteSchema
  - PermissionsService: WriteRelationships, CheckPermission

ReBAC engine features:
  - Relationship-based access control with nested group traversal
  - Permission hierarchy: Manage → Edit → View  (concentric sets)
  - Group membership expansion (transitive / nested groups)
"""

from __future__ import annotations

import re
import threading
from concurrent import futures
from collections import defaultdict, deque
from typing import Dict, List, Set, Tuple, Optional

import grpc
from authzed.api.v1 import (
    schema_service_pb2_grpc,
    permission_service_pb2_grpc,
    WriteSchemaResponse,
    WriteRelationshipsResponse,
    CheckPermissionResponse,
    ZedToken,
)

# ─────────────────────────────────────────────
# Simple zed-schema parser
# ─────────────────────────────────────────────

_PERMISSION_HIERARCHY: Dict[str, Set[str]] = {}
# Maps permission -> set of permissions that IMPLY it (i.e. which higher perms include it)
# Populated from schema: manage -> edit -> view

class SchemaParser:
    """
    Minimal parser for SpiceDB schema DSL.

    Recognises:
        definition <type> {
            relation <rel>: <type> | <type>#<rel>
            permission <perm> = <rel> + <perm> | <rel>
        }
    """

    def __init__(self):
        self.relations: Dict[str, List[str]] = defaultdict(list)   # type -> [rel, ...]
        self.permissions: Dict[str, Dict[str, str]] = defaultdict(dict)  # type -> {perm: expr}
        # permission_implies[type][perm] = set of perms it implies (i.e. perm ⊇ implied)
        self.permission_implies: Dict[str, Dict[str, Set[str]]] = defaultdict(lambda: defaultdict(set))

    def parse(self, schema_text: str):
        self.relations.clear()
        self.permissions.clear()
        self.permission_implies.clear()

        # Strip comments
        schema_text = re.sub(r'/\*.*?\*/', '', schema_text, flags=re.DOTALL)
        schema_text = re.sub(r'//[^\n]*', '', schema_text)

        # Find all definition blocks
        for def_match in re.finditer(
            r'definition\s+(\w+)\s*\{([^}]*)\}', schema_text, re.DOTALL
        ):
            type_name = def_match.group(1)
            body = def_match.group(2)

            for rel_match in re.finditer(r'relation\s+(\w+)\s*:', body):
                self.relations[type_name].append(rel_match.group(1))

            for perm_match in re.finditer(r'permission\s+(\w+)\s*=\s*([^\n]+)', body):
                perm_name = perm_match.group(1).strip()
                expr = perm_match.group(2).strip()
                self.permissions[type_name][perm_name] = expr

        # Build implication chains from permission expressions.
        # e.g. permission edit = writer + manage->edit
        # means "edit" is implied by "manage" (because manage->edit appears in edit's expr)
        # More directly: if permission A = ... + B->A (union with B implies A)
        # We handle the common pattern: permission view = viewer + edit (edit implies view)
        self._build_implications()

    def _build_implications(self):
        """
        Build a map: for each (type, permission), which other permissions also grant it.

        Pattern: permission view = viewer + edit
          → "edit" permission implies "view" (Manage→Edit→View)

        We look for permission names referenced inside other permission expressions.
        """
        for type_name, perms in self.permissions.items():
            # Build a direct implication graph: perm A → perm B means A implies B
            # from expressions like: permission B = role + A
            for perm_name, expr in perms.items():
                # Tokenise the RHS into identifiers (skip relation->permission arrows for now)
                tokens = re.findall(r'(\w+)(?:->(\w+))?', expr)
                for tok, arrow in tokens:
                    if arrow:
                        # tok->arrow: subject of relation `tok` having permission `arrow`
                        # e.g. owner->edit inside the edit permission expression
                        # means: if you have 'owner' relation AND owner has 'edit' → you have this perm
                        # For our purposes this is handled by relation expansion
                        pass
                    else:
                        # Plain identifier: if it's a known permission, it implies perm_name
                        if tok in perms and tok != perm_name:
                            # tok implies perm_name  (perm_name = ... + tok)
                            self.permission_implies[type_name][tok].add(perm_name)

            # Compute transitive closure
            for perm in list(perms.keys()):
                visited = set()
                queue = deque([perm])
                while queue:
                    cur = queue.popleft()
                    if cur in visited:
                        continue
                    visited.add(cur)
                    for implied in self.permission_implies[type_name].get(cur, set()):
                        if implied not in visited:
                            queue.append(implied)
                visited.discard(perm)
                # perm transitively implies all in visited
                self.permission_implies[type_name][perm] = visited


# ─────────────────────────────────────────────
# In-memory relationship store + ReBAC engine
# ─────────────────────────────────────────────

class Relationship:
    """(resource_type, resource_id, relation, subject_type, subject_id, subject_relation)"""
    __slots__ = ('resource_type', 'resource_id', 'relation',
                 'subject_type', 'subject_id', 'subject_relation')

    def __init__(self, resource_type, resource_id, relation,
                 subject_type, subject_id, subject_relation=''):
        self.resource_type = resource_type
        self.resource_id = resource_id
        self.relation = relation
        self.subject_type = subject_type
        self.subject_id = subject_id
        self.subject_relation = subject_relation  # e.g. 'member' for group#member

    def key(self):
        return (self.resource_type, self.resource_id, self.relation,
                self.subject_type, self.subject_id, self.subject_relation)

    def __repr__(self):
        sub = f'{self.subject_type}:{self.subject_id}'
        if self.subject_relation:
            sub += f'#{self.subject_relation}'
        return (f'{self.resource_type}:{self.resource_id}'
                f'#{self.relation} @ {sub}')


class ReBACEngine:
    """
    Core ReBAC engine.

    Relationship store + permission checker with:
      - Nested group expansion (member-of-member)
      - Permission hierarchy derived from schema
    """

    def __init__(self):
        self._lock = threading.RLock()
        self._relationships: Dict[tuple, Relationship] = {}
        self._schema = SchemaParser()
        self._token_counter = 0

    # ── Schema ──────────────────────────────

    def write_schema(self, schema_text: str) -> str:
        with self._lock:
            self._schema.parse(schema_text)
            self._token_counter += 1
            return str(self._token_counter)

    # ── Relationships ────────────────────────

    def write_relationships(self, updates: list) -> str:
        """
        updates: list of (operation, Relationship)
          operation: 1=CREATE, 2=TOUCH, 3=DELETE
        """
        with self._lock:
            for op, rel in updates:
                key = rel.key()
                if op in (1, 2):  # CREATE / TOUCH
                    self._relationships[key] = rel
                elif op == 3:     # DELETE
                    self._relationships.pop(key, None)
            self._token_counter += 1
            return str(self._token_counter)

    def _get_direct_subjects(
        self, resource_type: str, resource_id: str, relation: str
    ) -> List[Relationship]:
        """Return all relationships matching the given resource + relation."""
        results = []
        for rel in self._relationships.values():
            if (rel.resource_type == resource_type
                    and rel.resource_id == resource_id
                    and rel.relation == relation):
                results.append(rel)
        return results

    def _get_group_members(
        self, group_type: str, group_id: str, member_relation: str = 'member'
    ) -> Set[Tuple[str, str]]:
        """
        BFS expansion: return all (subject_type, subject_id) actors that are
        (transitively) members of the given group via `member_relation`.
        """
        all_actors: Set[Tuple[str, str]] = set()
        visited_groups: Set[Tuple[str, str]] = set()
        queue: deque[Tuple[str, str]] = deque([(group_type, group_id)])

        while queue:
            g_type, g_id = queue.popleft()
            if (g_type, g_id) in visited_groups:
                continue
            visited_groups.add((g_type, g_id))

            for rel in self._relationships.values():
                if (rel.resource_type == g_type
                        and rel.resource_id == g_id
                        and rel.relation == member_relation):
                    # Direct member
                    if rel.subject_relation:
                        # It's a group reference: subject_type:subject_id#subject_relation
                        # Expand that group recursively
                        queue.append((rel.subject_type, rel.subject_id))
                    else:
                        all_actors.add((rel.subject_type, rel.subject_id))

        return all_actors

    # ── Permission Check ─────────────────────

    def check_permission(
        self,
        resource_type: str,
        resource_id: str,
        permission: str,
        subject_type: str,
        subject_id: str,
    ) -> bool:
        with self._lock:
            return self._check(resource_type, resource_id, permission,
                               subject_type, subject_id, set())

    def _check(
        self,
        resource_type: str,
        resource_id: str,
        permission: str,
        subject_type: str,
        subject_id: str,
        visited: Set[tuple],
    ) -> bool:
        state = (resource_type, resource_id, permission, subject_type, subject_id)
        if state in visited:
            return False
        visited.add(state)

        schema = self._schema

        # Determine which relations/permissions grant `permission`.
        # From schema, permission expr like:
        #   permission manage = owner
        #   permission edit   = writer + manage->edit   (owner who has edit via manage)
        #   permission view   = viewer + edit           (anyone with edit also has view)
        #
        # Strategy:
        # 1. Find all relations that directly include this permission in their expression.
        # 2. Also check via implication: if subject has perm P that implies `permission`.
        # 3. Expand group memberships for subject references of the form group#member.

        # ── Step 1: Direct relation check ──
        # For each relation whose expression mentions `permission` (or is `permission`)
        # we check if the subject has that relation.
        # We also resolve subject_relation wildcards (group#member).
        perm_expr = schema.permissions.get(resource_type, {}).get(permission)

        # Gather candidate relations from the expression
        candidate_relations: List[str] = []
        if perm_expr:
            # Parse tokens like: owner, writer, viewer, manage->edit, edit
            tokens = re.findall(r'(\w+)(?:->(\w+))?', perm_expr)
            for tok, arrow in tokens:
                if arrow:
                    # e.g. manage->edit: subjects that have 'manage' relation
                    # AND that subject-type also has 'edit' permission
                    # For simplicity: check if subject has `tok` relation on this resource
                    # (this handles Manage→Edit→View by chaining)
                    candidate_relations.append(tok)
                else:
                    # Plain relation or permission name
                    candidate_relations.append(tok)

        # If no schema or expression not found, treat `permission` itself as a relation
        if not candidate_relations:
            candidate_relations = [permission]

        for relation in candidate_relations:
            # Check if it's a known relation (not a permission name)
            is_relation = relation in schema.relations.get(resource_type, [])
            is_permission = relation in schema.permissions.get(resource_type, {})

            if is_relation or (not is_permission):
                # Check direct relationships
                direct = self._get_direct_subjects(resource_type, resource_id, relation)
                for rel in direct:
                    if rel.subject_relation:
                        # This is a group reference: subject_type:subject_id#subject_relation
                        # Expand group members
                        members = self._get_group_members(
                            rel.subject_type, rel.subject_id, rel.subject_relation
                        )
                        if (subject_type, subject_id) in members:
                            return True
                    else:
                        if rel.subject_type == subject_type and rel.subject_id == subject_id:
                            return True

            if is_permission:
                # Recurse: check if subject has this sub-permission
                if self._check(resource_type, resource_id, relation,
                               subject_type, subject_id, visited):
                    return True

        # ── Step 2: Implied permissions ──
        # If any permission P that implies `permission` is held by the subject, grant it.
        for perm, implied_set in schema.permission_implies.get(resource_type, {}).items():
            if permission in implied_set:
                if self._check(resource_type, resource_id, perm,
                               subject_type, subject_id, visited):
                    return True

        return False


# ─────────────────────────────────────────────
# gRPC Servicers
# ─────────────────────────────────────────────

engine = ReBACEngine()


class SchemaServicer(schema_service_pb2_grpc.SchemaServiceServicer):
    def WriteSchema(self, request, context):
        token_str = engine.write_schema(request.schema)
        token = ZedToken(token=token_str)
        return WriteSchemaResponse(written_at=token)


class PermissionsServicer(permission_service_pb2_grpc.PermissionsServiceServicer):

    def WriteRelationships(self, request, context):
        updates = []
        for update in request.updates:
            rel = update.relationship
            r = Relationship(
                resource_type=rel.resource.object_type,
                resource_id=rel.resource.object_id,
                relation=rel.relation,
                subject_type=rel.subject.object.object_type,
                subject_id=rel.subject.object.object_id,
                subject_relation=rel.subject.optional_relation,
            )
            updates.append((update.operation, r))
        token_str = engine.write_relationships(updates)
        token = ZedToken(token=token_str)
        return WriteRelationshipsResponse(written_at=token)

    def CheckPermission(self, request, context):
        resource = request.resource
        permission = request.permission
        subject = request.subject

        has_perm = engine.check_permission(
            resource_type=resource.object_type,
            resource_id=resource.object_id,
            permission=permission,
            subject_type=subject.object.object_type,
            subject_id=subject.object.object_id,
        )

        permissionship = (
            CheckPermissionResponse.PERMISSIONSHIP_HAS_PERMISSION
            if has_perm
            else CheckPermissionResponse.PERMISSIONSHIP_NO_PERMISSION
        )
        return CheckPermissionResponse(
            checked_at=ZedToken(token=str(engine._token_counter)),
            permissionship=permissionship,
        )


# ─────────────────────────────────────────────
# Server bootstrap
# ─────────────────────────────────────────────

def serve(port: int = 50051):
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=4))
    schema_service_pb2_grpc.add_SchemaServiceServicer_to_server(SchemaServicer(), server)
    permission_service_pb2_grpc.add_PermissionsServiceServicer_to_server(
        PermissionsServicer(), server
    )
    server.add_insecure_port(f'[::]:{port}')
    server.start()
    return server


if __name__ == '__main__':
    import sys
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 50051
    print(f'[server] ReBAC gRPC server listening on port {port}', flush=True)
    srv = serve(port)
    srv.wait_for_termination()
