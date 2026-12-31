"""Footprint graph, compartment bridges, adversary lenses and local report."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from .footprint_common import (
    CORRELATED,
    EPISTEMIC_LABELS,
    INFERRED,
    OBSERVED,
    FootprintError,
    clean_value,
    iter_csv_records,
    line_error,
    normalize_account,
    normalize_device,
    normalize_domain,
    normalize_email,
    normalize_handle,
    normalize_identifier,
    normalize_location,
    normalize_phone,
    normalize_timestamp,
    read_text,
    short_id,
    split_pipe,
    validate_compartment,
    validate_slug,
)
from .footprint_mobile import (
    analyze_mobile,
    load_mobile_records,
    load_rtb_catalog,
)
from .footprint_purchases import (
    analyze_purchases,
    load_mcc_rules,
    load_purchases,
)
from .schema import SchemaError, normalize_ts

PRINCIPAL_HEADER = (
    "id", "kind", "role", "name", "compartments",
    "emails", "phones", "handles", "domains", "identifiers",
    "accounts", "devices", "locations", "nameservers",
    "consent", "consent_source", "declared_at", "source",
)
PRINCIPAL_KINDS = ("self", "household", "organization")
PRINCIPAL_ROLES = ("owner", "executive", "family", "member", "staff")
VALUE_FIELDS = {
    "emails": ("email", normalize_email),
    "phones": ("phone", normalize_phone),
    "handles": ("handle", normalize_handle),
    "domains": ("domain", normalize_domain),
    "identifiers": ("identifier", normalize_identifier),
    "accounts": ("account", normalize_account),
    "devices": ("device", normalize_device),
    "locations": ("location", normalize_location),
    "nameservers": ("nameserver", normalize_domain),
}
MAX_MULTI_ITEMS = 32
MAX_COMPARTMENTS = 8
MAX_EMAIL_LEN = 254
MAX_DOMAIN_LEN = 253
MAX_ITEM_LEN = 120

NODE_KINDS = (
    "principal", "compartment", "identity", "account",
    "domain", "device", "location", "finding",
)
PRINCIPALS_PATH = "feeds/principals.csv"
MOBILE_STORE_PATH = "data/footprint/mobile_privacy.ndjson"
PURCHASES_STORE_PATH = "data/footprint/purchases.csv"
FOOTPRINT_API = "watchpost-footprint/1"
SHAREABLE_API = "watchpost-footprint-shareable/1"
FOOTPRINT_CAVEAT = (
    "Local declared and imported records only. Labels are deterministic "
    "classifications, not probabilities or accuracy claims. Not legal, "
    "security or financial advice."
)


@dataclass(frozen=True)
class Declared:
    compartment: str
    value: str


@dataclass(frozen=True)
class Principal:
    id: str
    kind: str
    role: str
    name: str
    compartments: tuple[str, ...]
    emails: tuple[Declared, ...]
    phones: tuple[Declared, ...]
    handles: tuple[Declared, ...]
    domains: tuple[Declared, ...]
    identifiers: tuple[Declared, ...]
    accounts: tuple[Declared, ...]
    devices: tuple[Declared, ...]
    locations: tuple[Declared, ...]
    nameservers: tuple[Declared, ...]
    consent: str
    consent_source: str
    declared_at: str
    source: str
    line: int = 0


def _parse_declared_field(field: str, raw: str, compartments, filename: str,
                          lineno: int) -> tuple:
    subtype, normalize = VALUE_FIELDS[field]
    items = split_pipe(raw)
    if len(items) > MAX_MULTI_ITEMS:
        raise line_error(
            filename, lineno, f"{field} has more than {MAX_MULTI_ITEMS} items")
    limit = MAX_EMAIL_LEN if field == "emails" else (
        MAX_DOMAIN_LEN if field in ("domains", "nameservers") else MAX_ITEM_LEN)
    result = []
    seen = set()
    for item in items:
        if ":" not in item:
            raise line_error(
                filename, lineno, f"{field} item must be <compartment>:<value>")
        compartment_raw, value_raw = item.split(":", 1)
        compartment = compartment_raw.strip()
        value = value_raw.strip()
        if not compartment:
            raise line_error(filename, lineno, f"{field} compartment is required")
        if compartment not in compartments:
            raise line_error(
                filename, lineno,
                f"compartment {compartment} not declared for this principal")
        if not value:
            raise line_error(filename, lineno, f"{field} value is required")
        if len(value) > limit:
            raise line_error(filename, lineno, f"{field} item exceeds {limit} characters")
        try:
            normalized = normalize(value)
        except ValueError as exc:
            raise line_error(filename, lineno, f"{field}: {exc}") from None
        key = (compartment, normalized)
        if key in seen:
            raise line_error(
                filename, lineno,
                f"duplicate {field} value in compartment {compartment}")
        seen.add(key)
        result.append(Declared(compartment=compartment, value=normalized))
    return tuple(result)


def parse_principals_csv(text: str, filename: str = "principals.csv") -> dict:
    records = iter_csv_records(text, filename)
    header = next(records, None)
    if header is None:
        return {}
    header_line, header_row = header
    if tuple(cell.strip() for cell in header_row) != PRINCIPAL_HEADER:
        expected = ",".join(PRINCIPAL_HEADER)
        raise line_error(filename, header_line,
                         f"invalid principals header; expected {expected}")
    principals = {}
    for lineno, row in records:
        if len(row) != len(PRINCIPAL_HEADER):
            raise line_error(filename, lineno,
                             f"expected {len(PRINCIPAL_HEADER)} columns, got {len(row)}")
        cells = [cell.strip() for cell in row]
        values = dict(zip(PRINCIPAL_HEADER, cells))
        try:
            ident = validate_slug(values["id"])
        except ValueError as exc:
            raise line_error(filename, lineno, str(exc)) from None
        if ident in principals:
            raise line_error(filename, lineno, f"duplicate principal id: {ident}")
        kind = values["kind"]
        if kind not in PRINCIPAL_KINDS:
            raise line_error(
                filename, lineno,
                "kind must be self, household or organization")
        role = values["role"]
        if role not in PRINCIPAL_ROLES:
            raise line_error(
                filename, lineno,
                "role must be owner, executive, family, member or staff")
        name = values["name"].strip()
        if not name:
            raise line_error(filename, lineno, "name is required")
        if len(name) > 120:
            raise line_error(filename, lineno, "name exceeds 120 characters")
        name = clean_value(name, 120)
        compartments_raw = split_pipe(values["compartments"])
        if not compartments_raw:
            raise line_error(filename, lineno, "compartments must not be empty")
        if len(compartments_raw) > MAX_COMPARTMENTS:
            raise line_error(
                filename, lineno,
                f"compartments has more than {MAX_COMPARTMENTS} items")
        compartments = []
        for item in compartments_raw:
            try:
                compartments.append(validate_compartment(item))
            except ValueError as exc:
                raise line_error(filename, lineno, str(exc)) from None
        if len(set(compartments)) != len(compartments):
            raise line_error(filename, lineno, "duplicate compartment id")
        compartments = tuple(sorted(compartments))

        declared = {}
        for field in VALUE_FIELDS:
            declared[field] = _parse_declared_field(
                field, values[field], compartments, filename, lineno)

        consent = values["consent"].lower()
        if consent != "granted":
            raise line_error(
                filename, lineno,
                "consent must be granted; only consented principals are accepted")
        consent_source = values["consent_source"].strip()
        if not consent_source:
            raise line_error(filename, lineno, "consent_source is required")
        if len(consent_source) > 120:
            raise line_error(filename, lineno, "consent_source exceeds 120 characters")
        consent_source = clean_value(consent_source, 120)
        declared_at = normalize_timestamp(
            values["declared_at"], filename, lineno, "declared_at")
        source_raw = values["source"].strip()
        if len(source_raw) > 64:
            raise line_error(filename, lineno, "source exceeds 64 characters")
        source = clean_value(source_raw, 64) or "manual"
        principals[ident] = Principal(
            id=ident, kind=kind, role=role, name=name,
            compartments=compartments,
            emails=declared["emails"], phones=declared["phones"],
            handles=declared["handles"], domains=declared["domains"],
            identifiers=declared["identifiers"], accounts=declared["accounts"],
            devices=declared["devices"], locations=declared["locations"],
            nameservers=declared["nameservers"],
            consent=consent, consent_source=consent_source,
            declared_at=declared_at, source=source, line=lineno)
    return principals


def load_principals(root) -> dict:
    path = Path(root) / "feeds" / "principals.csv"
    text = read_text(path, PRINCIPALS_PATH)
    if text is None:
        return {}
    return parse_principals_csv(text, PRINCIPALS_PATH)


# ---------------------------------------------------------------- graph

class FootprintGraph:
    def __init__(self):
        self.nodes: dict[str, dict] = {}
        self.edges: list[dict] = []
        self._edge_ids: set[str] = set()

    def add_node(self, node_id: str, kind: str, name: str, subtype: str = "",
                 roles=(), attributes=None) -> dict:
        if kind not in NODE_KINDS:
            raise FootprintError(f"unknown node kind: {kind}")
        existing = self.nodes.get(node_id)
        if existing is None:
            node = {
                "id": node_id,
                "kind": kind,
                "name": name,
                "subtype": subtype,
                "roles": sorted(set(roles)),
                "attributes": dict(attributes or {}),
            }
            self.nodes[node_id] = node
            return node
        if existing["kind"] != kind:
            raise FootprintError(f"node kind conflict: {node_id}")
        merged_roles = sorted(set(existing["roles"]) | set(roles))
        merged_attrs = dict(existing["attributes"])
        merged_attrs.update(attributes or {})
        existing["roles"] = merged_roles
        existing["attributes"] = merged_attrs
        if subtype and not existing["subtype"]:
            existing["subtype"] = subtype
        return existing

    def add_edge(self, *, from_id: str, to_id: str, kind: str, label: str,
                 source: str, source_ref: str, observed_at: str, reason: str,
                 principal: str = "") -> dict | None:
        if label not in EPISTEMIC_LABELS:
            raise FootprintError(f"unknown epistemic label: {label}")
        if from_id not in self.nodes or to_id not in self.nodes:
            raise FootprintError(f"edge references unknown node: {from_id} -> {to_id}")
        key = "|".join((from_id, to_id, kind, label, source, source_ref,
                        observed_at, principal, reason))
        edge_id = short_id("EDGE", key)
        if edge_id in self._edge_ids:
            return None
        edge = {
            "id": edge_id,
            "from": from_id,
            "to": to_id,
            "kind": kind,
            "label": label,
            "source": source,
            "source_ref": source_ref,
            "observed_at": observed_at,
            "principal": principal,
            "reason": reason,
        }
        self.edges.append(edge)
        self._edge_ids.add(edge_id)
        return edge

    def node(self, node_id: str) -> dict | None:
        return self.nodes.get(node_id)

    def node_count(self) -> int:
        return len(self.nodes)

    def edge_count(self) -> int:
        return len(self.edges)

    def nodes_of_kind(self, kind: str | None = None) -> list[dict]:
        nodes = list(self.nodes.values())
        if kind is not None:
            nodes = [node for node in nodes if node["kind"] == kind]
        return sorted(nodes, key=lambda node: node["id"])

    def edges_for(self, node_id: str | None = None, kind: str | None = None,
                  label: str | None = None) -> list[dict]:
        edge_list = list(self.edges)
        if node_id is not None:
            edge_list = [edge for edge in edge_list
                         if edge["from"] == node_id or edge["to"] == node_id]
        if kind is not None:
            edge_list = [edge for edge in edge_list if edge["kind"] == kind]
        if label is not None:
            edge_list = [edge for edge in edge_list if edge["label"] == label]
        return sorted(edge_list, key=_edge_sort_key)

    def neighbors(self, node_id: str, via_kind: str | None = None) -> list[str]:
        found = set()
        for edge in self.edges:
            if via_kind is not None and edge["kind"] != via_kind:
                continue
            if edge["from"] == node_id:
                found.add(edge["to"])
            elif edge["to"] == node_id:
                found.add(edge["from"])
        return sorted(found)

    def compartments_of(self, node_id: str) -> list[str]:
        node = self.nodes.get(node_id)
        if node is None:
            return []
        if node["kind"] == "compartment":
            return [node["name"]]
        found = set()
        for edge in self.edges:
            if edge["kind"] == "has_compartment" and edge["from"] == node_id:
                if edge["to"].startswith("compartment:"):
                    found.add(edge["to"].split(":", 1)[1])
            if edge["kind"] in ("holds", "has_finding") and edge["to"] == node_id:
                if edge["from"].startswith("compartment:"):
                    found.add(edge["from"].split(":", 1)[1])
        return sorted(found)

    def compartment_values(self, compartment: str) -> list[str]:
        comp_id = f"compartment:{compartment}"
        return sorted(edge["to"] for edge in self.edges
                      if edge["kind"] == "holds" and edge["from"] == comp_id)

    def compartment_findings(self, compartment: str) -> list[str]:
        comp_id = f"compartment:{compartment}"
        return sorted(edge["to"] for edge in self.edges
                      if edge["kind"] == "has_finding" and edge["from"] == comp_id)

    def findings(self, label: str | None = None) -> list[dict]:
        nodes = self.nodes_of_kind("finding")
        if label is not None:
            nodes = [node for node in nodes
                     if node["attributes"].get("epistemic_label") == label]
        return nodes

    def to_dict(self) -> dict:
        return {
            "nodes": self.nodes_of_kind(),
            "edges": sorted(self.edges, key=_edge_sort_key),
        }


def _edge_sort_key(edge: dict):
    return (edge["from"], edge["kind"], edge["to"], edge["source_ref"], edge["id"])


def _value_node_spec(field: str, value: str) -> tuple[str, str, str, tuple, dict]:
    subtype, _normalize = VALUE_FIELDS[field]
    if field in ("emails", "phones", "handles", "identifiers"):
        node_id = f"identity:{subtype}:{value}"
        return node_id, "identity", value, subtype, (), {}
    if field == "accounts":
        service = value.split(":", 1)[0]
        return f"account:{value}", "account", value, "account", (), {
            "service": service}
    if field in ("domains", "nameservers"):
        role = "domain" if field == "domains" else "nameserver"
        return f"domain:{value}", "domain", value, "domain", (role,), {}
    if field == "devices":
        return f"device:{value}", "device", value, "device", (), {}
    return f"location:{value}", "location", value, "location", ("declared",), {}


def build_graph(principals, mobile_report=None, purchase_report=None) -> FootprintGraph:
    graph = FootprintGraph()
    source_file = PRINCIPALS_PATH
    for principal_id in sorted(principals):
        principal = principals[principal_id]
        source_ref = f"{source_file}:{principal.line}"
        graph.add_node(
            f"principal:{principal.id}", "principal", principal.name,
            subtype=principal.kind, roles=(principal.role,), attributes={
                "principal_kind": principal.kind,
                "role": principal.role,
                "consent": principal.consent,
                "consent_source": principal.consent_source,
                "declared_at": principal.declared_at,
                "source": principal.source,
                "line": principal.line,
            })
        for compartment in principal.compartments:
            graph.add_node(
                f"compartment:{compartment}", "compartment", compartment,
                subtype="compartment")
            graph.add_edge(
                from_id=f"principal:{principal.id}",
                to_id=f"compartment:{compartment}",
                kind="has_compartment", label=OBSERVED,
                source="principals.csv", source_ref=source_ref,
                observed_at=principal.declared_at,
                reason=f"{principal.id} declares compartment {compartment}",
                principal=principal.id)
        for field in VALUE_FIELDS:
            subtype, _normalize = VALUE_FIELDS[field]
            for declared in sorted(getattr(principal, field),
                                   key=lambda item: (item.compartment, item.value)):
                node_id, kind, name, node_subtype, roles, attrs = _value_node_spec(
                    field, declared.value)
                graph.add_node(node_id, kind, name, subtype=node_subtype,
                               roles=roles, attributes=attrs)
                basis_kind = subtype
                if field == "nameservers":
                    basis_kind = "nameserver"
                graph.add_edge(
                    from_id=f"compartment:{declared.compartment}",
                    to_id=node_id, kind="holds", label=OBSERVED,
                    source="principals.csv", source_ref=source_ref,
                    observed_at=principal.declared_at,
                    reason=(f"{principal.id} declares {basis_kind} in "
                            f"compartment {declared.compartment}"),
                    principal=principal.id)

    if mobile_report:
        mobile_source = mobile_report.get("source_file") or MOBILE_STORE_PATH
        for key, rule in (("catalog_matches", "catalog_match"),
                          ("background_repeats", "background_repeat")):
            for row in mobile_report.get(key, ()):
                domain_id = f"domain:{row['domain']}"
                graph.add_node(domain_id, "domain", row["domain"],
                               subtype="domain", roles=("contacted",))
                finding_key = (f"mobile|{rule}|{row['app']}|{row['domain']}|"
                               f"{row.get('category', '')}")
                finding_id = short_id("FN", finding_key)
                source_ref = f"{mobile_source}:{row['first_line']}"
                observed_at = row["last_ts"]
                graph.add_node(
                    finding_id, "finding", f"Mobile {rule}",
                    subtype=f"mobile_{rule}", roles=("mobile",), attributes={
                        "rule": f"mobile_{rule}",
                        "epistemic_label": row["label"],
                        "app": row["app"],
                        "domain": row["domain"],
                        "category": row.get("category", ""),
                        "basis": row["basis"],
                        "source": "mobile_privacy",
                        "source_ref": source_ref,
                    })
                for compartment in row["compartments"]:
                    comp_node = f"compartment:{compartment}"
                    graph.add_node(comp_node, "compartment", compartment,
                                   subtype="compartment")
                    graph.add_edge(
                        from_id=comp_node, to_id=finding_id,
                        kind="has_finding", label=row["label"],
                        source="mobile_privacy", source_ref=source_ref,
                        observed_at=observed_at,
                        reason=(f"{rule} observation in compartment "
                                f"{compartment}"),
                        principal=(row["principals"][0]
                                   if len(row["principals"]) == 1 else ""))
                graph.add_edge(
                    from_id=finding_id, to_id=domain_id,
                    kind="involves_domain", label=row["label"],
                    source="mobile_privacy", source_ref=source_ref,
                    observed_at=observed_at,
                    reason="Mobile observation references contacted domain")

    if purchase_report:
        purchase_source = purchase_report.get("source_file") or PURCHASES_STORE_PATH
        for obs in purchase_report.get("observations", ()):
            key = "|".join((
                obs["rule"], obs["principal"], obs["compartment"],
                str(obs.get("start_ts", obs.get("ts", ""))),
                str(obs.get("merchant", "")), str(obs.get("group", "")),
                str(obs.get("first_line", 0)),
            ))
            finding_id = short_id("FN", f"purchase|{key}")
            source_ref = f"{purchase_source}:{obs['first_line']}"
            observed_at = (obs.get("last_ts") or obs.get("ts")
                           or obs.get("end_ts") or "")
            graph.add_node(
                finding_id, "finding", f"Purchase {obs['rule']}",
                subtype=f"purchase_{obs['rule']}", roles=("purchase",),
                attributes={
                    "rule": obs["rule"],
                    "epistemic_label": obs["label"],
                    "basis": obs["basis"],
                    "source": "purchases",
                    "source_ref": source_ref,
                })
            comp_node = f"compartment:{obs['compartment']}"
            graph.add_node(comp_node, "compartment", obs["compartment"],
                           subtype="compartment")
            graph.add_edge(
                from_id=comp_node, to_id=finding_id,
                kind="has_finding", label=obs["label"],
                source="purchases", source_ref=source_ref,
                observed_at=observed_at,
                reason=f"{obs['rule']} in compartment {obs['compartment']}",
                principal=obs["principal"])
            locations = []
            if obs["rule"] == "travel_window":
                locations = list(obs.get("locations", ()))
            elif obs["rule"] == "security_stack_purchase" and obs.get("location"):
                locations = [obs["location"]]
            for location in locations:
                loc_id = f"location:{location}"
                graph.add_node(loc_id, "location", location,
                               subtype="location", roles=("observed",))
                graph.add_edge(
                    from_id=finding_id, to_id=loc_id,
                    kind="observed_location", label=obs["label"],
                    source="purchases", source_ref=source_ref,
                    observed_at=observed_at,
                    reason=f"{obs['rule']} includes location {location}",
                    principal=obs["principal"])
    return graph


def detect_bridges(graph: FootprintGraph) -> list[dict]:
    holds_by_target = defaultdict(list)
    for edge in graph.edges:
        if edge["kind"] == "holds" and edge["from"].startswith("compartment:"):
            holds_by_target[edge["to"]].append(edge)
    bridges = []
    for node_id in sorted(holds_by_target):
        edges = holds_by_target[node_id]
        compartments = sorted({edge["from"].split(":", 1)[1] for edge in edges})
        if len(compartments) < 2:
            continue
        node = graph.nodes[node_id]
        subtype = ("nameserver" if "nameserver" in node["roles"]
                   else node["subtype"])
        principals = sorted({edge["principal"] for edge in edges
                             if edge["principal"]})
        evidence = []
        for edge in sorted(edges, key=lambda item: (
                item["from"], item["principal"], item["source_ref"], item["id"])):
            evidence.append({
                "edge_id": edge["id"],
                "compartment": edge["from"].split(":", 1)[1],
                "principal": edge["principal"],
                "source": edge["source"],
                "source_ref": edge["source_ref"],
                "observed_at": edge["observed_at"],
            })
        basis = (
            f"Shared {subtype} declared in compartments "
            f"{', '.join(compartments)}")
        bridges.append({
            "id": short_id("BR", node_id),
            "node_id": node_id,
            "node_kind": node["kind"],
            "subtype": subtype,
            "value": node["name"],
            "compartments": compartments,
            "principals": principals,
            "label": CORRELATED,
            "basis": basis,
            "evidence": evidence,
        })
    bridges.sort(key=lambda row: (row["subtype"], row["node_id"]))
    for bridge in bridges:
        observed_values = [item["observed_at"] for item in bridge["evidence"]
                           if item["observed_at"]]
        observed_at = max(observed_values) if observed_values else ""
        finding_id = short_id("FN", f"bridge|{bridge['node_id']}")
        graph.add_node(
            finding_id, "finding", f"Compartment bridge {bridge['subtype']}",
            subtype="compartment_bridge", roles=("bridge",), attributes={
                "rule": "compartment_bridge",
                "epistemic_label": CORRELATED,
                "bridge_id": bridge["id"],
                "subtype": bridge["subtype"],
                "compartments": list(bridge["compartments"]),
                "principals": list(bridge["principals"]),
                "basis": bridge["basis"],
                "source": "bridge_detector",
                "source_ref": "bridge_detector",
            })
        graph.add_edge(
            from_id=bridge["node_id"], to_id=finding_id,
            kind="bridge_value", label=CORRELATED,
            source="bridge_detector", source_ref="bridge_detector",
            observed_at=observed_at, reason=bridge["basis"])
        for compartment in bridge["compartments"]:
            graph.add_edge(
                from_id=f"compartment:{compartment}", to_id=finding_id,
                kind="has_finding", label=CORRELATED,
                source="bridge_detector", source_ref="bridge_detector",
                observed_at=observed_at, reason=bridge["basis"])
    return bridges


# ---------------------------------------------------------------- lenses

LENSES = (
    {
        "id": "opportunistic_doxxer",
        "name": "Opportunistic doxxer",
        "description": (
            "A person or group who reuses public handles, domains, contact "
            "details or device labels to link a principal's compartments. "
            "This lens reports shared declared values and their evidence. "
            "It does not infer intent or identity."
        ),
        "scope": (
            "Reads the local Footprint graph built from feeds/principals.csv "
            "and local analyzer files. It does not search public records or "
            "contact any service."
        ),
        "authority": (
            "Only consented principals in feeds/principals.csv. It does not "
            "collect or profile undeclared third parties."
        ),
        "limits": (
            "A bridge is a shared declared value. A shared handle or domain "
            "can be intentional."
        ),
        "rules": (
            {
                "id": "reused_handle",
                "source": "bridges",
                "match": {"subtypes": ("handle",)},
                "label": CORRELATED,
                "title": "Reused public handle",
                "summary_template": (
                    "A public handle is declared in {compartment_count} "
                    "compartments: {compartments}."
                ),
            },
            {
                "id": "shared_contact_or_domain",
                "source": "bridges",
                "match": {
                    "subtypes": ("email", "phone", "domain", "nameserver",
                                 "device", "account", "identifier", "location"),
                },
                "label": CORRELATED,
                "title": "Shared contact, domain or label",
                "summary_template": (
                    "Shared {subtype} is declared in {compartment_count} "
                    "compartments: {compartments}."
                ),
            },
        ),
    },
    {
        "id": "commercial_broker_adint",
        "name": "Commercial data broker and ADINT",
        "description": (
            "Commercial collection links visible in local app contacts and "
            "purchase records. ADINT here means commercial advertising "
            "intelligence visible in local records, not attribution to a buyer."
        ),
        "scope": (
            "Uses the local iOS App Privacy Report export, "
            "feeds/rtb_catalog.csv and the local purchase analyzer. It does "
            "not buy data, query broker services or collect over a network."
        ),
        "authority": (
            "Only declared, consented principals and their imported local "
            "files. The catalog lists declared categories with seeded example "
            "entries and carries no claim that a service sells data."
        ),
        "limits": (
            "A domain category match or purchase MCC tag is a declared local "
            "match, not proof of tracking purpose, sale or location."
        ),
        "rules": (
            {
                "id": "catalog_category_contacts",
                "source": "mobile_categories",
                "match": {"categories": ("ad-tech", "location-broker",
                                         "telemetry")},
                "label": CORRELATED,
                "title": "Catalog category contacts",
                "summary_template": (
                    "Declared catalog category {category} matched "
                    "{domain_count} domains across {contact_count} contacts."
                ),
            },
            {
                "id": "background_contact_repeats",
                "source": "mobile_background_repeats",
                "match": {},
                "label": INFERRED,
                "title": "Repeated background contacts",
                "summary_template": (
                    "An app/domain pair shows {background_count} background "
                    "contacts in {window_count} UTC-day windows."
                ),
            },
            {
                "id": "travel_trail_windows",
                "source": "purchase_observations",
                "match": {"rules": ("travel_window",)},
                "label": INFERRED,
                "title": "Travel-tagged purchase window",
                "summary_template": (
                    "Travel-tagged MCC purchases span {day_count} UTC days "
                    "with {purchase_count} records in compartment {compartment}."
                ),
            },
            {
                "id": "purchase_cadence_signal",
                "source": "purchase_observations",
                "match": {"rules": ("household_health_cadence",)},
                "label": INFERRED,
                "title": "Recurring purchase cadence",
                "summary_template": (
                    "Recurring {group} purchases at one merchant span "
                    "{date_count} UTC dates in compartment {compartment}."
                ),
            },
        ),
    },
    {
        "id": "legal_custodianship",
        "name": "Legal and third-party custodianship surface",
        "description": (
            "Declared assets that sit under a third-party custodian, such as "
            "shared nameservers, domains or organization accounts that also "
            "appear in another compartment."
        ),
        "scope": (
            "Reads declared principals, graph bridges and local outputs. It "
            "does not send legal demands or query registrars, hosts or "
            "account providers."
        ),
        "authority": (
            "Only consented principals. This lens states declared links only "
            "and makes no legal claim about control, ownership or "
            "compellability."
        ),
        "limits": (
            "Shared nameserver or domain records do not prove who controls "
            "them or what a third party can disclose."
        ),
        "rules": (
            {
                "id": "organization_bridge",
                "source": "bridges",
                "match": {"principal_kinds": ("organization",)},
                "label": CORRELATED,
                "title": "Organization cross-compartment bridge",
                "summary_template": (
                    "Shared {subtype} links compartments {compartments} with "
                    "{organization_count} organization principals."
                ),
            },
            {
                "id": "shared_nameserver",
                "source": "bridges",
                "match": {"subtypes": ("nameserver",)},
                "label": CORRELATED,
                "title": "Shared nameserver",
                "summary_template": (
                    "A nameserver host is declared in {compartment_count} "
                    "compartments: {compartments}."
                ),
            },
            {
                "id": "shared_account",
                "source": "bridges",
                "match": {"subtypes": ("account",)},
                "label": CORRELATED,
                "title": "Shared account",
                "summary_template": (
                    "An account is declared in {compartment_count} "
                    "compartments: {compartments}."
                ),
            },
            {
                "id": "shared_domain",
                "source": "bridges",
                "match": {"subtypes": ("domain",)},
                "label": CORRELATED,
                "title": "Shared domain",
                "summary_template": (
                    "A domain is declared in {compartment_count} "
                    "compartments: {compartments}."
                ),
            },
        ),
    },
    {
        "id": "foreign_intelligence",
        "name": "Foreign intelligence and nation-state",
        "description": (
            "Collection value visible in local records, such as identifiers "
            "that link compartments, telemetry contacts and travel-tagged "
            "purchase windows. The lens does not attribute activity to any "
            "state or actor."
        ),
        "scope": (
            "Uses the local graph and analyzer outputs only. It performs no "
            "surveillance, external query or targeting."
        ),
        "authority": (
            "Only consented principals and local files. No collection against "
            "third parties."
        ),
        "limits": (
            "The lens describes local patterns that can raise collection "
            "value. Presence of a pattern is not evidence of intelligence "
            "activity, targeting or attribution."
        ),
        "rules": (
            {
                "id": "linked_identifier",
                "source": "bridges",
                "match": {
                    "subtypes": ("email", "phone", "handle", "identifier",
                                 "device", "account"),
                },
                "label": CORRELATED,
                "title": "Cross-compartment identifier",
                "summary_template": (
                    "A {subtype} is shared across {compartment_count} "
                    "compartments: {compartments}."
                ),
            },
            {
                "id": "telemetry_location_contacts",
                "source": "mobile_categories",
                "match": {"categories": ("telemetry", "location-broker")},
                "label": CORRELATED,
                "title": "Telemetry and location category contacts",
                "summary_template": (
                    "Declared catalog category {category} matched "
                    "{domain_count} domains across {contact_count} contacts."
                ),
            },
            {
                "id": "background_contact_pattern",
                "source": "mobile_background_repeats",
                "match": {},
                "label": INFERRED,
                "title": "Repeated background contacts",
                "summary_template": (
                    "An app/domain pair shows {background_count} background "
                    "contacts in {window_count} UTC-day windows."
                ),
            },
            {
                "id": "travel_window",
                "source": "purchase_observations",
                "match": {"rules": ("travel_window",)},
                "label": INFERRED,
                "title": "Travel-tagged purchase window",
                "summary_template": (
                    "Travel-tagged MCC purchases span {day_count} UTC days "
                    "with {purchase_count} records in compartment {compartment}."
                ),
            },
        ),
    },
    {
        "id": "executive_opsec",
        "name": "Organizational and executive OPSEC",
        "description": (
            "Exposure where executive or organization compartments share "
            "values with other compartments, or where purchase records show "
            "security-stack spending."
        ),
        "scope": (
            "Reads declared principals, graph bridges and local analyzer "
            "results. It does not inspect external services or infer security "
            "posture beyond local records."
        ),
        "authority": (
            "Only consented principals. Organization principals declare "
            "consent through their own source fields."
        ),
        "limits": (
            "A shared value can be intended. A security-stack purchase is one "
            "purchase record, not a statement about defenses."
        ),
        "rules": (
            {
                "id": "executive_principal_bridge",
                "source": "bridges",
                "match": {"principal_roles": ("executive",)},
                "label": CORRELATED,
                "title": "Executive cross-compartment bridge",
                "summary_template": (
                    "Shared {subtype} links compartments {compartments} with "
                    "{executive_count} executive principals."
                ),
            },
            {
                "id": "organization_bridge",
                "source": "bridges",
                "match": {"principal_kinds": ("organization",)},
                "label": CORRELATED,
                "title": "Organization cross-compartment bridge",
                "summary_template": (
                    "Shared {subtype} links compartments {compartments} with "
                    "{organization_count} organization principals."
                ),
            },
            {
                "id": "security_stack_purchase",
                "source": "purchase_observations",
                "match": {"rules": ("security_stack_purchase",)},
                "label": INFERRED,
                "title": "Security-stack purchase visibility",
                "summary_template": (
                    "A security-stack MCC purchase appears in compartment "
                    "{compartment} on {ts}."
                ),
            },
        ),
    },
)


def _principal_attr(graph: FootprintGraph, principal_id: str, field: str):
    node = graph.node(f"principal:{principal_id}")
    if node is None:
        return None
    if field == "kind":
        return node["subtype"]
    if field == "roles":
        return node["roles"]
    return None


def _bridge_matches(graph: FootprintGraph, bridge: dict, match: dict) -> bool:
    subtypes = match.get("subtypes")
    if subtypes is not None and bridge["subtype"] not in subtypes:
        return False
    kinds = match.get("principal_kinds")
    if kinds is not None:
        if not any(_principal_attr(graph, pid, "kind") in kinds
                   for pid in bridge["principals"]):
            return False
    roles = match.get("principal_roles")
    if roles is not None:
        if not any(set(_principal_attr(graph, pid, "roles") or ()) & set(roles)
                   for pid in bridge["principals"]):
            return False
    return True


def _observation(lens_id: str, rule: dict, key: str, summary: str,
                 basis: str, evidence: list[str]) -> dict:
    return {
        "id": short_id("OBS", f"{lens_id}|{rule['id']}|{key}"),
        "lens": lens_id,
        "rule": rule["id"],
        "label": rule["label"],
        "title": rule["title"],
        "summary": summary,
        "basis": basis,
        "evidence": evidence,
    }


def evaluate_lenses(graph: FootprintGraph, bridges, mobile_report=None,
                    purchase_report=None) -> list[dict]:
    bridges = list(bridges or ())
    mobile_report = mobile_report or {}
    purchase_report = purchase_report or {}
    results = []
    for lens in LENSES:
        lens_id = lens["id"]
        observations = []
        for rule in lens["rules"]:
            source = rule["source"]
            if source == "bridges":
                for bridge in bridges:
                    if not _bridge_matches(graph, bridge, rule["match"]):
                        continue
                    org_count = sum(
                        1 for pid in bridge["principals"]
                        if _principal_attr(graph, pid, "kind") == "organization")
                    exec_count = sum(
                        1 for pid in bridge["principals"]
                        if "executive" in (_principal_attr(graph, pid, "roles") or ()))
                    fields = {
                        "subtype": bridge["subtype"],
                        "compartments": ", ".join(bridge["compartments"]),
                        "compartment_count": len(bridge["compartments"]),
                        "organization_count": org_count,
                        "executive_count": exec_count,
                    }
                    summary = rule["summary_template"].format(**fields)
                    observations.append(_observation(
                        lens_id, rule, bridge["node_id"], summary,
                        bridge["basis"], [bridge["id"], bridge["node_id"]]))
            elif source == "mobile_categories":
                wanted = rule["match"].get("categories", ())
                for row in mobile_report.get("by_category", ()):
                    if row["category"] not in wanted:
                        continue
                    fields = {
                        "category": row["category"],
                        "domain_count": len(row["domains"]),
                        "contact_count": row["contact_count"],
                        "app_count": len(row["apps"]),
                        "background_count": row["background"],
                        "foreground_count": row["foreground"],
                    }
                    summary = rule["summary_template"].format(**fields)
                    basis = (
                        f"Catalog category {row['category']} matched local "
                        f"app contact records")
                    observations.append(_observation(
                        lens_id, rule, row["id"], summary, basis, [row["id"]]))
            elif source == "mobile_background_repeats":
                for row in mobile_report.get("background_repeats", ()):
                    fields = {
                        "background_count": row["background_count"],
                        "window_count": row["window_count"],
                        "compartments": ", ".join(row["compartments"]),
                        "compartment_count": len(row["compartments"]),
                        "app": row["app"],
                        "domain": row["domain"],
                    }
                    summary = rule["summary_template"].format(**fields)
                    observations.append(_observation(
                        lens_id, rule, row["id"], summary, row["basis"],
                        [row["id"]]))
            elif source == "purchase_observations":
                wanted = rule["match"].get("rules", ())
                for obs in purchase_report.get("observations", ()):
                    if obs["rule"] not in wanted:
                        continue
                    fields = {
                        "rule": obs["rule"],
                        "principal": obs["principal"],
                        "compartment": obs["compartment"],
                        "purchase_count": obs.get("purchase_count", 0),
                        "day_count": len(obs.get("days", ())),
                        "date_count": obs.get("date_count", 0),
                        "group": obs.get("group", ""),
                        "ts": obs.get("ts", ""),
                        "mcc_label": obs.get("mcc_label", ""),
                    }
                    summary = rule["summary_template"].format(**fields)
                    observations.append(_observation(
                        lens_id, rule, obs["id"], summary, obs["basis"],
                        [obs["id"]]))
            else:
                raise FootprintError(f"unknown lens rule source: {source}")
        results.append({
            "id": lens_id,
            "name": lens["name"],
            "description": lens["description"],
            "scope": lens["scope"],
            "authority": lens["authority"],
            "limits": lens["limits"],
            "observation_count": len(observations),
            "observations": observations,
        })
    return results


# ---------------------------------------------------------------- report

def _resolve_now(now, principals, mobile_records, purchase_rows) -> str:
    if now is not None:
        if not isinstance(now, str) or not now.strip():
            raise FootprintError("now: must be an ISO timestamp string")
        try:
            return normalize_ts(now.strip())
        except SchemaError:
            raise FootprintError("now: invalid timestamp") from None
    stamps = [principal.declared_at for principal in principals.values()]
    stamps.extend(record.ts for record in mobile_records)
    stamps.extend(row.ts for row in purchase_rows)
    return max(stamps) if stamps else ""


def _principals_payload(principals) -> list[dict]:
    rows = []
    for principal_id in sorted(principals):
        principal = principals[principal_id]
        counts = {field: len(getattr(principal, field))
                  for field in VALUE_FIELDS}
        rows.append({
            "id": principal.id,
            "kind": principal.kind,
            "role": principal.role,
            "name": principal.name,
            "compartments": list(principal.compartments),
            "consent": principal.consent,
            "consent_source": principal.consent_source,
            "declared_at": principal.declared_at,
            "source": principal.source,
            "declaration_counts": counts,
        })
    return rows


def _summary_counts(principals, graph, bridges, mobile_report,
                    purchase_report, lenses) -> dict:
    nodes_by_kind = {kind: 0 for kind in NODE_KINDS}
    for node in graph.nodes.values():
        nodes_by_kind[node["kind"]] += 1
    bridge_by_subtype = {}
    for bridge in bridges:
        bridge_by_subtype[bridge["subtype"]] = (
            bridge_by_subtype.get(bridge["subtype"], 0) + 1)
    lens_by_id = {lens["id"]: lens["observation_count"] for lens in lenses}
    compartments = {compartment for principal in principals.values()
                    for compartment in principal.compartments}
    return {
        "principals": len(principals),
        "compartments": len(compartments),
        "nodes": graph.node_count(),
        "edges": graph.edge_count(),
        "nodes_by_kind": nodes_by_kind,
        "findings": nodes_by_kind["finding"],
        "bridges": len(bridges),
        "bridge_by_subtype": {key: bridge_by_subtype[key]
                              for key in sorted(bridge_by_subtype)},
        "mobile_contacts": mobile_report["summary"]["records"],
        "mobile_catalog_matches": mobile_report["summary"]["catalog_matches"],
        "mobile_background_repeats": mobile_report["summary"]["background_repeats"],
        "purchase_rows": purchase_report["summary"]["rows"],
        "purchase_observations": purchase_report["summary"]["observations"],
        "purchase_travel_windows": purchase_report["summary"]["travel_windows"],
        "purchase_cadences": purchase_report["summary"]["household_health_cadences"],
        "purchase_security_stack": purchase_report["summary"]["security_stack_purchases"],
        "lens_observations": sum(lens["observation_count"] for lens in lenses),
        "lens_by_id": lens_by_id,
    }


def _shareable_parts(generated_at, summary, mobile_report) -> dict:
    return {
        "api": SHAREABLE_API,
        "generated_at": generated_at,
        "counts": {
            "principals": summary["principals"],
            "compartments": summary["compartments"],
            "nodes": summary["nodes"],
            "edges": summary["edges"],
            "findings": summary["findings"],
            "bridges": summary["bridges"],
            "mobile_contacts": summary["mobile_contacts"],
            "mobile_catalog_matches": summary["mobile_catalog_matches"],
            "mobile_background_repeats": summary["mobile_background_repeats"],
            "purchase_rows": summary["purchase_rows"],
            "purchase_observations": summary["purchase_observations"],
            "lens_observations": summary["lens_observations"],
        },
        "nodes_by_kind": dict(summary["nodes_by_kind"]),
        "bridge_by_subtype": dict(summary["bridge_by_subtype"]),
        "mobile_categories": {
            row["category"]: row["contact_count"]
            for row in (mobile_report or {}).get("by_category", ())
        },
        "purchase_rules": {
            "travel_window": summary["purchase_travel_windows"],
            "household_health_cadence": summary["purchase_cadences"],
            "security_stack_purchase": summary["purchase_security_stack"],
        },
        "lens_by_id": dict(summary["lens_by_id"]),
        "caveat": FOOTPRINT_CAVEAT,
    }


def shareable_summary(report: dict) -> dict:
    if not isinstance(report, dict):
        raise FootprintError("report must be a JSON object")
    summary = report.get("summary")
    if not isinstance(summary, dict):
        summary = {}
        for key in ("principals", "compartments", "nodes", "edges", "findings",
                    "bridges", "mobile_contacts", "mobile_catalog_matches",
                    "mobile_background_repeats", "purchase_rows",
                    "purchase_observations", "lens_observations",
                    "purchase_travel_windows", "purchase_cadences",
                    "purchase_security_stack"):
            summary[key] = 0
        summary["nodes_by_kind"] = {kind: 0 for kind in NODE_KINDS}
        summary["bridge_by_subtype"] = {}
        summary["lens_by_id"] = {}
    return _shareable_parts(
        report.get("generated_at", ""), summary, report.get("mobile") or {})


def build_report(root, now=None) -> dict:
    principals = load_principals(root)
    catalog = load_rtb_catalog(root)
    rules = load_mcc_rules(root)
    mobile_records, mobile_present = load_mobile_records(root, principals)
    purchase_rows, purchases_present = load_purchases(root, principals)
    generated_at = _resolve_now(now, principals, mobile_records, purchase_rows)
    mobile_report = analyze_mobile(
        mobile_records, catalog, configured=mobile_present,
        source_file=MOBILE_STORE_PATH if mobile_present else "")
    purchase_report = analyze_purchases(
        purchase_rows, rules, configured=purchases_present,
        source_file=PURCHASES_STORE_PATH if purchases_present else "")
    graph = build_graph(principals, mobile_report, purchase_report)
    bridges = detect_bridges(graph)
    lenses = evaluate_lenses(graph, bridges, mobile_report, purchase_report)
    summary = _summary_counts(
        principals, graph, bridges, mobile_report, purchase_report, lenses)
    shareable = _shareable_parts(generated_at, summary, mobile_report)
    return {
        "api": FOOTPRINT_API,
        "generated_at": generated_at,
        "caveat": FOOTPRINT_CAVEAT,
        "principals": _principals_payload(principals),
        "graph": graph.to_dict(),
        "bridges": bridges,
        "mobile": mobile_report,
        "purchases": purchase_report,
        "lenses": lenses,
        "summary": summary,
        "shareable": shareable,
    }


def validate_footprint(root) -> dict:
    principals = load_principals(root)
    catalog = load_rtb_catalog(root)
    rules = load_mcc_rules(root)
    mobile_records, mobile_present = load_mobile_records(root, principals)
    purchase_rows, purchases_present = load_purchases(root, principals)
    compartments = {compartment for principal in principals.values()
                    for compartment in principal.compartments}
    return {
        "principals": len(principals),
        "compartments": len(compartments),
        "rtb_catalog": len(catalog),
        "mcc_rules": len(rules),
        "mobile_configured": mobile_present,
        "mobile_records": len(mobile_records),
        "purchases_configured": purchases_present,
        "purchase_rows": len(purchase_rows),
    }


__all__ = [
    "FootprintError",
    "FOOTPRINT_API",
    "FOOTPRINT_CAVEAT",
    "LENSES",
    "NODE_KINDS",
    "PRINCIPAL_HEADER",
    "PRINCIPAL_KINDS",
    "PRINCIPAL_ROLES",
    "VALUE_FIELDS",
    "Declared",
    "FootprintGraph",
    "Principal",
    "build_graph",
    "build_report",
    "detect_bridges",
    "evaluate_lenses",
    "load_principals",
    "parse_principals_csv",
    "shareable_summary",
    "validate_footprint",
]
