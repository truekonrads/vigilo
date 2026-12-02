"""Shared ASVS public contract; no database fixtures or assessment runtime."""
from __future__ import annotations

import ast
import csv
import hashlib
import io
import subprocess
import sys
from dataclasses import FrozenInstanceError, asdict
from importlib.resources import files
from pathlib import Path

import pytest

from src.asvs import (
    CatalogueIntegrityError,
    UnknownRequirement,
    UnsupportedVersion,
    get_catalogue,
)


def test_pinned_source_and_every_field_are_preserved():
    catalogue = get_catalogue("5.0.0")
    provenance = catalogue.provenance
    raw = files("src.asvs").joinpath("data/asvs-5.0.0.csv").read_bytes()
    assert provenance.version == "5.0.0"
    assert provenance.tag == "v5.0.0_release"
    assert provenance.commit == "5cf9b032440be53ce345ab3c130fda46ba1ce7a2"
    assert provenance.source_url == (
        "https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0_release/5.0/docs_en/"
        "OWASP_Application_Security_Verification_Standard_5.0.0_en.csv"
    )
    assert hashlib.sha256(raw).hexdigest() == provenance.sha256 == (
        "98c8fe911b9edb403af8ee05d3ce8201ecac2659e313b053890a62847cdcf680"
    )
    assert provenance.license == "CC-BY-SA-4.0"
    assert provenance.license_url == "https://creativecommons.org/licenses/by-sa/4.0/"
    assert "The OWASP Foundation" in provenance.attribution
    assert "Attribution-ShareAlike 4.0 International" in (
        files("src.asvs").joinpath("data/LICENSE-ASVS.md").read_text()
    )
    rows = list(csv.DictReader(io.StringIO(raw.decode("utf-8"), newline="")))
    assert len(rows) == len(catalogue.requirements) == 345
    assert len({r.id for r in catalogue.requirements}) == 345
    for row, requirement in zip(rows, catalogue.requirements, strict=True):
        assert asdict(requirement) == {
            "id": row["req_id"], "chapter_id": row["chapter_id"],
            "chapter_name": row["chapter_name"], "section_id": row["section_id"],
            "section_name": row["section_name"], "text": row["req_description"],
            "minimum_level": int(row["L"]),
        }
        assert catalogue.get(requirement.id) == requirement


def test_levels_are_cumulative_before_applicability():
    catalogue = get_catalogue()
    l1, l2, l3 = (catalogue.select(level) for level in (1, 2, 3))
    assert len(l1) == 70
    assert len(l2) == 253
    assert len(l3) == 345
    assert set(l1) < set(l2) < set(l3)
    assert l3 == catalogue.requirements
    assert all(r.minimum_level <= 2 for r in l2)


@pytest.mark.parametrize(("requirement_id", "stronger_clause"), [
    ("V2.2.1", "For L2 and up, this should apply to all input."),
    ("V3.4.1", "for L2 and up, the policy must apply to all subdomains as well."),
    ("V5.2.2", "For L2 and up, this must apply to all files being accepted."),
])
def test_l1_rows_retain_stronger_l2_conditions(requirement_id, stronger_clause):
    catalogue = get_catalogue()
    requirement = catalogue.get(requirement_id)
    assert requirement.minimum_level == 1
    assert requirement in catalogue.select(1)
    assert requirement in catalogue.select(2)
    assert stronger_clause in requirement.text


@pytest.mark.parametrize("level", [0, 4, -1, "2", 2.0, True, False, None])
def test_invalid_levels_are_rejected(level):
    with pytest.raises(ValueError, match="ASVS level"):
        get_catalogue().select(level)


@pytest.mark.parametrize("version", ["4.0.3", "5.0", "5.0.1", "latest", "v5.0.0", "", None])
def test_versions_never_fall_back(version):
    with pytest.raises(UnsupportedVersion):
        get_catalogue(version)


@pytest.mark.parametrize("requirement_id", [
    "V99.1.1", "V3.4.99", "3.4.1", "v3.4.1", "5.0.0-V3.4.1", " V3.4.1", "", None,
])
def test_unknown_ids_are_not_unsupported_mappings(requirement_id):
    catalogue = get_catalogue()
    with pytest.raises(UnknownRequirement):
        catalogue.get(requirement_id)
    with pytest.raises(UnknownRequirement):
        catalogue.mappings_for(requirement_id)


def test_mappings_are_exhaustive_advisory_metadata_not_verdicts():
    catalogue = get_catalogue()
    partial = []
    unsupported = []
    for requirement in catalogue.requirements:
        mapping = catalogue.mappings_for(requirement.id)
        assert set(asdict(mapping)) == {"requirement_id", "support", "methods", "reason"}
        assert mapping.requirement_id == requirement.id
        assert mapping.reason
        if mapping.support == "partial":
            partial.append(requirement.id)
            assert mapping.methods
            assert "cannot establish requirement compliance" in mapping.reason
            for method in mapping.methods:
                assert method.mode == "greybox"
                assert method.scope and method.limitations
        else:
            unsupported.append(requirement.id)
            assert mapping.support == "unsupported"
            assert mapping.methods == ()
            assert "manual verification" in mapping.reason
    assert partial == ["V3.3.1", "V3.3.2", "V3.3.3", "V3.3.4", "V3.3.5", "V3.4.1", "V3.4.3",
                       "V3.4.4", "V3.4.5", "V3.4.6", "V3.5.1", "V3.5.2", "V3.5.5",
                       "V6.4.3", "V6.5.1", "V6.5.5", "V7.2.4", "V7.3.1", "V7.3.2",
                       "V7.4.1", "V7.4.2", "V7.4.3", "V8.2.1", "V8.2.2", "V8.2.3",
                       "V9.1.1", "V9.1.2", "V9.1.3", "V9.2.1", "V9.2.2", "V9.2.3",
                       "V10.2.1", "V10.3.4", "V10.4.6", "V10.5.1"]
    assert len(unsupported) == 310
    # Password length and cryptographic architecture still need separate methods.
    for requirement_id in ("V6.2.1", "V11.1.2"):
        assert requirement_id in unsupported


def test_mapping_limitations_prevent_overclaiming_existing_checks():
    catalogue = get_catalogue()
    for requirement_id, limitation in [
        ("V3.3.1", "all cookie-setting paths"), ("V3.3.2", "purpose"),
        ("V3.3.3", "sharing exceptions"), ("V3.3.4", "delivery channels"),
        ("V3.3.5", "every application cookie write"),
        ("V3.4.1", "all responses"), ("V3.4.3", "source trust"),
        ("V3.4.4", "all responses"), ("V3.4.5", "HTML alternatives"),
        ("V3.4.6", "owner review"),
        ("V3.5.2", "HTTPS"), ("V6.4.3", "identity proofing"),
        ("V7.4.1", "Cookie deletion is not proof"), ("V8.2.3", "cleanup failure"),
        ("V9.1.3", "No key discovery"), ("V10.3.4", "upstream authentication"),
    ]:
        assert limitation in catalogue.mappings_for(requirement_id).methods[0].limitations


def test_mapped_methods_exist_in_registered_tool_contract_without_importing_runtime():
    # Read the registry AST so this contract test needs no optional DB dependencies.
    root = Path(__file__).resolve().parents[1]
    tree = ast.parse((root / "src/greybox_web/tools/__init__.py").read_text())
    registered = {
        node.args[0].value for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        and node.func.id == "ToolSpec" and node.args
        and isinstance(node.args[0], ast.Constant)
    }
    catalogue = get_catalogue()
    methods = {m.method_id for r in catalogue.requirements
               for m in catalogue.mappings_for(r.id).methods}
    assert methods == {"headers.security", "cookies.flags", "browser.policy", "authz.policy",
                       "session.policy", "auth.policy", "token.policy", "federation.policy"}
    assert methods <= registered


def test_catalogue_records_are_immutable():
    catalogue = get_catalogue()
    for record, field, value in [
        (catalogue, "requirements", ()),
        (catalogue.get("V3.4.1"), "text", "weakened"),
        (catalogue.provenance, "version", "latest"),
        (catalogue.mappings_for("V3.4.1"), "support", "verified"),
        (catalogue.mappings_for("V3.4.1").methods[0], "scope", "everything"),
    ]:
        with pytest.raises(FrozenInstanceError):
            setattr(record, field, value)


def test_corrupt_bundle_is_rejected(monkeypatch):
    import src.asvs as asvs

    class CorruptResource:
        def joinpath(self, path):
            return self

        def read_bytes(self):
            return b"modified catalogue"

    get_catalogue.cache_clear()
    monkeypatch.setattr(asvs, "files", lambda package: CorruptResource())
    try:
        with pytest.raises(CatalogueIntegrityError, match="checksum"):
            get_catalogue()
    finally:
        get_catalogue.cache_clear()


def test_catalogue_loads_without_site_packages_or_web_runtime():
    result = subprocess.run([
        sys.executable, "-S", "-c",
        "import sys; from src.asvs import get_catalogue; "
        "assert len(get_catalogue().select(2)) == 253; "
        "assert not any(name.startswith(('src.webapi', 'src.greybox_web', "
        "'sqlalchemy', 'fastapi', 'pydantic')) for name in sys.modules)",
    ], cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
