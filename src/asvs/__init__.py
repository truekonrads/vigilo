"""Pinned ASVS requirements and advisory method capabilities, without runtime I/O.

Both assessment modes may import this package. A method association is only a
lead for gathering evidence: it is not applicability, coverage, or a verdict.
"""
from __future__ import annotations

import csv
import hashlib
import io
import re
from dataclasses import dataclass
from functools import lru_cache
from importlib.resources import files
from typing import Literal

VERSION = "5.0.0"


class UnsupportedVersion(ValueError):
    """The requested standard version is not bundled (no fallback)."""


class UnknownRequirement(ValueError):
    """Not an exact requirement identifier in the requested version."""


class CatalogueIntegrityError(ValueError):
    """Bundled data does not match the pinned source."""


@dataclass(frozen=True)
class Provenance:
    version: str
    source_url: str
    tag: str
    commit: str
    sha256: str
    license: str
    license_url: str
    attribution: str


PROVENANCE = Provenance(
    version=VERSION,
    source_url="https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0_release/5.0/docs_en/"
               "OWASP_Application_Security_Verification_Standard_5.0.0_en.csv",
    tag="v5.0.0_release",
    commit="5cf9b032440be53ce345ab3c130fda46ba1ce7a2",
    sha256="98c8fe911b9edb403af8ee05d3ce8201ecac2659e313b053890a62847cdcf680",
    license="CC-BY-SA-4.0",
    license_url="https://creativecommons.org/licenses/by-sa/4.0/",
    attribution="Copyright © 2008-2025 The OWASP Foundation.",
)


@dataclass(frozen=True)
class Requirement:
    id: str
    chapter_id: str
    chapter_name: str
    section_id: str
    section_name: str
    text: str
    minimum_level: int


@dataclass(frozen=True)
class MethodMapping:
    method_id: str
    mode: Literal["greybox", "whitebox"]
    scope: str
    limitations: str


@dataclass(frozen=True)
class MappingAssessment:
    requirement_id: str
    support: Literal["partial", "unsupported"]
    methods: tuple[MethodMapping, ...]
    reason: str


# Reviewed against the actual registered tool handlers, not their names or CWEs.
# No general-purpose agent, scan stage, or clean tool result implies verification.
_REVIEWED = {
    "V3.3.1": MethodMapping("cookies.flags", "greybox", "Secure and case-sensitive prefix invariants on observed cookies",
                           "Not all cookie-setting paths; duplicate or malformed attributes require review."),
    "V3.3.2": MethodMapping("cookies.flags", "greybox", "SameSite syntax and None/Secure interaction",
                           "Does not establish suitability for the cookie's purpose; duplicates remain ambiguous."),
    "V3.3.3": MethodMapping("cookies.flags", "greybox", "Observed Host prefix and its path/domain invariants",
                           "Interhost sharing exceptions require reviewed owner evidence; no purpose is guessed."),
    "V3.3.4": MethodMapping("cookies.flags", "greybox", "HttpOnly attribute presence",
                           "Does not establish cookie purpose or exclude other token delivery channels."),
    "V3.3.5": MethodMapping("cookies.flags", "greybox", "Observed cookie name/value UTF-8 byte limit",
                           "Only returned Set-Cookie headers, not every application cookie write or browser storage behavior."),
    "V3.4.1": MethodMapping("headers.security", "greybox", "First HSTS field syntax, one-year max-age and includeSubDomains (L2)",
                           "One HTTPS response only; not all responses, subdomain inventory or browser state."),
    "V3.4.3": MethodMapping("headers.security", "greybox", "Enforcing CSP object/base/script minima across combined policies",
                           "Bounded directives analysis, not a browser CSP emulator; source trust and nonce/hash generation require review."),
    "V3.4.4": MethodMapping("headers.security", "greybox", "First nosniff value using Fetch semantics",
                           "Only observed responses, not all responses or resource destination/content-type matching."),
    "V3.4.5": MethodMapping("headers.security", "greybox", "Referrer-Policy header presence",
                           "Does not validate policy, HTML alternatives, or sensitive URL leakage."),
    "V3.4.6": MethodMapping("headers.security", "greybox", "Enforcing CSP frame-ancestors restriction, independently of obsolete X-Frame-Options",
                           "Necessary embedding and allowed sources require owner review; not all responses or actual browser effects."),
    "V3.5.1": MethodMapping("browser.policy", "greybox", "Native Chromium simple-form effects against declared sensitive operations",
                           "HTTP-only disposable experiments; not all workflows, HTTPS or cross-site cookie behavior."),
    "V3.5.2": MethodMapping("browser.policy", "greybox", "Native preflight and simple-form bypass with independent effect readback",
                           "Exact declared HTTP routes only; unavailable controls and HTTPS remain unresolved."),
    "V3.5.5": MethodMapping("browser.policy", "greybox", "Declared postMessage origin and syntax cases with backend effect readback",
                           "Bounded message grammar and origins only; not every receiver or message type."),
    "V6.4.3": MethodMapping("auth.policy", "greybox", "Disposable recovery versus enrolled MFA and independent identity/state readback",
                           "Owner-declared accounts, factors and controlled sink only; identity proofing and source/configuration remain manual."),
    "V6.5.1": MethodMapping("auth.policy", "greybox", "Owner-declared OTP replay after successful use",
                           "Only supplied disposable factors/pathways; generation, storage and all factor types remain unverified."),
    "V6.5.5": MethodMapping("auth.policy", "greybox", "Declared OTP expiry boundary using an authorized local clock",
                           "Not production clock trust or all code lifetimes; unavailable clocks stay unresolved."),
    "V7.2.4": MethodMapping("session.policy", "greybox", "Login issuance and old-session replay with unaffected controls",
                           "Declared disposable lifecycle only; not every authentication or reauthentication path."),
    "V7.3.1": MethodMapping("session.policy", "greybox", "Owner-policy inactivity boundary with local clock and session replay",
                           "Requires explicit clock/reset adapter; not production clock trust or all session types."),
    "V7.3.2": MethodMapping("session.policy", "greybox", "Owner-policy absolute lifetime boundary with local clock and session replay",
                           "Requires explicit clock/reset adapter; sliding and unrelated sessions need separate coverage."),
    "V7.4.1": MethodMapping("session.policy", "greybox", "Backend replay after declared logout with unaffected session controls",
                           "Cookie deletion is not proof; all termination paths and token types need separate coverage."),
    "V7.4.2": MethodMapping("session.policy", "greybox", "Replay multiple sessions after disposable account disable",
                           "Declared account/adapter only; deletion and production disable workflows remain unverified."),
    "V7.4.3": MethodMapping("session.policy", "greybox", "Old-session replay after disposable password-factor replacement",
                           "Not UI discoverability, all MFA changes or all user-selectable termination options."),
    "V8.2.1": MethodMapping("authz.policy", "greybox", "Accepted role-operation-resource matrix with allowed and public controls",
                           "Only listed concrete JSON operations; absent cells, GraphQL and all-function coverage remain unresolved."),
    "V8.2.2": MethodMapping("authz.policy", "greybox", "Owner-declared object and cross-tenant reads/writes with independent readback",
                           "Only listed disposable resources; nested data, create/delete and omitted matrix cells remain unresolved."),
    "V8.2.3": MethodMapping("authz.policy", "greybox", "Protected top-level field reads and bounded single-field PATCH with verified reset",
                           "Not nested objects, lists, GraphQL or every writable field; cleanup failure stops further mutations."),
    "V9.1.1": MethodMapping("token.policy", "greybox", "Unsigned and invalid-signature rejection versus valid named-session control",
                           "Declared token consumer only; parser/source correctness and every token format require review."),
    "V9.1.2": MethodMapping("token.policy", "greybox", "Preprovisioned local signed algorithm/key-confusion variants",
                           "No signing keys or issuance API accepted; unavailable variants and complete allowlist configuration remain unresolved."),
    "V9.1.3": MethodMapping("token.policy", "greybox", "Preprovisioned untrusted key-reference variants against declared consumer",
                           "No key discovery or arbitrary fetches; trust provenance and all header forms require source/configuration review."),
    "V9.2.1": MethodMapping("token.policy", "greybox", "Preprovisioned signed expiry/not-before boundary variants",
                           "Local clock/fixture evidence only where declared; not every lifetime policy or production clock source."),
    "V9.2.2": MethodMapping("token.policy", "greybox", "Preprovisioned signed wrong-purpose token versus authorized control",
                           "Only declared consumer and token types; all purpose separation needs additional evidence."),
    "V9.2.3": MethodMapping("token.policy", "greybox", "Preprovisioned signed wrong-audience token versus authorized control",
                           "Only declared consumer/audiences; issuer configuration and all services require review."),
    "V10.2.1": MethodMapping("federation.policy", "greybox", "Component-labelled local-harness transaction/state binding",
                            "Fixture adapter only, not arbitrary production OAuth client interoperability or browser ceremony."),
    "V10.3.4": MethodMapping("federation.policy", "greybox", "Local signed ACR/AMR/auth_time and step-up enforcement against accepted policy",
                            "Fixture adapter only; upstream authentication assurance and production enforcement remain unresolved."),
    "V10.4.6": MethodMapping("federation.policy", "greybox", "Local authorization-server missing/mismatched PKCE controls",
                            "Fixture adapter only; all challenge methods, clients and production authorization endpoints remain unverified."),
    "V10.5.1": MethodMapping("federation.policy", "greybox", "Local RP nonce and transaction binding with independent identity readback",
                            "Fixture adapter only; production OIDC interoperability and all replay paths remain unresolved."),
}


@dataclass(frozen=True)
class Catalogue:
    provenance: Provenance
    requirements: tuple[Requirement, ...]

    def get(self, requirement_id: str) -> Requirement:
        """Look up an exact CSV ID (e.g. V3.4.1); no aliases or version coercion."""
        for requirement in self.requirements:
            if requirement.id == requirement_id:
                return requirement
        raise UnknownRequirement(f"Unknown ASVS {self.provenance.version} ID: {requirement_id!r}")

    def select(self, level: int) -> tuple[Requirement, ...]:
        """Cumulative minimum-level selection; full text retains higher-level clauses.

        This is not applicability filtering and does not weaken the selected text.
        """
        if type(level) is not int or level not in (1, 2, 3):
            raise ValueError("ASVS level must be an integer 1, 2, or 3")
        return tuple(r for r in self.requirements if r.minimum_level <= level)

    def mappings_for(self, requirement_id: str) -> MappingAssessment:
        """Return reviewed partial evidence leads, never a compliance verdict.

        Unsupported means no reviewed association, not inapplicable or failed.
        Even a partial association requires execution, scoped evidence and review.
        """
        self.get(requirement_id)  # Unknown is different from known-but-unsupported.
        method = _REVIEWED.get(requirement_id)
        if method is None:
            return MappingAssessment(requirement_id, "unsupported", (),
                                     "No reviewed method association; manual verification or "
                                     "additional tooling is required. This is not inapplicability.")
        return MappingAssessment(requirement_id, "partial", (method,),
                                 "Advisory evidence lead only; execution or absence of findings "
                                 "cannot establish requirement compliance.")


@lru_cache(maxsize=1)
def get_catalogue(version: str = VERSION) -> Catalogue:
    """Load the bundled, checksum-verified standard. Never accesses the network."""
    if version != VERSION:
        raise UnsupportedVersion(f"Unsupported ASVS version: {version!r}; expected {VERSION}")
    raw = files(__package__).joinpath("data/asvs-5.0.0.csv").read_bytes()
    if hashlib.sha256(raw).hexdigest() != PROVENANCE.sha256:
        raise CatalogueIntegrityError("ASVS source checksum mismatch")
    rows = csv.DictReader(io.StringIO(raw.decode("utf-8"), newline=""))
    if rows.fieldnames != ["chapter_id", "chapter_name", "section_id", "section_name",
                          "req_id", "req_description", "L"]:
        raise CatalogueIntegrityError("Unexpected ASVS CSV schema")
    requirements = tuple(
        Requirement(row["req_id"], row["chapter_id"], row["chapter_name"],
                    row["section_id"], row["section_name"], row["req_description"], int(row["L"]))
        for row in rows
    )
    if (len(requirements) != 345 or len({r.id for r in requirements}) != 345
            or sum(r.minimum_level <= 2 for r in requirements) != 253
            or any(not re.fullmatch(r"V\d+\.\d+\.\d+", r.id)
                   or r.minimum_level not in (1, 2, 3) or not r.text for r in requirements)
            or not _REVIEWED.keys() <= {r.id for r in requirements}):
        raise CatalogueIntegrityError("Unexpected ASVS catalogue contents")
    return Catalogue(PROVENANCE, requirements)
