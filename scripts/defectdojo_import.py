"""Import a completed Vigilo grey-box run into DefectDojo.

Uses Vigilo's authenticated API and DefectDojo's Generic Findings Import parser.
No direct database access or DefectDojo code changes are required.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
from dotenv import dotenv_values


DEFAULT_VIGILO_URL = "http://127.0.0.1:8080/api"
DEFAULT_DOJO_URL = "http://127.0.0.1:8082"
DEFAULT_TOKEN_FILE = Path.home() / ".config/vigilo/defectdojo.token"
SEVERITIES = {"critical": "Critical", "high": "High", "medium": "Medium",
              "low": "Low", "info": "Info"}


def _safe_url(url: str) -> str:
    """Require TLS except for local loopback, where the token stays on the host."""
    p = urlsplit(url)
    if p.scheme == "https" and p.hostname:
        return url.rstrip("/")
    if p.scheme == "http" and p.hostname in ("127.0.0.1", "localhost", "::1"):
        return url.rstrip("/")
    raise ValueError("API URLs must use HTTPS, or HTTP on loopback")


def _cwe(value: Any) -> int | None:
    match = re.fullmatch(r"(?:CWE-)?(\d+)", str(value or ""), re.IGNORECASE)
    return int(match.group(1)) if match else None


def _text(value: Any) -> str:
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, list):
        return "\n".join(part for item in value if (part := _text(item)))
    if isinstance(value, dict):
        return "\n".join(f"{key}: {part}" for key, item in value.items()
                         if (part := _text(item)))
    return str(value) if value is not None else ""


def convert_finding(finding: dict[str, Any], run_id: str,
                    vigilo_ui_url: str = "") -> dict[str, Any]:
    """Map one verified Vigilo finding to the Generic Findings JSON schema."""
    if finding.get("status") != "verified":
        raise ValueError("Only verified findings can be imported")
    severity = SEVERITIES.get(str(finding.get("severity") or "").lower())
    if severity is None:
        raise ValueError(f"Unsupported Vigilo severity: {finding.get('severity')!r}")
    description = _text(finding.get("description")) or _text(finding.get("title"))
    evidence = finding.get("evidence") or []
    proof = [f"{_text(item.get('role') or 'proof')}: {_text(item.get('excerpt'))[:4000]}"
             for item in evidence if isinstance(item, dict) and item.get("excerpt")]
    if proof:
        description += "\n\nVigilo evidence:\n" + "\n\n".join(proof)
    verification = finding.get("verification") or {}
    if isinstance(verification, dict) and verification.get("result"):
        description += "\n\nVerification: " + _text(verification["result"])
    remediation = finding.get("remediation") or {}
    mitigation = "\n".join(_text(remediation.get(k)) for k in
                            ("summary", "steps", "validation") if remediation.get(k)) \
        if isinstance(remediation, dict) else _text(remediation)
    references = [str(item["url"]) for item in finding.get("references") or []
                  if isinstance(item, dict) and item.get("url")]
    if vigilo_ui_url:
        references.append(vigilo_ui_url.rstrip("/") + "/greybox/runs/" + run_id)
    location = finding.get("location") or {}
    endpoints = []
    if isinstance(location, dict) and location.get("url"):
        endpoints.append(str(location["url"]))
    for item in finding.get("affected_locations") or []:
        url = item.get("url") if isinstance(item, dict) else None
        if url and str(url) not in endpoints:
            endpoints.append(str(url))
    result: dict[str, Any] = {
        "title": _text(finding.get("title"))[:511],
        "severity": severity,
        "description": description,
        "date": str(finding.get("created_at") or "")[:10],
        "active": True,
        "verified": True,
        "dynamic_finding": True,
        "unique_id_from_tool": str(finding["id"]),
        "vuln_id_from_tool": str(finding.get("check_id") or "")[:500],
        "tags": ["vigilo", "greybox"],
    }
    cwe = _cwe(finding.get("cwe"))
    if cwe is not None:
        result["cwe"] = cwe
    if mitigation:
        result["mitigation"] = mitigation
    if references:
        result["references"] = "\n".join(references)
    if endpoints:
        result["endpoints"] = endpoints[:50]
    if isinstance(location, dict) and location.get("parameter"):
        result["param"] = _text(location["parameter"])
    return result


def build_report(findings: list[dict[str, Any]], run_id: str,
                 vigilo_ui_url: str = "") -> dict[str, Any]:
    if not findings:
        raise ValueError("The run has no verified findings to import")
    return {"type": "Vigilo Greybox", "dynamic_tool": True,
            "findings": [convert_finding(f, run_id, vigilo_ui_url) for f in findings]}


def _json_response(response: httpx.Response) -> dict[str, Any]:
    if response.is_error:
        raise RuntimeError(f"{response.request.url.path}: HTTP {response.status_code}: "
                           f"{response.text[:500]}")
    data = response.json()
    if not isinstance(data, dict):
        raise RuntimeError("API returned a non-object response")
    return data


def _load_vigilo_run(client: httpx.Client, run_id: str,
                     env_file: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    env = dotenv_values(env_file)
    email, password = env.get("VIGILO_FIRST_ADMIN_EMAIL"), env.get("VIGILO_FIRST_ADMIN_PASSWORD")
    if not email or not password:
        raise ValueError("Vigilo admin credentials are missing from the env file")
    auth = _json_response(client.post("/auth/jwt/login",
                                      data={"username": email, "password": password}))
    client.headers["Authorization"] = "Bearer " + auth["access_token"]
    run = _json_response(client.get(f"/greybox/runs/{run_id}"))
    if run.get("status") != "succeeded":
        raise ValueError(f"Run {run_id} is {run.get('status')}; wait for a successful completion")
    summaries = _json_response(client.get(f"/greybox/runs/{run_id}/findings",
                                          params={"status": "verified"})).get("items") or []
    findings = [_json_response(client.get(f"/greybox/runs/{run_id}/findings/{item['id']}"))
                for item in summaries]
    return run, findings


def import_run(run_id: str, *, vigilo_url: str, dojo_url: str,
               vigilo_env: Path, dojo_token_file: Path,
               product_name: str = "", engagement_name: str = "Greybox",
               vigilo_ui_url: str = "", dry_run: bool = False) -> dict[str, Any]:
    uuid.UUID(run_id)
    vigilo_url, dojo_url = _safe_url(vigilo_url), _safe_url(dojo_url)
    with httpx.Client(base_url=vigilo_url, timeout=30, trust_env=False) as vigilo:
        run, findings = _load_vigilo_run(vigilo, run_id, vigilo_env)
    report = build_report(findings, run_id, vigilo_ui_url)
    target = run.get("target") or {}
    product = product_name or "Vigilo target " + str(target["id"])
    if dry_run:
        return {"dry_run": True, "findings": len(findings), "product": product}
    token = dojo_token_file.read_text().strip()
    if not token:
        raise ValueError("DefectDojo token file is empty")
    fields = {"scan_type": "Generic Findings Import", "product_type_name": "Vigilo",
              "product_name": product, "engagement_name": engagement_name,
              "test_title": "Vigilo Greybox", "auto_create_context": "true",
              "close_old_findings": "false", "deduplication_execution_mode": "sync"}
    if run.get("finished_at"):
        fields["scan_date"] = str(run["finished_at"])[:10]
    payload = json.dumps(report, ensure_ascii=False).encode()
    with httpx.Client(base_url=dojo_url, headers={"Authorization": "Token " + token},
                      timeout=180, trust_env=False) as dojo:
        response = _json_response(dojo.post(
            "/api/v2/reimport-scan/", data=fields,
            files={"file": (f"vigilo-greybox-{run_id}.json", payload, "application/json")}))
    return {"dry_run": False, "findings": len(findings), "product": product,
            "test": response.get("test") or response.get("test_id"),
            "import_result": response}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_id", help="UUID of a succeeded Vigilo grey-box run")
    parser.add_argument("--vigilo-url", default=DEFAULT_VIGILO_URL)
    parser.add_argument("--dojo-url", default=DEFAULT_DOJO_URL)
    parser.add_argument("--vigilo-env", type=Path, default=Path(".env"))
    parser.add_argument("--dojo-token-file", type=Path, default=DEFAULT_TOKEN_FILE)
    parser.add_argument("--product-name", default="")
    parser.add_argument("--engagement-name", default="Greybox")
    parser.add_argument("--vigilo-ui-url", default="")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    try:
        result = import_run(args.run_id, vigilo_url=args.vigilo_url,
                            dojo_url=args.dojo_url, vigilo_env=args.vigilo_env,
                            dojo_token_file=args.dojo_token_file,
                            product_name=args.product_name,
                            engagement_name=args.engagement_name,
                            vigilo_ui_url=args.vigilo_ui_url,
                            dry_run=args.dry_run)
    except (ValueError, OSError, httpx.HTTPError, RuntimeError, KeyError) as exc:
        print(f"DefectDojo import failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({k: v for k, v in result.items() if k != "import_result"},
                     sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
