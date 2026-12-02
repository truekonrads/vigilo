"""Read-only reconciliation of reviewed input inventories and discovered surfaces.

Correspondence is provenance, not verification of a sink or its controls. No
source files, uploaded instructions or target endpoints are executed here.
"""
from typing import Literal

from pydantic import Field, ValidationError
from sqlalchemy import select

from src.asvs import owner, reporting, service
from src.asvs.models import _thaw
from src.greybox_web import redaction

SPECIALIST_SINKS = {
    'ldap': ('ldap_filter_and_dn_controls', 'LDAP filter/DN construction, directory schema and escaping APIs'),
    'xpath': ('xpath_expression_controls', 'XPath expression construction, variable binding and XML parser configuration'),
    'jndi': ('jndi_lookup_controls', 'JNDI name inputs, enabled lookup providers and outbound destination restrictions'),
    'mail': ('mail_header_and_recipient_controls', 'Mail header/recipient construction and message-delivery integration'),
    'memcache': ('memcache_key_and_command_controls', 'Memcache key/command construction, protocol and client-library configuration'),
    'latex': ('latex_interpretation_controls', 'TeX engine, document input boundaries and shell/file-access configuration'),
    'prototype_pollution': ('prototype_assignment_controls', 'Reachable language-specific merge/property-assignment sinks and dependency versions'),
    'type_confusion': ('type_conversion_controls', 'Reachable language/runtime conversion and parser boundaries with expected types'),
}


def _same_boundary(left, right):
    return left['scope'] == right['scope'] and all(
        left['boundary'][key] == right['boundary'][key] for key in
        ('endpoint', 'method', 'name', 'location', 'context', 'identity', 'sink_family'))


class Boundary(service.Input):
    endpoint: str = Field(min_length=1, max_length=1000, pattern=r'^/[^?#]*$')
    method: Literal['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'CALL', 'QUERY', 'MUTATION']
    name: str = Field(min_length=1, max_length=120)
    location: Literal['query', 'form', 'body', 'path', 'header', 'cookie', 'argument', 'params']
    context: Literal['unknown', 'html_text', 'html_attribute', 'url', 'javascript', 'dom',
                     'sql', 'command', 'template', 'xml', 'deserialization', 'other'] = 'unknown'
    identity: str = Field(default='unknown', min_length=1, max_length=120)
    source_file: str | None = Field(default=None, min_length=1, max_length=300)
    source_line: int | None = Field(default=None, ge=1, le=10000000)
    sink: str | None = Field(default=None, min_length=1, max_length=300)
    sink_family: Literal['ldap', 'xpath', 'jndi', 'mail', 'memcache', 'latex',
                         'prototype_pollution', 'type_confusion'] | None = None
    reachability: Literal['unknown', 'reachable', 'unreachable'] = 'unknown'


class Bundle(service.Input):
    schema_version: Literal['vigilo.asvs.inputs/1'] = Field(alias='schema')
    boundaries: list[Boundary] = Field(max_length=40)


class InventoryInput(service.Input):
    evidence_refs: list[service.EvidenceInput] = Field(default_factory=list, max_length=20)
    after: int = Field(default=0, ge=0, le=9223372036854775707)


async def inventory(session, user, assessment_id, body):
    a, run = await service.assessment(session, user, assessment_id)
    # Even an empty selection must not attach current discovery to an old snapshot.
    if any(_thaw(getattr(a, key)) != value for key, value in service.run_context(run, a.mode).items()):
        service.reject('Run context changed since snapshot; create a fresh assessment', 409)
    rows = []
    supplied = set()
    seen = set()
    build = a.target_build.get('value', {}).get('commit_sha')
    for ref in body.evidence_refs:
        if ref.kind != 'owner' or ref.assessment_id != a.id or ref.id in seen:
            service.reject('Select distinct reviewed owner inventories from this snapshot')
        seen.add(ref.id)
        resolved = await service.evidence(session, a, run, 'owner', ref.id)
        if resolved['sha256'] != ref.sha256:
            service.reject('Inventory evidence checksum changed; inspect again', 409)
        payload = resolved['content']['submission']['payload']
        if (payload.get('evidence_kind') not in ('source', 'runtime', 'assertion', 'feature_inventory')
                or payload.get('media_type') != 'application/json'
                or payload.get('snapshot_sha256') != owner.snapshot_hash(a)):
            service.reject('Input inventory requires snapshot-bound JSON source, runtime or inventory declarations')
        checksum = service.digest({k: v for k, v in payload.items() if k not in ('sha256', 'request_sha256')})
        if checksum != payload.get('sha256'):
            service.reject('Inventory content checksum changed', 409)
        try:
            bundle = Bundle.model_validate_json(payload['text'])
        except (ValidationError, ValueError, KeyError):
            service.reject('Invalid bounded input inventory schema')
        kind = payload['evidence_kind']
        if bundle.boundaries:
            supplied.add(kind)
        for boundary in bundle.boundaries:
            gaps = ['control_verification_missing']
            if not build:
                gaps.append('build_unknown')
            elif payload.get('build_commit_sha') != build:
                gaps.append('build_mismatch')
            if boundary.context == 'unknown':
                gaps.append('context_unknown')
            if boundary.identity == 'unknown':
                gaps.append('identity_unknown')
            if kind not in ('source', 'runtime'):
                gaps.append('source_or_runtime_evidence_missing')
            if kind == 'source':
                if boundary.reachability != 'reachable':
                    gaps.append('reachability_unverified')
                if not all((boundary.source_file, boundary.source_line, boundary.sink)):
                    gaps.append('source_sink_location_missing')
            rows.append(dict(origin=f'reviewed_owner_{kind}', boundary=boundary.model_dump(),
                evidence_ref=ref.model_dump(mode='json'), scope=payload['scope'],
                state='inconclusive', gaps=gaps, corresponding_refs=[]))
    for row in rows:
        kind = 'runtime' if row['origin'] == 'reviewed_owner_source' else 'source'
        # Matching neither upgrades evidence nor establishes reachability. A
        # different scope/build/identity/context is never silently joined.
        if row['gaps'] == ['control_verification_missing']:
            for other in rows:
                if (other['origin'] != f'reviewed_owner_{kind}' or other['scope'] != row['scope']
                        or other['gaps'] != ['control_verification_missing']):
                    continue
                if _same_boundary(other, row):
                    if other['evidence_ref'] not in row['corresponding_refs']:
                        row['corresponding_refs'].append(other['evidence_ref'])
        if not row['corresponding_refs']:
            row['gaps'].append(f'{kind}_correspondence_missing')

    specialist_gaps = []
    for family, (method, required) in SPECIALIST_SINKS.items():
        candidates = [row for row in rows if row['boundary']['sink_family'] == family]
        sources = [row for row in candidates if row['origin'] == 'reviewed_owner_source']
        linked_sources = [row for row in sources if not set(row['gaps']) &
                          {'build_unknown', 'build_mismatch', 'source_sink_location_missing'}]
        conflict = any(source['boundary']['reachability'] == 'unreachable'
                       and runtime['origin'] == 'reviewed_owner_runtime'
                       and runtime['boundary']['reachability'] == 'reachable'
                       and not set(runtime['gaps']) & {'build_unknown', 'build_mismatch'}
                       and runtime['boundary']['sink'] == source['boundary']['sink']
                       and _same_boundary(source, runtime)
                       for source in linked_sources for runtime in candidates)
        relevance = ('contradictory_evidence' if conflict else
                     'reviewed_source_relevant' if linked_sources else
                     'source_build_unverified' if sources else
                     'owner_assertion_only' if any(row['origin'] == 'reviewed_owner_assertion' for row in candidates) else
                     'runtime_signal_only' if any(row['origin'] == 'reviewed_owner_runtime' for row in candidates) else
                     'owner_inventory_only' if candidates else 'relevance_unknown')
        refs = []
        for row in candidates:
            if row['evidence_ref'] not in refs:
                refs.append(row['evidence_ref'])
        specialist_gaps.append(dict(family=family,
            queued_method=method if relevance == 'reviewed_source_relevant' else None, relevance=relevance,
            state='not_tested', automatic_execution=False, evidence_refs=refs,
            gaps=['target_method_not_implemented'] + sorted({gap for row in candidates for gap in row['gaps']
                if gap in {'build_unknown', 'build_mismatch', 'reachability_unverified',
                           'source_sink_location_missing', 'source_or_runtime_evidence_missing'}}),
            required_evidence=[required, 'Source/configuration evidence tied to the assessed deployment build',
                               'Authorized bounded runtime or isolated sink experiment with a secure control']))

    discovered, next_after = [], None
    if a.mode == 'greybox':
        from src.greybox_web.models import GreyboxAsset, GreyboxGraphNode
        parameters = (await session.scalars(select(GreyboxAsset).where(
            GreyboxAsset.run_id == run.id, GreyboxAsset.kind == 'parameter')
            .order_by(GreyboxAsset.created_at, GreyboxAsset.id).offset(body.after).limit(101))).all()
        operations = (await session.scalars(select(GreyboxGraphNode).where(
            GreyboxGraphNode.run_id == run.id, GreyboxGraphNode.kind == 'observation',
            GreyboxGraphNode.status == 'recorded', GreyboxGraphNode.key.startswith('api.operation|'))
            .order_by(GreyboxGraphNode.created_at, GreyboxGraphNode.id).offset(body.after).limit(101))).all()
        for row in parameters[:100]:
            discovered.append(dict(id=str(row.id), origin='discovered_parameter',
                key=row.key, in_scope=row.in_scope, state='inconclusive',
                gaps=['source_correspondence_missing', 'context_unknown', 'control_verification_missing']))
        for row in operations[:100]:
            facts = (row.data or {}).get('facts', {})
            discovered.append(dict(id=str(row.id), origin='documented_operation',
                key=row.key, operation={k: facts[k] for k in
                    ('protocol', 'operation_id', 'endpoint', 'method', 'input_fields') if k in facts},
                state='inconclusive', gaps=['runtime_invocation_unverified',
                    'source_correspondence_missing', 'control_verification_missing']))
        if len(parameters) > 100 or len(operations) > 100:
            next_after = body.after + 100
    value = redaction.structured(dict(assessment_id=str(a.id), snapshot_sha256=owner.snapshot_hash(a),
        coverage='partial', automatic_verdicts=False, boundaries=rows, discovered=discovered,
        specialist_gaps=specialist_gaps, next_after=next_after,
        gaps=[f'{kind}_inventory_not_supplied' for kind in ('source', 'runtime')
                                   if kind not in supplied],
        note='Owner inventories remain reviewed assertions about inputs, not verified control results. '
             'Discovery and documentation are incomplete; absence never establishes inapplicability.'))
    reporting.check_size(reporting.packed(value))
    return value
