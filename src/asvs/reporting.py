"""One snapshot per report/export. No writes, inference, or pipeline completion hooks."""
import csv
import html
import io
import json
import re

from fastapi.encoders import jsonable_encoder
from sqlalchemy import select

from src.asvs import service as s
from src.asvs.models import ASVSAssessment
from src.greybox_web import redaction
from src.webapi.acl import is_owner_or_admin, require_run_access

MAX_EXPORT_BYTES = 16 * 1024 * 1024


async def state(session, user, a):
    run = await s.parent(session, user, a.mode, a.run_id or a.greybox_run_id)
    reviewer = True
    if a.mode == 'whitebox':
        reviewer = is_owner_or_admin(user, await require_run_access(session, user, run))
    value = await s.full_state(session, a)
    value['permissions'] = dict(read=True, propose=True, submit_evidence=True,
                                determine=reviewer, review_evidence=reviewer, export=True)
    value['candidate_evidence'] = {
        'url': f'/asvs/assessments/{a.id}/candidates',
        'automatic_verdicts': False,
        'note': 'Findings and report observations are untrusted evidence candidates, not ASVS verdicts.'}
    # Normalize UUID/time values once so report, API and export contracts agree.
    return jsonable_encoder(value)


def markdown_text(value):
    """No HTML, links, images, table breakout, or Markdown instructions from data."""
    value = html.escape(str(value), quote=True)
    value = re.sub(r'([\\`*_{}\[\]()#+.!|>~-])', r'\\\1', value)
    return value.replace('\r', '').replace('\n', '<br>')


def packed(value):
    return json.dumps(jsonable_encoder(value), ensure_ascii=False, separators=(',', ':'))


def check_size(text):
    if len(text.encode('utf-8')) > MAX_EXPORT_BYTES:
        s.reject('Assessment report/export exceeds 16 MiB; inspect immutable history via API', 413)


def combine_report(original, section, asvs):
    if isinstance(asvs, dict) and asvs['context_stale']:
        original = 'Scan report omitted: parent context changed; not combined with this historical snapshot.'
    check_size(original or '')
    text = redaction.body_text(original or '') + '\n\n' + section
    check_size(text)
    return text


def markdown(value):
    a, p = value['assessment'], value['provenance']
    lines = ['## ASVS assessment ' + str(a['id']),
             'Evidence matrix, not certification. Independent scan completion: '
             + markdown_text(packed(value['scan_completion'])),
             'Historical decisions are immutable; stale support is not a current pass or exclusion.',
             'Snapshot: ' + markdown_text(value['snapshot_sha256']),
             'Standard provenance and licensing: ' + markdown_text(packed(p)),
             'Captured scope/build/identities/configuration: ' + markdown_text(packed(a)),
             'Effective totals: ' + markdown_text(packed(value['totals'])),
             f"Selected: {value['selected_count']}; stale: {value['stale_count']}",
             '| Requirement | Full text | Current / historical state | Applicability | Method support | Review / evidence / history |',
             '| --- | --- | --- | --- | --- | --- |']
    for row in value['requirements']:
        cells = [row['requirement_id'], row['text'],
                 packed({k: row[k] for k in ('state', 'accepted_state', 'stale_reasons')}),
                 row['applicability'], packed(row['method_support']), packed(row['history'])]
        lines.append('| ' + ' | '.join(markdown_text(c) for c in cells) + ' |')
    lines.extend(['### Owner evidence immutable history (untrusted text)',
                  markdown_text(packed(value['owner_evidence_history']))])
    text = '\n\n'.join(lines[:8]) + '\n\n' + '\n'.join(lines[8:]) + '\n'
    check_size(text)
    return text


def csv_cell(value):
    value = str(value)
    # Excel/LibreOffice formula prefixes, including whitespace/control bypasses.
    if value.lstrip(' \t\r\n\ufeff').startswith(('=', '+', '-', '@')) or value.startswith(('\t', '\r', '\n')):
        value = "'" + value
    return value


def csv_export(value):
    output = io.StringIO(newline='')
    writer = csv.writer(output, quoting=csv.QUOTE_ALL)
    columns = ['assessment_id', 'snapshot_sha256', 'provenance', 'context',
               'requirement_id', 'text', 'minimum_level', 'state', 'accepted_state',
               'stale', 'stale_reasons', 'applicability', 'method_support', 'revision',
               'history', 'owner_evidence_history', 'totals', 'scan_completion']
    writer.writerow(columns)
    for row in value['requirements']:
        owner = [e for e in value['owner_evidence_history'] if e['requirement_id'] == row['requirement_id']]
        fields = [value['assessment']['id'], value['snapshot_sha256'], packed(value['provenance']),
                  packed(value['assessment'])] + [packed(row[k]) if isinstance(row[k], (dict, list))
                  else row[k] for k in columns[4:15]] + [packed(owner), packed(value['totals']),
                                                         packed(value['scan_completion'])]
        writer.writerow([csv_cell(f) for f in fields])
    return output.getvalue()


async def report_section(session, user, mode, run_id, assessment_id):
    """Explicit snapshot selection; default reports list links, never merge snapshots."""
    column = ASVSAssessment.run_id if mode == 'whitebox' else ASVSAssessment.greybox_run_id
    if assessment_id is not None:
        a, _ = await s.assessment(session, user, assessment_id)
        if a.mode != mode or (a.run_id or a.greybox_run_id) != run_id:
            s.reject('Assessment outside this run', 404)
        value = await state(session, user, a)
        return markdown(value), value
    rows = (await session.scalars(select(ASVSAssessment).where(column == run_id)
                                 .order_by(ASVSAssessment.created_at, ASVSAssessment.id))).all()
    if not rows:
        return '', None
    entries = [{'id': str(a.id), 'selected_level': a.selected_level,
                'url': f'/asvs/assessments/{a.id}',
                'report_query': f'?assessment_id={a.id}'} for a in rows]
    return ('## ASVS opt-in snapshots\n\nSelect one snapshot using assessment_id; '
            'builds/configurations are never combined. Findings are evidence candidates only.\n\n'
            + '\n'.join(f"- {e['id']} (Level {e['selected_level']})" for e in entries)), entries
