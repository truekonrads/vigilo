# DefectDojo on the Vigilo host

DefectDojo runs as a separate Docker Compose project using the unmodified
`~/django-DefectDojo` checkout. The override in `deploy/defectdojo.compose.yml`
binds its HTTP listener to `127.0.0.1:8082`. Tailscale Serve publishes it at
`https://sjpentest.swallow-algol.ts.net:8443/`. Vigilo keeps port 443.

The deployment secrets are in `~/.config/vigilo/defectdojo.env` and the
DefectDojo API token is in `~/.config/vigilo/defectdojo.token`; both are mode
`0600`. Never commit either file. The initial sign-in user is `admin`. To read
its password locally, run:

```bash
sed -n 's/^DD_ADMIN_PASSWORD=//p' ~/.config/vigilo/defectdojo.env
```

Start or update the separate DefectDojo stack without rebuilding Vigilo:

```bash
docker compose --project-name defectdojo \
  --env-file ~/.config/vigilo/defectdojo.env \
  -f ~/django-DefectDojo/docker-compose.yml \
  -f ~/vigilo/deploy/defectdojo.compose.yml up --no-build -d
sudo tailscale serve --bg --https=8443 http://127.0.0.1:8082
```

## Import a completed Vigilo greybox run

The first integration uses DefectDojo's Generic Findings Import JSON parser and
its `/api/v2/reimport-scan/` endpoint. It requires a succeeded run and imports
only findings marked `verified`. It does not write to either application's
database directly. From the Vigilo checkout:

```bash
uv run --python 3.13 --extra webapi python -m scripts.defectdojo_import RUN_UUID \
  --dry-run
uv run --python 3.13 --extra webapi python -m scripts.defectdojo_import RUN_UUID \
  --vigilo-ui-url https://sjpentest.swallow-algol.ts.net
```

The script reads the Vigilo admin login from `.env` and the DefectDojo token
from the protected token file. Override paths with `--vigilo-env` and
`--dojo-token-file` when needed. API endpoints default to host loopback; custom
remote endpoints must use HTTPS. Use `--product-name` to override the default
Vigilo target UUID based product name.

The importer creates a `Vigilo` Product Type, one Product per target, a
`Greybox` Engagement, and a `Vigilo Greybox` Test. Reimporting the same run
updates the same Test and finding. It leaves old findings open
(`close_old_findings=false`) so a later run cannot silently close a finding
that was omitted or not verified. Review stale findings in DefectDojo manually.

## Integration choices

| Option | Assessment |
| --- | --- |
| Generic Findings Import JSON with API token | Implemented. Preserves severity, CWE, evidence, remediation, endpoints and source IDs; works with the unmodified DefectDojo image. |
| Direct `/api/v2/findings/` writes | More control over individual fields and status, but requires mapping and maintaining Product, Engagement, Test and finding lifecycle ourselves. Useful only if the parser cannot represent needed data. |
| Dedicated DefectDojo parser | Best native parser UX, but requires a DefectDojo code change or upstream contribution. Out of scope for the read-only checkout. |

The current script is manual and handles greybox findings only. Scheduled sync,
whitebox mapping, and feedback from DefectDojo triage into Vigilo are future
extensions. A dedicated least-privilege DefectDojo service account would also
reduce the scope of the current admin-owned token.
