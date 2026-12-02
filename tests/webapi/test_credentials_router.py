from __future__ import annotations


class TestCredentials:
    async def test_create_hides_secret(self, client, user_token):
        h = {"Authorization": f"Bearer {user_token}"}
        resp = await client.post("/credentials", headers=h, json={
            "kind": "gitlab_token", "label": "my tok", "secret": "glpat-xyz",
            "gitlab_base_url": "https://gitlab.internal"})
        assert resp.status_code == 201, resp.text
        body = resp.json()
        assert body["has_secret"] is True
        assert "secret" not in body and "secret_enc" not in body

    async def test_list_only_own(self, client, user_token, admin_token):
        hu = {"Authorization": f"Bearer {user_token}"}
        ha = {"Authorization": f"Bearer {admin_token}"}
        await client.post("/credentials", headers=hu, json={
            "kind": "gitlab_token", "label": "u", "secret": "s"})
        await client.post("/credentials", headers=ha, json={
            "kind": "gitlab_token", "label": "a", "secret": "s"})
        got = await client.get("/credentials", headers=hu)
        labels = {c["label"] for c in got.json()}
        assert labels == {"u"}

    async def test_secret_is_encrypted_at_rest(self, client, user_token, session_maker):
        from sqlalchemy import select
        from src.webapi.models import Credential
        h = {"Authorization": f"Bearer {user_token}"}
        await client.post("/credentials", headers=h, json={
            "kind": "gitlab_token", "label": "e", "secret": "glpat-plaintext"})
        async with session_maker() as s:
            row = (await s.scalars(select(Credential))).first()
        assert b"glpat-plaintext" not in row.secret_enc

    async def test_verification_factors_stay_encrypted_and_reach_account_parser(
            self, client, user_token, session_maker):
        import json
        from sqlalchemy import select
        from src.webapi.models import Credential
        from src.webapi.credential_guard import validate_login_credential
        h = {"Authorization": f"Bearer {user_token}"}
        factors = {"otp": "739182", "recovery": "synthetic-recovery-value"}
        secret = json.dumps(dict(user='synthetic-user', password='synthetic-password',
                                 verification_secrets=factors))
        response = await client.post('/credentials', headers=h, json=dict(
            kind='login_account', label='bounded-factor-account', secret=secret))
        assert response.status_code == 201, response.text
        listed = await client.get('/credentials', headers=h)
        for value in factors.values():
            assert value not in response.text and value not in listed.text
        async with session_maker() as s:
            row = await s.scalar(select(Credential).where(Credential.label == 'bounded-factor-account'))
            assert all(value.encode() not in row.secret_enc for value in factors.values())
            parsed = validate_login_credential(row, row.owner_id)
            assert parsed['verification_secrets'] == factors
        for invalid in ({'otp': '12345'}, {'bad-key': '123456'}, {'otp': 123456},
                        {'otp': 'x' * 501}, {f'factor{i}': '123456' for i in range(17)}):
            response = await client.post('/credentials', headers=h, json=dict(
                kind='login_account', label='invalid-factor-account',
                secret=json.dumps(dict(user='u', password='p', verification_secrets=invalid))))
            assert response.status_code == 422
            assert '123456' not in response.text
