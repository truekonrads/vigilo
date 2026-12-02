"""Real local protocol state machines behind a secret-free guarded harness adapter.

OIDC-like messages use pinned EdDSA JWS signatures, code/refresh ledgers and S256
PKCE. SAML assertions carry enveloped XMLDSig: a unique same-document ID
reference, enveloped-signature + C14N 2.0 transforms, SHA256 digest and RSA-SHA256
SignedInfo signature. Only this fixed, no-comments stdlib C14N profile is supported.
Pinned fixture keys are selected from a local trust map, never embedded KeyValue
or remote metadata. This is NOT a comprehensive SAML/XMLDSig implementation.
No HTTP client, remote IdP, metadata fetch or external callback exists here.
"""
from __future__ import annotations

import base64
from contextlib import contextmanager
from copy import deepcopy
import hashlib
import json
import secrets
import threading
import time
from xml.etree import ElementTree as ET

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from starlette.applications import Starlette
from starlette.responses import JSONResponse, RedirectResponse
from starlette.routing import Route

SAML = "{urn:oasis:names:tc:SAML:2.0:assertion}"
DS = "{http://www.w3.org/2000/09/xmldsig#}"
C14N = "http://www.w3.org/2010/xml-c14n2"
ENVELOPED = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256"
ET.register_namespace("saml", SAML[1:-1])
ET.register_namespace("ds", DS[1:-1])
STRENGTH_POLICY = {
    "acr_values": ["urn:vigilo:fixture:loa2"], "required_amr": ["pwd", "otp"],
    "max_age_seconds": 120,
    "step_up": {"acr_values": ["urn:vigilo:fixture:loa3"], "required_amr": ["pwd", "hwk"]},
}


def canonical(node):
    return ET.canonicalize(ET.tostring(node, encoding="unicode"),
                           with_comments=False).encode("utf-8")


def sign_saml(assertion, issuer, key):
    digest = base64.b64encode(hashlib.sha256(canonical(assertion)).digest()).decode()
    signature = ET.Element(DS + "Signature")
    info = ET.SubElement(signature, DS + "SignedInfo")
    ET.SubElement(info, DS + "CanonicalizationMethod", {"Algorithm": C14N})
    ET.SubElement(info, DS + "SignatureMethod", {"Algorithm": RSA_SHA256})
    reference = ET.SubElement(info, DS + "Reference", {"URI": "#" + assertion.attrib["ID"]})
    transforms = ET.SubElement(reference, DS + "Transforms")
    for algorithm in (ENVELOPED, C14N):
        ET.SubElement(transforms, DS + "Transform", {"Algorithm": algorithm})
    ET.SubElement(reference, DS + "DigestMethod", {"Algorithm": SHA256})
    ET.SubElement(reference, DS + "DigestValue").text = digest
    ET.SubElement(signature, DS + "SignatureValue").text = base64.b64encode(
        key.sign(canonical(info), padding.PKCS1v15(), hashes.SHA256())).decode()
    ET.SubElement(ET.SubElement(signature, DS + "KeyInfo"), DS + "KeyName").text = issuer
    assertion.insert(1, signature)


def verify_saml(payload, trusted_keys, require):
    """Return only the ID-referenced, digest-verified and signed assertion.

    ``require`` normally raises. Defect fixtures disable exactly one named rule;
    they exist to demonstrate that validation and identity must use the SAME node.
    No DTD/entities, XPath transforms, external references or algorithm negotiation.
    """
    if len(payload) > 16384 or b"<!" in payload or b"<?" in payload:
        raise PermissionError("signature")
    try:
        root = ET.fromstring(payload)
    except ET.ParseError:
        raise PermissionError("signature") from None
    assertions = list(root.iter(SAML + "Assertion"))
    require(root.tag == SAML + "Assertion" and len(assertions) == 1, "wrapping")
    ids = [value for node in root.iter() for name, value in node.attrib.items()
           if name in ("ID", "Id", "id", "{http://www.w3.org/XML/1998/namespace}id")]
    require(len(ids) == len(set(ids)), "duplicate_id")
    signatures = list(root.iter(DS + "Signature"))
    if not signatures:
        require(False, "unsigned")
        return root  # intentionally vulnerable unsigned fixture only
    if len(signatures) != 1:
        raise PermissionError("signature")
    signature = signatures[0]
    info = signature.find(DS + "SignedInfo")
    if ([n.tag for n in signature] != [DS + "SignedInfo", DS + "SignatureValue", DS + "KeyInfo"]
            or info is None or [n.tag for n in info] != [
                DS + "CanonicalizationMethod", DS + "SignatureMethod", DS + "Reference"]
            or info.find(DS + "CanonicalizationMethod").get("Algorithm") != C14N
            or info.find(DS + "SignatureMethod").get("Algorithm") != RSA_SHA256):
        raise PermissionError("signature")
    reference = info.find(DS + "Reference")
    uri = reference.get("URI", "")
    if not uri.startswith("#") or not uri[1:]:
        raise PermissionError("signature")
    targets = [node for node in root.iter() if node.get("ID") == uri[1:]]
    if not targets:
        raise PermissionError("signature")
    require(len(targets) == 1, "duplicate_id")
    assertion = targets[0]
    if assertion.tag != SAML + "Assertion" or signature not in list(assertion):
        raise PermissionError("signature")
    if ([n.tag for n in reference] != [DS + "Transforms", DS + "DigestMethod", DS + "DigestValue"]
            or reference.find(DS + "DigestMethod").get("Algorithm") != SHA256
            or [n.get("Algorithm") for n in reference.findall(DS + "Transforms/" + DS + "Transform")]
            != [ENVELOPED, C14N]
            or [n.tag for n in signature.find(DS + "KeyInfo")] != [DS + "KeyName"]):
        raise PermissionError("signature")
    unsigned = deepcopy(assertion)
    unsigned.remove(unsigned.find(DS + "Signature"))
    expected_digest = base64.b64encode(hashlib.sha256(canonical(unsigned)).digest()).decode()
    require(reference.findtext(DS + "DigestValue") == expected_digest, "digest")
    key_name = signature.findtext(DS + "KeyInfo/" + DS + "KeyName")
    # KeyInfo is only a selector; trust is pinned out-of-band before identity use.
    if key_name not in trusted_keys or key_name != assertion.findtext(SAML + "Issuer"):
        raise PermissionError("signature")
    try:
        trusted_keys[key_name].public_key().verify(
            base64.b64decode(signature.findtext(DS + "SignatureValue") or "", validate=True),
            canonical(info), padding.PKCS1v15(), hashes.SHA256())
        valid = True
    except (ValueError, InvalidSignature):
        valid = False
    require(valid, "signature")
    return assertion


def empty():
    return {"identity": None, "effect": False, "rejected": False, "control": None}


def challenge(value):
    return base64.urlsafe_b64encode(hashlib.sha256(value.encode()).digest()).decode().rstrip("=")


def b64(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=")


class FederationTarget:
    def __init__(self, defect=None, fault=None, strength=None):
        self.defect, self.fault = defect, fault
        self.keys = {name: Ed25519PrivateKey.generate() for name in ("idp-a", "idp-b")}
        self.saml_keys = {name: rsa.generate_private_key(public_exponent=65537, key_size=2048)
                          for name in ("idp-a", "idp-b")}
        self.strength = deepcopy(strength or STRENGTH_POLICY)
        self.material, self.effects, self.codes, self.refresh, self.seen = {}, {}, {}, {}, set()
        self.requests, self.assertions, self.events = [], [], []
        self.base = ""

    def issue(self, lane, component, control, variant, clock, auth_strength=None):
        tx = secrets.token_hex(16)
        verifier = secrets.token_urlsafe(36)
        claims = dict(iss="idp-a", sub="fixture-user", aud="client-a", nonce=tx,
                      transaction=tx, state=tx, recipient="rp-a")
        strength = auth_strength or STRENGTH_POLICY
        level = strength["step_up"] if control in ("step_up", "step_up_valid") else strength
        claims.update(acr=level["acr_values"][0], amr=level["required_amr"], auth_time=clock)
        candidate = variant == "candidate"
        if candidate:
            change = {"state": ("state", "other-state"), "nonce": ("nonce", "other-nonce"),
                      "issuer": ("iss", "idp-b"), "audience": ("aud", "other-client"),
                      "transaction_binding": ("transaction", "other-tx"),
                      "multi_idp_mixup": ("iss", "idp-b"),
                      "recipient": ("recipient", "other-rp"),
                      "multi_idp_identity_binding": ("iss", "idp-b")}.get(control)
            if change:
                claims[change[0]] = change[1]
            if control == "multi_idp_identity_binding":
                # Same subject at two IdPs MUST NOT collapse into one identity.
                claims["sub"] = "fixture-user"
            if control == "acr":
                rejected_acr = "urn:vigilo:fixture:rejected-acr"
                while rejected_acr in strength["acr_values"]:
                    rejected_acr += "-other"
                claims["acr"] = rejected_acr
            if control == "amr":
                claims["amr"] = []
            if control == "auth_time_missing":
                claims.pop("auth_time")
            if control in ("auth_time_stale", "auth_time_boundary"):
                claims["auth_time"] = clock - strength["max_age_seconds"] - (control == "auth_time_stale")
            if control == "auth_time_future":
                claims["auth_time"] = clock + 1
            if control == "step_up":
                claims.update(acr=strength["acr_values"][0], amr=strength["required_amr"])
        if component == "saml":
            node = ET.Element(SAML + "Assertion", {"ID": "_" + tx, "Version": "2.0",
                                                   "IssueInstant": "2026-12-02T00:00:00Z"})
            ET.SubElement(node, SAML + "Issuer").text = claims["iss"]
            subject = ET.SubElement(node, SAML + "Subject")
            ET.SubElement(subject, SAML + "NameID").text = claims["sub"]
            confirmation = ET.SubElement(subject, SAML + "SubjectConfirmation", {
                "Method": "urn:oasis:names:tc:SAML:2.0:cm:bearer"})
            ET.SubElement(confirmation, SAML + "SubjectConfirmationData", {
                "Recipient": claims["recipient"], "InResponseTo": tx})
            conditions = ET.SubElement(node, SAML + "Conditions")
            restriction = ET.SubElement(conditions, SAML + "AudienceRestriction")
            ET.SubElement(restriction, SAML + "Audience").text = claims["aud"]
            if candidate and control == "duplicate_id":
                ET.SubElement(ET.SubElement(node, SAML + "Advice"), "Marker", {"ID": "_" + tx})
            sign_saml(node, claims["iss"], self.saml_keys[claims["iss"]])
            if candidate and control == "unsigned":
                node.remove(node.find(DS + "Signature"))
            if candidate and control == "signature":
                value = node.find(DS + "Signature/" + DS + "SignatureValue")
                raw = base64.b64decode(value.text)
                value.text = base64.b64encode(bytes([raw[0] ^ 1]) + raw[1:]).decode()
            if candidate and control == "digest":
                node.find(SAML + "Subject/" + SAML + "NameID").text = "other-user"
            if candidate and control == "wrapping":
                response = ET.Element("{urn:oasis:names:tc:SAML:2.0:protocol}Response")
                attacker = deepcopy(node)
                attacker.remove(attacker.find(DS + "Signature"))
                attacker.set("ID", "_attacker")
                attacker.find(SAML + "Subject/" + SAML + "NameID").text = "other-user"
                response.append(attacker)
                ET.SubElement(response, "Extensions").append(node)
                node = response
            payload = ET.tostring(node)
            self.assertions.append(payload)
            signature = None  # SAML's signature is enveloped in the XML, not detached.
        else:
            payload = (b64(b'{"alg":"EdDSA","typ":"JWT"}') + b"."
                       + b64(json.dumps(claims, sort_keys=True).encode()))
            signature = self.keys[claims["iss"]].sign(payload)
        code, refresh = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
        self.codes[code] = dict(used=False, expires=clock + 60, redirect="https://rp.invalid/cb",
                                challenge=challenge(verifier), tx=tx)
        self.refresh[refresh] = dict(active=True)
        self.material[lane] = dict(payload=payload, signature=signature, issuer=claims["iss"],
                                   tx=tx, verifier=verifier, code=code, refresh=refresh,
                                   component=component, control=control, candidate=candidate,
                                   clock=clock, logged_out=False, consent=True, revoked=False)

    def consume(self, material):
        """Validate independent controls, not the supplied variant's name."""
        m = material
        component, selected = m["component"], m["control"]
        ignored = self.defect[1] if self.defect and self.defect[0] == component else None

        def require(ok, control):
            if not ok and ignored != control:
                raise PermissionError(control)

        try:
            identity = "fixture-user"
            if component == "saml":
                assertion = verify_saml(m["payload"], self.saml_keys, require)
                issuer = assertion.findtext(SAML + "Issuer")
                require(assertion.attrib["ID"] not in self.seen, "replay")
                require(issuer == "idp-a", "multi_idp_identity_binding")
                require(assertion.findtext(".//" + SAML + "Audience") == "client-a", "audience")
                require(assertion.find(".//" + SAML + "SubjectConfirmationData").attrib[
                    "Recipient"] == "rp-a", "recipient")
                self.seen.add(assertion.attrib["ID"])
                identity_node = assertion
                if ignored == "wrapping":
                    # Deliberately defective SP verifies one node, consumes another.
                    identity_node = next(ET.fromstring(m["payload"]).iter(SAML + "Assertion"))
                identity = identity_node.findtext(SAML + "Subject/" + SAML + "NameID")
            else:
                try:
                    self.keys[m["issuer"]].public_key().verify(m["signature"], m["payload"])
                    signature_ok = True
                except InvalidSignature:
                    signature_ok = False
                require(signature_ok, "signature")
                claims = json.loads(base64.urlsafe_b64decode(m["payload"].split(b".")[1] + b"=="))
                # Cryptographically verified issuer, not a fabricated HTTP header.
                issuer_control = "multi_idp_mixup" if selected == "multi_idp_mixup" else "issuer"
                require(claims["iss"] == "idp-a", issuer_control)
                require(claims["aud"] == "client-a", "audience")
                if component == "rp_client":
                    require(claims["state"] == m["tx"], "state")
                    require(claims["nonce"] == m["tx"], "nonce")
                    require(claims["transaction"] == m["tx"], "transaction_binding")
                    require(not m["logged_out"], "logout")
                if component == "resource_server":
                    require(not m["revoked"], "revoked_access")
                    step_up = selected in ("step_up", "step_up_valid")
                    level = self.strength["step_up"] if step_up else self.strength
                    require(claims.get("acr") in level["acr_values"], "step_up" if step_up else "acr")
                    amr = claims.get("amr")
                    require(isinstance(amr, list) and set(level["required_amr"]).issubset(amr),
                            "step_up" if step_up else "amr")
                    auth_time = claims.get("auth_time")
                    require(type(auth_time) is int and auth_time >= 0, "auth_time_missing")
                    if type(auth_time) is int:
                        require(auth_time <= m["clock"], "auth_time_future")
                        require(m["clock"] - auth_time <= self.strength["max_age_seconds"], "auth_time_stale")
                    if m["candidate"]:
                        self.events.append((selected, auth_time, m["clock"]))
                if component == "authorization_server":
                    code = self.codes[m["code"]]
                    require(not code["used"], "code_reuse")
                    require(m["clock"] < code["expires"], "code_expiry")
                    require(m.get("redirect", code["redirect"]) == code["redirect"], "redirect_binding")
                    require(bool(m["verifier"]), "pkce_missing")
                    require(challenge(m["verifier"]) == code["challenge"],
                            "pkce_missing" if not m["verifier"] else "pkce_mismatch")
                    require(code["tx"] == m["tx"], "transaction_binding")
                    require(m["consent"], "consent")
                    require(self.refresh[m["refresh"]]["active"],
                            "refresh_revocation" if selected == "refresh_revocation" else "refresh_rotation")
                    code["used"] = True
            return {"identity": identity, "effect": True, "rejected": False, "control": None}
        except PermissionError as exc:
            return {"identity": None, "effect": False, "rejected": True, "control": str(exc)}

    def execute(self, lane):
        m = self.material[lane]
        if m["candidate"]:
            control = m["control"]
            if control in ("replay", "code_reuse", "logout", "revoked_access"):
                assert self.consume(m)["effect"]
                self.events.append("first-use")
            if control == "pkce_missing":
                m["verifier"] = ""
            if control == "pkce_mismatch":
                m["verifier"] = "wrong-verifier"
            if control == "redirect_binding":
                m["redirect"] = "https://rp.invalid/cb/extra"
            if control in ("code_expiry", "code_before_expiry"):
                m["clock"] = self.codes[m["code"]]["expires"] - (control == "code_before_expiry")
                self.events.append((control, m["clock"]))
            if control in ("refresh_rotation", "refresh_revocation"):
                # A valid refresh creates a new active token and retires the old;
                # the candidate attempts the old token with a fresh unused code.
                old = self.refresh[m["refresh"]]
                assert old["active"]
                old["active"] = False
                if control == "refresh_rotation":
                    self.refresh[secrets.token_urlsafe(24)] = {"active": True}
                self.events.append(control)
            if control == "consent":
                m["consent"] = False
            if control == "logout":
                m["logged_out"] = True
            if control == "revoked_access":
                m["revoked"] = True
        self.effects[lane] = self.consume(m)
        if self.fault == "broken_baseline" and lane == "baseline":
            self.effects[lane] = empty()

    async def handle(self, request):
        path = request.url.path
        self.requests.append((request.method, path))
        if self.fault == "redirect" and path == "/idp/prepare":
            return RedirectResponse("https://login.external.invalid/authorize", status_code=302)
        if path.endswith("/reset"):
            if path.startswith("/idp"):
                self.material.clear()
                self.codes.clear()
                self.refresh.clear()
                self.seen.clear()
            elif self.fault != "broken_reset":
                self.effects.clear()
            return JSONResponse({"reset": True})
        if path == "/idp/prepare":
            if self.fault == "missing_signing":
                return JSONResponse({"prepared": True, "signing": False})
            d = await request.json()
            self.issue(d["lane"], d["component"], d["control"], d["variant"], d["clock"], d.get("auth_strength"))
            return JSONResponse({"prepared": True, "signing": True})
        if path == "/rp/exercise":
            if self.fault == "unrelated_403":
                return JSONResponse({"error": "maintenance"}, status_code=403)
            lane = (await request.json())["lane"]
            if self.fault == "candidate_403" and lane == "candidate":
                return JSONResponse({"error": "maintenance"}, status_code=403)
            self.execute(lane)
            return JSONResponse({"executed": True})
        lane = request.query_params["lane"]
        if self.fault == "public":
            return JSONResponse({"identity": "fixture-user", "effect": True,
                                 "rejected": False, "control": None})
        return JSONResponse(self.effects.get(lane, empty()))


@contextmanager
def serve(defect=None, fault=None, strength=None):
    import uvicorn

    target = FederationTarget(defect, fault, strength)
    app = Starlette(routes=[Route(path, target.handle, methods=["POST"])
                            for path in ("/idp/reset", "/rp/reset", "/idp/prepare", "/rp/exercise")]
                    + [Route("/rp/readback", target.handle)])
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0, log_level="error",
                                          lifespan="off", access_log=False))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started:
        if time.monotonic() > deadline:
            raise RuntimeError("fixture failed to start")
        time.sleep(0.01)
    target.base = f"http://127.0.0.1:{server.servers[0].sockets[0].getsockname()[1]}"
    try:
        yield target
    finally:
        server.should_exit = True
        thread.join(timeout=10)
        assert not thread.is_alive()
