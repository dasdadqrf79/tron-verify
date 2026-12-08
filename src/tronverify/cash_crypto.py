"""Local document PKI, with explicit trust anchors and domain-separated signatures."""

import base64
import datetime as dt
import hashlib

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.x509.oid import NameOID, ObjectIdentifier

from .crypto import canonical, private_pem

UTC = dt.timezone.utc
DOCUMENT_EKU = ObjectIdentifier("1.3.6.1.4.1.55555.9.1")
DOMAIN = b"TRON-VERIFY-DOCUMENT-V1\x00"


def utcnow():
    return dt.datetime.now(UTC)


def iso_now():
    return utcnow().isoformat(timespec="seconds")


def fingerprint(cert):
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def certificate(cn, key, issuer, issuer_key, ca, path_length, days):
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "TRON Verify Local PKI"),
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
        ]
    )
    b = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer.subject if issuer else subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(utcnow() - dt.timedelta(minutes=5))
        .not_valid_after(utcnow() + dt.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca, path_length), True)
        .add_extension(x509.KeyUsage(True, False, False, False, False, ca, ca, False, False), True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), False)
    )
    if not ca:
        b = b.add_extension(x509.ExtendedKeyUsage([DOCUMENT_EKU]), False)
    return b.sign(issuer_key, None)


def new_authority():
    root_key = mldsa.MLDSA65PrivateKey.generate()
    root = certificate("Document Root CA", root_key, None, root_key, True, 1, 3650)
    inter_key = mldsa.MLDSA65PrivateKey.generate()
    inter = certificate("Document Issuing CA", inter_key, root, root_key, True, 0, 1825)
    key = mldsa.MLDSA65PrivateKey.generate()
    leaf = certificate("Local invoice signer", key, inter, inter_key, False, None, 365)
    return {
        "root": pem(root),
        "intermediate": pem(inter),
        "leaf": pem(leaf),
        "root_key": private_pem(root_key).decode(),
        "intermediate_key": private_pem(inter_key).decode(),
        "leaf_key": private_pem(key).decode(),
        "revoked": [],
    }


def sign_document(body, authority):
    key = serialization.load_pem_private_key(authority["leaf_key"].encode(), None)
    return {
        "schema": "tron-verify-document-v1",
        "algorithm": "ML-DSA-65",
        "body": body,
        "signature": base64.b64encode(key.sign(DOMAIN + canonical(body))).decode(),
        "certificates": {k: authority[k] for k in ("leaf", "intermediate", "root")},
    }


def verify_document(document, trusted_root, revoked=()):
    try:
        if document["schema"] != "tron-verify-document-v1" or document["algorithm"] != "ML-DSA-65":
            raise ValueError("Nieobsługiwany format podpisu")
        certs = {
            k: x509.load_pem_x509_certificate(document["certificates"][k].encode())
            for k in ("root", "intermediate", "leaf")
        }
        anchor = x509.load_pem_x509_certificate(trusted_root.encode())
        if fingerprint(certs["root"]) != fingerprint(anchor):
            raise ValueError("Inny urząd Root CA: brak zaufania")
        root, inter, leaf = (certs[k] for k in ("root", "intermediate", "leaf"))
        for cert in certs.values():
            if not isinstance(cert.public_key(), mldsa.MLDSA65PublicKey):
                raise ValueError("Niewłaściwy algorytm certyfikatu")
            if not cert.not_valid_before_utc <= utcnow() <= cert.not_valid_after_utc:
                raise ValueError("Certyfikat poza okresem ważności")
            if cert.serial_number in revoked:
                raise ValueError("Certyfikat został unieważniony lokalnie")
            allowed = {x509.BasicConstraints.oid, x509.KeyUsage.oid}
            if any(e.critical and e.oid not in allowed for e in cert.extensions):
                raise ValueError("Nieobsługiwane krytyczne rozszerzenie")
        root.verify_directly_issued_by(root)
        inter.verify_directly_issued_by(root)
        leaf.verify_directly_issued_by(inter)
        for cert, depth in ((root, 1), (inter, 0)):
            bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
            ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
            if not bc.ca or bc.path_length != depth or not ku.key_cert_sign:
                raise ValueError("Nieprawidłowe uprawnienia CA")
        if leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            raise ValueError("Certyfikat podpisujący jest CA")
        if not leaf.extensions.get_extension_for_class(x509.KeyUsage).value.digital_signature:
            raise ValueError("Brak uprawnienia do podpisu")
        if DOCUMENT_EKU not in leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value:
            raise ValueError("Niewłaściwe przeznaczenie certyfikatu")
        leaf.public_key().verify(
            base64.b64decode(document["signature"], validate=True), DOMAIN + canonical(document["body"])
        )
        return {
            "ok": True,
            "root_sha256": fingerprint(root),
            "signer": leaf.subject.rfc4514_string(),
            "algorithm": "ML-DSA-65",
            "signature_bytes": 3309,
            "scope": "Integralność i pochodzenie dokumentu względem wskazanego lokalnego Root CA; nie jest to dowód konsensusu TRON ani weryfikacja tożsamości przez publiczny CA.",
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc) or "Podpis nie zgadza się z dokumentem"}


def rotate_signer(authority):
    old = x509.load_pem_x509_certificate(authority["leaf"].encode())
    authority["revoked"].append(old.serial_number)
    inter = x509.load_pem_x509_certificate(authority["intermediate"].encode())
    inter_key = serialization.load_pem_private_key(authority["intermediate_key"].encode(), None)
    key = mldsa.MLDSA65PrivateKey.generate()
    authority["leaf"] = pem(certificate("Local invoice signer", key, inter, inter_key, False, None, 365))
    authority["leaf_key"] = private_pem(key).decode()


def public_identity(authority):
    leaf = x509.load_pem_x509_certificate(authority["leaf"].encode())
    root = x509.load_pem_x509_certificate(authority["root"].encode())
    return {
        "root_sha256": fingerprint(root),
        "leaf_serial": str(leaf.serial_number),
        "valid_until": leaf.not_valid_after_utc.isoformat(),
        "algorithm": "ML-DSA-65",
        "chain": ["Document Root CA", "Document Issuing CA", "Local invoice signer"],
        "revoked_count": len(authority["revoked"]),
    }
