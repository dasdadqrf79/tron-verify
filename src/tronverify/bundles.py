"""Bounded ZIP evidence bundles. No extraction and no network in verification."""

import hashlib
import io
import json
from zipfile import ZIP_DEFLATED, BadZipFile, ZipFile

from .cash_crypto import iso_now, sign_document, verify_document
from .crypto import canonical

MAX_BYTES = 4 * 1024 * 1024
MAX_ENTRIES = 64


def strict_json(raw):
    def pairs(items):
        value = {}
        for key, item in items:
            if key in value:
                raise ValueError("Duplicate JSON key")
            value[key] = item
        return value

    def constant(_):
        raise ValueError("Non-finite JSON value")

    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def make_bundle(invoice, observations, authority):
    invoice_id = invoice["body"]["id"]
    observations = [d for d in observations if d["body"].get("invoice_id") == invoice_id]
    if len(observations) > MAX_ENTRIES - 2:
        raise ValueError("Bundle contains too many observations; export a smaller history")
    files = {"invoice.json": canonical(invoice)}
    for i, document in enumerate(observations):
        files[f"observation-{i:03}.json"] = canonical(document)
    manifest = {
        "kind": "evidence-bundle",
        "format": 1,
        "invoice_id": invoice_id,
        "network": invoice["body"]["network"],
        "created_at": iso_now(),
        "files": {name: hashlib.sha256(raw).hexdigest() for name, raw in files.items()},
        "scope": "Signed local evidence of provider observations. Not independent TRON consensus or block inclusion proof.",
    }
    files["manifest.json"] = canonical(sign_document(manifest, authority))
    if sum(map(len, files.values())) > MAX_BYTES:
        raise ValueError("Bundle exceeds 4 MiB")
    output = io.BytesIO()
    with ZipFile(output, "w", ZIP_DEFLATED, compresslevel=9) as archive:
        for name, raw in sorted(files.items()):
            archive.writestr(name, raw)
    return output.getvalue()


def read_bundle(blob):
    if not isinstance(blob, bytes) or len(blob) > MAX_BYTES:
        raise ValueError("Bundle exceeds 4 MiB")
    try:
        with ZipFile(io.BytesIO(blob)) as archive:
            entries = archive.infolist()
            if not 2 <= len(entries) <= MAX_ENTRIES or len({e.filename for e in entries}) != len(entries):
                raise ValueError("Invalid or duplicated bundle entries")
            if sum(e.file_size for e in entries) > MAX_BYTES:
                raise ValueError("Expanded bundle exceeds 4 MiB")
            if any(e.is_dir() or e.flag_bits & 1 or "/" in e.filename or "\\" in e.filename for e in entries):
                raise ValueError("Invalid bundle path or encryption")
            files = {}
            for entry in entries:
                with archive.open(entry) as stream:
                    files[entry.filename] = stream.read(MAX_BYTES + 1)
                if len(files[entry.filename]) != entry.file_size:
                    raise ValueError("Invalid bundle size")
            return files
    except BadZipFile as exc:
        raise ValueError("Invalid ZIP bundle") from exc


def verify_bundle(blob, trusted_root, revoked=()):
    try:
        files = read_bundle(blob)
        manifest = strict_json(files.pop("manifest.json"))
        checked = verify_document(manifest, trusted_root, revoked)
        if not checked["ok"]:
            raise ValueError(checked["error"])
        body = manifest["body"]
        if body.get("kind") != "evidence-bundle" or body.get("format") != 1 or set(body["files"]) != set(files):
            raise ValueError("Unexpected or missing bundle files")
        documents = {}
        for name, raw in files.items():
            if hashlib.sha256(raw).hexdigest() != body["files"][name]:
                raise ValueError(f"File was modified: {name}")
            document = strict_json(raw)
            result = verify_document(document, trusted_root, revoked)
            if not result["ok"]:
                raise ValueError(f"Invalid signature in {name}: {result['error']}")
            documents[name] = document
        invoice = documents.pop("invoice.json")
        if (
            invoice["body"].get("kind") != "invoice"
            or invoice["body"].get("id") != body["invoice_id"]
            or invoice["body"].get("network") != body["network"]
        ):
            raise ValueError("Invoice does not match the manifest")
        digest = hashlib.sha256(canonical(invoice)).hexdigest()
        for name, document in documents.items():
            value = document["body"]
            if (
                not name.startswith("observation-")
                or value.get("kind") != "payment-observation"
                or value.get("invoice_id") != body["invoice_id"]
                or value.get("invoice_sha256") != digest
                or value.get("observation", {}).get("network") != body["network"]
            ):
                raise ValueError("Observation is not bound to this invoice")
        return {
            "ok": True,
            "invoice_id": body["invoice_id"],
            "network": body["network"],
            "observations": len(documents),
            "root_sha256": checked["root_sha256"],
            "scope": "Authenticity and integrity of saved provider observations; not independent chain verification. Certificate validity is checked at verification time. Offline revocation freshness is not established.",
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc) or "Invalid evidence bundle"}
