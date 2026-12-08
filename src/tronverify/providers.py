"""Configured read-only providers with bounded retries and explicit provenance."""

import hashlib
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

from .crypto import canonical
from .tron import API, USDT, TronClient, clean_txid, inspect_transaction


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Provider(TronClient):
    def __init__(self, base_url=API, api_key=None, name="TronGrid", attempts=3, timeout=8):
        super().__init__()
        parsed = urllib.parse.urlsplit(base_url)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
            or parsed.path not in ("", "/")
        ):
            raise ValueError("Provider must be an HTTPS origin without credentials or a path")
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.name = name
        self.attempts = max(1, min(attempts, 3))
        self.timeout = max(1, min(timeout, 12))
        self.opener = urllib.request.build_opener(NoRedirect())

    def request(self, path, payload=None):
        if not path.startswith(("/walletsolidity/", "/v1/accounts/")):
            raise ValueError("Unsupported read-only API endpoint")
        key = (
            self.api_key
            if self.api_key is not None
            else (os.environ.get("TRONGRID_API_KEY") if self.base_url == API else None)
        )
        headers = {"Content-Type": "application/json", "User-Agent": "TRON-Verify/0.3"}
        if key:
            headers["TRON-PRO-API-KEY"] = key
        request = urllib.request.Request(
            self.base_url + path, data=canonical(payload) if payload is not None else None, headers=headers
        )
        for attempt in range(self.attempts):
            try:
                with self.lock:
                    delay = 0.3 - (time.monotonic() - self.last_request)
                    if delay > 0:
                        time.sleep(delay)
                    self.last_request = time.monotonic()
                with self.opener.open(request, timeout=self.timeout) as response:
                    raw = response.read(2 * 1024 * 1024 + 1)
                if len(raw) > 2 * 1024 * 1024:
                    raise ValueError("Provider response exceeds 2 MiB")
                value = json.loads(raw)
                if not isinstance(value, dict) or value.get("Error") or value.get("success") is False:
                    raise ValueError("Provider returned invalid data")
                return value
            except urllib.error.HTTPError as exc:
                retry = exc.code in (429, 500, 502, 503, 504)
                message = f"{self.name}: HTTP {exc.code}; no new payment result"
                if not retry or attempt + 1 == self.attempts:
                    raise ValueError(message) from None
            except (urllib.error.URLError, TimeoutError, OSError):
                if attempt + 1 == self.attempts:
                    raise ValueError(f"{self.name}: connection failed; payment status remains unknown") from None
            time.sleep(min(2**attempt, 4))

    def lookup(self, txid):
        txid = clean_txid(txid)
        tx = self.request("/walletsolidity/gettransactionbyid", {"value": txid})
        info = self.request("/walletsolidity/gettransactioninfobyid", {"value": txid})
        result = inspect_transaction(txid, tx, info)
        result["source"] = self.base_url
        result["provider_name"] = self.name
        result["message"] = (
            f"Confirmed provider observation from {self.name}; not an independent consensus proof."
            if result["status"] == "confirmed"
            else result.get("message", "No confirmed result")
        )
        return result

    def candidates(self, invoice):
        # Scan from the oldest returned page and report truncation explicitly.
        query = {
            "only_confirmed": "true",
            "only_to": "true",
            "limit": 50,
            "min_timestamp": invoice["created_ms"],
            "order_by": "block_timestamp,desc",
        }
        suffix = "/trc20" if invoice["asset"] == "USDT" else ""
        if suffix:
            query["contract_address"] = USDT
        ids = []
        self.last_scan_truncated = False
        for _ in range(3):
            response = self.request(
                f"/v1/accounts/{invoice['recipient']}/transactions{suffix}?" + urllib.parse.urlencode(query)
            )
            for item in response.get("data", []):
                if suffix and (
                    item.get("to") != invoice["recipient"] or item.get("token_info", {}).get("address") != USDT
                ):
                    continue
                txid = item.get("transaction_id" if suffix else "txID", "")
                try:
                    txid = clean_txid(txid)
                except ValueError:
                    continue
                if txid not in ids:
                    ids.append(txid)
            fingerprint = response.get("meta", {}).get("fingerprint")
            if not fingerprint:
                return list(reversed(ids))
            query["fingerprint"] = fingerprint
        self.last_scan_truncated = True
        return list(reversed(ids))


class ComparedProviders:
    def __init__(self, primary, secondary):
        if primary.base_url == secondary.base_url:
            raise ValueError("Comparison requires two different provider origins")
        self.primary, self.secondary = primary, secondary

    def candidates(self, invoice):
        values = self.primary.candidates(invoice)
        self.last_scan_truncated = getattr(self.primary, "last_scan_truncated", False)
        return values

    def lookup(self, txid):
        results, errors = [], []
        for provider in (self.primary, self.secondary):
            try:
                results.append(provider.lookup(txid))
            except ValueError as exc:
                errors.append(str(exc))
        if not results:
            raise ValueError("; ".join(errors))
        keys = (
            "txid",
            "network",
            "status",
            "solidified",
            "block",
            "block_timestamp",
            "transfers",
            "raw_data_sha256",
            "fee_sun",
            "energy",
            "bandwidth",
        )
        digests = [hashlib.sha256(canonical({k: r.get(k) for k in keys})).hexdigest() for r in results]
        result = dict(results[0])
        result["sources"] = [{"source": r["source"], "digest": digest} for r, digest in zip(results, digests)]
        result["provider_errors"] = errors
        result["comparison"] = "unavailable" if errors else "agree" if len(set(digests)) == 1 else "disagree"
        if result["comparison"] != "agree":
            result["status"] = "unknown"
            result["solidified"] = False
            result["message"] = "Providers disagree or comparison is unavailable. Automatic settlement paused."
        return result
