import io
import json
import urllib.error

import pytest

from tronverify.providers import Provider


def test_transient_error_retries_and_does_not_send_key_to_custom_provider(monkeypatch):
    monkeypatch.setenv("TRONGRID_API_KEY", "SyntheticSecretOnly")
    monkeypatch.setattr("tronverify.providers.time.sleep", lambda _: None)
    provider = Provider("https://custom.example", attempts=3)
    calls = []

    def open_request(request, timeout):
        calls.append(request)
        if len(calls) < 3:
            raise urllib.error.HTTPError(request.full_url, 429, "Rate limit", {}, None)
        return io.BytesIO(json.dumps({"data": []}).encode())

    monkeypatch.setattr(provider.opener, "open", open_request)
    assert provider.request("/walletsolidity/gettransactionbyid", {"value": "0" * 64}) == {"data": []}
    assert len(calls) == 3
    assert all("tron-pro-api-key" not in {k.lower() for k in r.headers} for r in calls)


def test_auth_error_does_not_retry(monkeypatch):
    provider = Provider(attempts=3)
    calls = []

    def fail(request, timeout):
        calls.append(request)
        raise urllib.error.HTTPError(request.full_url, 401, "Unauthorized", {}, None)

    monkeypatch.setattr(provider.opener, "open", fail)
    with pytest.raises(ValueError, match="401"):
        provider.request("/walletsolidity/gettransactionbyid", {"value": "0" * 64})
    assert len(calls) == 1
