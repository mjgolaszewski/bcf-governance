"""GET response ownership precedes every retry decision and callback."""
from email.message import Message
from io import BytesIO
from urllib.error import HTTPError
from urllib.request import Request
import pytest
from bcf_governance.tooling.provider_read import open_provider_get, ProviderReadError

@pytest.mark.parametrize("status", [403, 404, 429, 503])
def test_get_error_body_retired_before_sleep_or_escape(status):
    body = BytesIO(b"failure")
    headers = Message(); headers["Retry-After"] = "0"
    error = HTTPError("https://api.github.com/exact", status, "fixture", headers, body)
    calls = []
    def opener(request, **kwargs):
        calls.append(request)
        raise error
    def sleeper(delay):
        assert body.closed, "HTTP error body remains open during retry delay"
    try:
        with pytest.raises((HTTPError, ProviderReadError)):
            open_provider_get(Request(error.url), timeout=30, opener=opener, sleeper=sleeper)
        assert body.closed
        assert len(calls) == (3 if status in {429, 503} else 1)
    finally:
        error.close()

@pytest.mark.parametrize("value", ["NaN", "Infinity", "-Infinity"])
def test_invalid_retry_after_retires_before_refusal(value):
    body=BytesIO(b"failure"); headers=Message(); headers["Retry-After"]=value
    error=HTTPError("https://api.github.com/exact", 503, "fixture", headers, body)
    calls=[]
    def opener(request, **kwargs):
        calls.append(request); raise error
    def sleeper(delay):
        pytest.fail("invalid retry delay authorized continuation")
    try:
        with pytest.raises(ProviderReadError, match="Retry-After"):
            open_provider_get(Request(error.url), timeout=30, opener=opener, sleeper=sleeper)
        assert len(calls)==1 and body.closed
    finally:
        error.close()
