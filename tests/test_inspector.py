from sentinel_proxy.inspector import inspect_http_payload


def test_detects_bearer_and_email():
    res = inspect_http_payload({"Authorization": "Bearer secret123"}, '{"email":"a@b.com"}')
    types = {r["type"] for r in res}
    assert "bearer_token" in types
    assert "email" in types


def test_clean_payload():
    assert inspect_http_payload({"Content-Type": "application/json"}, '{"ok":true}') == []
