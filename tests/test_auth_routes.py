from fastapi.testclient import TestClient
from kubeflight.server import app

c = TestClient(app)


def test_status_reports_no_auth_when_unset(monkeypatch):
    monkeypatch.delenv("KUBEFLIGHT_API_TOKEN", raising=False)
    assert c.get("/api/auth/status").json() == {"auth_required": False, "live_cluster": False}
    assert c.post("/api/auth/check").status_code == 204


def test_status_reports_auth_when_token_set(monkeypatch):
    monkeypatch.setenv("KUBEFLIGHT_API_TOKEN", "s3cret-token")
    assert c.get("/api/auth/status").json() == {"auth_required": True, "live_cluster": False}


def test_check_accepts_only_the_right_bearer(monkeypatch):
    monkeypatch.setenv("KUBEFLIGHT_API_TOKEN", "s3cret-token")
    assert c.post("/api/auth/check").status_code == 401
    assert c.post("/api/auth/check", headers={"authorization": "Bearer nope"}).status_code == 401
    assert c.post("/api/auth/check", headers={"authorization": "Bearer s3cret-token"}).status_code == 204


def test_ui_ships_the_login_and_no_external_assets():
    html = c.get("/").text
    assert "id=\"login\"" in html and "/api/auth/check" in html
    assert "http://" not in html.replace("http://www.w3.org", "") and "cdn" not in html.lower()


def test_logo_is_served_and_the_page_uses_it():
    r = c.get("/favicon.svg")
    assert r.status_code == 200 and r.headers["content-type"].startswith("image/svg+xml")
    assert "<svg" in r.text
    assert "kf-mark" in c.get("/").text


def test_status_reports_live_cluster_only_with_a_token(monkeypatch):
    monkeypatch.setenv("KUBEFLIGHT_LIVE_CLUSTER", "true")
    monkeypatch.delenv("KUBEFLIGHT_API_TOKEN", raising=False)
    assert c.get("/api/auth/status").json()["live_cluster"] is False
    monkeypatch.setenv("KUBEFLIGHT_API_TOKEN", "s3cret-token")
    assert c.get("/api/auth/status").json()["live_cluster"] is True


def test_ui_has_the_token_hint_and_the_new_inputs():
    html = c.get("/").text
    for needle in ("kubectl -n kubeflight get secret kubeflight-auth", "id=\"snapfile\"", "id=\"vals\"", "id=\"gate\""):
        assert needle in html
