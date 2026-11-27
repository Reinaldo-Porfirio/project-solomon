import pytest
from fixture_runs import CATALOG, make_run
from starlette.testclient import TestClient

from solomon.checks.model import CollectorOutput
from solomon.service import ScanService
from solomon.store.db import HistoryStore
from solomon.web.app import CSRF_HEADER, SESSION_COOKIE, create_app

TOKEN = "token-de-teste"
ORIGIN = "http://testserver"


class FakeService(ScanService):
    def __init__(self, store):
        super().__init__(store, lambda: make_run("OK"))
        self.triggered = 0

    def trigger(self):
        self.triggered += 1
        return True


def build(with_runs=True, xss=False):
    store = HistoryStore(":memory:")
    if with_runs:
        store.save_run(make_run("OK"))
        overrides = {}
        if xss:
            overrides["WIN-SHR-001"] = CollectorOutput(
                True, data={"UserShares": ["<script>alert(1)</script>"], "UserShareCount": 1}
            )
        store.save_run(make_run("FAIL", overrides))
    service = FakeService(store)
    app = create_app(
        store,
        service,
        CATALOG,
        TOKEN,
        allowed_hosts=("testserver", "127.0.0.1"),
        allowed_origins=(ORIGIN,),
        platform_label="Windows 11 (teste)",
        privilege_label="usuário padrão",
    )
    return TestClient(app, base_url=ORIGIN), service


def login(client):
    response = client.get(f"/?token={TOKEN}", follow_redirects=False)
    assert response.status_code == 303
    return response


def csrf_of(client):
    html = client.get("/").text
    return html.split('name="csrf" content="')[1].split('"')[0]


@pytest.mark.parametrize("path", ["/", "/seguranca", "/seguranca/WIN-BLK-001", "/api/estado"])
def test_everything_requires_the_session(path):
    client, _ = build()
    assert client.get(path).status_code == 401


def test_wrong_token_is_refused():
    client, _ = build()
    assert client.get("/?token=errado", follow_redirects=False).status_code == 401


def test_token_sets_strict_httponly_cookie_and_leaves_the_url():
    client, _ = build()
    response = login(client)
    assert response.headers["location"] == "/"
    cookie = response.headers["set-cookie"].lower()
    assert SESSION_COOKIE in cookie and "httponly" in cookie and "samesite=strict" in cookie
    assert TOKEN not in cookie
    assert client.get("/").status_code == 200


def test_other_hosts_are_rejected_against_dns_rebinding():
    client, _ = build()
    login(client)
    assert client.get("/", headers={"host": "evil.example"}).status_code == 400


def test_security_headers():
    client, _ = build()
    login(client)
    headers = client.get("/").headers
    assert "script-src 'self'" in headers["content-security-policy"]
    assert "frame-ancestors 'none'" in headers["content-security-policy"]
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["referrer-policy"] == "no-referrer"
    assert headers["cache-control"] == "no-store"
    assert client.get("/static/app.css").headers["x-frame-options"] == "DENY"


def test_pages_have_no_inline_scripts_or_styles():
    client, _ = build()
    login(client)
    for path in ("/", "/seguranca/WIN-BLK-001"):
        html = client.get(path).text
        assert "style=" not in html
        assert "<script>" not in html and '<script src="/static/app.js"' in html


def test_overview_shows_score_alerts_and_table():
    client, _ = build()
    login(client)
    html = client.get("/").text
    assert "POSTURA DE SEGURANÇA" in html
    assert "WIN-BLK-001" in html and "ALERTAS ABERTOS" in html
    assert "COBERTURA · 22 DE 22" in html


def test_system_data_is_escaped():
    client, _ = build(xss=True)
    login(client)
    for path in ("/", "/seguranca/WIN-SHR-001"):
        html = client.get(path).text
        assert "<script>alert(1)</script>" not in html
        assert "&lt;script&gt;" in html


def test_security_detail_and_filter():
    client, _ = build()
    login(client)
    html = client.get("/seguranca/WIN-BLK-001?estado=falha").text
    assert "BitLocker na unidade do sistema" in html
    assert "✓ ÍNTEGRA" in html
    assert "Passou de" in html  # OK in the first run, FAIL in the second
    assert client.get("/seguranca/WIN-NOPE-999").status_code == 200
    assert "NÃO ENCONTRADA" in client.get("/seguranca/WIN-NOPE-999").text


def test_empty_history_pages():
    client, _ = build(with_runs=False)
    login(client)
    assert "PRIMEIRA VERIFICAÇÃO" in client.get("/").text
    assert client.get("/seguranca").status_code == 200


def test_state_api():
    client, _ = build()
    login(client)
    data = client.get("/api/estado").json()
    assert data == {"running": False, "last_run_id": 2, "last_error": "", "last_cycle": 0}


def test_scan_requires_csrf_and_same_origin():
    client, service = build()
    login(client)
    token = csrf_of(client)
    assert client.post("/api/verificar").status_code == 403
    assert client.post("/api/verificar", headers={CSRF_HEADER: "errado"}).status_code == 403
    cross = client.post(
        "/api/verificar", headers={CSRF_HEADER: token, "origin": "http://evil.example"}
    )
    assert cross.status_code == 403
    assert service.triggered == 0
    ok = client.post("/api/verificar", headers={CSRF_HEADER: token, "origin": ORIGIN})
    assert ok.status_code == 202 and ok.json() == {"started": True}
    assert service.triggered == 1


def test_scan_requires_session():
    client, service = build()
    assert client.post("/api/verificar", headers={CSRF_HEADER: "x"}).status_code == 401
    assert service.triggered == 0


def test_get_cannot_start_a_scan():
    client, _ = build()
    login(client)
    assert client.get("/api/verificar").status_code == 405
