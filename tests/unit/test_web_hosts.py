from fixture_runs import CATALOG, make_run
from starlette.testclient import TestClient
from test_monitor import DEAD, UP, FakeProber

from solomon.monitor.hosts import load_hosts, save_hosts, validate
from solomon.monitor.service import MonitorService
from solomon.service import ScanService
from solomon.store.db import HistoryStore
from solomon.web.app import CSRF_HEADER, create_app

TOKEN = "token-de-teste"
ORIGIN = "http://testserver"
ROUTER = validate("Roteador", "192.168.0.1", 100)
NOTEBOOK = validate("Notebook-sala", "192.168.0.23", 100)


def build(tmp_path, hosts=(ROUTER, NOTEBOOK), script=None, cycles=0, monitoring=True):
    store = HistoryStore(":memory:")
    store.save_run(make_run("FAIL"))
    path = tmp_path / "hosts.toml"
    save_hosts(path, list(hosts))
    monitor = None
    if monitoring:
        monitor = MonitorService(
            store, FakeProber(script or {h.address: [UP] for h in hosts}), path
        )
        for _ in range(cycles):
            monitor.cycle()
    app = create_app(
        store,
        ScanService(store, lambda: make_run("OK")),
        CATALOG,
        TOKEN,
        allowed_hosts=("testserver",),
        allowed_origins=(ORIGIN,),
        monitor=monitor,
    )
    client = TestClient(app, base_url=ORIGIN)
    assert client.get(f"/?token={TOKEN}", follow_redirects=False).status_code == 303
    csrf = client.get("/").text.split('name="csrf" content="')[1].split('"')[0]
    return client, csrf, path, store


def test_hosts_pages_require_session(tmp_path):
    client, _, _, _ = build(tmp_path)
    client.cookies.clear()
    assert client.get("/hosts").status_code == 401
    assert client.get("/hosts/192.168.0.1").status_code == 401


def test_overview_shows_host_cards(tmp_path):
    client, _, _, _ = build(tmp_path, cycles=1)
    html = client.get("/").text
    assert "HOSTS MONITORADOS" in html
    assert "Roteador" in html and "Notebook-sala" in html
    assert "2 / 2 RESPONDENDO" in html
    assert "LATÊNCIA · ROTEADOR · 24 H" in html


def test_notebook_down_shows_network_alert(tmp_path):
    script = {ROUTER.address: [UP], NOTEBOOK.address: [DEAD]}
    client, _, _, store = build(tmp_path, script=script, cycles=3)
    assert len(store.open_alerts()) == 1
    overview = client.get("/").text
    assert "Notebook-sala parou de responder ao ping" in overview
    assert "SEM RESPOSTA" in overview
    detail = client.get("/hosts/192.168.0.23").text
    assert "ABERTO" in detail and "SEM RESPOSTA" in detail


def test_host_detail_and_windows(tmp_path):
    client, _, _, _ = build(tmp_path, cycles=2)
    html = client.get("/hosts/192.168.0.1").text
    assert "LATÊNCIA AGORA" in html and "DISPONIBILIDADE" in html
    assert 'class="threshold"' in html and "gatilho 100 ms" in html
    assert client.get("/hosts/192.168.0.1?janela=7d").status_code == 200
    assert "não está na lista" in client.get("/hosts/10.9.9.9").text


def test_empty_hosts_page(tmp_path):
    client, _, _, _ = build(tmp_path, hosts=())
    html = client.get("/hosts").text
    assert "ADICIONAR HOST" in html and "Adicione o primeiro host" in html


def test_add_host_api(tmp_path):
    client, csrf, path, _ = build(tmp_path)
    body = {"name": "Impressora", "address": "192.168.0.40", "latency_ms": 50}
    assert client.post("/api/hosts", json=body).status_code == 403
    ok = client.post("/api/hosts", json=body, headers={CSRF_HEADER: csrf, "origin": ORIGIN})
    assert ok.status_code == 201 and ok.json() == {"address": "192.168.0.40"}
    assert [h.address for h in load_hosts(path)][-1] == "192.168.0.40"
    again = client.post("/api/hosts", json=body, headers={CSRF_HEADER: csrf})
    assert again.status_code == 400 and "já está" in again.json()["error"]


def test_add_host_rejects_bad_input(tmp_path):
    client, csrf, path, _ = build(tmp_path)
    for body in (
        {"name": "<script>", "address": "192.168.0.50"},
        {"name": "ok", "address": "evil host; rm"},
        {"name": "ok", "address": "192.168.0.50", "latency_ms": "x"},
        ["not", "an", "object"],
    ):
        response = client.post("/api/hosts", json=body, headers={CSRF_HEADER: csrf})
        assert response.status_code == 400, body
    assert len(load_hosts(path)) == 2


def test_remove_host_api(tmp_path):
    client, csrf, path, _ = build(tmp_path)
    body = {"address": "192.168.0.23"}
    assert client.post("/api/hosts/remover", json=body).status_code == 403
    ok = client.post("/api/hosts/remover", json=body, headers={CSRF_HEADER: csrf})
    assert ok.status_code == 200
    assert [h.address for h in load_hosts(path)] == ["192.168.0.1"]
    missing = client.post("/api/hosts/remover", json=body, headers={CSRF_HEADER: csrf})
    assert missing.status_code == 400


def test_host_api_without_monitoring(tmp_path):
    client, csrf, _, _ = build(tmp_path, monitoring=False)
    body = {"name": "x", "address": "10.0.0.1"}
    assert client.post("/api/hosts", json=body, headers={CSRF_HEADER: csrf}).status_code == 409
    assert "Monitoramento desligado" in client.get("/").text
