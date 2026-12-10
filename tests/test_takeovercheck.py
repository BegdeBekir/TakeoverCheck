"""TakeoverCheck against a fake DNS world and fake HTTP answers (no network, nothing claimed)."""
import json

from fake_recon import FakeResolver, FakeResp

from takeovercheck import _recon as recon
from takeovercheck import cli

ZONE = {
    "example.test": {"A": ["45.33.70.10"], "MX": [(10, "mail.example.test"), (20, "mx-old.retired-provider.test")],
                     "TXT": [["v=spf1 include:_spf.gone-sender.test -all"]]},
    "mail.example.test": {"A": ["45.33.70.25"]},
    "app.example.test": {"CNAME": "contoso-app.azurewebsites.net"},
    "docs.example.test": {"CNAME": "acme.github.io"},
    "acme.github.io": {"A": ["185.199.108.153"]},
    "shop.example.test": {"CNAME": "acme-shop.myshopify.com"},
    "acme-shop.myshopify.com": {"A": ["23.227.38.65"]},
    "ok.example.test": {"CNAME": "fine.github.io"},
    "fine.github.io": {"A": ["185.199.108.153"]},
    "lost.example.test": {"CNAME": "www.expired-domain.test"},
    "legacy.example.test": {"NS": ["ns-12.awsdns-34.com", "ns-56.awsdns-07.net"]},
    "ns-12.awsdns-34.com": {"A": ["205.251.192.12"]},
    "ns-56.awsdns-07.net": {"A": ["205.251.195.56"]},
    "www.example.test": {"A": ["45.33.70.10"]},
}
PAGES = {"docs.example.test": FakeResp(404, "<p><strong>There isn't a GitHub Pages site here.</strong></p>"),
         "shop.example.test": FakeResp(404, "Sorry, this shop is currently unavailable."),
         "ok.example.test": FakeResp(200, "<html>a real site</html>")}


def run(monkeypatch, tmp_path, names, extra=()):
    res = FakeResolver(ZONE, serves={"205.251.192.12": {"other.test"}, "205.251.195.56": {"other.test"}})
    monkeypatch.setattr(recon, "Resolver", lambda *a, **k: res)
    monkeypatch.setattr(cli.Checker, "http", lambda self, name: PAGES.get(name))
    regs = {"expired-domain.test": False, "retired-provider.test": False, "gone-sender.test": False}
    monkeypatch.setattr(recon, "rdap_domain", lambda d, t=15: {"registered": regs.get(d, True)})
    out = tmp_path / "o.json"
    assert cli.main(names + ["-q", "-o", str(out), "--format", "json"] + list(extra)) == 0
    return json.loads(out.read_text())


def test_service_lookup():
    assert cli.service_of("x.s3.amazonaws.com")[0] == "AWS S3"
    assert cli.service_of("a.azurewebsites.net")[0] == "Azure App Service"
    assert cli.service_of("example.com") is None
    assert cli.provider_of("ns-12.awsdns-34.com") == "AWS Route 53"
    assert cli.provider_of("ns1.example.com") == ""


def test_findings(monkeypatch, tmp_path):
    names = ["app.example.test", "docs.example.test", "shop.example.test", "ok.example.test", "lost.example.test",
             "legacy.example.test", "example.test"]
    doc = run(monkeypatch, tmp_path, names)
    by = {}
    for f in doc["findings"]:
        by.setdefault(f["host"], []).append((f["check"], f["severity"]))
    assert ("takeover-cname", "high") in by["app.example.test"]           # Azure NXDOMAIN
    assert ("takeover-cname", "high") in by["docs.example.test"]          # GitHub Pages fingerprint
    assert ("takeover-cname", "medium") in by["shop.example.test"]        # Shopify: edge case
    assert "ok.example.test" not in by
    assert ("takeover-cname-unregistered", "critical") in by["lost.example.test"]
    assert ("takeover-ns", "high") in by["legacy.example.test"]
    assert ("takeover-mx", "high") in by["example.test"]
    assert ("takeover-spf-include", "high") in by["example.test"]
    assert all(r["verdict"] != "ok" for r in doc["results"])


def test_all_lists_clean_names(monkeypatch, tmp_path):
    doc = run(monkeypatch, tmp_path, ["www.example.test", "--all"])
    assert doc["results"][0]["verdict"] == "ok" and not doc["findings"]
