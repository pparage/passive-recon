# tests/test_smoke.py
import importlib.util, pathlib, pytest
spec = importlib.util.spec_from_file_location(
    "pr", pathlib.Path(__file__).parent.parent / "passive_recon.py")
pr = importlib.util.module_from_spec(spec); spec.loader.exec_module(pr)

@pytest.mark.network
def test_live_scan_com():
    result = pr.scan_domain("cloudflare.com", "smoke", {"passive_only": False})
    assert result["domain"] == "cloudflare.com"
    assert isinstance(result["score"], int)
    assert len(result["findings"]) > 0

@pytest.mark.network
def test_live_scan_lu_passive_only():
    result = pr.scan_domain("luxembourg.lu", "smoke", {"passive_only": True})
    assert any("lu" in f["detail"].lower() or f["category"] == "dns"
               for f in result["findings"])
