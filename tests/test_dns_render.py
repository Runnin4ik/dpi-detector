from io import StringIO

import pytest
from rich.console import Console

from core.dns import render


@pytest.mark.parametrize("suffix", ["ENDMARK", "[lab]", "[/lab]"])
def test_long_resolver_label_fits_terminal(monkeypatch, suffix):
    output = StringIO()
    monkeypatch.setattr(render, "console", Console(file=output, width=85, record=True))
    render.render_dns_availability_results(
        allowed=["example.org"],
        forbidden=[],
        raw={("udp", "1.1.1.1", "test"): {"example.org": 1.0}},
        fail_reasons={},
        doh_answers={},
        udp_answers={},
        dot_answers={},
        egress={("egress", "1.1.1.1", "test"): "8.8.8.8"},
        org_names={"8.8.8.8": "A very long resolver organization name " * 5 + suffix},
        all_names=["test"],
        doh_servers=[],
        udp_servers=[("1.1.1.1", "test", 53)],
        dot_servers=[],
        doh_by_name={},
        udp_by_name={"test": ["1.1.1.1"]},
        dot_by_name={},
    )
    text = output.getvalue()
    assert suffix in text
    assert "…" not in text
    assert all(len(line) <= 85 for line in text.splitlines())
