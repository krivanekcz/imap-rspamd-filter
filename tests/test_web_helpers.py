"""Small dashboard helpers."""
import pytest


@pytest.fixture
def mod(web):
    return web[0]


def test_demux(mod):
    raw = bytes([1, 0, 0, 0, 0, 0, 0, 6]) + b"a\nb c\n" + bytes([2, 0, 0, 0, 0, 0, 0, 4]) + b"err\n"
    assert mod._demux(raw) == [("stdout", "a"), ("stdout", "b c"), ("stderr", "err")]
    assert mod._demux(b"plain tty\nlines\n") == [("stdout", "plain tty"), ("stdout", "lines")]
    assert mod._demux(b"") == []


def test_parse_ts(mod):
    assert mod._parse_ts("1970-01-01T00:00:01Z") == 1_000_000_000
    assert mod._parse_ts("1970-01-01T00:00:01.5Z") == 1_500_000_000     # Docker trims zeros
    assert mod._parse_ts("1970-01-01T00:00:01.000000007Z") == 1_000_000_007
    with pytest.raises(ValueError):
        mod._parse_ts("garbage")


def test_parse_symbols(mod):
    assert mod.parse_symbols("A:1.5, B:-0.2, C") == [("A", 1.5), ("B", -0.2), ("C", None)]
    assert mod.parse_symbols(None) == [] and mod.parse_symbols("") == []
    assert "<b>+1.5</b>" in mod.symbol_chips("A:1.5") and "<script>" not in mod.symbol_chips("<script>:1")


@pytest.mark.parametrize("sender,expected", [
    ("Shop <News@Shop.Example>", ("news@shop.example", "shop.example")),
    ("plain@mail.example", ("plain@mail.example", "mail.example")),
    ("Nobody", ("", "")),
    ("x <a@b>", ("", "")),
    (None, ("", "")),
])
def test_sender_parts(mod, sender, expected):
    assert mod.sender_parts(sender) == expected


def test_country_and_flag(mod):
    for ip in (None, "", "10.1.2.3", "127.0.0.1", "not-an-ip"):
        assert mod.country_of(ip) is None
    assert mod.flag("CZ") == "\U0001F1E8\U0001F1FF"


def test_fmt_uptime(mod):
    assert mod.fmt_uptime(59) == "0m"
    assert mod.fmt_uptime(3700) == "1h 1m"
    assert mod.fmt_uptime(2 * 86400 + 7200) == "2d 2h"
    assert mod.fmt_uptime(None) == "?"
