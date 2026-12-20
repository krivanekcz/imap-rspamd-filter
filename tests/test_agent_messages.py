"""Header decoding, sender IP / HELO detection, origin summary, rspamd headers."""
from email import message_from_bytes

import pytest

from fake_imap import make_msg

SEZNAM = "from mx1.seznam.cz (mx1.seznam.cz [10.0.0.5]) by imap.seznam.cz with LMTP; Fri, 18 Dec 2026 10:00:00 +0100"
SENDER = ("from mail.shop.example (mail.shop.example [185.181.177.65]) by mx1.seznam.cz "
          "with ESMTPS; Fri, 18 Dec 2026 10:00:00 +0100")


def msg(**kw):
    return message_from_bytes(make_msg("Hi", **kw))


def test_decode_hdr(agent):
    assert agent._decode_hdr(None) == ""
    assert agent._decode_hdr("Plain text") == "Plain text"
    assert agent._decode_hdr("=?utf-8?q?P=C5=99=C3=ADli=C5=A1_=C5=BElu=C5=A5ou=C4=8Dk=C3=BD?=") == "Příliš žluťoučký"
    assert agent._decode_hdr("=?iso-8859-2?q?=BElu=BBou=E8k=FD?=") == "žluťoučký"
    # Unknown charset: fall back to UTF-8 instead of failing.
    assert agent._decode_hdr("=?x-made-up?q?abc?=") == "abc"


def test_external_hop_skips_private_and_finds_sender(agent):
    assert agent.external_hop(msg(received=[SEZNAM, SENDER])) == ("185.181.177.65", "mail.shop.example")


def test_external_hop_prefers_helo(agent):
    hop = agent.external_hop(msg(received=["from [77.75.78.1] (helo=mx.real.example) by mx1.seznam.cz; Fri"]))
    assert hop == ("77.75.78.1", "mx.real.example")


def test_external_hop_ipv6(agent):
    hop = agent.external_hop(msg(received=["from mx.v6.example (mx.v6.example [IPv6:2a00:1450:4864::1]) by mx"]))
    assert hop == ("2a00:1450:4864::1", "mx.v6.example")


def test_external_hop_ignores_by_part_and_non_from_lines(agent):
    lines = ["by mx1.seznam.cz (Postfix) id 1234; Fri",   # no "from": skipped
             "from localhost (localhost [127.0.0.1]) by mx (8.8.8.8); Fri"]   # IP only in the "by" part
    assert agent.external_hop(msg(received=lines)) is None
    assert agent.external_hop(msg()) is None


def test_external_hop_skips_trusted_relays(load_agent):
    agent = load_agent(TRUSTED_RELAYS="185.181.177.0/24")
    relay = "from relay.seznam.cz (relay.seznam.cz [77.75.78.1]) by mx; Fri"
    assert agent.external_hop(msg(received=[SENDER, relay])) == ("77.75.78.1", "relay.seznam.cz")


@pytest.mark.parametrize("received,expected", [
    # Postfix: from HELO (RDNS [IP])
    ("from bulk.example (mta7.esp.example [185.181.177.65]) by mx", ("bulk.example", "mta7.esp.example")),
    # Gmail writes the looked-up name with a trailing dot
    ("from mail.shop.example (mail-sor-f41.google.com. [209.85.220.41]) by mx.google.com",
     ("mail.shop.example", "mail-sor-f41.google.com")),
    # no reverse DNS
    ("from Laptop.local (unknown [185.181.177.65]) by mx", ("laptop.local", None)),
    # Exim: from RDNS ([IP] helo=HELO)
    ("from mta.esp.example ([185.181.177.65] helo=bulk.example) by mx", ("bulk.example", "mta.esp.example")),
    # bare IP, no names at all
    ("from [185.181.177.65] by mx", (None, None)),
])
def test_sending_server_names(agent, received, expected):
    hop = agent.sending_server(msg(received=[SEZNAM, received]))
    assert (hop["helo"], hop["rdns"]) == expected


def test_message_origin(agent):
    options = {"DKIM_TRACE": ["shop.example:+", "esp.example:-"],
               "ASN": ["asn:15169", "ipnet:185.181.176.0/22", "country:US"],
               "R_DKIM_ALIGNED": []}
    o = agent.message_origin(msg(received=[SENDER]), options)
    assert o == {"ip": "185.181.177.65", "helo": "mail.shop.example", "rdns": "mail.shop.example",
                 "asn": "15169", "dkim": "valid", "dkim_detail": "shop.example:+, esp.example:-",
                 "dkim_aligned": 1, "spf": "unchecked", "dmarc": None, "mailer": None, "newsletter": 0,
                 "list_unsub": None, "reply_to": None}


def test_message_traits(load_agent):
    agent = load_agent(RSPAMD_PASS_IP="true")
    m = msg(headers={"X-Mailer": "PHPMailer 5.1 (phpmailer.sourceforge.net)",
                     "List-Unsubscribe": "<https://esp.example/u/1>,\r\n <mailto:u@esp.example>",
                     "Reply-To": "Support <Help@Other.Example>"})
    t = agent.message_traits(m, {"R_SPF_SOFTFAIL": [], "DMARC_POLICY_REJECT": [], "DMARC_NA": []})
    assert t == {"spf": "softfail", "dmarc": "fail", "mailer": "PHPMailer 5.1 (phpmailer.sourceforge.net)",
                 "newsletter": 1, "list_unsub": "<https://esp.example/u/1>, <mailto:u@esp.example>",
                 "reply_to": "help@other.example"}


def test_message_traits_user_agent_list_id_and_unchecked_spf(agent):
    t = agent.message_traits(msg(headers={"User-Agent": "Thunderbird 128", "List-Id": "<club.lists.example>"}),
                             {"R_SPF_NA": [], "DMARC_POLICY_ALLOW": []})
    assert (t["spf"], t["dmarc"], t["mailer"], t["newsletter"]) == ("unchecked", "pass", "Thunderbird 128", 1)
    assert agent.message_traits(msg(), {})["newsletter"] == 0


def test_spf_unchecked_without_envelope_sender(load_agent):
    agent = load_agent(RSPAMD_PASS_IP="true")
    sent = ["from mail.shop.example (mail.shop.example [185.181.177.65]) by mx1.seznam.cz; Fri"]
    no_spf = {"R_SPF_NA": ["no SPF record"]}
    # seznam.cz: IP known, but no Return-Path, so only HELO could be tested
    assert agent.message_traits(msg(received=sent), no_spf)["spf"] == "unchecked"
    # with an envelope sender, "no record" is a real answer
    with_env = msg(received=sent, headers={"Return-Path": "<bounce@shop.example>"})
    assert agent.message_traits(with_env, no_spf)["spf"] == "none"
    assert agent.message_traits(with_env, {"R_SPF_ALLOW": []})["spf"] == "pass"
    # a real verdict is kept even without Return-Path
    assert agent.message_traits(msg(received=sent), {"R_SPF_FAIL": []})["spf"] == "fail"


def test_message_origin_dkim_states(agent):
    def dkim(*trace):
        return agent.message_origin(msg(), {"DKIM_TRACE": list(trace)})["dkim"]
    assert dkim("a.example:-") == "invalid"
    assert dkim("a.example:?") == "error"
    assert dkim("a.example:~") == "error"
    assert dkim() == "none"
    o = agent.message_origin(msg(), {})
    assert (o["ip"], o["asn"], o["dkim_detail"], o["dkim_aligned"]) == (None, None, None, 0)


def test_rspamd_headers(agent):
    m = msg(headers={"Return-Path": "<bounce@shop.example>", "Delivered-To": "me@test.local"},
            received=[SENDER])
    assert agent.rspamd_headers(m) == {"From": "bounce@shop.example", "Rcpt": "me@test.local"}
    # No recipient header: the mailbox address stands in.
    assert agent.rspamd_headers(msg()) == {"Rcpt": "user@test.local"}


def test_rspamd_headers_pass_ip(load_agent):
    agent = load_agent(RSPAMD_PASS_IP="true")
    h = agent.rspamd_headers(msg(received=[SEZNAM, SENDER]))
    assert h["IP"] == "185.181.177.65" and h["Helo"] == "mail.shop.example"
