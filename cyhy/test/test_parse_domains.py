# third-party libraries (install with pip)
import pytest

# local libraries
from cyhy.util import util


@pytest.mark.parametrize(
    "domain,expected",
    [
        # Byte strings are UTF-8, as read from a file, the command line, or
        # standard input.
        ("M\xc3\xbcnchen.de", "xn--mnchen-3ya.de"),
        ("zero\xe2\x80\x8bwidth.gov", "zerowidth.gov"),
        (u"M\u00fcnchen.de", "xn--mnchen-3ya.de"),
        (u"zero\u200bwidth.gov", "zerowidth.gov"),
        ("Example.GOV", "example.gov"),
        ("example.gov", "example.gov"),
        ("  example.gov  # a comment", "example.gov"),
    ],
)
def test_valid_domain_converted(domain, expected):
    valid, invalid = util.parse_domains([domain])
    assert (valid, invalid) == ({expected}, set())
    assert type(valid.pop()) is str


def test_spellings_of_one_domain_combined():
    valid, invalid = util.parse_domains(
        [u"zero\u200bwidth.gov", "zero\xe2\x80\x8bwidth.gov", "ZeroWidth.gov"]
    )
    assert (valid, invalid) == ({"zerowidth.gov"}, set())


@pytest.mark.parametrize("domain", ["not a domain", "bad\xff.gov", "example.gov."])
def test_invalid_domain_kept_as_given(domain):
    assert util.parse_domains([domain]) == (set(), {domain})


def test_blank_lines_and_comments_skipped():
    assert util.parse_domains(["", "   ", "# a comment\n"]) == (set(), set())
