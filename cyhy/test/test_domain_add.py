# built-in python libraries
import imp
import os

# third-party libraries (install with pip)
import mock
from netaddr import IPAddress as ip
import pytest

# local libraries
from common_fixtures import database
from paths import REPO_ROOT

cyhy_domain = imp.load_source(
    "cyhy_domain_add_under_test", os.path.join(REPO_ROOT, "bin", "cyhy-domain")
)

OWNER = "OWNER"

LOOPBACK_DOMAIN = "loopback.gov"
# Resolves to a public address as well as a private one.
MIXED_DOMAIN = "mixed.gov"
PUBLIC_DOMAIN = "public.gov"
RESTRICTED_DOMAIN = "restricted.gov"

# get_ipv4_addresses() is mocked, so nothing is sent to these addresses.
RESOLUTIONS = {
    LOOPBACK_DOMAIN: {ip("127.0.0.1")},
    MIXED_DOMAIN: {ip("8.8.8.8"), ip("10.0.0.1")},
    PUBLIC_DOMAIN: {ip("8.8.8.8")},
    RESTRICTED_DOMAIN: {ip("1.2.3.4")},
}

# What FakeGeoLocDB reports for the addresses in restricted countries.
RESTRICTED_COUNTRIES = {ip("1.2.3.4"): "Russia"}


class FakeGeoLocDB(object):
    """Stands in for GeoLocDB, which needs a MaxMind database installed."""

    # Every address passed to check_restricted_ip() by any instance.
    checked_ips = []

    def check_restricted_ip(self, ip_address):
        FakeGeoLocDB.checked_ips.append(ip_address)
        return RESTRICTED_COUNTRIES.get(ip_address, "")


@pytest.fixture
def owner_request(database):
    for collection in ("hosts", "requests"):
        database[collection].remove()
    request = database.RequestDoc()
    request["_id"] = OWNER
    request["agency"] = {"acronym": OWNER, "name": "Test organization"}
    request["hostnames"] = []
    request.save()
    return database


def run_add(database, domains, allow_non_resolved=False):
    """Call add(), returning its exit code and the owner's hostnames after."""
    del FakeGeoLocDB.checked_ips[:]
    with mock.patch.object(
        cyhy_domain,
        "get_ipv4_addresses",
        side_effect=lambda d: set(RESOLUTIONS.get(d, set())),
    ), mock.patch.object(cyhy_domain, "GeoLocDB", FakeGeoLocDB):
        try:
            cyhy_domain.add(database, OWNER, domains, False, allow_non_resolved)
            exit_code = None
        except SystemExit as e:
            exit_code = e.code
    return exit_code, database.requests.find_one({"_id": OWNER})["hostnames"]


class TestAddSpecialPurposeAddresses:
    def test_public_domain_added(self, owner_request):
        assert run_add(owner_request, [PUBLIC_DOMAIN]) == (None, [PUBLIC_DOMAIN])

    def test_loopback_domain_rejected(self, owner_request, capsys):
        assert run_add(owner_request, [LOOPBACK_DOMAIN]) == (-1, [])
        assert (
            "ERROR - loopback.gov resolves to IP 127.0.0.1 in a special-purpose "
            "range (IPv4 Loopback, IPv4 Reserved)" in capsys.readouterr().out
        )

    def test_mixed_domain_rejected(self, owner_request, capsys):
        assert run_add(owner_request, [MIXED_DOMAIN]) == (-1, [])
        out = capsys.readouterr().out
        assert (
            "ERROR - mixed.gov resolves to IP 10.0.0.1 in a special-purpose "
            "range (IPv4 Private)" in out
        )
        assert "8.8.8.8" not in out

    def test_allow_non_resolved_does_not_override(self, owner_request):
        assert run_add(owner_request, [LOOPBACK_DOMAIN], allow_non_resolved=True) == (
            -1,
            [],
        )

    def test_whole_batch_rejected(self, owner_request):
        assert run_add(owner_request, [PUBLIC_DOMAIN, LOOPBACK_DOMAIN]) == (-1, [])

    def test_listed_in_summary(self, owner_request, capsys):
        run_add(owner_request, [PUBLIC_DOMAIN, LOOPBACK_DOMAIN, MIXED_DOMAIN])
        summary = capsys.readouterr().out.split("=== Summary of domain errors ===")[1]
        assert (
            "\nDomains that resolve to an IP in a special-purpose range:\n"
            "loopback.gov\nmixed.gov\n" in summary
        )


class TestAddRestrictedCountries:
    def test_restricted_domain_rejected(self, owner_request, capsys):
        assert run_add(owner_request, [RESTRICTED_DOMAIN]) == (-1, [])
        assert (
            "ERROR - restricted.gov resolves to IP 1.2.3.4 in a restricted "
            "country (Russia)" in capsys.readouterr().out
        )

    def test_allow_non_resolved_does_not_override(self, owner_request):
        assert run_add(owner_request, [RESTRICTED_DOMAIN], allow_non_resolved=True) == (
            -1,
            [],
        )

    def test_whole_batch_rejected(self, owner_request):
        assert run_add(owner_request, [PUBLIC_DOMAIN, RESTRICTED_DOMAIN]) == (-1, [])

    def test_listed_in_summary(self, owner_request, capsys):
        run_add(owner_request, [PUBLIC_DOMAIN, RESTRICTED_DOMAIN])
        summary = capsys.readouterr().out.split("=== Summary of domain errors ===")[1]
        assert (
            "\nDomains that resolve to an IP in a restricted country:\n"
            "restricted.gov\n" in summary
        )

    def test_special_addresses_not_geolocated(self, owner_request):
        run_add(owner_request, [LOOPBACK_DOMAIN, PUBLIC_DOMAIN])
        assert FakeGeoLocDB.checked_ips == [ip("8.8.8.8")]
