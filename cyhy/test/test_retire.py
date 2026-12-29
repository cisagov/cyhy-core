# built-in python libraries
import contextlib
import imp
import os
from StringIO import StringIO
import sys

# third-party libraries (install with pip)
from netaddr import IPAddress as ip
import pytest

# local libraries
from common_fixtures import database
from cyhy.core.common import DEFAULT_OWNER, TICKET_EVENT
from paths import REPO_ROOT

cyhy_tool = imp.load_source(
    "cyhy_tool_under_test", os.path.join(REPO_ROOT, "bin", "cyhy-tool")
)

OTHER_OWNER = "OTHER"
OWNER = "OWNER"

# Owned by OWNER and attached to a default owner host document.
DOMAIN = "retired.gov"
# Owned by OWNER and attached to a host document in OWNER's network.
NETWORK_DOMAIN = "network.retired.gov"
# Owned by OTHER_OWNER, on the same default owner host document as DOMAIN.
OTHER_DOMAIN = "kept.gov"

DEFAULT_OWNER_IP = ip("8.8.8.8")
NETWORK = "192.0.2.0/30"
NETWORK_IP = ip("192.0.2.1")

SCAN_COLLECTIONS = ("host_scans", "port_scans", "vuln_scans")
ALL_COLLECTIONS = ("hosts", "requests", "tallies", "tickets") + SCAN_COLLECTIONS


def save_request(database, owner, hostnames, networks=()):
    request = database.RequestDoc()
    request["_id"] = owner
    request["agency"] = {"acronym": owner, "name": "Test organization"}
    request["hostnames"] = sorted(hostnames)
    request.add_networks(list(networks))
    request.save()


def save_host(database, ip_address, owner, hostnames):
    host = database.HostDoc()
    host.init(ip_address, owner, [0.0, 0.0], "NETSCAN1")
    host["hostnames"] = hostnames
    host.save()


def save_ticket(database, ip_address, owner, hostname):
    ticket = database.TicketDoc()
    ticket["details"] = {"name": "test finding"}
    ticket["hostname"] = hostname
    ticket["owner"] = owner
    ticket["port"] = 80
    ticket["protocol"] = "tcp"
    ticket["source"] = "test_source"
    ticket["source_id"] = 1
    ticket.ip = ip_address
    ticket.add_event(TICKET_EVENT.OPENED, "test finding detected")
    ticket.save()
    return ticket["_id"]


def save_latest_scans(database, ip_address, owner, hostname):
    for collection in SCAN_COLLECTIONS:
        database[collection].insert(
            {
                "hostname": hostname,
                "ip_int": long(ip_address),
                "latest": True,
                "owner": owner,
            }
        )


@contextlib.contextmanager
def captured_stdout():
    """Redirect stdout, since capsys does not span another fixture's setup."""
    original = sys.stdout
    sys.stdout = StringIO()
    try:
        yield sys.stdout
    finally:
        sys.stdout = original


class Retirement(object):
    """What retire() left behind."""

    def __init__(self, database, tickets):
        self.db = database
        self.tickets = tickets

    def closed_events(self, name):
        ticket = self.db.tickets.find_one({"_id": self.tickets[name]})
        return [
            e["reason"] for e in ticket["events"] if e["action"] == TICKET_EVENT.CLOSED
        ]

    def host(self, ip_address):
        return self.db.hosts.find_one({"_id": long(ip_address)})

    def latest_flags(self, ip_address, hostname):
        return {
            collection: [
                doc["latest"]
                for doc in self.db[collection].find(
                    {"hostname": hostname, "ip_int": long(ip_address)}
                )
            ]
            for collection in SCAN_COLLECTIONS
        }

    def request(self, owner):
        return self.db.requests.find_one({"_id": owner})


@pytest.fixture
def retirement(database):
    """Retire an organization owning hostnames as well as a network."""
    for collection in ALL_COLLECTIONS:
        database[collection].remove()
    save_request(database, DEFAULT_OWNER, [])
    save_request(database, OWNER, [DOMAIN, NETWORK_DOMAIN], [NETWORK])
    save_request(database, OTHER_OWNER, [OTHER_DOMAIN])
    save_host(
        database,
        DEFAULT_OWNER_IP,
        DEFAULT_OWNER,
        [
            {"hostname": OTHER_DOMAIN, "owner": OTHER_OWNER},
            {"hostname": DOMAIN, "owner": OWNER},
        ],
    )
    save_host(
        database, NETWORK_IP, OWNER, [{"hostname": NETWORK_DOMAIN, "owner": OWNER}]
    )
    save_latest_scans(database, DEFAULT_OWNER_IP, OWNER, DOMAIN)
    save_latest_scans(database, DEFAULT_OWNER_IP, OTHER_OWNER, OTHER_DOMAIN)
    tickets = {
        "default_owner_ip": save_ticket(database, DEFAULT_OWNER_IP, OWNER, DOMAIN),
        "network_ip": save_ticket(database, NETWORK_IP, OWNER, NETWORK_DOMAIN),
        "other": save_ticket(database, DEFAULT_OWNER_IP, OTHER_OWNER, OTHER_DOMAIN),
    }
    with captured_stdout():
        cyhy_tool.retire(database, OWNER)
    return Retirement(database, tickets)


class TestRetireHostnames:
    def test_request_retired_without_hostnames_or_networks(self, retirement):
        request = retirement.request(OWNER)
        assert (request["retired"], request["hostnames"], request["networks"]) == (
            True,
            [],
            [],
        )

    def test_hostname_detached_from_default_owner_host(self, retirement):
        assert retirement.host(DEFAULT_OWNER_IP)["hostnames"] == [
            {"hostname": OTHER_DOMAIN, "owner": OTHER_OWNER}
        ]

    def test_hostname_tickets_closed(self, retirement):
        assert retirement.closed_events("default_owner_ip") == [
            "hostname moved out of scope"
        ]

    def test_hostname_latest_flags_cleared(self, retirement):
        assert retirement.latest_flags(DEFAULT_OWNER_IP, DOMAIN) == {
            collection: [False] for collection in SCAN_COLLECTIONS
        }

    def test_network_host_removed(self, retirement):
        assert retirement.host(NETWORK_IP) is None

    def test_network_tickets_closed_by_network_removal(self, retirement):
        assert retirement.closed_events("network_ip") == ["host moved out of scope"]

    def test_other_owner_left_alone(self, retirement):
        assert retirement.request(OTHER_OWNER)["hostnames"] == [OTHER_DOMAIN]
        assert retirement.closed_events("other") == []
        assert retirement.latest_flags(DEFAULT_OWNER_IP, OTHER_DOMAIN) == {
            collection: [True] for collection in SCAN_COLLECTIONS
        }


def test_retire_without_hostnames(database):
    for collection in ALL_COLLECTIONS:
        database[collection].remove()
    save_request(database, OWNER, [])
    with captured_stdout() as out:
        cyhy_tool.retire(database, OWNER)
    assert "Organization OWNER contains no hostnames\n" in out.getvalue()
    assert database.requests.find_one({"_id": OWNER})["retired"]


class FakeConfig(object):
    """Stands in for Config, which reads or creates a configuration file."""

    config_created = None

    def __init__(self, section=None):
        pass


def test_retire_with_non_ascii_agency_name(database, monkeypatch, tmpdir):
    """Retire completely when output isn't a terminal and the name isn't ASCII."""
    for collection in ALL_COLLECTIONS:
        database[collection].remove()
    save_request(database, DEFAULT_OWNER, [])
    save_request(database, OWNER, [DOMAIN])
    database.requests.update(
        {"_id": OWNER}, {"$set": {"agency.name": u"Organizaci\u00f3n"}}
    )
    save_host(
        database,
        DEFAULT_OWNER_IP,
        DEFAULT_OWNER,
        [{"hostname": DOMAIN, "owner": OWNER}],
    )
    save_latest_scans(database, DEFAULT_OWNER_IP, OWNER, DOMAIN)
    monkeypatch.setattr(sys, "argv", ["cyhy-tool", "retire", OWNER])
    monkeypatch.setattr(cyhy_tool, "Config", FakeConfig)
    monkeypatch.setattr(cyhy_tool.database, "db_from_config", lambda *args: database)
    monkeypatch.setattr(cyhy_tool.util, "warn_and_confirm", lambda message: True)
    # A real file, unlike StringIO, encodes unicode as ASCII, as a pipe does.
    path = str(tmpdir.join("stdout"))
    original = sys.stdout
    stream = open(path, "w")
    sys.stdout = stream
    try:
        cyhy_tool.main()
    finally:
        sys.stdout = original
        stream.close()
    retirement = Retirement(database, {})
    assert retirement.request(OWNER)["hostnames"] == []
    assert retirement.latest_flags(DEFAULT_OWNER_IP, DOMAIN) == {
        collection: [False] for collection in SCAN_COLLECTIONS
    }
    assert "Domains removed from Organizaci\xc3\xb3n (OWNER):\n" in open(path).read()
