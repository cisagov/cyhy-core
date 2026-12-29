# built-in python libraries
import collections
import contextlib
import imp
import os
from StringIO import StringIO
import sys
import threading
import time

# third-party libraries (install with pip)
from netaddr import IPAddress as ip
import pytest

# local libraries
from common_fixtures import database
from cyhy.core.common import DEFAULT_OWNER, TICKET_EVENT
from paths import REPO_ROOT

cyhy_domainsync = imp.load_source(
    "cyhy_domainsync_under_test", os.path.join(REPO_ROOT, "bin", "cyhy-domainsync")
)

OWNER = "OWNER"

# Already attached to a host document for the loopback address.
LOOPBACK_DOMAIN = "loopback.gov"
# Resolves to a public address, the loopback address, and an address in a
# restricted country, none of which has a host document yet.
MIXED_DOMAIN = "mixed.gov"
# Attached to a public address, but now resolves to a private one.
MOVED_DOMAIN = "moved.gov"
# Already attached to a host document for an address in a restricted country.
RESTRICTED_DOMAIN = "restricted.gov"

# query_ipv4_addresses() is mocked, so nothing is sent to these addresses.
LOOPBACK_IP = ip("127.0.0.1")
NEW_RESTRICTED_IP = ip("1.2.3.5")
OLD_PUBLIC_IP = ip("8.8.4.4")
PRIVATE_IP = ip("10.0.0.1")
PUBLIC_IP = ip("8.8.8.8")
RESTRICTED_IP = ip("1.2.3.4")

RESOLUTIONS = {
    LOOPBACK_DOMAIN: {LOOPBACK_IP},
    MIXED_DOMAIN: {PUBLIC_IP, LOOPBACK_IP, NEW_RESTRICTED_IP},
    MOVED_DOMAIN: {PRIVATE_IP},
    RESTRICTED_DOMAIN: {RESTRICTED_IP},
}

# What FakeGeoLocDB reports for the addresses in restricted countries.
RESTRICTED_COUNTRIES = {
    NEW_RESTRICTED_IP: "Cuba",
    RESTRICTED_IP: "Russia",
}

SCAN_COLLECTIONS = ("host_scans", "port_scans", "vuln_scans")
ALL_COLLECTIONS = ("hosts", "requests", "tallies", "tickets") + SCAN_COLLECTIONS


class FakeGeoLocDB(object):
    """Stands in for GeoLocDB, which needs a MaxMind database installed."""

    # Every address passed to check_restricted_ip() by any instance.
    checked_ips = []

    def check_restricted_ip(self, ip_address):
        FakeGeoLocDB.checked_ips.append(ip_address)
        return RESTRICTED_COUNTRIES.get(ip_address, "")

    def lookup(self, ip_address):
        return (0.0, 0.0)


def save_request(database, owner, hostnames):
    request = database.RequestDoc()
    request["_id"] = owner
    request["agency"] = {"acronym": owner, "name": "Test organization"}
    request["hostnames"] = sorted(hostnames)
    request.save()


def save_host(database, ip_address, hostname):
    host = database.HostDoc()
    host.init(ip_address, DEFAULT_OWNER, [0.0, 0.0], "NETSCAN1")
    host["hostnames"] = [{"hostname": hostname, "owner": OWNER}]
    host.save()


def save_ticket(database, ip_address, hostname):
    ticket = database.TicketDoc()
    ticket["details"] = {"name": "test finding"}
    ticket["hostname"] = hostname
    ticket["owner"] = OWNER
    ticket["port"] = 80
    ticket["protocol"] = "tcp"
    ticket["source"] = "test_source"
    ticket["source_id"] = 1
    ticket.ip = ip_address
    ticket.add_event(TICKET_EVENT.OPENED, "test finding detected")
    ticket.save()
    return ticket["_id"]


def save_latest_scans(database, ip_address, hostname):
    for collection in SCAN_COLLECTIONS:
        database[collection].insert(
            {
                "hostname": hostname,
                "ip_int": long(ip_address),
                "latest": True,
                "owner": OWNER,
            }
        )


def reraise(*args, **kwargs):
    raise


@contextlib.contextmanager
def captured_stdout():
    """Redirect stdout, since capsys does not span another fixture's setup."""
    original = sys.stdout
    sys.stdout = StringIO()
    try:
        yield sys.stdout
    finally:
        sys.stdout = original


class Sync(object):
    """What a cyhy-domainsync run left behind, plus everything it printed."""

    def __init__(self, database, tickets, output):
        self.db = database
        self.tickets = tickets
        self.output = output

    def closed_events(self, name):
        ticket = self.db.tickets.find_one({"_id": self.tickets[name]})
        return [
            e["reason"] for e in ticket["events"] if e["action"] == TICKET_EVENT.CLOSED
        ]

    def host(self, ip_address):
        return self.db.hosts.find_one({"_id": long(ip_address)})

    def latest_flags(self, ip_address, hostname):
        """The latest flag of each scan document for an address and hostname."""
        return {
            collection: [
                doc["latest"]
                for doc in self.db[collection].find(
                    {"hostname": hostname, "ip_int": long(ip_address)}
                )
            ]
            for collection in SCAN_COLLECTIONS
        }

    def section(self, heading):
        """The lines printed under a heading in the end-of-run summary."""
        after = self.output.split("\n" + heading, 1)[1]
        return after.split("\n\n", 1)[0].splitlines()[2:]


def seed(database):
    """Store the hostnames, host documents and tickets the runs start from."""
    for collection in ALL_COLLECTIONS:
        database[collection].remove()
    save_request(database, DEFAULT_OWNER, [])
    save_request(database, OWNER, RESOLUTIONS.keys())
    save_host(database, LOOPBACK_IP, LOOPBACK_DOMAIN)
    save_host(database, OLD_PUBLIC_IP, MOVED_DOMAIN)
    save_host(database, RESTRICTED_IP, RESTRICTED_DOMAIN)
    save_latest_scans(database, LOOPBACK_IP, LOOPBACK_DOMAIN)
    save_latest_scans(database, RESTRICTED_IP, RESTRICTED_DOMAIN)
    return {
        "loopback": save_ticket(database, LOOPBACK_IP, LOOPBACK_DOMAIN),
        "moved": save_ticket(database, OLD_PUBLIC_IP, MOVED_DOMAIN),
        "restricted": save_ticket(database, RESTRICTED_IP, RESTRICTED_DOMAIN),
    }


def resolve(hostname):
    return set(RESOLUTIONS[hostname])


class FileOutput(object):
    """What was written to a file, read back from it."""

    def __init__(self, path):
        self.path = path

    def getvalue(self):
        with open(self.path) as stream:
            return stream.read()


@contextlib.contextmanager
def captured_file_stdout(path):
    """Redirect stdout to a real file, which, unlike StringIO, encodes unicode
    as ASCII, as a pipe does."""
    original = sys.stdout
    stream = open(path, "w")
    sys.stdout = stream
    try:
        yield FileOutput(path)
    finally:
        sys.stdout = original
        stream.close()


def run_domainsync(
    database,
    monkeypatch,
    options=(),
    query=resolve,
    log_exception=reraise,
    capture=captured_stdout,
):
    """Run cyhy-domainsync, returning everything it printed."""
    monkeypatch.setattr(sys, "argv", ["cyhy-domainsync"] + list(options))
    monkeypatch.setattr(
        cyhy_domainsync.database, "db_from_config", lambda *args: database
    )
    monkeypatch.setattr(cyhy_domainsync, "GeoLocDB", FakeGeoLocDB)
    monkeypatch.setattr(FakeGeoLocDB, "checked_ips", [])
    monkeypatch.setattr(cyhy_domainsync, "query_ipv4_addresses", query)
    # main() configures the module's default resolver; restore it afterwards.
    monkeypatch.setattr(cyhy_domainsync.resolver, "default_resolver", None)
    # main() logs and swallows any exception, which would hide test failures.
    monkeypatch.setattr(cyhy_domainsync.logging, "exception", log_exception)
    with capture() as out:
        cyhy_domainsync.main()
    return out.getvalue()


@pytest.fixture
def sync(database, monkeypatch):
    """Run cyhy-domainsync over hostnames resolving to special-purpose addresses."""
    tickets = seed(database)
    return Sync(database, tickets, run_domainsync(database, monkeypatch))


InterruptedSync = collections.namedtuple(
    "InterruptedSync", ["hostnames_after_failure", "rerun"]
)


@pytest.fixture
def interrupted_sync(database, monkeypatch):
    """Run cyhy-domainsync with ticket closure failing, then run it again."""
    tickets = seed(database)
    real_close_tickets = cyhy_domainsync.close_tickets

    def fail(*args):
        raise RuntimeError("simulated ticket closure failure")

    monkeypatch.setattr(cyhy_domainsync, "close_tickets", fail)
    with pytest.raises(RuntimeError):
        run_domainsync(database, monkeypatch)
    hostnames_after_failure = database.hosts.find_one({"_id": long(LOOPBACK_IP)})[
        "hostnames"
    ]

    monkeypatch.setattr(cyhy_domainsync, "close_tickets", real_close_tickets)
    rerun = Sync(database, tickets, run_domainsync(database, monkeypatch))
    return InterruptedSync(hostnames_after_failure, rerun)


class TestSpecialPurposeAddresses:
    def test_public_address_attached(self, sync):
        assert sync.host(PUBLIC_IP)["hostnames"] == [
            {"hostname": MIXED_DOMAIN, "owner": OWNER}
        ]

    def test_no_host_created_for_special_addresses(self, sync):
        assert sync.host(PRIVATE_IP) is None

    def test_existing_special_address_host_deleted(self, sync):
        # Its only hostname is detached, leaving a default owner host document
        # with no hostnames.
        assert sync.host(LOOPBACK_IP) is None

    def test_existing_special_address_tickets_closed(self, sync):
        assert sync.closed_events("loopback") == [
            "Hostname resolves to this IP address, which is in a special-purpose range"
        ]

    def test_existing_special_address_latest_flags_cleared(self, sync):
        assert sync.latest_flags(LOOPBACK_IP, LOOPBACK_DOMAIN) == {
            collection: [False] for collection in SCAN_COLLECTIONS
        }

    def test_moved_hostname_detached_from_old_address(self, sync):
        assert sync.host(OLD_PUBLIC_IP) is None

    def test_moved_hostname_tickets_closed_as_no_longer_resolving(self, sync):
        assert sync.closed_events("moved") == [
            "Hostname no longer resolves to this IP address"
        ]

    def test_warns_about_each_skipped_address(self, sync):
        assert (
            "Warning: Skipping 127.0.0.1, which is in a special-purpose range "
            "(IPv4 Loopback, IPv4 Reserved)" in sync.output
        )
        assert (
            "Warning: Skipping 10.0.0.1, which is in a special-purpose range "
            "(IPv4 Private)" in sync.output
        )

    def test_listed_in_summary(self, sync):
        assert sync.section(
            "Hostnames that resolve to special-purpose IPv4 addresses"
        ) == [
            "  loopback.gov (OWNER): 127.0.0.1 (IPv4 Loopback, IPv4 Reserved)",
            "  mixed.gov (OWNER): 127.0.0.1 (IPv4 Loopback, IPv4 Reserved)",
            "  moved.gov (OWNER): 10.0.0.1 (IPv4 Private)",
        ]

    def test_not_listed_as_unresolvable(self, sync):
        assert sync.section("Hostnames that do not resolve to any IPv4 addresses") == []


class TestRestrictedCountries:
    def test_no_host_created_for_restricted_address(self, sync):
        assert sync.host(NEW_RESTRICTED_IP) is None

    def test_existing_restricted_address_host_deleted(self, sync):
        assert sync.host(RESTRICTED_IP) is None

    def test_existing_restricted_address_tickets_closed(self, sync):
        assert sync.closed_events("restricted") == [
            "Hostname resolves to this IP address, which is in a restricted country"
        ]

    def test_existing_restricted_address_latest_flags_cleared(self, sync):
        assert sync.latest_flags(RESTRICTED_IP, RESTRICTED_DOMAIN) == {
            collection: [False] for collection in SCAN_COLLECTIONS
        }

    def test_warns_about_each_skipped_address(self, sync):
        assert (
            "Warning: Skipping 1.2.3.4, which is in a restricted country (Russia)"
            in sync.output
        )
        assert (
            "Warning: Skipping 1.2.3.5, which is in a restricted country (Cuba)"
            in sync.output
        )

    def test_listed_in_summary(self, sync):
        assert sync.section(
            "Hostnames that resolve to IPv4 addresses in restricted countries"
        ) == [
            "  mixed.gov (OWNER): 1.2.3.5 (Cuba)",
            "  restricted.gov (OWNER): 1.2.3.4 (Russia)",
        ]

    def test_special_addresses_not_geolocated(self, sync):
        assert PUBLIC_IP in FakeGeoLocDB.checked_ips
        assert not {LOOPBACK_IP, PRIVATE_IP} & set(FakeGeoLocDB.checked_ips)


class TestInterruptedCleanup:
    def test_hostname_kept_until_tickets_closed(self, interrupted_sync):
        assert interrupted_sync.hostnames_after_failure == [
            {"hostname": LOOPBACK_DOMAIN, "owner": OWNER}
        ]

    def test_rerun_closes_tickets(self, interrupted_sync):
        assert interrupted_sync.rerun.closed_events("loopback") == [
            "Hostname resolves to this IP address, which is in a special-purpose range"
        ]

    def test_rerun_detaches_hostname(self, interrupted_sync):
        assert interrupted_sync.rerun.host(LOOPBACK_IP) is None


def query_with_errors(hostname):
    """Time out on LOOPBACK_DOMAIN and find no MOVED_DOMAIN, like a real lookup."""
    if hostname == LOOPBACK_DOMAIN:
        raise cyhy_domainsync.exception.Timeout()
    if hostname == MOVED_DOMAIN:
        raise cyhy_domainsync.resolver.NXDOMAIN()
    return resolve(hostname)


@pytest.fixture
def sync_with_errors(database, monkeypatch):
    """Run cyhy-domainsync with one lookup timing out and another finding nothing."""
    tickets = seed(database)
    output = run_domainsync(database, monkeypatch, query=query_with_errors)
    return Sync(database, tickets, output)


class TestLookupErrors:
    def test_timed_out_hostname_left_attached(self, sync_with_errors):
        assert sync_with_errors.host(LOOPBACK_IP)["hostnames"] == [
            {"hostname": LOOPBACK_DOMAIN, "owner": OWNER}
        ]

    def test_timed_out_hostname_listed(self, sync_with_errors):
        assert (
            "  Timeout: 1 occurrences\n    loopback.gov (OWNER)\n"
            in sync_with_errors.output
        )

    def test_nonexistent_hostname_detached(self, sync_with_errors):
        assert sync_with_errors.host(OLD_PUBLIC_IP) is None

    def test_nonexistent_hostname_listed(self, sync_with_errors):
        assert sync_with_errors.section(
            "Hostnames that do not resolve to any IPv4 addresses"
        ) == ["  moved.gov"]


@pytest.fixture
def sync_with_shared_hostname(database, monkeypatch):
    """Run cyhy-domainsync with two requests holding the same hostname."""
    for collection in ALL_COLLECTIONS:
        database[collection].remove()
    save_request(database, DEFAULT_OWNER, [])
    save_request(database, "FIRST", [LOOPBACK_DOMAIN, MIXED_DOMAIN])
    save_request(database, "SECOND", [LOOPBACK_DOMAIN, MIXED_DOMAIN])
    return Sync(database, {}, run_domainsync(database, monkeypatch))


class TestSharedHostname:
    def test_special_addresses_skipped_for_each_request(
        self, sync_with_shared_hostname
    ):
        assert sync_with_shared_hostname.section(
            "Hostnames that resolve to special-purpose IPv4 addresses"
        ) == [
            "  loopback.gov (FIRST): 127.0.0.1 (IPv4 Loopback, IPv4 Reserved)",
            "  loopback.gov (SECOND): 127.0.0.1 (IPv4 Loopback, IPv4 Reserved)",
            "  mixed.gov (FIRST): 127.0.0.1 (IPv4 Loopback, IPv4 Reserved)",
            "  mixed.gov (SECOND): 127.0.0.1 (IPv4 Loopback, IPv4 Reserved)",
        ]

    def test_restricted_addresses_skipped_for_each_request(
        self, sync_with_shared_hostname
    ):
        assert sync_with_shared_hostname.section(
            "Hostnames that resolve to IPv4 addresses in restricted countries"
        ) == [
            "  mixed.gov (FIRST): 1.2.3.5 (Cuba)",
            "  mixed.gov (SECOND): 1.2.3.5 (Cuba)",
        ]

    def test_not_listed_as_unresolvable(self, sync_with_shared_hostname):
        assert (
            sync_with_shared_hostname.section(
                "Hostnames that do not resolve to any IPv4 addresses"
            )
            == []
        )


class OverlapProbe(object):
    """A fake query that records how many lookups were running at once."""

    def __init__(self):
        self.lock = threading.Lock()
        self.max_running = 0
        self.running = 0

    def __call__(self, hostname):
        with self.lock:
            self.running += 1
            self.max_running = max(self.max_running, self.running)
        # Long enough for the other lookups to start, if they are allowed to.
        time.sleep(0.2)
        with self.lock:
            self.running -= 1
        return resolve(hostname)


class TestLookups:
    def test_run_at_once(self, database, monkeypatch):
        seed(database)
        probe = OverlapProbe()
        run_domainsync(database, monkeypatch, query=probe)
        assert probe.max_running == len(RESOLUTIONS)

    def test_limited_by_workers(self, database, monkeypatch):
        seed(database)
        probe = OverlapProbe()
        run_domainsync(database, monkeypatch, ["--workers", "1"], query=probe)
        assert probe.max_running == 1

    def test_default_workers(self, database, monkeypatch):
        seed(database)
        output = run_domainsync(database, monkeypatch)
        assert "Resolving 4 hostnames, 10 at a time\n" in output

    def test_default_timeout(self, database, monkeypatch):
        seed(database)
        run_domainsync(database, monkeypatch)
        assert cyhy_domainsync.resolver.default_resolver.lifetime == 10

    def test_timeout(self, database, monkeypatch):
        seed(database)
        run_domainsync(database, monkeypatch, ["--timeout", "2.5"])
        assert cyhy_domainsync.resolver.default_resolver.lifetime == 2.5

    def test_timeout_with_resolver(self, database, monkeypatch):
        seed(database)
        options = ["--resolver", "192.0.2.53", "--timeout", "3"]
        run_domainsync(database, monkeypatch, options)
        assert cyhy_domainsync.resolver.default_resolver.nameservers == ["192.0.2.53"]
        assert cyhy_domainsync.resolver.default_resolver.lifetime == 3


@pytest.mark.parametrize(
    "options",
    [
        ["--timeout", "0"],
        ["--timeout", "inf"],
        ["--timeout", "nan"],
        ["--timeout", "soon"],
        ["--workers", "0"],
        ["--workers", "2.5"],
    ],
)
def test_invalid_option_rejected(monkeypatch, capsys, options):
    connected = []

    def connect(*args):
        connected.append(args)
        raise AssertionError("main() connected despite an invalid option")

    monkeypatch.setattr(sys, "argv", ["cyhy-domainsync"] + options)
    # Never fall through to the configuration on the machine running the tests.
    monkeypatch.setattr(cyhy_domainsync.database, "db_from_config", connect)
    with pytest.raises(SystemExit) as raised:
        cyhy_domainsync.main()
    assert raised.value.code == -1
    assert not connected
    assert (
        "ERROR: %s must be a finite positive number, not %s\n" % tuple(options)
        == capsys.readouterr().out
    )


def test_requests_read_up_front(database):
    for collection in ALL_COLLECTIONS:
        database[collection].remove()
    save_request(database, "B", ["b.gov"])
    save_request(database, "A", ["a.gov"])
    save_request(database, "RETIRED", ["retired.gov"])
    database.requests.update({"_id": "RETIRED"}, {"$set": {"retired": True}})
    assert cyhy_domainsync.get_requests(database) == [
        {"_id": "A", "hostnames": ["a.gov"]},
        {"_id": "B", "hostnames": ["b.gov"]},
    ]


def test_unexpected_exception_exits_nonzero(database, monkeypatch):
    seed(database)
    logged = []

    def fail(db):
        raise RuntimeError("simulated failure")

    monkeypatch.setattr(cyhy_domainsync, "get_requests", fail)
    with pytest.raises(SystemExit) as raised:
        run_domainsync(database, monkeypatch, log_exception=logged.append)
    assert raised.value.code == -1
    assert logged == ["Unexpected exception"]


def test_non_ascii_hostname_written_as_utf8(database, monkeypatch, tmpdir):
    # Contains a zero-width space (U+200B).
    hostname = u"zero\u200bwidth.gov"
    seed(database)
    save_request(database, "NONASCII", [hostname])
    path = str(tmpdir.join("stdout"))

    def query(h):
        return {PUBLIC_IP} if h == hostname else resolve(h)

    output = run_domainsync(
        database,
        monkeypatch,
        query=query,
        capture=lambda: captured_file_stdout(path),
    )
    assert (
        "  zero\xe2\x80\x8bwidth.gov   0 HostDocs currently reference this hostname\n"
        in output
    )
