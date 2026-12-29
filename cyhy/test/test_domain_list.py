# built-in python libraries
import imp
import os
import sys

# third-party libraries (install with pip)
import pytest

# local libraries
from common_fixtures import database
from paths import REPO_ROOT

cyhy_domain = imp.load_source(
    "cyhy_domain_list_under_test", os.path.join(REPO_ROOT, "bin", "cyhy-domain")
)

OWNER = "OWNER"


@pytest.fixture
def owner_request(database):
    for collection in ("hosts", "requests"):
        database[collection].remove()
    request = database.RequestDoc()
    request["_id"] = OWNER
    request["agency"] = {"acronym": OWNER, "name": "Test organization"}
    # The second hostname contains a zero-width space (U+200B).
    request["hostnames"] = ["plain.gov", u"zero\u200bwidth.gov"]
    request.save()
    return database


def run_to_file(database, monkeypatch, tmpdir, command):
    """Run cyhy-domain with stdout going to a real file, which encodes unicode
    as ASCII as a pipe does, returning its exit code and what it wrote."""
    path = str(tmpdir.join("stdout"))
    monkeypatch.setattr(sys, "argv", ["cyhy-domain"] + command)
    monkeypatch.setattr(cyhy_domain.database, "db_from_config", lambda *args: database)
    original = sys.stdout
    stream = open(path, "w")
    sys.stdout = stream
    try:
        with pytest.raises(SystemExit) as raised:
            cyhy_domain.main()
    finally:
        sys.stdout = original
        stream.close()
    with open(path) as stream:
        return raised.value.code, stream.read()


def test_list(owner_request, monkeypatch, tmpdir):
    assert run_to_file(owner_request, monkeypatch, tmpdir, ["list", OWNER]) == (
        0,
        "plain.gov\nzero\xe2\x80\x8bwidth.gov\n",
    )


def test_list_all(owner_request, monkeypatch, tmpdir):
    assert run_to_file(owner_request, monkeypatch, tmpdir, ["list-all"]) == (
        0,
        "# Test organization (OWNER): 2\n\tplain.gov\n\tzero\xe2\x80\x8bwidth.gov\n\n",
    )
