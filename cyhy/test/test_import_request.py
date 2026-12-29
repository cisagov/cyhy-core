"""Regression tests for request validation in cyhy-import."""

import copy
import imp
import io
import json
import os
import sys

import mock
import pytest

from common_fixtures import database
from cyhy.core.common import POC_TYPE
from paths import REPO_ROOT, input_path

cyhy_import = imp.load_source(
    "cyhy_import", os.path.join(REPO_ROOT, "bin", "cyhy-import")
)


@pytest.fixture
def request_data():
    """Return a fresh request document with no network scope."""
    with open(input_path("test-request.json")) as source:
        request = json.load(source)
    request["networks"] = []
    return request


@pytest.fixture
def import_db():
    """Keep imports away from a real database or GeoIP lookup."""
    db = mock.MagicMock()
    db.RequestDoc.get_by_owner.return_value = None
    with mock.patch.object(cyhy_import, "has_owned_hostnames", return_value=False):
        with mock.patch.object(cyhy_import, "has_intersections", return_value=False):
            with mock.patch.object(
                cyhy_import, "has_restricted_ips", return_value=False
            ):
                yield db


def contact(kind, index):
    """Build a contact using a reserved example domain."""
    result = {"email": "contact%d@example.org" % index}
    if kind is not None:
        result["type"] = kind
    return result


@pytest.mark.parametrize("force", [False, True])
@pytest.mark.parametrize("count", [2, 3])
def test_multiple_distribution_contacts_rejected(
    request_data, import_db, capsys, force, count
):
    """Reject multiple distribution contacts even with --force, before any write."""
    request_data["agency"]["contacts"] = [
        contact(POC_TYPE.DISTRO, i) for i in range(count)
    ]
    original = copy.deepcopy(request_data)

    assert not cyhy_import.import_request(
        import_db, request_data, "test.json", force=force
    )

    assert "at most one distribution contact" in capsys.readouterr().out
    assert request_data == original
    assert not import_db.mock_calls


@pytest.mark.parametrize(
    "kinds",
    [
        [],
        [POC_TYPE.DISTRO],
        [POC_TYPE.TECHNICAL, POC_TYPE.TECHNICAL],
        [POC_TYPE.DISTRO, POC_TYPE.TECHNICAL, POC_TYPE.TECHNICAL],
        [None, None, POC_TYPE.DISTRO],
    ],
)
def test_valid_contact_counts_imported(request_data, import_db, kinds):
    """Allow zero or one distribution contact and preserve other contact types."""
    request_data["agency"]["contacts"] = [
        contact(kind, i) for i, kind in enumerate(kinds)
    ]

    assert cyhy_import.import_request(import_db, request_data, "test.json")

    import_db.RequestDoc.return_value.save.assert_called_once_with()


def test_missing_contacts_imported(request_data, import_db):
    """Keep support for request documents without contacts."""
    del request_data["agency"]["contacts"]
    assert cyhy_import.import_request(import_db, request_data, "test.json")
    import_db.RequestDoc.return_value.save.assert_called_once_with()


@pytest.mark.parametrize("source", ["file", "stdin"])
def test_contact_validation_applies_to_both_inputs(
    request_data, import_db, tmpdir, source
):
    """File and stdin imports must both run the shared contact validation."""
    request_data["agency"]["contacts"] = [contact(POC_TYPE.DISTRO, i) for i in range(2)]
    content = json.dumps(request_data)
    if source == "file":
        filename = tmpdir.join("request.json")
        filename.write(content)
        success = cyhy_import.import_file(import_db, str(filename), force=True)
    else:
        with mock.patch.object(cyhy_import.sys, "stdin", io.StringIO(unicode(content))):
            success = cyhy_import.import_stdin(import_db, force=True)
    assert not success
    assert not import_db.mock_calls


@pytest.mark.parametrize("force", [False, True])
def test_special_networks_rejected(request_data, import_db, capsys, force):
    """Reject networks in special-purpose ranges even with --force (#61)."""
    request_data["networks"] = ["8.8.8.0/24", "10.0.0.0/24", "127.0.0.1"]
    assert not cyhy_import.import_request(
        import_db, request_data, "test.json", force=force
    )
    assert (
        "Cannot import test.json\n"
        "Some addresses are in special-purpose ranges:\n"
        "IPv4 Loopback: 1\n\t127.0.0.1/32\n"
        "IPv4 Private: 256\n\t10.0.0.0/24\n"
        "IPv4 Reserved: 1\n\t127.0.0.1/32\n"
    ) in capsys.readouterr().out
    import_db.RequestDoc.return_value.save.assert_not_called()


def test_special_networks_not_geolocated(request_data, import_db):
    """Reject special-purpose networks before geolocating each address."""
    request_data["networks"] = ["10.0.0.0/8"]
    assert not cyhy_import.import_request(import_db, request_data, "test.json")
    assert not cyhy_import.has_restricted_ips.called


def test_public_networks_imported(request_data, import_db):
    """Keep importing networks outside the special-purpose ranges."""
    request_data["networks"] = ["8.8.8.0/24"]
    assert cyhy_import.import_request(import_db, request_data, "test.json")
    import_db.RequestDoc.return_value.save.assert_called_once_with()


def save_request(database, owner, name, hostnames):
    request = database.RequestDoc()
    request["_id"] = owner
    request["agency"] = {"acronym": owner, "name": name}
    request["hostnames"] = hostnames
    request.save()


@pytest.fixture
def owned_db(database):
    """Store the requests of CyHy entities owning hostnames an import might have."""
    database.requests.remove()
    save_request(database, "FIRST", "First organization", ["first.gov", "shared.gov"])
    save_request(database, "OWNER", "Importing organization", ["mine.gov"])
    save_request(database, "SECOND", "Second organization", ["second.gov"])
    database.requests.update({"_id": "SECOND"}, {"$set": {"retired": True}})
    return database


def test_hostnames_owned_elsewhere_reported(owned_db, capsys):
    """Report each other owner's hostnames, including a retired owner's."""
    assert cyhy_import.has_owned_hostnames(
        owned_db,
        ["new.gov", "second.gov", "shared.gov", "first.gov"],
        "test.json",
        "OWNER",
    )
    assert capsys.readouterr().out == (
        "Cannot import test.json\n"
        "Some hostnames already owned by other CyHy entities:\n"
        "First organization (FIRST): 2\n\tfirst.gov\n\tshared.gov\n"
        "Second organization (SECOND): 1\n\tsecond.gov\n"
    )


def test_own_hostnames_allowed(owned_db, capsys):
    """Allow the hostnames of the request that --force replaces."""
    assert not cyhy_import.has_owned_hostnames(
        owned_db, ["mine.gov", "new.gov"], "test.json", "OWNER"
    )
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("hostnames", [[], ["new.gov"]])
def test_unowned_hostnames_allowed(owned_db, hostnames):
    assert not cyhy_import.has_owned_hostnames(owned_db, hostnames, "test.json", "NEW")


@pytest.mark.parametrize("force", [False, True])
def test_owned_hostnames_rejected(request_data, import_db, force):
    """Reject a request with hostnames owned elsewhere, even with --force."""
    request_data["hostnames"] = ["shared.gov"]
    cyhy_import.has_owned_hostnames.return_value = True
    assert not cyhy_import.import_request(
        import_db, request_data, "test.json", force=force
    )
    cyhy_import.has_owned_hostnames.assert_called_once_with(
        import_db, ["shared.gov"], "test.json", request_data["_id"]
    )
    import_db.RequestDoc.return_value.save.assert_not_called()


def test_request_without_hostnames_imported(request_data, import_db):
    """Keep importing request documents that have no hostnames."""
    request_data.pop("hostnames", None)
    assert cyhy_import.import_request(import_db, request_data, "test.json")
    cyhy_import.has_owned_hostnames.assert_called_once_with(
        import_db, [], "test.json", request_data["_id"]
    )


@pytest.mark.parametrize("force", [False, True])
def test_invalid_hostnames_rejected(request_data, import_db, capsys, force):
    """Reject a request with invalid hostnames, even with --force."""
    request_data["hostnames"] = ["good.gov", "not a domain", "example.gov."]
    assert not cyhy_import.import_request(
        import_db, request_data, "test.json", force=force
    )
    assert capsys.readouterr().out == (
        "Cannot import test.json\n"
        "Some hostnames are invalid:\n"
        "\texample.gov.\n"
        "\tnot a domain\n"
    )
    assert not cyhy_import.has_owned_hostnames.called
    import_db.RequestDoc.return_value.save.assert_not_called()


def test_hostnames_converted(request_data, import_db):
    """Store hostnames in their IDNA form, as cyhy-domain does."""
    request_data["hostnames"] = [
        u"M\u00fcnchen.de",
        u"Zero\u200bWidth.gov",
        "zerowidth.gov",
    ]
    assert cyhy_import.import_request(import_db, request_data, "test.json")
    assert request_data["hostnames"] == ["xn--mnchen-3ya.de", "zerowidth.gov"]
    cyhy_import.has_owned_hostnames.assert_called_once_with(
        import_db,
        ["xn--mnchen-3ya.de", "zerowidth.gov"],
        "test.json",
        request_data["_id"],
    )


def test_non_ascii_invalid_hostname_printed(
    request_data, import_db, monkeypatch, tmpdir
):
    """Print an invalid hostname that isn't ASCII even when stdout isn't a terminal."""
    request_data["hostnames"] = [u"not a domain\u200b"]
    request_file = tmpdir.join("request.json")
    request_file.write(json.dumps(request_data))
    output_path = str(tmpdir.join("stdout"))
    monkeypatch.setattr(sys, "argv", ["cyhy-import", str(request_file)])
    monkeypatch.setattr(cyhy_import.database, "db_from_config", lambda *args: import_db)
    # A real file, unlike StringIO, encodes unicode as ASCII, as a pipe does.
    original = sys.stdout
    stream = open(output_path, "w")
    sys.stdout = stream
    try:
        with pytest.raises(SystemExit) as raised:
            cyhy_import.main()
    finally:
        sys.stdout = original
        stream.close()
    assert raised.value.code == -1
    assert open(output_path).read() == (
        "Cannot import %s\n"
        "Some hostnames are invalid:\n"
        "\tnot a domain\xe2\x80\x8b\n" % request_file
    )
