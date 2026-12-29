# built-in python libraries
import contextlib
import sys

# third-party libraries (install with pip)
import pytest

# local libraries
from cyhy.util import util


@contextlib.contextmanager
def stdout_to_file(path):
    """Point stdout at a real file, which encodes unicode as ASCII like a pipe.

    This has to happen in the test itself, since pytest resets sys.stdout
    between a fixture's setup and the test.
    """
    original = sys.stdout
    stream = open(path, "w")
    sys.stdout = stream
    try:
        yield
    finally:
        sys.stdout = original
        stream.close()


def read(path):
    with open(path) as stream:
        return stream.read()


def test_file_rejects_unicode_by_default(tmpdir):
    with pytest.raises(UnicodeEncodeError):
        with stdout_to_file(str(tmpdir.join("stdout"))):
            sys.stdout.write(u"zero\u200bwidth.gov")


def test_unicode_written_as_utf8(tmpdir):
    path = str(tmpdir.join("stdout"))
    with stdout_to_file(path):
        util.utf8_stdout()
        sys.stdout.write(u"zero\u200bwidth.gov\n")
    assert read(path) == "zero\xe2\x80\x8bwidth.gov\n"


def test_bytes_written_unchanged(tmpdir):
    path = str(tmpdir.join("stdout"))
    with stdout_to_file(path):
        util.utf8_stdout()
        sys.stdout.write("caf\xc3\xa9.gov\n")
    assert read(path) == "caf\xc3\xa9.gov\n"


def test_print_statement_keeps_its_spacing(tmpdir):
    path = str(tmpdir.join("stdout"))
    with stdout_to_file(path):
        util.utf8_stdout()
        print u"  zero\u200bwidth.gov",
        print "  1 HostDocs"
    assert read(path) == "  zero\xe2\x80\x8bwidth.gov   1 HostDocs\n"
