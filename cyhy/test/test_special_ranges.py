# third-party libraries (install with pip)
from netaddr import IPAddress
import pytest

# local libraries
from cyhy.util import util


@pytest.mark.parametrize(
    "address,expected",
    [
        ("127.0.0.1", ["IPv4 Loopback", "IPv4 Reserved"]),
        ("10.0.0.1", ["IPv4 Private"]),
        ("172.16.0.1", ["IPv4 Private"]),
        ("172.31.255.255", ["IPv4 Private"]),
        ("192.168.1.1", ["IPv4 Private"]),
        ("100.64.0.1", ["IPv4 Private"]),
        ("169.254.169.254", ["IPv4 Link Local"]),
        ("224.0.0.1", ["IPv4 Multicast"]),
        ("192.88.99.1", ["IPv4 6 to 4", "IPv4 Reserved"]),
        ("0.0.0.0", ["IPv4 Reserved"]),
        ("192.0.2.1", ["IPv4 Reserved"]),
    ],
)
def test_special_address(address, expected):
    assert util.get_special_ranges(IPAddress(address)) == expected


@pytest.mark.parametrize("address", ["8.8.8.8", "172.15.255.255", "172.32.0.0"])
def test_public_address(address):
    assert util.get_special_ranges(IPAddress(address)) == []
