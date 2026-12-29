__all__ = [
    "ranges",
    "list_to_range_string",
    "range_string_to_list",
    "pp",
    "to_json",
    "copy_attrs",
    "Enumerator",
    "isXML",
    "count_file_lines",
    "clean_mongo_key",
    "safe_divide",
    "safe_percent",
    "pretty_bail",
    "time_to_utc",
    "time_to_local",
    "setup_logging",
    "report_dates",
    "utcnow",
    "warn_and_confirm",
    "parse_domains",
    "SPECIAL_RANGES",
    "get_special_intersections",
    "get_special_ranges",
    "utf8_stdout",
]

# Standard Python Libraries
from collections import OrderedDict
from datetime import datetime
import itertools
import json
import logging
from logging.handlers import RotatingFileHandler
import sys
import time

# Third-Party Libraries
import bson
from dateutil.relativedelta import FR, MO, SA, SU, TH, TU, WE, relativedelta
import dateutil.tz as tz
import netaddr
from validators import domain as valid_domain


def ranges(i):
    """generates pairs of range beginning and ends from a sorted list of integers"""
    for bogus, b in itertools.groupby(enumerate(i), lambda (x, y): x - y):
        b = list(b)
        yield b[0][1], b[-1][1]


def list_to_range_string(sortedList):
    """generates a shorthand string representing the integers of a sorted list"""
    r = ranges(sortedList)
    result = []
    for a, b in r:
        if a == b:
            result.append(str(a))
        else:
            result.append("%s-%s" % (a, b))
    return ",".join(result)


def range_string_to_list(range_string):
    """returns a list of the values represented by a range string"""
    if range_string == "":
        return []
    output = list()
    for x in range_string.split(","):
        y = x.split("-")
        if len(y) > 1:
            output.extend(range(int(y[0]), int(y[1]) + 1))
        else:
            output.append(int(y[0]))
    return output


def copy_attrs(source, dest, skip=[]):
    for (k, v) in source.items():
        if k in skip:
            continue
        dest[k] = v


def custom_json_handler(obj):
    if hasattr(obj, "isoformat"):
        return obj.isoformat()
    elif type(obj) == bson.objectid.ObjectId:
        return repr(obj)
    elif type(obj) == netaddr.IPAddress:
        return str(obj)
    elif type(obj) == netaddr.IPNetwork:
        return str(obj)
    elif type(obj) == netaddr.IPSet:
        return obj.iter_cidrs()
    else:
        raise TypeError, "Object of type %s with value of %s is not JSON serializable" % (
            type(obj),
            repr(obj),
        )


def pp(obj):
    print to_json(obj)


def to_json(obj):
    return json.dumps(obj, sort_keys=True, indent=4, default=custom_json_handler)


def isXML(filename):
    f = open(filename)
    line = f.readline()
    if line.startswith("<?xml"):
        return True
    return False


def count_file_lines(filename):
    with open(filename) as f:
        for i, l in enumerate(f):
            pass
    return i + 1


def clean_mongo_key(key):
    """mongodb dict keys cannot contain periods or start with a $"""
    key = key.replace(".", "_")
    if key.startswith("$"):
        key = key.replace("$", "_", 1)
    return key


def safe_divide(numerator, denominator, precision=1, default=0.0):
    if denominator == 0:
        return default
    return round(float(numerator) / denominator, precision)


def safe_percent(numerator, denominator, precision=1, default=0.0):
    if denominator == 0:
        return default
    return round(float(numerator) / denominator * 100, precision)


def pretty_bail(self, exception, thing):
    print exception
    print "=" * 80
    pp(thing)
    sys.exit(-1)


def time_to_utc(in_time):
    """converts time to UTC.  if the time passed in does not have
    zone information, it is assumed to be the local timezone"""
    if in_time.tzinfo == None:
        in_time = in_time.replace(tzinfo=tz.tzlocal())
    utc_time = in_time.astimezone(tz.tzutc())
    return utc_time


def time_to_local(in_time):
    """converts time to the local timezone.  if the time passed in does not have
    zone information, it is assumed to be UTC"""
    if in_time.tzinfo == None:
        in_time = in_time.replace(tzinfo=tz.tzutc())
    local_time = in_time.astimezone(tz.tzlocal())
    return local_time


def utcnow():
    """returns a timezone-aware datetime object with the current time in UTC."""
    return datetime.now(tz.tzutc())


class Enumerator(object):
    def __init__(self, *names):
        self._values = OrderedDict((value, value) for value in names)

    def __getattribute__(self, attr):
        try:
            return object.__getattribute__(self, "_values")[attr]
        except KeyError:
            return object.__getattribute__(self, attr)

    def __getitem__(self, item):
        if isinstance(item, int):
            return self._values.keys()[item]
        return self._values[item]

    def __repr__(self):
        return repr(self._values.keys())

    def __len__(self):
        return len(self._values)


class LogFilter(logging.Filter):
    def filter(self, record):
        # import IPython; IPython.embed() #<<< BREAKPOINT >>>
        # filter out fabric messages
        if record.name.startswith("paramiko"):
            return False
        return True


def setup_logging(level=logging.INFO, console=False, filename=None):
    LOGGER_FORMAT = "%(asctime)-15s %(levelname)s %(name)s - %(message)s"
    formatter = logging.Formatter(LOGGER_FORMAT)
    formatter.converter = time.gmtime  # log times in UTC
    root = logging.getLogger()
    root.setLevel(level)
    if console:
        console_handler = logging.StreamHandler()
        console_handler.setFormatter(formatter)
        console_handler.addFilter(LogFilter())
        root.addHandler(console_handler)
    if filename:
        file_handler = RotatingFileHandler(
            filename, maxBytes=pow(1024, 2) * 128, backupCount=9
        )
        file_handler.setFormatter(formatter)
        file_handler.addFilter(LogFilter())
        root.addHandler(file_handler)
    return root


def report_dates(now=None):
    """Returns a dictionary of dates useful for reporting.
    If a "now" date is provided, dates are calculated using that date,
    otherwise it will use the current wall clock time.  All times UTC.
    See the return statement for a list of the dates returned. ;)
    """
    if now == None:
        now = utcnow()

    if now.month >= 10:  # FY starts in October
        fy_start = now + relativedelta(
            month=10, day=1, hour=0, minute=0, second=0, microsecond=0
        )
    else:
        fy_start = now + relativedelta(
            years=-1, month=10, day=1, hour=0, minute=0, second=0, microsecond=0
        )
    fy_end = fy_start + relativedelta(years=1, microseconds=-1)

    prev_fy_start = fy_start - relativedelta(years=1)
    prev_fy_end = fy_start - relativedelta(microseconds=1)
    month_start = now + relativedelta(day=1, hour=0, minute=0, second=0, microsecond=0)
    month_end = month_start + relativedelta(months=1, microseconds=-1)
    prev_month_start = month_start - relativedelta(months=1)
    prev_month_end = month_start - relativedelta(microseconds=1)
    week_start = now + relativedelta(
        weekday=SU(-1), hour=0, minute=0, second=0, microsecond=0
    )
    week_end = week_start + relativedelta(day=7, microseconds=-1)
    prev_week_start = now + relativedelta(
        weekday=SU(-2), hour=0, minute=0, second=0, microsecond=0
    )
    prev_week_end = week_start - relativedelta(microseconds=1)

    return {
        "now": now,
        "fy_start": fy_start,
        "fy_end": fy_end,
        "prev_fy_start": prev_fy_start,
        "prev_fy_end": prev_fy_end,
        "month_start": month_start,
        "month_end": month_end,
        "prev_month_start": prev_month_start,
        "prev_month_end": prev_month_end,
        "week_start": week_start,
        "week_end": week_end,
        "prev_week_start": prev_week_start,
        "prev_week_end": prev_week_end,
    }


def warn_and_confirm(message):
    print >> sys.stderr, "WARNING: %s" % message
    print >> sys.stderr
    yes = raw_input('Type "yes" if you are sure that you want to continue: ')
    return yes == "yes"


def parse_domains(domains):
    """Parses a list of domains and determines which are valid and which are not.

    Args:
        domains (list): A list of domain strings to parse.

    Returns:
        valid_domains (set): A set of valid domain strings, converted to
            their lowercase IDNA (ASCII) form for consistency.
        invalid_domains (set): A set of invalid domain strings, as given.
    """
    valid_domains = set()
    invalid_domains = set()
    for d in domains:
        d = d.split("#", 1)[0]  # Remove comments
        d = d.strip()
        if not d:
            # Skip blank lines
            continue
        if not valid_domain(d):
            invalid_domains.add(d)
        else:
            # valid_domain() checks the IDNA form, which drops invisible
            # characters such as zero-width spaces, so store that form (#196).
            if isinstance(d, str):
                d = d.decode("utf-8")
            valid_domains.add(d.encode("idna").lower())
    return valid_domains, invalid_domains


def _munge(network_list):
    """Munges a tuple or list of IPNetwork and IPRange objects into a single IPSet.

    Args:
        network_list: A Python tuple or list containing IPNetwork and IPRange objects.

    Returns:
        An IPSet corresponding to the Python tuple or list that was passed in.
    """
    fixed_list = []
    for net in network_list:
        # IPSet doesn't like it when an IPRange appears in the tuple
        # or list in its constructor.  It only likes IPNetworks.
        if isinstance(net, netaddr.IPRange):
            fixed_list.extend(net.cidrs())
        else:
            fixed_list.append(net)
    return netaddr.IPSet(fixed_list)


# Only IPV4_PRIVATE and IPV4_RESERVED need to be munged, since the
# others are not lists or tuples
SPECIAL_RANGES = {
    "IPv4 6 to 4": netaddr.IPSet(netaddr.ip.IPV4_6TO4),
    "IPv4 Link Local": netaddr.IPSet(netaddr.ip.IPV4_LINK_LOCAL),
    "IPv4 Loopback": netaddr.IPSet(netaddr.ip.IPV4_LOOPBACK),
    "IPv4 Multicast": netaddr.IPSet(netaddr.ip.IPV4_MULTICAST),
    "IPv4 Private": _munge(netaddr.ip.IPV4_PRIVATE),
    "IPv4 Reserved": _munge(netaddr.ip.IPV4_RESERVED),
}


def get_special_intersections(cidrs):
    """Return the parts of a set of addresses that fall in each special range.

    Args:
        cidrs (netaddr.IPSet): The addresses to check.

    Returns:
        dict: Maps the description of each range in SPECIAL_RANGES that
            intersects cidrs to an IPSet of that intersection.
    """
    results = {}
    for description, special_set in SPECIAL_RANGES.items():
        intersection = special_set & cidrs
        if intersection:
            results[description] = intersection
    return results


def get_special_ranges(ip):
    """Return the descriptions of the special ranges that contain an address.

    Args:
        ip (netaddr.IPAddress): The address to look up.

    Returns:
        list: The sorted descriptions, from SPECIAL_RANGES, of every range
            containing the address.  Empty if no range contains it.
    """
    return sorted(
        description
        for description, special_set in SPECIAL_RANGES.items()
        if ip in special_set
    )


class _Utf8Writer(object):
    """Wraps a stream, encoding any unicode written to it as UTF-8."""

    def __init__(self, stream):
        self._stream = stream

    def __getattr__(self, name):
        return getattr(self._stream, name)

    def write(self, data):
        if isinstance(data, unicode):
            data = data.encode("utf-8")
        self._stream.write(data)


def utf8_stdout():
    """Make sys.stdout write unicode as UTF-8, wherever it goes.

    Python 2 encodes unicode written to a stdout that isn't a terminal as
    ASCII, which fails for any other character (#197).
    """
    if not isinstance(sys.stdout, _Utf8Writer):
        sys.stdout = _Utf8Writer(sys.stdout)
