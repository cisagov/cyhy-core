from setuptools import setup, find_packages

setup(
    name="cyhy-core",
    version="1.4.0",
    author="Mark Feldhousen Jr.",
    author_email="mark.feldhousen@cisa.dhs.gov",
    packages=find_packages(),
    include_package_data=True,
    zip_safe=False,
    scripts=[
        "bin/cyhy-archive",
        "bin/cyhy-control",
        "bin/cyhy-domain",
        "bin/cyhy-domainsync",
        "bin/cyhy-export",
        "bin/cyhy-geoip",
        "bin/cyhy-import",
        "bin/cyhy-ip",
        "bin/cyhy-kevsync",
        "bin/cyhy-mongo",
        "bin/cyhy-nvdsync",
        "bin/cyhy-sched",
        "bin/cyhy-simple",
        "bin/cyhy-snapshot",
        "bin/cyhy-suborg",
        "bin/cyhy-ticket",
        "bin/cyhy-tool",
    ],
    # url='http://pypi.python.org/pypi/cyhy/',
    license="LICENSE.txt",
    description="Core scanning libraries for Cyber Hygiene",
    long_description=open("README.md").read(),
    install_requires=[
        "dnspython >= 1.16.0",
        "docopt >= 0.6.2",
        "geoip2 >= 2.3.0",
        "maxminddb <2.0.0",
        "mongokit >= 0.9.0",
        # netaddr 0.10.0 removed netaddr.ip.IPV4_PRIVATE.
        "netaddr >= 0.7.10, < 0.10.0",
        "pandas >= 0.16.2",  # TODO: test with 0.19.1
        "progressbar >=2.3-dev",
        "pycrypto >= 2.6",
        "pymongo >= 2.9.2, < 3",
        "python-dateutil >= 2.2",
        "PyYAML >= 3.12",
        "six >= 1.9",
        "validators == 0.14.2",
    ],
    extras_require={
        "dev": ["ipython >= 5.8.0", "mock >= 2.0.0"],
        # These are deliberately not included in the "dev" extra above: the
        # Dockerfile runs "pip install .[dev]" and the image does not include
        # git, so the VCS requirement below would break the Docker build.
        "test": [
            # cyhy-commander is not published to PyPI, so it is referenced
            # directly from GitHub.  It is required by
            # cyhy/test/test_nmap_handler.py, which exercises
            # cyhy_commander.nmap.nmap_handler.
            "cyhy-commander @ git+https://github.com/cisagov/cyhy-commander.git@v2.0.0",
            "mock >= 2.0.0",
            # pyfakefs 4.0 dropped Python 2.7 support.
            "pyfakefs >= 3.7, < 4.0",
            # pytest 5.0 dropped Python 2.7 support.
            "pytest >= 4.6, < 5.0",
        ],
    },
)
