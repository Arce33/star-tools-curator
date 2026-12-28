"""Inert sample of install-time code in a Python package (issue #3).

scan.py reads this file; it never executes it. Everything below is a
placeholder: no network, no writes, no subprocesses. A real package could
replace the `pass` bodies with arbitrary work that runs during installation.
"""
from setuptools import setup
from setuptools.command.develop import develop as _develop
from setuptools.command.egg_info import egg_info as _egg_info
from setuptools.command.install import install as _install


class InstallCommand(_install):
    """Runs on `pip install`."""

    def run(self):
        pass  # inert placeholder: a real package could run code here


class DevelopCommand(_develop):
    """Runs on `pip install -e`."""

    def run(self):
        pass  # inert placeholder


class EggInfoCommand(_egg_info):
    """Runs when package metadata is generated."""

    def run(self):
        pass  # inert placeholder


# Simple literal assignment: ordinary setup.py metadata, not reported as install-time code.
MODULE_LEVEL_MARKER = "https://example.com/inert"  # placeholder host, no request

setup(
    name="example-package",
    version="0.0.0",
    description="Inert fixture for scan.py: never installed.",
    cmdclass={
        "install": InstallCommand,
        "develop": DevelopCommand,
        "egg_info": EggInfoCommand,
    },
)
