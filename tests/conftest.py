"""Shared fixtures. Imports only logging and pytest: the runner session loads this file too,
and must not import boto3 or the real botocore."""

import logging

import pytest


class _ListHandler(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.records = []

    def emit(self, record):
        self.records.append(record)


@pytest.fixture()
def root_log():
    """Capture what Lambda's root handler would see at DEBUG.

    Not caplog: it also attaches to non-propagating loggers, which hides propagation leaks.
    """
    root, handler = logging.getLogger(), _ListHandler()
    level = root.level
    root.addHandler(handler)
    root.setLevel(logging.DEBUG)
    yield handler.records
    root.removeHandler(handler)
    root.setLevel(level)
