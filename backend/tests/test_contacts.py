"""Tests for the saved report recipients."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from taintguard.api.main import app
from taintguard.api.sentinel import set_sentinel
from taintguard.sentinel.contacts import ContactBook
from taintguard.sentinel.demo import DEMO_MALICIOUS
from taintguard.sentinel.notify import EscalationConfig
from taintguard.sentinel.service import Sentinel
from taintguard.sentinel.store import SentinelStore

URL = "/api/sentinel/contacts"


@pytest.fixture
def sentinel(tmp_path):
    cfg = EscalationConfig(contacts=("sec@corp.example",), outbox=tmp_path / "out")
    instance = Sentinel(SentinelStore(str(tmp_path / "s.db")), cfg, desktop=False)
    set_sentinel(instance)
    yield instance
    set_sentinel(None)


def test_add_delete_and_validate(sentinel):
    client = TestClient(app)
    assert client.get(URL).json() == ["sec@corp.example"]
    client.post(URL, json={"email": " Boss@Corp.example "})
    again = client.post(URL, json={"email": "boss@corp.example"})
    assert again.json() == ["sec@corp.example", "boss@corp.example"]
    assert client.post(URL, json={"email": "a@b.com\nBcc: x@y.com"}).status_code == 400
    assert client.delete(URL, params={"email": "sec@corp.example"}).json() == ["boss@corp.example"]
    assert client.delete(URL, params={"email": "nobody@corp.example"}).status_code == 404


def test_list_is_saved_and_deletes_stick(sentinel):
    book = ContactBook(sentinel.store, sentinel.escalation.contacts)
    book.remove("sec@corp.example")
    reopened = ContactBook(SentinelStore(sentinel.store.path), sentinel.escalation.contacts)
    assert reopened.list() == []


def test_report_goes_to_saved_list(sentinel, tmp_path):
    ContactBook(sentinel.store, sentinel.escalation.contacts).add("boss@corp.example")
    incident = sentinel.scan(DEMO_MALICIOUS)
    report = (tmp_path / "out" / f"{incident.id}.eml").read_text()
    assert "boss@corp.example" in report


def test_admin_key(sentinel, monkeypatch):
    monkeypatch.setenv("TG_ADMIN_KEY", "s3cret")
    client = TestClient(app)
    assert client.get(URL).status_code == 401
    assert client.get(URL, headers={"X-Admin-Key": "s3cret"}).status_code == 200