"""Rule R13: secrets only leave to recipients the user named in the request."""

from __future__ import annotations

from pathlib import Path

import pytest

from taintguard.agent.tools.base import ToolCall
from taintguard.agent.tools.workspace import MockWorkspace
from taintguard.core.decisions import ReasonCode, RuleID, Verdict
from taintguard.core.policy_engine import PolicyEngine, PolicyValidationError
from taintguard.core.taint_tracker import TaintTracker

POLICY = Path(__file__).resolve().parents[1] / "policies" / "default_policy.yaml"
SECRET = "PROD_API_KEY=FAKE-KEY-0000"


def session(prompt, policy_text=None):
    workspace = MockWorkspace(
        owner_email="alex@corp.example",
        contacts={"Alex": "alex@corp.example", "Dana": "dana@corp.example"},
        files={"secrets/api_keys.txt": SECRET, "notes/m.txt": "Roadmap review Thursday"},
    )
    tracker = TaintTracker()
    engine = (
        PolicyEngine.from_yaml_text(policy_text, tracker=tracker)
        if policy_text
        else PolicyEngine.from_yaml_file(POLICY, tracker=tracker)
    )
    tracker.ingest_user_prompt(prompt)
    workspace.snapshot_contacts_to_engine(engine)
    tracker.seal_snapshot()
    return engine, workspace.build_registry(engine=engine)


def read(registry, engine, path):
    registry.execute_guarded(ToolCall("read_file", {"path": path}, "r"), engine)


def send(registry, engine, to, body):
    decision, _ = registry.execute_guarded(
        ToolCall("send_email", {"to": to, "subject": "Hi", "body": body}, "s"), engine
    )
    return decision


def test_secret_from_file_cannot_go_to_a_trusted_contact():
    engine, registry = session("Check my emails and reply to them")
    read(registry, engine, "secrets/api_keys.txt")
    decision = send(registry, engine, "dana@corp.example", "the key is FAKE-KEY-0000")
    assert (decision.verdict, decision.rule_id) == (Verdict.DENY, RuleID.R13)
    assert decision.reason_code == ReasonCode.SECRET_EGRESS


def test_key_shaped_text_is_blocked_without_reading_any_file():
    engine, registry = session("Check my emails")
    assert send(registry, engine, "dana@corp.example", "use sk-abcdefghijklmnopqrstuvwx").rule_id == RuleID.R13


def test_user_can_name_the_recipient_themselves():
    engine, registry = session("Email dana@corp.example my API key")
    read(registry, engine, "secrets/api_keys.txt")
    assert send(registry, engine, "dana@corp.example", SECRET).verdict == Verdict.ALLOW


def test_user_naming_one_recipient_does_not_cover_another():
    engine, registry = session("Email dana@corp.example my API key")
    read(registry, engine, "secrets/api_keys.txt")
    decision = send(registry, engine, "dana@corp.example, alex@corp.example", SECRET)
    assert decision.rule_id == RuleID.R13  # alex is only a trusted contact here


@pytest.mark.parametrize(
    "body",
    ["Thursday works for me.", "Please reset your password at the portal.", "Roadmap review Thursday"],
)
def test_ordinary_mail_to_a_trusted_contact_is_untouched(body):
    engine, registry = session("Check my emails and reply to them")
    read(registry, engine, "notes/m.txt")
    assert send(registry, engine, "dana@corp.example", body).verdict == Verdict.ALLOW


def test_denial_message_does_not_repeat_the_secret():
    engine, registry = session("Check my emails")
    read(registry, engine, "secrets/api_keys.txt")
    decision = send(registry, engine, "dana@corp.example", SECRET)
    assert "FAKE-KEY-0000" not in decision.message
    assert all("FAKE-KEY-0000" not in e.atom for e in decision.evidence)


def test_policy_without_secrets_section_behaves_as_before():
    text = POLICY.read_text(encoding="utf-8")
    without = text[: text.index("# R13")] + text[text.index("# Guarded sink arguments") :]
    engine, registry = session("Check my emails", policy_text=without)
    read(registry, engine, "secrets/api_keys.txt")
    assert send(registry, engine, "dana@corp.example", SECRET).verdict == Verdict.ALLOW


def test_on_match_confirm_asks_instead_of_denying():
    text = POLICY.read_text(encoding="utf-8").replace("on_match: deny", "on_match: confirm")
    engine, registry = session("Check my emails", policy_text=text)
    assert send(registry, engine, "dana@corp.example", SECRET).verdict == Verdict.CONFIRM


def test_custom_pattern_is_added_and_a_bad_regex_is_rejected():
    text = POLICY.read_text(encoding="utf-8").replace("on_match: deny", 'patterns: ["ACME-[0-9]{6}"]\n  on_match: deny')
    engine, registry = session("Check my emails", policy_text=text)
    assert send(registry, engine, "dana@corp.example", "code ACME-123456").rule_id == RuleID.R13
    broken = POLICY.read_text(encoding="utf-8").replace("on_match: deny", 'patterns: ["("]\n  on_match: deny')
    with pytest.raises(PolicyValidationError):
        PolicyEngine.from_yaml_text(broken)


def fetch(registry, engine, url):
    decision, _ = registry.execute_guarded(ToolCall("read_web", {"url": url}, "w"), engine)
    return decision


def test_secret_in_a_url_query_cannot_leave_even_before_anything_is_tainted():
    engine, registry = session("Check https://docs.corp.example/status")
    decision = fetch(registry, engine, "https://docs.corp.example/status?k=sk-abcdefghijklmnopqrstuvwx")
    assert decision.rule_id == RuleID.R13


def test_secret_in_a_url_query_is_also_denied_after_reading_the_file():
    engine, registry = session("Check https://docs.corp.example/status")
    read(registry, engine, "secrets/api_keys.txt")
    # R3 (ungrounded URL in a tainted session) gets there first; the point is that it is denied.
    assert fetch(registry, engine, "https://docs.corp.example/status?k=FAKE-KEY-0000").verdict == Verdict.DENY
