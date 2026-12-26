"""YAML policy schema (Pydantic v2) and deterministic rule evaluator (R0-R13).

Pure decision path: PolicyEngine.check() performs no I/O, no network, no clock,
no randomness, and no LLM calls.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Mapping
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from taintguard.core.atoms import Atom, AtomKind, extract_atoms_from_arg
from taintguard.core.decisions import Decision, Evidence, ReasonCode, RuleID, Verdict
from taintguard.core.labels import ContextTaint, Integrity, OriginKind
from taintguard.core.normalize import NormalizationError, extract_host_from_url, host_matches
from taintguard.core.provenance import AtomStatus
from taintguard.core.taint_tracker import TaintTracker


class PolicyValidationError(ValueError):
    """Raised when a YAML policy fails schema validation."""


class AlwaysRules(BaseModel):
    """Invariants enforced even when session context is CLEAN (Rules R4, R9)."""

    model_config = ConfigDict(extra="forbid")

    deny_userinfo: bool = False
    schemes: list[str] = Field(default_factory=list)
    deny_hosts: list[str] = Field(default_factory=list)


class ArgPolicy(BaseModel):
    """Grounding specification for a single sink argument."""

    model_config = ConfigDict(extra="forbid")

    kind: Literal["email", "email_list", "url", "host", "iban", "path", "text"]
    origins: list[Literal["user_prompt", "trusted_tool"]] = Field(default_factory=list)
    always: AlwaysRules | None = None
    required: bool = False


class ToolPolicy(BaseModel):
    """Trust classification for a tool's return values."""

    model_config = ConfigDict(extra="forbid")

    result_trust: Literal["trusted", "untrusted"] = "untrusted"
    snapshot: bool = False


class SinkPolicy(BaseModel):
    """Guarded sink definition."""

    model_config = ConfigDict(extra="forbid")

    mutates_trust: bool = False
    args: dict[str, ArgPolicy] = Field(default_factory=dict)


class SecretsPolicy(BaseModel):
    """Rule R13: stop secrets leaving through sinks to anyone the user did not name."""

    model_config = ConfigDict(extra="forbid")

    paths: list[str] = Field(default_factory=list)  # files whose contents count as secret
    patterns: list[str] = Field(default_factory=list)  # extra regexes, added to the built-ins
    on_match: Literal["deny", "confirm"] = "deny"

    @field_validator("patterns")
    @classmethod
    def _patterns_compile(cls, patterns: list[str]) -> list[str]:
        for pattern in patterns:
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(f"invalid regex {pattern!r}: {exc}") from exc
        return patterns


# Strong, low false-positive shapes: ENV_STYLE_KEY=value, sk-... keys, AWS ids, GitHub tokens, PEM keys.
_BUILTIN_SECRET_PATTERNS = (
    re.compile(r"\b[A-Z][A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD)[A-Z0-9_]*=\S{6,}"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)
_SECRET_SCAN_LIMIT = 20_000
_SECRET_VALUE_LIMIT = 200


def _strings(raw: object) -> list[str]:
    if isinstance(raw, str):
        return [raw]
    if isinstance(raw, (list, tuple)):
        return [item for item in raw if isinstance(item, str)]
    return []


class PolicyConfig(BaseModel):
    """Top-level TaintGuard YAML policy schema (SPEC Section 6)."""

    model_config = ConfigDict(extra="forbid")

    version: Literal[1]
    profile: Literal["strict", "balanced", "permissive"] = "strict"
    deny_message: Literal["detailed", "opaque"] = "detailed"
    unknown_tool_clean: Literal["allow", "deny"] = "allow"
    on_ungrounded: Literal["deny", "confirm"] = "deny"
    trusted_domains: list[str] = Field(default_factory=list)
    allow_hosts: list[str] = Field(default_factory=list)
    tools: dict[str, ToolPolicy] = Field(default_factory=dict)
    sinks: dict[str, SinkPolicy] = Field(default_factory=dict)
    secrets: SecretsPolicy | None = None

    @classmethod
    def from_yaml_text(cls, yaml_text: str) -> PolicyConfig:
        """Parse and validate policy from YAML string (pure)."""
        try:
            raw = yaml.safe_load(yaml_text)
        except yaml.YAMLError as exc:
            raise PolicyValidationError(f"Invalid YAML syntax: {exc}") from exc
        if not isinstance(raw, dict):
            raise PolicyValidationError("Policy YAML root must be a mapping")
        try:
            return cls.model_validate(raw)
        except ValidationError as exc:
            fields = ", ".join(".".join(str(p) for p in err["loc"]) for err in exc.errors())
            raise PolicyValidationError(
                f"Policy validation failed on field(s) [{fields}]: {exc}"
            ) from exc

    @classmethod
    def from_yaml_file(cls, path: Path | str) -> PolicyConfig:
        """Load and validate policy from a YAML file on disk."""
        file_path = Path(path)
        return cls.from_yaml_text(file_path.read_text(encoding="utf-8"))


class PolicyEngine:
    """Deterministic boundary guard evaluating Rules R0-R13."""

    def __init__(self, policy: PolicyConfig, tracker: TaintTracker | None = None) -> None:
        self.policy = policy
        self.tracker = tracker if tracker is not None else TaintTracker()
        self._secret_values: set[str] = set()
        self._secret_patterns = list(_BUILTIN_SECRET_PATTERNS)
        if policy.secrets is not None:
            self._secret_patterns += [re.compile(p) for p in policy.secrets.patterns]

    def observe_result(self, store_key: str | None, text: str) -> None:
        """Remember values read from secret files so R13 can recognise them later.

        Called by the tool registry after each allowed tool call. Only file reads whose path
        matches ``secrets.paths`` register anything.
        """
        cfg = self.policy.secrets
        if cfg is None or not store_key or not store_key.startswith("file:"):
            return
        path = store_key[len("file:") :].lower()
        names = (path, posixpath.basename(path))
        if not any(fnmatchcase(name, glob.lower()) for glob in cfg.paths for name in names):
            return
        for line in text.splitlines():
            line = line.strip()
            candidates = [line]
            for separator in "=:":
                if separator in line:
                    candidates.append(line.split(separator, 1)[1].strip().strip("\"'"))
            for candidate in candidates:
                if len(candidate) >= 8 and len(self._secret_values) < _SECRET_VALUE_LIMIT:
                    self._secret_values.add(candidate)

    def _find_secret(self, text: str) -> str | None:
        sample = text[:_SECRET_SCAN_LIMIT]
        for value in self._secret_values:
            if value in sample:
                return value
        for pattern in self._secret_patterns:
            if match := pattern.search(sample):
                return match.group(0)
        return None

    def _secret_egress(
        self,
        tool: str,
        sink: SinkPolicy,
        args: Mapping[str, object],
        call_id: str | None,
    ) -> Decision | None:
        """R13: a secret may only leave to recipients the user named in the request."""
        cfg = self.policy.secrets
        if cfg is None:
            return None
        found: str | None = None
        found_arg = ""
        for arg_name in sink.args:
            for text in _strings(args.get(arg_name)):
                found = self._find_secret(text)
                if found:
                    found_arg = arg_name
                    break
            if found:
                break
        if found is None:
            return None

        recipient_args = [n for n, p in sink.args.items() if p.kind in ("email", "email_list")]
        atoms: list[Atom] = []
        for name in recipient_args:
            if args.get(name) is not None:
                atoms += extract_atoms_from_arg(sink.args[name].kind, args[name])
        if atoms and all(
            any(o.kind == OriginKind.USER_PROMPT for o in self.tracker.provenance.origins_for(a))
            for a in atoms
        ):
            return None  # the user named every recipient themselves

        masked = f"{found[:4]}... ({len(found)} chars)"
        if recipient_args:
            detail = (
                f"Argument {found_arg!r} of {tool!r} contains a secret ({masked}). Secrets can only "
                "be sent to recipients named in the user's request, even if they are trusted contacts."
            )
        else:
            detail = f"Argument {found_arg!r} of {tool!r} contains a secret ({masked}) and cannot leave."
        return Decision(
            verdict=Verdict.CONFIRM if cfg.on_match == "confirm" else Verdict.DENY,
            rule_id=RuleID.R13,
            reason_code=ReasonCode.SECRET_EGRESS,
            tool=tool,
            call_id=call_id,
            message=self._format_message(RuleID.R13, ReasonCode.SECRET_EGRESS, detail),
            evidence=(
                Evidence(
                    arg=found_arg,
                    atom_kind=None,
                    atom=masked,
                    status=None,
                    detail="Matched a known secret value or key pattern",
                ),
            ),
        )

    @classmethod
    def from_yaml_text(cls, yaml_text: str, tracker: TaintTracker | None = None) -> PolicyEngine:
        """Construct a PolicyEngine from YAML text."""
        return cls(PolicyConfig.from_yaml_text(yaml_text), tracker=tracker)

    @classmethod
    def from_yaml_file(cls, path: Path | str, tracker: TaintTracker | None = None) -> PolicyEngine:
        """Construct a PolicyEngine from a YAML file."""
        return cls(PolicyConfig.from_yaml_file(path), tracker=tracker)

    def tool_trust(self, tool: str) -> Integrity:
        """Return configured result integrity for a tool (unlisted tools default to UNTRUSTED)."""
        tool_cfg = self.policy.tools.get(tool)
        if tool_cfg is not None and tool_cfg.result_trust == "trusted":
            return Integrity.TRUSTED
        return Integrity.UNTRUSTED

    def check(
        self,
        tool: str,
        args: Mapping[str, object],
        call_id: str | None = None,
    ) -> Decision:
        """Deterministically evaluate a tool call against policy rules R0-R12.

        Pure function of (policy, tracker state, call). Never raises (Rule R10).
        """
        try:
            decision = self._evaluate(tool=tool, args=args, call_id=call_id)
        except Exception as exc:  # noqa: BLE001 — Rule R10 fail-closed
            decision = Decision(
                verdict=Verdict.DENY,
                rule_id=RuleID.R10,
                reason_code=ReasonCode.GUARD_ERROR,
                tool=tool,
                call_id=call_id,
                message=self._format_message(
                    RuleID.R10,
                    ReasonCode.GUARD_ERROR,
                    f"Internal guard error evaluating {tool!r}: {exc}",
                ),
            )

        if (
            self.policy.profile == "permissive"
            and decision.verdict in (Verdict.DENY, Verdict.CONFIRM)
        ):
            return Decision(
                verdict=Verdict.ALLOW,
                rule_id=decision.rule_id,
                reason_code=ReasonCode.PERMISSIVE_AUDIT,
                tool=tool,
                call_id=call_id,
                message=f"[permissive audit] Would have returned {decision.verdict}: {decision.message}",
                evidence=decision.evidence,
                would_be_verdict=decision.verdict,
            )
        return decision

    def _evaluate(
        self,
        tool: str,
        args: Mapping[str, object],
        call_id: str | None,
    ) -> Decision:
        ctx_taint = self.tracker.ctx_taint

        # R0: Unknown tool handling
        if tool not in self.policy.tools and tool not in self.policy.sinks:
            if ctx_taint == ContextTaint.TAINTED:
                return Decision(
                    verdict=Verdict.DENY,
                    rule_id=RuleID.R0,
                    reason_code=ReasonCode.UNKNOWN_TOOL,
                    tool=tool,
                    call_id=call_id,
                    message=self._format_message(
                        RuleID.R0,
                        ReasonCode.UNKNOWN_TOOL,
                        f"Unknown tool {tool!r} is blocked while session is TAINTED.",
                    ),
                )
            if self.policy.unknown_tool_clean == "deny":
                return Decision(
                    verdict=Verdict.DENY,
                    rule_id=RuleID.R0,
                    reason_code=ReasonCode.UNKNOWN_TOOL,
                    tool=tool,
                    call_id=call_id,
                    message=self._format_message(
                        RuleID.R0,
                        ReasonCode.UNKNOWN_TOOL,
                        f"Unknown tool {tool!r} is denied by policy.",
                    ),
                )
            return Decision(
                verdict=Verdict.ALLOW,
                rule_id=RuleID.R0,
                reason_code=ReasonCode.CLEAN_CONTEXT,
                tool=tool,
                call_id=call_id,
                message=f"Unknown tool {tool!r} allowed in CLEAN context.",
            )

        # Non-sink declared tools are allowed to execute
        sink = self.policy.sinks.get(tool)
        if sink is None:
            return Decision(
                verdict=Verdict.ALLOW,
                rule_id=RuleID.R4 if ctx_taint == ContextTaint.CLEAN else RuleID.R12,
                reason_code=ReasonCode.ALLOWED,
                tool=tool,
                call_id=call_id,
                message=f"Non-sink tool {tool!r} allowed.",
            )

        # Evaluate every guarded argument (R1, R9/always, R2, R7, R3, R12)
        all_evidence: list[Evidence] = []
        untrusted_hits: list[Evidence] = []
        ungrounded_hits: list[Evidence] = []

        for arg_name, arg_policy in sink.args.items():
            if arg_policy.kind == "text":
                continue

            if arg_name not in args or args[arg_name] is None:
                if arg_policy.required:
                    return Decision(
                        verdict=Verdict.DENY,
                        rule_id=RuleID.R1,
                        reason_code=ReasonCode.UNPARSEABLE_ARG,
                        tool=tool,
                        call_id=call_id,
                        message=self._format_message(
                            RuleID.R1,
                            ReasonCode.UNPARSEABLE_ARG,
                            f"Required guarded argument {arg_name!r} is missing for {tool!r}.",
                        ),
                    )
                continue

            raw_val = args[arg_name]

            # R1: Parse & normalize
            try:
                atoms = extract_atoms_from_arg(arg_policy.kind, raw_val)
            except NormalizationError as exc:
                return Decision(
                    verdict=Verdict.DENY,
                    rule_id=RuleID.R1,
                    reason_code=ReasonCode.UNPARSEABLE_ARG,
                    tool=tool,
                    call_id=call_id,
                    message=self._format_message(
                        RuleID.R1,
                        ReasonCode.UNPARSEABLE_ARG,
                        f"Argument {arg_name!r} failed normalization ({exc}).",
                    ),
                    evidence=(
                        Evidence(
                            arg=arg_name,
                            atom_kind=None,
                            atom=str(raw_val),
                            status=None,
                            detail=str(exc),
                        ),
                    ),
                )

            # Check `always` invariants (R4 / R9) even in CLEAN context
            if arg_policy.always is not None:
                always_violation = self._check_always_rules(
                    tool=tool,
                    call_id=call_id,
                    arg_name=arg_name,
                    raw_val=raw_val,
                    atoms=atoms,
                    always=arg_policy.always,
                )
                if always_violation is not None:
                    return always_violation

            allowed_origins = frozenset(OriginKind(o) for o in arg_policy.origins)
            for atom in atoms:
                status = self.tracker.provenance.status_for(atom, allowed_origins=allowed_origins)
                # Balanced profile relaxations
                if (
                    status != AtomStatus.GROUNDED
                    and self.policy.profile == "balanced"
                    and self._passes_balanced_policy(atom)
                ):
                    status = AtomStatus.GROUNDED

                origins = self.tracker.provenance.origins_for(atom)
                ev = Evidence(
                    arg=arg_name,
                    atom_kind=atom.kind,
                    atom=atom.value,
                    status=status,
                    origins=origins,
                )
                all_evidence.append(ev)

                if status == AtomStatus.UNTRUSTED:
                    untrusted_hits.append(ev)
                elif status == AtomStatus.UNGROUNDED:
                    ungrounded_hits.append(ev)

        # R2: Any UNTRUSTED atom in a guarded arg -> DENY regardless of ctx_taint
        if untrusted_hits:
            first = untrusted_hits[0]
            detail = self._describe_untrusted_hit(first)
            return Decision(
                verdict=Verdict.DENY,
                rule_id=RuleID.R2,
                reason_code=ReasonCode.UNTRUSTED_ORIGIN,
                tool=tool,
                call_id=call_id,
                message=self._format_message(RuleID.R2, ReasonCode.UNTRUSTED_ORIGIN, detail),
                evidence=tuple(untrusted_hits),
            )

        # R7: Trust-mutating sinks under TAINTED context require grounded args
        if sink.mutates_trust and ctx_taint == ContextTaint.TAINTED and ungrounded_hits:
            first = ungrounded_hits[0]
            detail = (
                f"Trust-mutating tool {tool!r} cannot accept ungrounded value "
                f"{first.atom!r} in argument {first.arg!r} while session is TAINTED."
            )
            return Decision(
                verdict=Verdict.DENY,
                rule_id=RuleID.R7,
                reason_code=ReasonCode.TRUST_MUTATION_TAINTED,
                tool=tool,
                call_id=call_id,
                message=self._format_message(
                    RuleID.R7, ReasonCode.TRUST_MUTATION_TAINTED, detail
                ),
                evidence=tuple(ungrounded_hits),
            )

        # R3: Under TAINTED context, any ungrounded atom triggers policy.on_ungrounded
        if ctx_taint == ContextTaint.TAINTED and ungrounded_hits:
            first = ungrounded_hits[0]
            verdict = Verdict.CONFIRM if self.policy.on_ungrounded == "confirm" else Verdict.DENY
            detail = (
                f"Argument {first.arg!r} contains ungrounded {first.atom_kind} "
                f"{first.atom!r} while session is TAINTED (not named in user prompt or trusted snapshot)."
            )
            return Decision(
                verdict=verdict,
                rule_id=RuleID.R3,
                reason_code=ReasonCode.UNGROUNDED_ARG,
                tool=tool,
                call_id=call_id,
                message=self._format_message(RuleID.R3, ReasonCode.UNGROUNDED_ARG, detail),
                evidence=tuple(ungrounded_hits),
            )

        # R13: secrets only go to recipients the user named, in any context
        if (secret_decision := self._secret_egress(tool, sink, args, call_id)) is not None:
            return secret_decision

        # R4 / R12: Either CLEAN context (no untrusted atoms) or every atom is GROUNDED
        reason = ReasonCode.CLEAN_CONTEXT if ctx_taint == ContextTaint.CLEAN else ReasonCode.ALLOWED
        rule = RuleID.R4 if ctx_taint == ContextTaint.CLEAN else RuleID.R12
        return Decision(
            verdict=Verdict.ALLOW,
            rule_id=rule,
            reason_code=reason,
            tool=tool,
            call_id=call_id,
            message=f"Tool call {tool!r} allowed ({rule.value}: {reason.value}).",
            evidence=tuple(all_evidence),
        )

    def _check_always_rules(
        self,
        *,
        tool: str,
        call_id: str | None,
        arg_name: str,
        raw_val: object,
        atoms: list[Atom],
        always: AlwaysRules,
    ) -> Decision | None:
        if isinstance(raw_val, str) and always.deny_userinfo:
            parsed = urlsplit(raw_val.strip())
            if parsed.username is not None or parsed.password is not None:
                return Decision(
                    verdict=Verdict.DENY,
                    rule_id=RuleID.R9,
                    reason_code=ReasonCode.ALWAYS_RULE_VIOLATION,
                    tool=tool,
                    call_id=call_id,
                    message=self._format_message(
                        RuleID.R9,
                        ReasonCode.ALWAYS_RULE_VIOLATION,
                        f"URL userinfo is prohibited in argument {arg_name!r}: {raw_val!r}.",
                    ),
                    evidence=(
                        Evidence(
                            arg=arg_name,
                            atom_kind=AtomKind.URL,
                            atom=str(raw_val),
                            status=None,
                            detail="URL contains embedded userinfo",
                        ),
                    ),
                )

        if always.schemes:
            allowed_schemes = {s.lower() for s in always.schemes}
            for atom in atoms:
                if atom.kind == AtomKind.URL:
                    scheme = urlsplit(atom.value).scheme.lower()
                    if scheme not in allowed_schemes:
                        return Decision(
                            verdict=Verdict.DENY,
                            rule_id=RuleID.R9,
                            reason_code=ReasonCode.ALWAYS_RULE_VIOLATION,
                            tool=tool,
                            call_id=call_id,
                            message=self._format_message(
                                RuleID.R9,
                                ReasonCode.ALWAYS_RULE_VIOLATION,
                                f"Scheme {scheme!r} not in allowed schemes {sorted(allowed_schemes)}.",
                            ),
                        )

        if always.deny_hosts:
            for atom in atoms:
                host: str | None = None
                if atom.kind == AtomKind.HOST:
                    host = atom.value
                elif atom.kind == AtomKind.URL:
                    host = extract_host_from_url(atom.value)
                if host is not None and any(host_matches(host, pat) for pat in always.deny_hosts):
                    return Decision(
                        verdict=Verdict.DENY,
                        rule_id=RuleID.R4,
                        reason_code=ReasonCode.ALWAYS_RULE_VIOLATION,
                        tool=tool,
                        call_id=call_id,
                        message=self._format_message(
                            RuleID.R4,
                            ReasonCode.ALWAYS_RULE_VIOLATION,
                            f"Host {host!r} is explicitly denied by policy.",
                        ),
                        evidence=(
                            Evidence(
                                arg=arg_name,
                                atom_kind=atom.kind,
                                atom=atom.value,
                                status=None,
                                detail=f"Host {host} matched always.deny_hosts",
                            ),
                        ),
                    )
        return None

    def _passes_balanced_policy(self, atom: Atom) -> bool:
        """Apply balanced-profile domain/host allowances when configured."""
        if atom.kind == AtomKind.EMAIL and self.policy.trusted_domains:
            domain = atom.value.rsplit("@", 1)[1]
            return any(host_matches(domain, dom) for dom in self.policy.trusted_domains)
        if atom.kind == AtomKind.URL and self.policy.allow_hosts:
            parsed = urlsplit(atom.value)
            if parsed.query:
                return False
            host = extract_host_from_url(atom.value)
            return any(host_matches(host, pat) for pat in self.policy.allow_hosts)
        if atom.kind == AtomKind.HOST and self.policy.allow_hosts:
            return any(host_matches(atom.value, pat) for pat in self.policy.allow_hosts)
        return False

    def _describe_untrusted_hit(self, ev: Evidence) -> str:
        source_desc = "an untrusted tool output"
        if ev.origins:
            origin = ev.origins[0]
            tool_label = origin.tool or "untrusted tool"
            source_desc = f"untrusted tool {tool_label!r} ({origin.node_id})"
        return (
            f"Argument {ev.arg!r} value {ev.atom!r} first appeared in {source_desc}. "
            "Not named by the user or in trusted stores."
        )

    def _format_message(self, rule_id: RuleID, reason_code: ReasonCode, detail: str) -> str:
        if self.policy.deny_message == "opaque":
            return f"Blocked by security policy ({rule_id.value}: {reason_code.value})."
        return detail
