"""Scenario policies: how investigation memory behaves per agent playbook.

A scenario is the agent's playbook, identified by the Foundry agent name (x-ms-foundry-baggage). Investigation
state (completed / unfinished runs, checkpoints) is kept per scenario, so a general incident agent does not treat
a phishing triage as its own completed work. Stored tool results stay shared across scenarios on an incident.

Per scenario:
  evidence_tools   a run may only be "completed" if at least one of these returned evidence in that run
  change_triggers  incident changes that turn an earlier completed run into "changed_since_completed":
                   alerts           alert added to or removed from the incident (correlation)
                   evidence         an existing alert gained evidence entities
                   merge            incident merged into another one (redirectIncidentId)
                   comments         new incident comment not written by this triage automation (author can be a
                                    person, another agent, or an automation: untrusted, a reason to re-check only)
                   reopen           proposal said resolved, incident is no longer resolved and was updated after completion
                   severity         severity differs from both the value at completion and the proposed severity
                   classification  analyst classification or determination changes; re-check an open incident
                   agent_revision   the agent's behavior changed since completion (instructions incl. shared
                                    includes, model, MCP tool config); a pure code deploy keeps the revision
  incident_write   who may write incident comments, tags, or escalation (the incident write tools):
                   "orchestrator" = only the orchestrator may write the merged result; anything else = never.
                   Set by the operator in agent.json scenario_policy, never by the caller
  case_task_write  who may read incident cases and create recommendation tasks:
                   "orchestrator" = only the orchestrator may create tasks; anything else = never.
                   Set by the operator in agent.json scenario_policy, never by the caller
  create_alerts    true = this agent may call create_hunt_alert (Graph createAlert). Default false; only the
                   operator sets it in agents/<purpose>/agent.json scenario_policy, never the caller
  hunt_memory      true = this agent may write threat hunt summaries (save_hunt_summary). Default false; set by the
                   operator in agent.json scenario_policy, never by the caller
  hunt_followups   true = this agent may queue a bounded, delayed threat-hunt follow-up. Default false; operator only.
  revision         set by scripts/deploy.ps1 from agents/<purpose>/ (hash); not configured by hand

Add a scenario here, or override/extend without a code change through the app setting
MCP_SCENARIO_POLICIES = '{"general-incident-agent": {"evidence_tools": ["get_incident"], "change_triggers": [...]}}'.
"""
import json
import logging
import os
import html
import re

ALL_TRIGGERS = ("alerts", "evidence", "merge", "comments", "reopen", "severity", "classification", "agent_revision")

DEFAULT_POLICY = {
    "evidence_tools": ["get_incident", "investigate_email", "run_hunting_query", "run_named_query"],
    "change_triggers": list(ALL_TRIGGERS),
    "create_alerts": False,
    "hunt_memory": False,
    "hunt_followups": False,
    "incident_write": "",
    "case_task_write": "",
}

POLICIES = {
    # Keep already-published ps-hunter runs capable of finishing queued follow-ups after the manifest rename.
    "ps-hunter": {
        "evidence_tools": ["run_hunting_query", "run_named_query"],
        "change_triggers": ["agent_revision"],
        "create_alerts": True,
        "hunt_memory": True,
        "hunt_followups": True,
    },
    "ps-phishing-triage": {
        "evidence_tools": ["investigate_email", "get_incident"],
        "change_triggers": list(ALL_TRIGGERS),
    },
}

# Comments written by the triage automation itself never count as a change. Spoofing the prefix only hides a
# comment from change detection (no rerun trigger); it never makes a comment trusted.
TRIAGE_COMMENT_PREFIXES = ("ai triage",)
# Agent comments name their agent in one of two layouts: the earlier header "AI triage (<agent> v<version>) · ..."
# or the current footer "AI triage · <agent> v<version> · ..." (the header now carries only verdict and confidence).
_TRIAGE_HEADER = re.compile(r"^ai triage \(([a-z0-9][a-z0-9._-]{0,80}) v", re.I)
# The footer is the comment's last element and ends with "verify before acting" (plus an optional note). Only that
# final footer counts: the same words quoted in agent text or in an analyst's reply further up are ignored.
_TRIAGE_FOOTER = re.compile(r"ai triage · ([^\s·]{1,80}) v[^\s·]{1,40} · (?:(?!ai triage · ).)*?verify before acting"
                            r"(?: · (?:\d+ more points?[a-z ]{0,40}|shortened to fit;[a-z ]{0,60}))?\s*$", re.I | re.S)

_NAME = re.compile(r"[^a-z0-9._-]+")
_HARNESS_SCENARIOS = {
    "copilot-agent-health": "foundry-agent-health",
    "cp-agent-investigation": "ps-agent-investigation",
    "cp-app-investigation": "ps-app-investigation",
    "cp-cloud-posture": "ps-cloud-posture",
    "cp-container-invest": "ps-container-investigation",
    "cp-defender-admin": "ps-defender-admin-auditor",
    "cp-device-investigation": "ps-device-investigation",
    "cp-exploitable-cve": "ps-exploitable-cve-finder",
    "cp-incident-orchestrator": "ps-incident-orchestrator",
    "cp-phishing-triage": "ps-phishing-triage",
    "cp-tenant-inventory": "ps-tenant-inventory",
    "cp-threat-hunter": "ps-threat-hunter",
    "cp-user-investigation": "ps-user-investigation",
}


def scenario_name(agent_name):
    name = _NAME.sub("-", (agent_name or "").strip().lower()).strip("-")[:64]
    return _HARNESS_SCENARIOS.get(name, name) or "default"


def _overrides():
    raw = os.getenv("MCP_SCENARIO_POLICIES", "").strip()
    if not raw:
        return {}
    try:
        value = json.loads(raw)
        return value if isinstance(value, dict) else {}
    except json.JSONDecodeError:
        logging.warning("MCP_SCENARIO_POLICIES is not valid JSON; ignored")
        return {}


def policy(scenario):
    merged = dict(DEFAULT_POLICY)
    merged.update(POLICIES.get(scenario, {}))
    override = _overrides().get(scenario)
    if isinstance(override, dict):
        merged.update({k: v for k, v in override.items() if k in DEFAULT_POLICY and isinstance(v, list)})
        if isinstance(override.get("create_alerts"), bool):
            merged["create_alerts"] = override["create_alerts"]
        if isinstance(override.get("hunt_memory"), bool):
            merged["hunt_memory"] = override["hunt_memory"]
        if isinstance(override.get("hunt_followups"), bool):
            merged["hunt_followups"] = override["hunt_followups"]
        if override.get("incident_write") in ("orchestrator", ""):
            merged["incident_write"] = override["incident_write"]
        if override.get("case_task_write") in ("orchestrator", ""):
            merged["case_task_write"] = override["case_task_write"]
        if isinstance(override.get("revision"), str):
            merged["revision"] = override["revision"][:64]
    merged["change_triggers"] = [t for t in merged["change_triggers"] if t in ALL_TRIGGERS]
    return merged


_TAGS = re.compile(r"<[^>]{0,200}>")


def comment_plain(text):
    """Comment text without HTML markup: the MCP writes formatted (HTML) comments, matching works on the plain text."""
    return html.unescape(_TAGS.sub(" ", str(text or ""))).strip()


def triage_comment_agent(text):
    """Agent name (lower case) of an AI triage comment in plain text; '' for an AI comment that names no agent (for
    example the Logic App's), None for any other comment."""
    text = str(text or "").strip()
    m = _TRIAGE_HEADER.match(text) or _TRIAGE_FOOTER.search(text)
    if m:
        return m.group(1).lower()
    return "" if text.lower().startswith(TRIAGE_COMMENT_PREFIXES) else None


def is_triage_comment(comment):
    text = comment_plain((comment or {}).get("comment"))
    author = str((comment or {}).get("createdByDisplayName") or "").strip().lower()
    authors = {a.strip().lower() for a in os.getenv("TRIAGE_COMMENT_AUTHORS", "").split(",") if a.strip()}
    return triage_comment_agent(text) is not None or bool(author and author in authors)
