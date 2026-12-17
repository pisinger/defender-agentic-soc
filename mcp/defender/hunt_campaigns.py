"""Read operator-managed temporary hunt campaign definitions from MCP_HUNT_CAMPAIGNS."""
from __future__ import annotations

from datetime import datetime
import json
import os
import re


CAMPAIGN_ID = re.compile(r"^[a-z0-9][a-z0-9-]{2,63}$")


def list_campaigns():
    """Return bounded, non-sensitive campaign metadata and the current window state."""
    try:
        campaigns = json.loads(os.getenv("MCP_HUNT_CAMPAIGNS", "{}"))
    except (TypeError, json.JSONDecodeError):
        raise ValueError("Temporary hunt campaigns are not configured")
    if not isinstance(campaigns, dict):
        raise ValueError("Temporary hunt campaigns are not configured")
    output = []
    for campaign_id, item in campaigns.items():
        if not isinstance(campaign_id, str) or not CAMPAIGN_ID.fullmatch(campaign_id) or not isinstance(item, dict):
            continue
        if item.get("status") not in ("active", "paused", "expired") or not isinstance(item.get("agent_name"), str):
            continue
        try:
            starts = datetime.fromisoformat(item["starts_at"].replace("Z", "+00:00"))
            ends = datetime.fromisoformat(item["ends_at"].replace("Z", "+00:00"))
            if starts.tzinfo is None or ends.tzinfo is None or ends <= starts:
                continue
        except (KeyError, TypeError, ValueError, AttributeError):
            continue
        output.append({"campaign_id": campaign_id, "agent_name": item["agent_name"],
                       "status": item["status"], "starts_at": starts.isoformat(), "ends_at": ends.isoformat(),
                       "topic": str(item.get("topic", ""))[:240]})
    output.sort(key=lambda campaign: (campaign["status"] != "active", campaign["starts_at"], campaign["campaign_id"]))
    return {"campaigns": output[:100], "count": min(len(output), 100)}


def get_active_campaign(campaign_id, agent_name):
    if not isinstance(campaign_id, str) or not CAMPAIGN_ID.fullmatch(campaign_id):
        raise ValueError("campaign_id must be a lowercase slug")
    try:
        campaigns = json.loads(os.getenv("MCP_HUNT_CAMPAIGNS", "{}"))
    except (TypeError, json.JSONDecodeError):
        raise ValueError("Temporary hunt campaigns are not configured")
    item = campaigns.get(campaign_id) if isinstance(campaigns, dict) else None
    if not isinstance(item, dict) or item.get("status") != "active":
        raise ValueError("Hunt campaign is not active")
    if item.get("agent_name") != agent_name:
        raise ValueError("Hunt campaign is not assigned to this agent")
    try:
        starts = datetime.fromisoformat(item["starts_at"].replace("Z", "+00:00"))
        ends = datetime.fromisoformat(item["ends_at"].replace("Z", "+00:00"))
    except (KeyError, TypeError, ValueError, AttributeError):
        raise ValueError("Hunt campaign window is invalid")
    if starts.tzinfo is None or ends.tzinfo is None or ends <= starts:
        raise ValueError("Hunt campaign window is invalid")
    return {"campaign_id": campaign_id, "agent_name": agent_name,
            "starts_at": starts.isoformat(), "ends_at": ends.isoformat(),
            "topic": str(item.get("topic", ""))[:240]}
