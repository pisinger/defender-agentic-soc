# Query sources and attribution

Some query logic and investigation pivots in this directory were adapted from the public [SCStelz/security-investigator](https://github.com/SCStelz/security-investigator) project. Relevant upstream query collections include:

- [Email threat detection](https://github.com/SCStelz/security-investigator/blob/main/queries/email/email_threat_detection.md)
- [AiTM threat detection](https://github.com/SCStelz/security-investigator/blob/main/queries/identity/aitm_threat_detection.md)
- [CloudAppEvents exploration](https://github.com/SCStelz/security-investigator/blob/main/queries/cloud/cloudappevents_exploration.md)

These are source references for selected ideas and query patterns, not a claim that every query here came from that project or that there is a one-to-one mapping. Local queries have been selected, rewritten, and adapted for this repository's Defender XDR schema, bounded `Timestamp` ranges, typed parameters, and runtime validation. Other queries were developed for this repository.

The Defender admin audit queries in `admin/` are adapted from [Hunting Microsoft Defender admin activity with KQL](https://github.com/pisinger/hunting/blob/main/defender-admin-audit-hunting.md) (the source query number is in each description), rewritten as bounded named queries with an inline actor preamble.

Queries are grouped in category folders (`admin/`, `agent/`, `cloud/`, `container/`, `device/`, `exposure/`, `secret/`, `system/`, `user/`). The folder is only for maintainers: `tools/build_query_catalog.py` reads all subfolders, file names must equal the query ID, and IDs stay unique across folders.

The focused proactive hunters also adapt investigation procedures from the upstream [user-investigation](https://github.com/SCStelz/security-investigator/tree/main/.github/skills/user-investigation), [ai-agent-activity](https://github.com/SCStelz/security-investigator/tree/main/.github/skills/ai-agent-activity), and [ai-agent-posture](https://github.com/SCStelz/security-investigator/tree/main/.github/skills/ai-agent-posture) skills. Container hunt procedures reuse this repository's `agents/container-investigation` playbook. All are narrowed to proactive hunting, tenant-available Defender sources, bounded queries, and this repository's hunt-output contract.

The upstream project publishes its content under the [MIT License](https://github.com/SCStelz/security-investigator/blob/main/LICENSE), with copyright attributed there to Chris Stelzer. Preserve the upstream copyright and permission notice when copying or distributing any substantial portion of its code or query text.

This attribution does not imply endorsement by the upstream project. Validate query syntax and table/column availability against the target Defender XDR schema before use.
