from __future__ import annotations

import ipaddress
import json
import os
import re
from pathlib import Path
from typing import Any


REPORT_ENV_VAR = "SOC_REPORT_PATH"
DEFAULT_REPORT_FILENAME = "comprehensive_soc_report.json"


def _candidate_report_paths() -> list[Path]:
    """Build candidate paths for the SOC report."""
    env_path = os.getenv(REPORT_ENV_VAR)
    candidates: list[Path] = []

    if env_path:
        candidates.append(Path(env_path))

    here = Path(__file__).resolve().parent
    cwd = Path.cwd()

    candidates.extend(
        [
            here / DEFAULT_REPORT_FILENAME,
            here.parent / DEFAULT_REPORT_FILENAME,
            cwd / DEFAULT_REPORT_FILENAME,
            cwd.parent / DEFAULT_REPORT_FILENAME,
        ]
    )

    # Remove duplicates while preserving order
    unique: list[Path] = []
    seen: set[str] = set()
    for path in candidates:
        key = str(path.resolve()) if path.exists() else str(path)
        if key not in seen:
            seen.add(key)
            unique.append(path)

    return unique


def _resolve_report_path() -> Path | None:
    """Return the first existing report path, if any."""
    for candidate in _candidate_report_paths():
        if candidate.exists() and candidate.is_file():
            return candidate
    return None


def _safe_json_load(path: Path) -> dict[str, Any]:
    """Safely load a JSON file and return a dictionary."""
    try:
        with path.open("r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            return data
        return {"error": f"Report root must be a JSON object, got {type(data).__name__}."}
    except Exception as exc:
        return {"error": f"Failed to parse report JSON: {exc}"}


def _load_report() -> dict[str, Any]:
    """Load the SOC report or return a structured error payload."""
    path = _resolve_report_path()
    if path is None:
        return {
            "error": (
                "SOC report file not found. Set SOC_REPORT_PATH or place "
                f"'{DEFAULT_REPORT_FILENAME}' next to the bot or one directory above it."
            ),
            "report_path_checked": [str(p) for p in _candidate_report_paths()],
        }

    data = _safe_json_load(path)
    data["_meta_report_path"] = str(path.resolve())
    return data


def _normalize_ip(ip: str) -> str:
    """Normalize an IP string when possible."""
    candidate = (ip or "").strip()
    if not candidate:
        return ""
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return candidate


def _maybe_is_ip(text: str) -> bool:
    """Return True if the text looks like an IP address."""
    try:
        ipaddress.ip_address(text.strip())
        return True
    except ValueError:
        return False


def _pick_ip_map(report: dict[str, Any], key: str) -> dict[str, Any]:
    """Return a mapping section from the report if it exists."""
    value = report.get(key, {})
    return value if isinstance(value, dict) else {}


def _pick_list(report: dict[str, Any], key: str) -> list[Any]:
    """Return a list section from the report if it exists."""
    value = report.get(key, [])
    return value if isinstance(value, list) else []


def _extract_ai_summary(report: dict[str, Any], ip: str) -> str:
    """Extract AI analyst summary for an IP across common shapes."""
    ai_summaries = report.get("ai_analyst_summaries", {})

    if isinstance(ai_summaries, dict):
        value = ai_summaries.get(ip, "")
        return value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)

    if isinstance(ai_summaries, list):
        for item in ai_summaries:
            if not isinstance(item, dict):
                continue
            item_ip = _normalize_ip(str(item.get("ip", "")))
            if item_ip == ip:
                summary = item.get("summary", "")
                return summary if isinstance(summary, str) else json.dumps(summary, ensure_ascii=False)

    return ""


def _extract_all_ips(report: dict[str, Any]) -> set[str]:
    """Collect all IPs seen in the most important report sections."""
    ips: set[str] = set()

    for section_name in ("ip_risk_summary", "grouped_alerts_by_ip"):
        section = report.get(section_name, {})
        if isinstance(section, dict):
            for key in section.keys():
                normalized = _normalize_ip(str(key))
                if normalized:
                    ips.add(normalized)

    for item in _pick_list(report, "top_risky_ips"):
        if isinstance(item, dict):
            ip = _normalize_ip(str(item.get("ip", "")))
            if ip:
                ips.add(ip)

    ai_summaries = report.get("ai_analyst_summaries", {})
    if isinstance(ai_summaries, dict):
        for key in ai_summaries.keys():
            normalized = _normalize_ip(str(key))
            if normalized:
                ips.add(normalized)
    elif isinstance(ai_summaries, list):
        for item in ai_summaries:
            if isinstance(item, dict):
                ip = _normalize_ip(str(item.get("ip", "")))
                if ip:
                    ips.add(ip)

    return ips


def _extract_timestamp(alert: dict[str, Any]) -> str:
    """Extract the most likely timestamp field from an alert."""
    for field in ("timestamp", "time", "event_time", "ts", "datetime"):
        value = alert.get(field)
        if value is not None:
            return str(value)
    return ""


def _sorted_alerts(alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sort alerts by timestamp string when available."""
    return sorted(alerts, key=lambda a: _extract_timestamp(a))


def _rule_names_from_alerts(alerts: list[dict[str, Any]]) -> list[str]:
    """Extract unique rule names from alerts."""
    names: set[str] = set()
    for alert in alerts:
        rule = str(alert.get("rule", "")).strip()
        if rule:
            names.add(rule)
    return sorted(names)


def _search_text_blob(item: Any) -> str:
    """Convert nested content to searchable text."""
    try:
        return json.dumps(item, ensure_ascii=False).lower()
    except Exception:
        return str(item).lower()


def get_report_overview() -> dict[str, Any]:
    """Return a high-level overview of the current SOC report.

    Returns:
        A concise summary of the report, including path, counts, and top sections.
    """
    report = _load_report()
    if "error" in report:
        return report

    top_risky_ips = _pick_list(report, "top_risky_ips")
    ip_risk_summary = _pick_ip_map(report, "ip_risk_summary")
    grouped_alerts_by_ip = _pick_ip_map(report, "grouped_alerts_by_ip")
    behavioral_ai_alerts = _pick_list(report, "behavioral_ai_alerts")
    future_targets = _pick_list(report, "future_threat_targets")
    alert_catalogue = report.get("alert_catalogue", {})

    total_grouped_alerts = 0
    for value in grouped_alerts_by_ip.values():
        if isinstance(value, list):
            total_grouped_alerts += len(value)

    return {
        "report_path": report.get("_meta_report_path", ""),
        "available": True,
        "top_risky_ip_count": len(top_risky_ips),
        "ip_risk_summary_count": len(ip_risk_summary),
        "grouped_ip_count": len(grouped_alerts_by_ip),
        "grouped_alert_count": total_grouped_alerts,
        "behavioral_ai_alert_count": len(behavioral_ai_alerts),
        "future_threat_target_count": len(future_targets),
        "rule_count": len(alert_catalogue) if isinstance(alert_catalogue, dict) else 0,
        "known_ips": sorted(_extract_all_ips(report))[:50],
        "available_sections": sorted(k for k in report.keys() if not k.startswith("_")),
    }


def get_top_risky_ips(limit: int = 5) -> dict[str, Any]:
    """Return the top risky IPs from the current SOC report.

    Args:
        limit: Maximum number of entries to return.

    Returns:
        A dictionary containing the selected risky IP entries.
    """
    report = _load_report()
    if "error" in report:
        return report

    limit = max(1, min(int(limit), 20))
    items = _pick_list(report, "top_risky_ips")[:limit]

    return {
        "report_path": report.get("_meta_report_path", ""),
        "count": len(items),
        "items": items,
    }


def get_ip_details(ip: str) -> dict[str, Any]:
    """Return investigation details for a single IP address.

    Args:
        ip: The IP address to inspect.

    Returns:
        A dictionary with risk summary, grouped alerts, and analyst notes.
    """
    report = _load_report()
    if "error" in report:
        return report

    normalized_ip = _normalize_ip(ip)
    if not normalized_ip:
        return {"found": False, "error": "Missing IP address."}

    ip_risk_summary = _pick_ip_map(report, "ip_risk_summary")
    grouped_alerts_by_ip = _pick_ip_map(report, "grouped_alerts_by_ip")

    risk_summary = ip_risk_summary.get(normalized_ip, {})
    alerts_raw = grouped_alerts_by_ip.get(normalized_ip, [])
    alerts = alerts_raw if isinstance(alerts_raw, list) else []
    alerts = [a for a in alerts if isinstance(a, dict)]

    triggered_rules = []
    if isinstance(risk_summary, dict):
        raw_rules = risk_summary.get("triggered_rules", [])
        if isinstance(raw_rules, list):
            triggered_rules.extend(str(x) for x in raw_rules if str(x).strip())

    if not triggered_rules:
        triggered_rules = _rule_names_from_alerts(alerts)

    ai_summary = _extract_ai_summary(report, normalized_ip)

    return {
        "report_path": report.get("_meta_report_path", ""),
        "found": bool(risk_summary or alerts or ai_summary),
        "ip": normalized_ip,
        "risk_summary": risk_summary if isinstance(risk_summary, dict) else {},
        "alert_count": len(alerts),
        "triggered_rules": sorted(set(triggered_rules)),
        "alerts": _sorted_alerts(alerts)[:100],
        "ai_summary": ai_summary,
    }


def explain_rule(rule_name: str) -> dict[str, Any]:
    """Return metadata and occurrences for a detection rule.

    Args:
        rule_name: The rule name, such as BRUTEFORCE_LOGIN.

    Returns:
        A dictionary containing rule metadata and sample occurrences.
    """
    report = _load_report()
    if "error" in report:
        return report

    query = (rule_name or "").strip()
    if not query:
        return {"found": False, "error": "Missing rule name."}

    alert_catalogue = report.get("alert_catalogue", {})
    base_rule_results = report.get("base_rule_results", {})
    grouped_alerts_by_ip = _pick_ip_map(report, "grouped_alerts_by_ip")

    matched_catalogue = {}
    if isinstance(alert_catalogue, dict):
        for key, value in alert_catalogue.items():
            if key.lower() == query.lower():
                matched_catalogue = value if isinstance(value, dict) else {"value": value}
                query = key
                break

    matched_base_result: Any = {}
    if isinstance(base_rule_results, dict):
        for key, value in base_rule_results.items():
            if key.lower() == query.lower():
                matched_base_result = value
                query = key
                break

    sample_hits: list[dict[str, Any]] = []
    hit_count = 0

    for ip, alerts in grouped_alerts_by_ip.items():
        if not isinstance(alerts, list):
            continue
        for alert in alerts:
            if not isinstance(alert, dict):
                continue
            if str(alert.get("rule", "")).lower() == query.lower():
                hit_count += 1
                if len(sample_hits) < 10:
                    sample_hits.append(
                        {
                            "ip": ip,
                            "timestamp": _extract_timestamp(alert),
                            "severity": alert.get("severity", ""),
                            "reason": alert.get("reason", ""),
                            "path": alert.get("path", ""),
                            "status": alert.get("status", ""),
                        }
                    )

    found = bool(matched_catalogue or matched_base_result or hit_count > 0)

    return {
        "report_path": report.get("_meta_report_path", ""),
        "found": found,
        "rule_name": query,
        "catalogue_entry": matched_catalogue,
        "base_rule_result": matched_base_result,
        "occurrence_count": hit_count,
        "sample_hits": sample_hits,
    }


def build_ip_timeline(ip: str, limit: int = 50) -> dict[str, Any]:
    """Build a simplified timeline for a single IP.

    Args:
        ip: The IP address to inspect.
        limit: Maximum number of timeline items to return.

    Returns:
        A dictionary containing sorted timeline entries.
    """
    details = get_ip_details(ip)
    if "error" in details:
        return details

    normalized_ip = details.get("ip", _normalize_ip(ip))
    alerts = details.get("alerts", [])
    if not isinstance(alerts, list):
        alerts = []

    limit = max(1, min(int(limit), 200))
    timeline: list[dict[str, Any]] = []

    for alert in alerts:
        if not isinstance(alert, dict):
            continue
        timeline.append(
            {
                "timestamp": _extract_timestamp(alert),
                "rule": alert.get("rule", ""),
                "severity": alert.get("severity", ""),
                "reason": alert.get("reason", ""),
                "method": alert.get("method", ""),
                "path": alert.get("path", ""),
                "status": alert.get("status", ""),
                "raw_excerpt": {
                    k: v
                    for k, v in alert.items()
                    if k in {"timestamp", "time", "event_time", "rule", "severity", "reason", "method", "path", "status"}
                },
            }
        )

    timeline = sorted(timeline, key=lambda x: x["timestamp"])[:limit]

    return {
        "ip": normalized_ip,
        "found": bool(timeline),
        "timeline_count": len(timeline),
        "timeline": timeline,
    }


def recommend_triage(ip: str) -> dict[str, Any]:
    """Return deterministic triage guidance for an IP.

    Args:
        ip: The IP address to investigate.

    Returns:
        A dictionary with likely hypotheses and concrete next actions.
    """
    details = get_ip_details(ip)
    if "error" in details:
        return details

    risk_summary = details.get("risk_summary", {})
    alerts = details.get("alerts", [])
    triggered_rules = details.get("triggered_rules", [])

    if not isinstance(risk_summary, dict):
        risk_summary = {}
    if not isinstance(alerts, list):
        alerts = []
    if not isinstance(triggered_rules, list):
        triggered_rules = []

    rules = set(str(rule) for rule in triggered_rules if str(rule).strip())
    severity = str(risk_summary.get("overall_severity", "unknown")).lower()
    score = risk_summary.get("threat_score", 0)

    hypotheses: list[str] = []
    recommended_actions: list[str] = []
    evidence: list[str] = []

    if "BRUTEFORCE_LOGIN" in rules:
        hypotheses.append("Credential brute force or password spraying.")
        recommended_actions.append("Review authentication logs and targeted accounts.")
        recommended_actions.append("Check whether repeated failures were followed by a successful login.")
        evidence.append("Repeated failed login activity contributed to the score.")

    if "SENSITIVE_PATH_ACCESS" in rules:
        hypotheses.append("Reconnaissance against admin or exposed service endpoints.")
        recommended_actions.append("Inspect requests targeting admin, backup, config, or service paths.")
        evidence.append("Sensitive path access was detected.")

    if "ENDPOINT_SCAN" in rules:
        hypotheses.append("Directory or endpoint enumeration.")
        recommended_actions.append("Compare breadth of requested endpoints with scanner-like behavior.")
        evidence.append("A high number of endpoints were touched in a suspicious pattern.")

    if "WEB_ATTACK_PATTERN" in rules:
        hypotheses.append("Web exploitation attempt such as SQLi, XSS, traversal, or command injection.")
        recommended_actions.append("Inspect suspicious query strings and URL payloads.")
        recommended_actions.append("Check WAF or reverse-proxy logs for matching signatures.")
        evidence.append("Attack-like URL or query payloads were observed.")

    if "REPEATED_SUSPICIOUS_HTTP_ERRORS" in rules:
        hypotheses.append("Probing or failed exploitation generating repeated HTTP errors.")
        recommended_actions.append("Review 401/403/404/500 response clusters for this IP.")
        evidence.append("Repeated suspicious HTTP error activity was detected.")

    if "BEHAVIORAL_ANOMALY_IP" in rules:
        hypotheses.append("Behavior deviates from the normal traffic baseline.")
        recommended_actions.append("Compare this IP against normal traffic volume, diversity, and error ratios.")
        evidence.append("Behavioral anomaly detection flagged the IP.")

    if severity in {"high", "critical"} or (isinstance(score, (int, float)) and score >= 8):
        recommended_actions.append("Consider temporary blocking, rate limiting, or tighter WAF controls.")
        recommended_actions.append("Escalate if production-sensitive assets are involved.")

    if not recommended_actions:
        recommended_actions.append("Review raw evidence before taking action.")
        recommended_actions.append("Check timeline, target paths, and response-status distribution.")

    # Deduplicate while preserving order
    def _dedupe(values: list[str]) -> list[str]:
        seen: set[str] = set()
        result: list[str] = []
        for value in values:
            if value not in seen:
                seen.add(value)
                result.append(value)
        return result

    return {
        "ip": details.get("ip", _normalize_ip(ip)),
        "found": details.get("found", False),
        "score": score,
        "severity": risk_summary.get("overall_severity", "unknown"),
        "alert_count": len(alerts),
        "triggered_rules": sorted(rules),
        "likely_hypotheses": _dedupe(hypotheses),
        "evidence_summary": _dedupe(evidence),
        "recommended_actions": _dedupe(recommended_actions),
    }


def search_entities(query: str, limit: int = 10) -> dict[str, Any]:
    """Search IPs, rules, and report sections using a lightweight text search.

    Args:
        query: Free-text query such as 'bruteforce' or '192.168.1.10'.
        limit: Maximum number of hits per category.

    Returns:
        A dictionary of matching IPs, rules, and snippets.
    """
    report = _load_report()
    if "error" in report:
        return report

    q = (query or "").strip().lower()
    limit = max(1, min(int(limit), 20))

    if not q:
        return {"error": "Missing query."}

    ip_hits: list[dict[str, Any]] = []
    rule_hits: list[dict[str, Any]] = []
    summary_hits: list[dict[str, Any]] = []

    if _maybe_is_ip(q):
        details = get_ip_details(q)
        return {
            "query": query,
            "ip_matches": [details] if details.get("found") else [],
            "rule_matches": [],
            "summary_matches": [],
        }

    for ip in sorted(_extract_all_ips(report)):
        if q in ip.lower():
            ip_hits.append({"ip": ip})
            if len(ip_hits) >= limit:
                break

    alert_catalogue = report.get("alert_catalogue", {})
    if isinstance(alert_catalogue, dict):
        for rule_name, value in alert_catalogue.items():
            haystack = f"{rule_name}\n{_search_text_blob(value)}"
            if q in haystack:
                rule_hits.append({"rule_name": rule_name, "catalogue_entry": value})
                if len(rule_hits) >= limit:
                    break

    ip_risk_summary = _pick_ip_map(report, "ip_risk_summary")
    for ip, summary in ip_risk_summary.items():
        if q in _search_text_blob(summary):
            summary_hits.append({"ip": ip, "risk_summary": summary})
            if len(summary_hits) >= limit:
                break

    grouped_alerts_by_ip = _pick_ip_map(report, "grouped_alerts_by_ip")
    if len(summary_hits) < limit:
        for ip, alerts in grouped_alerts_by_ip.items():
            if q in _search_text_blob(alerts):
                summary_hits.append({"ip": ip, "alert_excerpt_count": len(alerts) if isinstance(alerts, list) else 0})
                if len(summary_hits) >= limit:
                    break

    return {
        "query": query,
        "ip_matches": ip_hits,
        "rule_matches": rule_hits,
        "summary_matches": summary_hits[:limit],
    }


__all__ = [
    "get_report_overview",
    "get_top_risky_ips",
    "get_ip_details",
    "explain_rule",
    "build_ip_timeline",
    "recommend_triage",
    "search_entities",
]