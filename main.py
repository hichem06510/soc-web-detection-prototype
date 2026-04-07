import argparse
import json
from pathlib import Path

from loganalyzer import LogAnalyzer
from threat_detection import AdvancedThreatDetector
from visualization import SecurityVisualizer


def save_json_report(report, output_path: str):
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=4, ensure_ascii=False)


def save_text_report(report, output_path: str):
    lines = []
    lines.append("SOC ANALYST REPORT")
    lines.append("=" * 80)
    lines.append("")

    exec_summary = report["executive_summary"]
    lines.append("EXECUTIVE SUMMARY")
    lines.append("-" * 80)
    lines.append(f"Total log entries: {exec_summary['total_log_entries']}")
    lines.append(f"Unique IPs observed: {exec_summary['total_unique_ips']}")
    lines.append(f"Total alerts generated: {exec_summary['total_alerts']}")
    lines.append(f"Flagged IPs: {exec_summary['flagged_ips']}")
    lines.append(f"High-risk IPs (score >= 70): {exec_summary['high_risk_ips']}")
    lines.append("")

    lines.append("TOP RISKY IPS")
    lines.append("-" * 80)
    for item in report["top_risky_ips"]:
        lines.append(f"IP: {item['ip']}")
        lines.append(f"  Threat Score: {item['threat_score']}")
        lines.append(f"  Overall Severity: {item['overall_severity']}")
        lines.append(f"  Alert Count: {item['alert_count']}")
        lines.append(
            f"  Triggered Rules: {', '.join(item['triggered_rules']) if item['triggered_rules'] else 'None'}"
        )
        if item["reasons"]:
            lines.append("  Reasons:")
            for reason in item["reasons"]:
                lines.append(f"    - {reason}")
        lines.append("")

    lines.append("AI ANALYST SUMMARIES")
    lines.append("-" * 80)
    for ip, summary in report.get("ai_analyst_summaries", {}).items():
        lines.append(f"{ip}:")
        lines.append(f"  {summary}")
        lines.append("")

    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


def print_consolidated_alerts(grouped_alerts):
    print("\n🧩 Consolidated Alerts by IP:")
    if not grouped_alerts:
        print("No consolidated alerts available.")
        return

    sorted_grouped = sorted(
        grouped_alerts.values(),
        key=lambda x: (x["max_severity_rank"], x["alert_count"], x["ip"]),
        reverse=True,
    )

    for details in sorted_grouped:
        print(f"IP: {details['ip']}")
        print(f"Alert Count: {details['alert_count']}")
        print(f"Overall Severity: {details['overall_severity']}")
        print(f"Triggered Rules: {', '.join(details['triggered_rules'])}")
        print("-" * 40)


def print_ip_risk_summary(risk_summary):
    print("\n🛡️ Consolidated IP Risk Summary:")
    sorted_summary = sorted(
        risk_summary.items(),
        key=lambda x: (x[1]["threat_score"], x[1]["alert_count"]),
        reverse=True,
    )

    for ip, details in sorted_summary:
        print(f"IP: {ip}")
        print(f"Threat Score: {details['threat_score']}")
        print(f"Overall Severity: {details['overall_severity']}")
        print(f"Alert Count: {details['alert_count']}")
        print(
            f"Triggered Rules: {', '.join(details['triggered_rules']) if details['triggered_rules'] else 'None'}"
        )
        if details["reasons"]:
            print("Reasons:")
            for reason in details["reasons"]:
                print(f"- {reason}")
        print("-" * 40)


def print_behavioral_ai_alerts(alerts):
    print("\n🤖 Behavioral AI Alerts:")
    if not alerts:
        print("No behavioral anomalies detected.")
        return

    for alert in alerts:
        print(f"Rule: {alert['rule_id']}")
        print(f"Severity: {alert['severity']}")
        print(f"IP: {alert['ip']}")
        print(f"Description: {alert['description']}")
        print(f"Model: {alert['evidence']['ml_model']}")
        print(f"Anomaly Score: {alert['evidence']['anomaly_score']}")
        print(f"Request Count: {alert['evidence']['request_count']}")
        print(f"Failed Logins: {alert['evidence']['failed_login_count']}")
        print(f"Suspicious Status Hits: {alert['evidence']['suspicious_status_hits']}")
        print(f"Unique Endpoint Count: {alert['evidence']['unique_endpoint_count']}")
        print(f"Sensitive Path Hits: {alert['evidence']['sensitive_path_hits']}")
        print(f"Request Rate: {alert['evidence']['request_rate']}")
        print(f"Error Ratio: {alert['evidence']['error_ratio']}")
        print(f"Rule Count: {alert['evidence']['rule_count']}")
        print(f"Web Attack Hit Count: {alert['evidence']['web_attack_hit_count']}")
        print("-" * 40)


def print_ai_analyst_summaries(summaries):
    print("\n🧠 AI-Assisted Analyst Summaries:")
    if not summaries:
        print("No AI summaries available.")
        return

    for ip, summary in summaries.items():
        print(f"IP: {ip}")
        print(summary)
        print("-" * 40)


def print_future_threat_targets(future_targets):
    print("\n🔮 Potential Future Threat Targets:")
    ranked_targets = future_targets.get("ranked_targets", [])

    if not ranked_targets:
        print("No strong future threat targets identified.")
        return

    for target in ranked_targets:
        print(
            f"IP: {target['ip']} | "
            f"Score: {target['threat_score']} | "
            f"Severity: {target['overall_severity']} | "
            f"Rules: {', '.join(target['triggered_rules']) if target['triggered_rules'] else 'None'}"
        )


def print_anomalies(anomalies):
    print("\n🚨 Timing Anomalies Detected:")
    if not anomalies:
        print("No anomalies detected.")
        return

    for anomaly in anomalies:
        print(
            f"Timestamp: {anomaly['timestamp']}, "
            f"Interval: {anomaly['interval']}, "
            f"Z-Score: {anomaly['z_score']}"
        )


def print_detailed_rule_output(rule_results, verbose=False):
    if not verbose:
        return

    print("\n📋 Detailed Rule Output (verbose mode):")
    for rule_id, alerts in rule_results.items():
        print(f"\nRule: {rule_id}")
        if not alerts:
            print("No alerts.")
            continue

        for alert in alerts:
            print(
                f"Severity: {alert['severity']} | "
                f"IP: {alert['ip']} | "
                f"Description: {alert['description']}"
            )
            print(f"Evidence: {alert['evidence']}")
            print("-" * 40)


def main(
    log_file_path="sample.log",
    output_json="comprehensive_soc_report.json",
    output_txt="soc_analyst_report.txt",
    mode="summary",
):
    """
    mode='summary' -> concise recruiter-friendly output
    mode='verbose' -> detailed analyst/debug output
    """
    log_analyzer = LogAnalyzer(log_file_path)
    log_analyzer.parse_log_file()
    log_analyzer.generate_report()
    log_analyzer.save_results_to_csv()

    threat_detector = AdvancedThreatDetector(log_analyzer.log_entries)

    rule_results = threat_detector.run_base_rules()
    report = threat_detector.build_soc_report()

    save_json_report(report, output_json)
    save_text_report(report, output_txt)

    print(f"\n✅ Total Unified Alerts: {report['executive_summary']['total_alerts']}")

    print_consolidated_alerts(report["grouped_alerts_by_ip"])
    print_ip_risk_summary(report["ip_risk_summary"])
    print_behavioral_ai_alerts(report["behavioral_ai_alerts"])
    print_future_threat_targets(report["future_threat_targets"])

    print("\n📊 SOC Reports Generated:")
    print(f"- JSON Report: {Path(output_json).name}")
    print(f"- Text Report: {Path(output_txt).name}")

    visualizer = SecurityVisualizer(log_analyzer)
    print("\n🖼️ Generating Visualizations...")
    visualizer.ip_request_distribution()
    print("✅ IP Requests Distribution Visualization: ip_requests_visualization.html")
    visualizer.endpoint_access_heatmap()
    print("✅ Endpoint Access Heatmap: endpoint_access_heatmap.html")

    if mode == "verbose":
        print_ai_analyst_summaries(report["ai_analyst_summaries"])
        print_anomalies(report["anomalies"])
        print_detailed_rule_output(rule_results, verbose=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SOC Web Detection Prototype")
    parser.add_argument(
        "--mode",
        choices=["summary", "verbose"],
        default="summary",
        help="summary = concise recruiter-friendly output, verbose = detailed analyst output",
    )
    parser.add_argument(
        "--log",
        default="sample.log",
        help="Path to the log file",
    )
    parser.add_argument(
        "--json-out",
        default="comprehensive_soc_report.json",
        help="Path to output JSON report",
    )
    parser.add_argument(
        "--txt-out",
        default="soc_analyst_report.txt",
        help="Path to output text report",
    )

    args = parser.parse_args()

    main(
        log_file_path=args.log,
        output_json=args.json_out,
        output_txt=args.txt_out,
        mode=args.mode,
    )