import re
from collections import Counter
from datetime import datetime
from typing import Any, Dict, List, Optional

import numpy as np
from scipy import stats
from sklearn.ensemble import IsolationForest
from urllib.parse import unquote


class AdvancedThreatDetector:
    """
    Multi-rule web threat detector with:
    - rule-based detections
    - behavioral anomaly detection (Isolation Forest)
    - IP-level correlation
    - explainable consolidated scoring
    - SOC-style report generation
    """

    def __init__(self, log_entries: List[Dict[str, Any]]):
        self.log_entries = log_entries

        # Balanced weights to avoid score saturation too quickly.
        self.rule_score_weights = {
            'BRUTEFORCE_LOGIN': 12,
            'SENSITIVE_PATH_ACCESS': 8,
            'ENDPOINT_SCAN': 12,
            'WEB_ATTACK_PATTERN': 15,
            'REPEATED_SUSPICIOUS_HTTP_ERRORS': 6,
            'BEHAVIORAL_ANOMALY_IP': 12,
        }

        self.severity_score_weights = {
            'none': 0,
            'low': 2,
            'medium': 5,
            'high': 10,
            'critical': 15,
        }

        self.suspicious_statuses = {'401', '403', '404', '500'}
        self.sensitive_paths = {
            '/admin',
            '/admin/login',
            '/wp-login',
            '/wp-admin',
            '/phpmyadmin',
            '/backup',
            '/config',
            '/server-status',
            '/api/internal',
            '/cgi-bin/test'
        }

        self.rule_metadata = {
            'BRUTEFORCE_LOGIN': {
                'category': 'Authentication Attack',
                'mitre_tactic': 'Credential Access',
                'mitre_technique': 'T1110 - Brute Force',
                'recommended_action': 'Review authentication logs, rate-limit the source, and consider temporary blocking.'
            },
            'SENSITIVE_PATH_ACCESS': {
                'category': 'Sensitive Resource Access',
                'mitre_tactic': 'Discovery',
                'mitre_technique': 'T1083 - File and Directory Discovery',
                'recommended_action': 'Review access control on sensitive paths and verify whether exposure is legitimate.'
            },
            'ENDPOINT_SCAN': {
                'category': 'Web Reconnaissance',
                'mitre_tactic': 'Discovery',
                'mitre_technique': 'T1595 - Active Scanning',
                'recommended_action': 'Review WAF or reverse-proxy logs and consider blocking or rate-limiting the source IP.'
            },
            'WEB_ATTACK_PATTERN': {
                'category': 'Web Exploitation Attempt',
                'mitre_tactic': 'Initial Access / Exploitation',
                'mitre_technique': 'T1190 - Exploit Public-Facing Application',
                'recommended_action': 'Inspect the targeted application endpoints and validate input filtering or WAF protections.'
            },
            'REPEATED_SUSPICIOUS_HTTP_ERRORS': {
                'category': 'Suspicious HTTP Error Activity',
                'mitre_tactic': 'Discovery / Reconnaissance',
                'mitre_technique': 'T1595 - Active Scanning',
                'recommended_action': 'Investigate repeated 401/403/404/500 responses for signs of probing or enumeration.'
            },
            'BEHAVIORAL_ANOMALY_IP': {
                'category': 'Behavioral Anomaly',
                'mitre_tactic': 'Defense Evasion / Discovery',
                'mitre_technique': 'Behavioral anomaly based on unsupervised profiling',
                'recommended_action': 'Investigate the source IP behavior in context and compare with normal application usage.'
            },
        }

    # ------------------------------------------------------------------
    # Generic helpers
    # ------------------------------------------------------------------
    def _parse_timestamp(self, timestamp_str: str) -> datetime:
        return datetime.strptime(timestamp_str, '%d/%b/%Y:%H:%M:%S %z')
    def _severity_rank(self, severity: str) -> int:
        return {
            'none': 0,
            'low': 1,
            'medium': 2,
            'high': 3,
            'critical': 4,
        }.get(severity, 0)

    def _flatten_rule_results(self, rule_results: Dict[str, List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
        all_alerts: List[Dict[str, Any]] = []
        for alerts in rule_results.values():
            all_alerts.extend(alerts)
        return all_alerts

    # ------------------------------------------------------------------
    # Rule 1 - Brute force login
    # ------------------------------------------------------------------
    def detect_bruteforce(self, threshold: int = 5, window_seconds: int = 60) -> List[Dict[str, Any]]:
        failed_by_ip: Dict[str, List[datetime]] = {}

        for entry in self.log_entries:
            if entry.get('is_failed_login', False):
                ip = entry['ip']
                timestamp = self._parse_timestamp(entry['timestamp'])
                failed_by_ip.setdefault(ip, []).append(timestamp)

        alerts: List[Dict[str, Any]] = []

        for ip, timestamps in failed_by_ip.items():
            timestamps.sort()

            left = 0
            max_count = 0
            best_start = None
            best_end = None

            for right in range(len(timestamps)):
                while (timestamps[right] - timestamps[left]).total_seconds() > window_seconds:
                    left += 1

                current_count = right - left + 1
                if current_count > max_count:
                    max_count = current_count
                    best_start = timestamps[left]
                    best_end = timestamps[right]

            if max_count >= threshold:
                if max_count >= 10:
                    severity = 'critical'
                elif max_count >= 7:
                    severity = 'high'
                else:
                    severity = 'medium'

                alerts.append({
                    'rule_id': 'BRUTEFORCE_LOGIN',
                    'severity': severity,
                    'ip': ip,
                    'description': 'Multiple failed login attempts detected in a short time window',
                    'evidence': {
                        'failed_logins_in_window': max_count,
                        'window_seconds': window_seconds,
                        'first_seen': str(best_start),
                        'last_seen': str(best_end),
                    }
                })

        return alerts

    # ------------------------------------------------------------------
    # Rule 2 - Sensitive path access
    # ------------------------------------------------------------------
    def detect_sensitive_path_access(self) -> List[Dict[str, Any]]:
        grouped_alerts: Dict[str, Dict[str, Any]] = {}

        for entry in self.log_entries:
            endpoint = entry['endpoint']
            ip = entry['ip']

            if endpoint in self.sensitive_paths:
                timestamp = self._parse_timestamp(entry['timestamp'])

                if ip not in grouped_alerts:
                    grouped_alerts[ip] = {
                        'endpoints': set(),
                        'count': 0,
                        'timestamps': [],
                        'status_codes': set(),
                    }

                grouped_alerts[ip]['endpoints'].add(endpoint)
                grouped_alerts[ip]['count'] += 1
                grouped_alerts[ip]['timestamps'].append(timestamp)
                grouped_alerts[ip]['status_codes'].add(entry['status_code'])

        alerts: List[Dict[str, Any]] = []

        for ip, data in grouped_alerts.items():
            unique_endpoints = sorted(list(data['endpoints']))
            first_seen = min(data['timestamps'])
            last_seen = max(data['timestamps'])

            if len(unique_endpoints) >= 4:
                severity = 'high'
            elif len(unique_endpoints) >= 2:
                severity = 'medium'
            else:
                severity = 'low'

            alerts.append({
                'rule_id': 'SENSITIVE_PATH_ACCESS',
                'severity': severity,
                'ip': ip,
                'description': 'Grouped access to sensitive paths detected',
                'evidence': {
                    'sensitive_paths': unique_endpoints,
                    'unique_sensitive_path_count': len(unique_endpoints),
                    'total_hits': data['count'],
                    'first_seen': str(first_seen),
                    'last_seen': str(last_seen),
                    'status_codes': sorted(list(data['status_codes'])),
                }
            })

        return alerts

    # ------------------------------------------------------------------
    # Rule 3 - Endpoint scan
    # ------------------------------------------------------------------
    def detect_endpoint_scan(self, unique_threshold: int = 5, window_seconds: int = 60) -> List[Dict[str, Any]]:
        entries_by_ip: Dict[str, List[Dict[str, Any]]] = {}

        for entry in self.log_entries:
            ip = entry['ip']
            timestamp = self._parse_timestamp(entry['timestamp'])
            entries_by_ip.setdefault(ip, []).append({
                'timestamp': timestamp,
                'endpoint': entry['endpoint'],
                'status_code': entry['status_code'],
            })

        alerts: List[Dict[str, Any]] = []

        for ip, entries in entries_by_ip.items():
            entries.sort(key=lambda x: x['timestamp'])
            left = 0
            best_window = None

            for right in range(len(entries)):
                while (entries[right]['timestamp'] - entries[left]['timestamp']).total_seconds() > window_seconds:
                    left += 1

                window_entries = entries[left:right + 1]
                unique_endpoints = set(item['endpoint'] for item in window_entries)
                status_codes = [item['status_code'] for item in window_entries]

                suspicious_hits = sum(1 for item in window_entries if item['status_code'] in self.suspicious_statuses)
                sensitive_hits = sum(1 for item in window_entries if item['endpoint'] in self.sensitive_paths)
                total_requests = len(window_entries)
                error_ratio = suspicious_hits / total_requests if total_requests > 0 else 0

                suspicious_scan = (
                    len(unique_endpoints) >= unique_threshold and (
                        suspicious_hits >= 3
                        or sensitive_hits >= 2
                        or error_ratio >= 0.5
                    )
                )

                if suspicious_scan:
                    if best_window is None or len(unique_endpoints) > best_window['unique_endpoint_count']:
                        best_window = {
                            'unique_endpoints': sorted(list(unique_endpoints)),
                            'unique_endpoint_count': len(unique_endpoints),
                            'total_requests': total_requests,
                            'suspicious_hits': suspicious_hits,
                            'sensitive_hits': sensitive_hits,
                            'error_ratio': round(error_ratio, 2),
                            'first_seen': window_entries[0]['timestamp'],
                            'last_seen': window_entries[-1]['timestamp'],
                            'status_codes': sorted(list(set(status_codes))),
                        }

            if best_window:
                if (
                    best_window['unique_endpoint_count'] >= 8 and (
                        best_window['suspicious_hits'] >= 5
                        or best_window['sensitive_hits'] >= 3
                        or best_window['error_ratio'] >= 0.7
                    )
                ):
                    severity = 'high'
                else:
                    severity = 'medium'

                alerts.append({
                    'rule_id': 'ENDPOINT_SCAN',
                    'severity': severity,
                    'ip': ip,
                    'description': 'Suspicious multi-endpoint scan detected in a short time window',
                    'evidence': {
                        'unique_endpoints': best_window['unique_endpoints'],
                        'unique_endpoint_count': best_window['unique_endpoint_count'],
                        'total_requests': best_window['total_requests'],
                        'suspicious_status_hits': best_window['suspicious_hits'],
                        'sensitive_path_hits': best_window['sensitive_hits'],
                        'error_ratio': best_window['error_ratio'],
                        'window_seconds': window_seconds,
                        'first_seen': str(best_window['first_seen']),
                        'last_seen': str(best_window['last_seen']),
                        'status_codes': best_window['status_codes'],
                    }
                })

        return alerts

    # ------------------------------------------------------------------
    # Rule 4 - Web attack patterns
    # ------------------------------------------------------------------
    def detect_web_attack_patterns(self) -> List[Dict[str, Any]]:
        attack_rules = {
            'SQLI': [
                r'union\s+select',
                r'information_schema',
                r'sleep\s*\(',
                r'benchmark\s*\(',
                r'or\s+1=1',
                r"or\s+'1'='1'",
                r'--',
                r'/\*.*\*/',
            ],
            'XSS': [
                r'<script',
                r'javascript:',
                r'onerror\s*=',
                r'onload\s*=',
                r'alert\s*\(',
                r'<img',
                r'<svg',
            ],
            'PATH_TRAVERSAL': [
                r'\.\./',
                r'\.\.\\',
                r'%2e%2e%2f',
                r'%2e%2e\\',
                r'/etc/passwd',
                r'boot\.ini',
                r'win\.ini',
            ],
            'COMMAND_INJECTION': [
                r';\s*(cat|ls|id|whoami|uname)',
                r'\|\s*(cat|ls|id|whoami|uname)',
                r'&&\s*(cat|ls|id|whoami|uname)',
                r'\b(cmd|exec|command)\s*=',
                r'/bin/sh',
                r'/bin/bash',
            ],
            'RCE_OR_TEMPLATE_INJECTION': [
                r'\{\{.*\}\}',
                r'\$\{.*\}',
                r'<%.*%>',
            ],
        }

        grouped_alerts: Dict[str, Dict[str, Any]] = {}

        for entry in self.log_entries:
            ip = entry['ip']
            raw_endpoint = entry['endpoint']
            decoded_endpoint = unquote(raw_endpoint)
            normalized_endpoint = decoded_endpoint.lower()

            matched_attack_types = []
            matched_signatures = []

            for attack_type, patterns in attack_rules.items():
                for pattern in patterns:
                    if re.search(pattern, normalized_endpoint, re.IGNORECASE):
                        matched_attack_types.append(attack_type)
                        matched_signatures.append(pattern)
                        break

            if matched_attack_types:
                timestamp = self._parse_timestamp(entry['timestamp'])

                if ip not in grouped_alerts:
                    grouped_alerts[ip] = {
                        'attack_types': set(),
                        'matched_endpoints': set(),
                        'signatures': set(),
                        'timestamps': [],
                        'status_codes': set(),
                        'total_hits': 0,
                    }

                grouped_alerts[ip]['attack_types'].update(matched_attack_types)
                grouped_alerts[ip]['matched_endpoints'].add(raw_endpoint)
                grouped_alerts[ip]['signatures'].update(matched_signatures)
                grouped_alerts[ip]['timestamps'].append(timestamp)
                grouped_alerts[ip]['status_codes'].add(entry['status_code'])
                grouped_alerts[ip]['total_hits'] += 1

        alerts: List[Dict[str, Any]] = []

        for ip, data in grouped_alerts.items():
            first_seen = min(data['timestamps'])
            last_seen = max(data['timestamps'])
            attack_types = sorted(list(data['attack_types']))

            if len(attack_types) >= 2 or data['total_hits'] >= 3:
                severity = 'high'
            else:
                severity = 'medium'

            alerts.append({
                'rule_id': 'WEB_ATTACK_PATTERN',
                'severity': severity,
                'ip': ip,
                'description': 'Suspicious web attack payload patterns detected',
                'evidence': {
                    'attack_types': attack_types,
                    'matched_endpoints': sorted(list(data['matched_endpoints'])),
                    'matched_signatures': sorted(list(data['signatures'])),
                    'total_hits': data['total_hits'],
                    'first_seen': str(first_seen),
                    'last_seen': str(last_seen),
                    'status_codes': sorted(list(data['status_codes'])),
                }
            })

        return alerts

    # ------------------------------------------------------------------
    # Rule 5 - Repeated suspicious HTTP errors
    # ------------------------------------------------------------------
    def detect_repeated_suspicious_http_errors(self, threshold: int = 6, window_seconds: int = 60) -> List[Dict[str, Any]]:
        entries_by_ip: Dict[str, List[Dict[str, Any]]] = {}

        for entry in self.log_entries:
            ip = entry['ip']
            timestamp = self._parse_timestamp(entry['timestamp'])
            entries_by_ip.setdefault(ip, []).append({
                'timestamp': timestamp,
                'endpoint': entry['endpoint'],
                'status_code': entry['status_code'],
                'method': entry['method'],
            })

        alerts: List[Dict[str, Any]] = []

        for ip, entries in entries_by_ip.items():
            entries.sort(key=lambda x: x['timestamp'])
            left = 0
            best_window = None

            for right in range(len(entries)):
                while (entries[right]['timestamp'] - entries[left]['timestamp']).total_seconds() > window_seconds:
                    left += 1

                window_entries = entries[left:right + 1]
                suspicious_entries = [item for item in window_entries if item['status_code'] in self.suspicious_statuses]

                suspicious_hits = len(suspicious_entries)
                total_requests = len(window_entries)

                unique_endpoints = sorted(list(set(item['endpoint'] for item in suspicious_entries)))
                unique_endpoint_count = len(unique_endpoints)
                sensitive_path_hits = sum(1 for item in suspicious_entries if item['endpoint'] in self.sensitive_paths)
                status_codes = sorted(list(set(item['status_code'] for item in suspicious_entries)))
                methods = sorted(list(set(item['method'] for item in suspicious_entries)))
                error_ratio = suspicious_hits / total_requests if total_requests > 0 else 0

                suspicious_error_activity = (
                    suspicious_hits >= threshold and (
                        unique_endpoint_count >= 3
                        or sensitive_path_hits >= 2
                        or error_ratio >= 0.7
                    )
                )

                if suspicious_error_activity:
                    if best_window is None or suspicious_hits > best_window['suspicious_hits']:
                        best_window = {
                            'suspicious_hits': suspicious_hits,
                            'total_requests': total_requests,
                            'unique_endpoints': unique_endpoints,
                            'unique_endpoint_count': unique_endpoint_count,
                            'sensitive_path_hits': sensitive_path_hits,
                            'error_ratio': round(error_ratio, 2),
                            'status_codes': status_codes,
                            'methods': methods,
                            'first_seen': window_entries[0]['timestamp'],
                            'last_seen': window_entries[-1]['timestamp'],
                        }

            if best_window:
                if (
                    best_window['suspicious_hits'] >= 10 and (
                        best_window['unique_endpoint_count'] >= 5
                        or best_window['sensitive_path_hits'] >= 3
                        or best_window['error_ratio'] >= 0.9
                    )
                ):
                    severity = 'high'
                else:
                    severity = 'medium'

                alerts.append({
                    'rule_id': 'REPEATED_SUSPICIOUS_HTTP_ERRORS',
                    'severity': severity,
                    'ip': ip,
                    'description': 'Repeated suspicious HTTP errors detected in a short time window',
                    'evidence': {
                        'suspicious_status_hits': best_window['suspicious_hits'],
                        'total_requests_in_window': best_window['total_requests'],
                        'status_codes': best_window['status_codes'],
                        'methods': best_window['methods'],
                        'unique_endpoints': best_window['unique_endpoints'],
                        'unique_endpoint_count': best_window['unique_endpoint_count'],
                        'sensitive_path_hits': best_window['sensitive_path_hits'],
                        'error_ratio': best_window['error_ratio'],
                        'window_seconds': window_seconds,
                        'first_seen': str(best_window['first_seen']),
                        'last_seen': str(best_window['last_seen']),
                    }
                })

        return alerts

    # ------------------------------------------------------------------
    # Statistical anomaly detection on timing
    # ------------------------------------------------------------------
    def ml_anomaly_detection(self) -> List[Dict[str, Any]]:
        """
        Timing anomaly detection (global chronology).
        Timestamps are sorted first to avoid negative intervals.
        """
        request_times = sorted(self._parse_timestamp(entry['timestamp']) for entry in self.log_entries)

        request_intervals = [
            (request_times[i + 1] - request_times[i]).total_seconds()
            for i in range(len(request_times) - 1)
        ]

        if len(request_intervals) < 2:
            return []

        z_scores = stats.zscore(request_intervals)
        z_scores = np.nan_to_num(z_scores, nan=0.0, posinf=0.0, neginf=0.0)
        z_scores = np.abs(z_scores)

        anomalies = [
            {
                'timestamp': str(request_times[i]),
                'interval': f"{request_intervals[i]:.2f} seconds",
                'z_score': float(z_score),
            }
            for i, z_score in enumerate(z_scores)
            if z_score > 2.5
        ]

        return anomalies

    # ------------------------------------------------------------------
    # Real AI part - behavioral anomaly detection by IP
    # ------------------------------------------------------------------
    def _build_ip_behavior_features(self, rule_results: Dict[str, List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
        bruteforce_alerts = {a['ip']: a for a in rule_results['BRUTEFORCE_LOGIN']}
        sensitive_alerts = {a['ip']: a for a in rule_results['SENSITIVE_PATH_ACCESS']}
        endpoint_scan_alerts = {a['ip']: a for a in rule_results['ENDPOINT_SCAN']}
        web_attack_alerts = {a['ip']: a for a in rule_results['WEB_ATTACK_PATTERN']}
        repeated_http_alerts = {a['ip']: a for a in rule_results['REPEATED_SUSPICIOUS_HTTP_ERRORS']}

        grouped: Dict[str, List[Dict[str, Any]]] = {}
        for entry in self.log_entries:
            grouped.setdefault(entry['ip'], []).append(entry)

        feature_rows: List[Dict[str, Any]] = []

        for ip, entries in grouped.items():
            entries_sorted = sorted(entries, key=lambda x: self._parse_timestamp(x['timestamp']))
            request_count = len(entries_sorted)
            failed_login_count = sum(1 for e in entries_sorted if e.get('is_failed_login', False))
            suspicious_status_hits = sum(1 for e in entries_sorted if e['status_code'] in self.suspicious_statuses)
            unique_endpoint_count = len(set(e['endpoint'] for e in entries_sorted))
            sensitive_path_hits = sum(1 for e in entries_sorted if e['endpoint'] in self.sensitive_paths)
            unique_method_count = len(set(e['method'] for e in entries_sorted))

            first_seen = self._parse_timestamp(entries_sorted[0]['timestamp'])
            last_seen = self._parse_timestamp(entries_sorted[-1]['timestamp'])
            time_spread_seconds = max((last_seen - first_seen).total_seconds(), 1.0)

            request_rate = request_count / time_spread_seconds
            error_ratio = suspicious_status_hits / request_count if request_count > 0 else 0.0

            rule_count = 0
            severity_rank_max = 0

            for alert_map in [bruteforce_alerts, sensitive_alerts, endpoint_scan_alerts, web_attack_alerts, repeated_http_alerts]:
                if ip in alert_map:
                    rule_count += 1
                    severity_rank_max = max(severity_rank_max, self._severity_rank(alert_map[ip]['severity']))

            web_attack_hit_count = web_attack_alerts[ip]['evidence']['total_hits'] if ip in web_attack_alerts else 0

            feature_rows.append({
                'ip': ip,
                'request_count': request_count,
                'failed_login_count': failed_login_count,
                'suspicious_status_hits': suspicious_status_hits,
                'unique_endpoint_count': unique_endpoint_count,
                'sensitive_path_hits': sensitive_path_hits,
                'unique_method_count': unique_method_count,
                'request_rate': request_rate,
                'error_ratio': error_ratio,
                'rule_count': rule_count,
                'severity_rank_max': severity_rank_max,
                'web_attack_hit_count': web_attack_hit_count,
            })

        return feature_rows

    def detect_behavioral_anomalies_by_ip(
        self,
        rule_results: Optional[Dict[str, List[Dict[str, Any]]]] = None,
        contamination: float = 0.2,
        random_state: int = 42
    ) -> List[Dict[str, Any]]:
        """
        Real ML/AI layer:
        Isolation Forest on per-IP behavioral features.
        """
        if rule_results is None:
            rule_results = self.run_base_rules()

        feature_rows = self._build_ip_behavior_features(rule_results)

        if len(feature_rows) < 5:
            return []

        X = np.array([
            [
                row['request_count'],
                row['failed_login_count'],
                row['suspicious_status_hits'],
                row['unique_endpoint_count'],
                row['sensitive_path_hits'],
                row['unique_method_count'],
                row['request_rate'],
                row['error_ratio'],
                row['rule_count'],
                row['severity_rank_max'],
                row['web_attack_hit_count'],
            ]
            for row in feature_rows
        ], dtype=float)

        model = IsolationForest(
            n_estimators=200,
            contamination=contamination,
            random_state=random_state,
        )
        model.fit(X)

        predictions = model.predict(X)
        raw_scores = -model.score_samples(X)

        score_min = float(np.min(raw_scores))
        score_max = float(np.max(raw_scores))

        alerts: List[Dict[str, Any]] = []

        for row, pred, raw_score in zip(feature_rows, predictions, raw_scores):
            if pred == -1:
                if score_max > score_min:
                    normalized_score = 100.0 * (raw_score - score_min) / (score_max - score_min)
                else:
                    normalized_score = 50.0

                normalized_score = round(float(normalized_score), 2)

                if normalized_score >= 85:
                    severity = 'high'
                else:
                    severity = 'medium'

                alerts.append({
                    'rule_id': 'BEHAVIORAL_ANOMALY_IP',
                    'severity': severity,
                    'ip': row['ip'],
                    'description': 'Behavioral anomaly detected by Isolation Forest',
                    'evidence': {
                        'ml_model': 'IsolationForest',
                        'anomaly_score': normalized_score,
                        'request_count': row['request_count'],
                        'failed_login_count': row['failed_login_count'],
                        'suspicious_status_hits': row['suspicious_status_hits'],
                        'unique_endpoint_count': row['unique_endpoint_count'],
                        'sensitive_path_hits': row['sensitive_path_hits'],
                        'request_rate': round(row['request_rate'], 4),
                        'error_ratio': round(row['error_ratio'], 2),
                        'rule_count': row['rule_count'],
                        'web_attack_hit_count': row['web_attack_hit_count'],
                    }
                })

        return alerts

    # ------------------------------------------------------------------
    # Unified engine
    # ------------------------------------------------------------------
    def run_base_rules(self) -> Dict[str, List[Dict[str, Any]]]:
        return {
            'BRUTEFORCE_LOGIN': self.detect_bruteforce(),
            'SENSITIVE_PATH_ACCESS': self.detect_sensitive_path_access(),
            'ENDPOINT_SCAN': self.detect_endpoint_scan(),
            'WEB_ATTACK_PATTERN': self.detect_web_attack_patterns(),
            'REPEATED_SUSPICIOUS_HTTP_ERRORS': self.detect_repeated_suspicious_http_errors(),
        }

    def run_all_rules(
        self,
        rule_results: Optional[Dict[str, List[Dict[str, Any]]]] = None
    ) -> List[Dict[str, Any]]:
        if rule_results is None:
            rule_results = self.run_base_rules()

        all_alerts = self._flatten_rule_results(rule_results)
        all_alerts.extend(self.detect_behavioral_anomalies_by_ip(rule_results))
        return all_alerts

    def group_alerts_by_ip(
        self,
        alerts: Optional[List[Dict[str, Any]]] = None
    ) -> Dict[str, Dict[str, Any]]:
        if alerts is None:
            alerts = self.run_all_rules()

        grouped: Dict[str, Dict[str, Any]] = {}

        for alert in alerts:
            ip = alert['ip']
            severity = alert['severity']
            rule_id = alert['rule_id']

            if ip not in grouped:
                grouped[ip] = {
                    'ip': ip,
                    'alert_count': 0,
                    'triggered_rules': [],
                    'overall_severity': severity,
                    'max_severity_rank': self._severity_rank(severity),
                    'alerts': [],
                }

            grouped[ip]['alert_count'] += 1

            if rule_id not in grouped[ip]['triggered_rules']:
                grouped[ip]['triggered_rules'].append(rule_id)

            current_rank = self._severity_rank(severity)
            if current_rank > grouped[ip]['max_severity_rank']:
                grouped[ip]['max_severity_rank'] = current_rank
                grouped[ip]['overall_severity'] = severity

            grouped[ip]['alerts'].append(alert)

        for ip in grouped:
            grouped[ip]['triggered_rules'] = sorted(grouped[ip]['triggered_rules'])

        return grouped

    # ------------------------------------------------------------------
    # Explainable consolidated scoring
    # ------------------------------------------------------------------
    def _calculate_score_and_reasons(self, ip: str, grouped_alerts: Dict[str, Dict[str, Any]]):
        ip_entries = [entry for entry in self.log_entries if entry['ip'] == ip]
        score = 0
        reasons: List[str] = []

        if ip in grouped_alerts:
            details = grouped_alerts[ip]

            alert_count_points = min(details['alert_count'] * 4, 12)
            score += alert_count_points
            reasons.append(f"{details['alert_count']} rules triggered (+{alert_count_points})")

            severity_bonus = self.severity_score_weights.get(details['overall_severity'], 0)
            score += severity_bonus
            reasons.append(f"overall severity {details['overall_severity']} (+{severity_bonus})")

            for rule in details['triggered_rules']:
                rule_points = self.rule_score_weights.get(rule, 0)
                score += rule_points
                reasons.append(f"triggered {rule} (+{rule_points})")

            behavioral_alert = next(
                (alert for alert in details['alerts'] if alert['rule_id'] == 'BEHAVIORAL_ANOMALY_IP'),
                None
            )
            if behavioral_alert:
                anomaly_score = behavioral_alert['evidence'].get('anomaly_score', 0)
                anomaly_bonus = min(int(anomaly_score / 15), 8)
                score += anomaly_bonus
                reasons.append(f"behavioral anomaly score {anomaly_score} (+{anomaly_bonus})")

        failed_logins = sum(1 for entry in ip_entries if entry.get('is_failed_login', False))
        if failed_logins > 0:
            failed_login_points = min(failed_logins, 10)
            score += failed_login_points
            reasons.append(f"{failed_logins} failed logins (+{failed_login_points})")

        suspicious_status_hits = sum(1 for entry in ip_entries if entry['status_code'] in self.suspicious_statuses)
        if suspicious_status_hits >= 3:
            suspicious_points = min(suspicious_status_hits // 2 + 1, 6)
            score += suspicious_points
            reasons.append(f"{suspicious_status_hits} suspicious HTTP status hits (+{suspicious_points})")

        unique_endpoints = len(set(entry['endpoint'] for entry in ip_entries))
        if unique_endpoints >= 5:
            endpoint_points = min(unique_endpoints // 2, 5)
            score += endpoint_points
            reasons.append(f"{unique_endpoints} unique endpoints (+{endpoint_points})")

        request_volume = len(ip_entries)
        if request_volume >= 8:
            volume_points = min(request_volume // 3, 4)
            score += volume_points
            reasons.append(f"{request_volume} total requests (+{volume_points})")

        if ip_entries:
            timestamps = [self._parse_timestamp(entry['timestamp']) for entry in ip_entries]
            time_spread = (max(timestamps) - min(timestamps)).total_seconds()
            if request_volume >= 5 and time_spread < 60:
                score += 3
                reasons.append("activity concentrated in less than 60 seconds (+3)")

        score = min(int(score), 100)
        return score, reasons

    def get_ip_risk_summary(
        self,
        grouped_alerts: Optional[Dict[str, Dict[str, Any]]] = None
    ) -> Dict[str, Dict[str, Any]]:
        if grouped_alerts is None:
            grouped_alerts = self.group_alerts_by_ip()

        unique_ips = sorted(set(entry['ip'] for entry in self.log_entries))
        summary: Dict[str, Dict[str, Any]] = {}

        for ip in unique_ips:
            score, reasons = self._calculate_score_and_reasons(ip, grouped_alerts)

            if ip in grouped_alerts:
                overall_severity = grouped_alerts[ip]['overall_severity']
                alert_count = grouped_alerts[ip]['alert_count']
                triggered_rules = grouped_alerts[ip]['triggered_rules']
            else:
                overall_severity = 'none'
                alert_count = 0
                triggered_rules = []

            summary[ip] = {
                'threat_score': score,
                'overall_severity': overall_severity,
                'alert_count': alert_count,
                'triggered_rules': triggered_rules,
                'reasons': reasons,
            }

        return summary

    # ------------------------------------------------------------------
    # Future threat ranking
    # ------------------------------------------------------------------
    def predict_future_threats(
        self,
        risk_summary: Optional[Dict[str, Dict[str, Any]]] = None
    ) -> Dict[str, Any]:
        if risk_summary is None:
            risk_summary = self.get_ip_risk_summary()

        ranked = sorted(
            risk_summary.items(),
            key=lambda x: (
                x[1]['threat_score'],
                self._severity_rank(x[1]['overall_severity']),
                x[1]['alert_count']
            ),
            reverse=True
        )

        ranked = [
            (ip, details) for ip, details in ranked
            if details['alert_count'] > 0 or details['threat_score'] >= 40
        ]

        ranked_targets = []
        for ip, details in ranked[:3]:
            ranked_targets.append({
                'ip': ip,
                'threat_score': details['threat_score'],
                'overall_severity': details['overall_severity'],
                'triggered_rules': details['triggered_rules'],
            })

        return {
            'potential_targets': [target['ip'] for target in ranked_targets],
            'ranked_targets': ranked_targets,
            'attack_pattern_confidence': {
                target['ip']: target['threat_score'] for target in ranked_targets
            }
        }

    # ------------------------------------------------------------------
    # AI-assisted analyst summaries
    # ------------------------------------------------------------------
    def generate_ai_analyst_summaries(
        self,
        risk_summary: Optional[Dict[str, Dict[str, Any]]] = None,
        grouped_alerts: Optional[Dict[str, Dict[str, Any]]] = None
    ) -> Dict[str, str]:
        if grouped_alerts is None:
            grouped_alerts = self.group_alerts_by_ip()
        if risk_summary is None:
            risk_summary = self.get_ip_risk_summary(grouped_alerts)

        summaries: Dict[str, str] = {}

        for ip, details in risk_summary.items():
            if details['alert_count'] == 0:
                continue

            rules = ", ".join(details['triggered_rules']) if details['triggered_rules'] else "no explicit rules"
            severity = details['overall_severity']
            score = details['threat_score']

            attack_profile = "suspicious activity"
            if 'WEB_ATTACK_PATTERN' in details['triggered_rules']:
                attack_profile = "web exploitation attempt"
            elif 'ENDPOINT_SCAN' in details['triggered_rules']:
                attack_profile = "aggressive web reconnaissance"
            elif 'BRUTEFORCE_LOGIN' in details['triggered_rules']:
                attack_profile = "credential attack behavior"

            reasons_text = "; ".join(details['reasons'][:4]) if details['reasons'] else "behavioral and rule-based indicators"

            summaries[ip] = (
                f"Source IP {ip} is assessed as {severity} risk with a consolidated score of {score}. "
                f"It triggered {details['alert_count']} detection rule(s): {rules}. "
                f"The observed profile is consistent with {attack_profile}. "
                f"Key reasons include {reasons_text}."
            )

        return summaries

    # ------------------------------------------------------------------
    # Backward-compatible score method
    # ------------------------------------------------------------------
    def calculate_ip_threat_score(self, ip: str) -> int:
        grouped_alerts = self.group_alerts_by_ip()
        score, _ = self._calculate_score_and_reasons(ip, grouped_alerts)
        return score

    # ------------------------------------------------------------------
    # SOC report builder
    # ------------------------------------------------------------------
    def build_soc_report(self) -> Dict[str, Any]:
        rule_results = self.run_base_rules()
        all_alerts = self.run_all_rules(rule_results)
        grouped_alerts = self.group_alerts_by_ip(all_alerts)
        risk_summary = self.get_ip_risk_summary(grouped_alerts)
        future_targets = self.predict_future_threats(risk_summary)
        ai_summaries = self.generate_ai_analyst_summaries(risk_summary, grouped_alerts)
        anomalies = self.ml_anomaly_detection()

        top_risky_ips = sorted(
            risk_summary.items(),
            key=lambda x: (x[1]['threat_score'], x[1]['alert_count']),
            reverse=True
        )[:10]

        rule_counter = Counter(alert['rule_id'] for alert in all_alerts)
        severity_counter = Counter(alert['severity'] for alert in all_alerts)

        alert_catalogue = []
        for alert in all_alerts:
            metadata = self.rule_metadata.get(alert['rule_id'], {})
            alert_catalogue.append({
                'rule_id': alert['rule_id'],
                'severity': alert['severity'],
                'ip': alert['ip'],
                'description': alert['description'],
                'category': metadata.get('category', 'Unknown'),
                'mitre_tactic': metadata.get('mitre_tactic', 'Unknown'),
                'mitre_technique': metadata.get('mitre_technique', 'Unknown'),
                'recommended_action': metadata.get('recommended_action', 'Review manually'),
                'evidence': alert['evidence'],
            })

        return {
            'report_metadata': {
                'report_type': 'SOC Web Detection Report',
                'generated_at': datetime.utcnow().isoformat() + 'Z',
                'ai_components': [
                    'IsolationForest behavioral anomaly detection',
                    'AI-assisted analyst summary generation'
                ]
            },
            'executive_summary': {
                'total_log_entries': len(self.log_entries),
                'total_unique_ips': len(set(entry['ip'] for entry in self.log_entries)),
                'total_alerts': len(all_alerts),
                'flagged_ips': len(grouped_alerts),
                'high_risk_ips': len([ip for ip, details in risk_summary.items() if details['threat_score'] >= 70]),
                'rule_distribution': dict(rule_counter),
                'severity_distribution': dict(severity_counter),
            },
            'top_risky_ips': [
                {
                    'ip': ip,
                    **details
                }
                for ip, details in top_risky_ips
            ],
            'grouped_alerts_by_ip': grouped_alerts,
            'ip_risk_summary': risk_summary,
            'future_threat_targets': future_targets,
            'behavioral_ai_alerts': [
                alert for alert in all_alerts
                if alert['rule_id'] == 'BEHAVIORAL_ANOMALY_IP'
            ],
            'ai_analyst_summaries': ai_summaries,
            'anomalies': anomalies,
            'alert_catalogue': alert_catalogue,
            'base_rule_results': rule_results,
        }