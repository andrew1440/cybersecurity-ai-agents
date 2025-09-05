import pandas as pd
import numpy as np
from datetime import datetime, timedelta
import logging
import json
import os

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class CaseManagementSystem:
    def __init__(self, config_file='case_config.json'):
        self.config_file = config_file
        self.cases = []
        self.alert_queue = []
        self.load_config()

    def load_config(self):
        """Load case management configuration"""
        if os.path.exists(self.config_file):
            with open(self.config_file, 'r') as f:
                self.config = json.load(f)
        else:
            self.config = {
                'prioritization_rules': {
                    'critical': {'severity_threshold': 0.9, 'response_time': 5},
                    'high': {'severity_threshold': 0.7, 'response_time': 15},
                    'medium': {'severity_threshold': 0.5, 'response_time': 60},
                    'low': {'severity_threshold': 0.3, 'response_time': 240}
                },
                'auto_escalation': True,
                'escalation_threshold': 30,  # minutes
                'max_cases_per_hour': 100
            }
            self.save_config()

    def save_config(self):
        """Save case management configuration"""
        with open(self.config_file, 'w') as f:
            json.dump(self.config, f, indent=4)

    def create_case(self, alert_data):
        """Create a new case from alert data"""
        case_id = f"CASE-{datetime.now().strftime('%Y%m%d-%H%M%S')}-{len(self.cases)}"

        case = {
            'case_id': case_id,
            'created_at': datetime.now().isoformat(),
            'status': 'open',
            'priority': self._calculate_priority(alert_data),
            'severity': self._calculate_severity(alert_data),
            'alert_data': alert_data,
            'assigned_to': None,
            'escalation_level': 1,
            'response_actions': [],
            'notes': [],
            'resolution': None,
            'closed_at': None
        }

        self.cases.append(case)
        logger.info(f"Created case: {case_id} with priority {case['priority']}")

        return case

    def _calculate_priority(self, alert_data):
        """Calculate case priority based on alert data"""
        severity_score = alert_data.get('threat_severity', 0)
        is_threat = alert_data.get('is_threat', 0)
        vulnerability_score = alert_data.get('vulnerability_score', 0)

        # Combine scores for priority calculation
        combined_score = (severity_score * 0.5 + vulnerability_score * 0.3 + is_threat * 0.2)

        if combined_score >= 0.9:
            return 'critical'
        elif combined_score >= 0.7:
            return 'high'
        elif combined_score >= 0.5:
            return 'medium'
        else:
            return 'low'

    def _calculate_severity(self, alert_data):
        """Calculate numerical severity score"""
        threat_score = alert_data.get('threat_score', 0)
        vuln_score = alert_data.get('vulnerability_score', 0)

        # Weighted severity calculation
        severity = (threat_score * 0.6 + vuln_score * 0.4)
        return min(severity, 1.0)  # Cap at 1.0

    def prioritize_alerts(self, alerts_df):
        """Prioritize a batch of alerts"""
        if alerts_df.empty:
            return pd.DataFrame()

        # Add priority scores
        alerts_df['calculated_priority'] = alerts_df.apply(
            lambda row: self._calculate_priority(row.to_dict()), axis=1
        )

        alerts_df['calculated_severity'] = alerts_df.apply(
            lambda row: self._calculate_severity(row.to_dict()), axis=1
        )

        # Sort by priority and severity
        priority_order = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1}
        alerts_df['priority_score'] = alerts_df['calculated_priority'].map(priority_order)

        alerts_df = alerts_df.sort_values(
            ['priority_score', 'calculated_severity'],
            ascending=[False, False]
        )

        return alerts_df

    def get_recommendations(self, case):
        """Generate response recommendations for a case"""
        priority = case['priority']
        alert_data = case['alert_data']

        recommendations = {
            'immediate_actions': [],
            'investigation_steps': [],
            'containment_measures': [],
            'recovery_actions': []
        }

        # Immediate actions based on priority
        if priority == 'critical':
            recommendations['immediate_actions'].extend([
                'Isolate affected systems immediately',
                'Block malicious IP addresses',
                'Notify security team lead',
                'Initiate incident response protocol'
            ])
        elif priority == 'high':
            recommendations['immediate_actions'].extend([
                'Monitor affected systems closely',
                'Block suspicious IP addresses',
                'Gather additional context'
            ])

        # Investigation steps
        recommendations['investigation_steps'].extend([
            'Analyze network traffic patterns',
            'Check system logs for anomalies',
            'Identify compromised accounts',
            'Assess data exposure risk'
        ])

        # Containment measures
        if alert_data.get('is_threat'):
            recommendations['containment_measures'].extend([
                'Quarantine affected files',
                'Disable compromised accounts',
                'Update firewall rules'
            ])

        # Recovery actions
        recommendations['recovery_actions'].extend([
            'Apply security patches',
            'Restore from clean backups',
            'Monitor for reoccurrence',
            'Update incident response procedures'
        ])

        return recommendations

    def update_case_status(self, case_id, status, notes=None):
        """Update the status of a case"""
        case = self._find_case(case_id)
        if not case:
            logger.error(f"Case {case_id} not found")
            return False

        case['status'] = status

        if status == 'closed':
            case['closed_at'] = datetime.now().isoformat()

        if notes:
            case['notes'].append({
                'timestamp': datetime.now().isoformat(),
                'note': notes
            })

        logger.info(f"Updated case {case_id} status to {status}")
        return True

    def assign_case(self, case_id, assignee):
        """Assign a case to a team member"""
        case = self._find_case(case_id)
        if case:
            case['assigned_to'] = assignee
            logger.info(f"Assigned case {case_id} to {assignee}")
            return True
        return False

    def escalate_case(self, case_id):
        """Escalate a case to higher priority"""
        case = self._find_case(case_id)
        if case:
            case['escalation_level'] += 1
            case['priority'] = self._escalate_priority(case['priority'])
            logger.info(f"Escalated case {case_id} to priority {case['priority']}")
            return True
        return False

    def _escalate_priority(self, current_priority):
        """Escalate priority level"""
        escalation_map = {
            'low': 'medium',
            'medium': 'high',
            'high': 'critical',
            'critical': 'critical'
        }
        return escalation_map.get(current_priority, current_priority)

    def check_escalation_needed(self):
        """Check for cases that need escalation"""
        current_time = datetime.now()

        for case in self.cases:
            if case['status'] == 'open':
                created_at = datetime.fromisoformat(case['created_at'])
                time_open = (current_time - created_at).total_seconds() / 60  # minutes

                if time_open > self.config['escalation_threshold']:
                    self.escalate_case(case['case_id'])
                    case['notes'].append({
                        'timestamp': current_time.isoformat(),
                        'note': f"Auto-escalated after {time_open:.1f} minutes"
                    })

    def get_case_summary(self):
        """Get summary statistics of cases"""
        total_cases = len(self.cases)
        open_cases = len([c for c in self.cases if c['status'] == 'open'])
        closed_cases = total_cases - open_cases

        priority_counts = {}
        for case in self.cases:
            priority = case['priority']
            priority_counts[priority] = priority_counts.get(priority, 0) + 1

        return {
            'total_cases': total_cases,
            'open_cases': open_cases,
            'closed_cases': closed_cases,
            'priority_distribution': priority_counts,
            'avg_resolution_time': self._calculate_avg_resolution_time()
        }

    def _calculate_avg_resolution_time(self):
        """Calculate average resolution time for closed cases"""
        closed_cases = [c for c in self.cases if c['status'] == 'closed' and c['closed_at']]

        if not closed_cases:
            return 0

        total_time = 0
        for case in closed_cases:
            created = datetime.fromisoformat(case['created_at'])
            closed = datetime.fromisoformat(case['closed_at'])
            total_time += (closed - created).total_seconds() / 3600  # hours

        return total_time / len(closed_cases)

    def _find_case(self, case_id):
        """Find a case by ID"""
        for case in self.cases:
            if case['case_id'] == case_id:
                return case
        return None

    def export_cases(self, filename='cases_export.json'):
        """Export all cases to JSON file"""
        with open(filename, 'w') as f:
            json.dump(self.cases, f, indent=4)
        logger.info(f"Exported {len(self.cases)} cases to {filename}")

    def import_cases(self, filename='cases_export.json'):
        """Import cases from JSON file"""
        if os.path.exists(filename):
            with open(filename, 'r') as f:
                imported_cases = json.load(f)
            self.cases.extend(imported_cases)
            logger.info(f"Imported {len(imported_cases)} cases from {filename}")

if __name__ == "__main__":
    # Example usage
    case_system = CaseManagementSystem()

    # Simulate alert data
    alert_data = {
        'threat_severity': 0.85,
        'is_threat': 1,
        'vulnerability_score': 0.7,
        'src_ip': '192.168.1.100'
    }

    # Create case
    case = case_system.create_case(alert_data)
    print(f"Created case: {case['case_id']} with priority {case['priority']}")

    # Get recommendations
    recommendations = case_system.get_recommendations(case)
    print("Recommendations:", recommendations)

    # Update case
    case_system.update_case_status(case['case_id'], 'investigating', 'Initial investigation started')

    print("Case summary:", case_system.get_case_summary())