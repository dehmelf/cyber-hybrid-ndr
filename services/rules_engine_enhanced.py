#!/usr/bin/env python3
"""
Enhanced rules engine with Sigma integration and ATT&CK mapping
"""
from __future__ import annotations
import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import json
import yaml
import re
from typing import List, Dict, Any, Optional
from pathlib import Path
from dataclasses import dataclass
from enum import Enum
from common.config import KAFKA_BROKER, TOPIC_ENRICHED, TOPIC_RULES
from common.kafka import make_consumer, make_producer

class Severity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

@dataclass
class Rule:
    id: str
    title: str
    description: str
    severity: Severity
    attack_tags: List[str]
    condition: callable
    metadata: Dict[str, Any]

class SigmaRule:
    """Simplified Sigma rule processor"""
    def __init__(self, rule_dict: dict):
        self.id = rule_dict.get('id', 'unknown')
        self.title = rule_dict.get('title', 'Unknown Rule')
        self.description = rule_dict.get('description', '')
        self.level = rule_dict.get('level', 'medium')
        self.tags = rule_dict.get('tags', [])
        self.detection = rule_dict.get('detection', {})
        
    def to_python_condition(self) -> callable:
        """Convert Sigma detection logic to Python function"""
        def check_event(event: dict) -> bool:
            # Simplified Sigma logic - in production, use pySigma
            selection = self.detection.get('selection', {})
            condition = self.detection.get('condition', 'selection')
            
            body = event.get('body', {})
            
            # Check all selection criteria
            for field, value in selection.items():
                event_value = body.get(field)
                
                if isinstance(value, list):
                    if event_value not in value:
                        return False
                elif isinstance(value, str):
                    if value.startswith('*') and value.endswith('*'):
                        # Contains
                        if value[1:-1] not in str(event_value):
                            return False
                    elif value.endswith('*'):
                        # Starts with
                        if not str(event_value).startswith(value[:-1]):
                            return False
                    elif value.startswith('*'):
                        # Ends with
                        if not str(event_value).endswith(value[1:]):
                            return False
                    else:
                        if str(event_value) != value:
                            return False
            
            return True
            
        return check_event

class RulesEngine:
    """Enhanced rules engine with multiple rule sources"""
    def __init__(self):
        self.rules: List[Rule] = []
        self.load_builtin_rules()
        self.load_sigma_rules()
        self.stats = {
            'processed': 0,
            'matched': 0,
            'by_severity': {s.value: 0 for s in Severity}
        }
        
    def load_builtin_rules(self):
        """Load built-in detection rules"""
        
        # Network-based rules
        self.rules.append(Rule(
            id="NET-C2-BEACON",
            title="Potential C2 Beacon Activity",
            description="Detected potential command and control beacon traffic",
            severity=Severity.HIGH,
            attack_tags=["TA0011:T1071", "TA0011:T1571"],
            condition=lambda e: (
                e.get('body', {}).get('dst_port') in [4444, 1337, 8080] and
                e.get('body', {}).get('bytes_out', 0) > 10000
            ),
            metadata={'category': 'network'}
        ))
        
        self.rules.append(Rule(
            id="NET-DNS-TUNNEL",
            title="Possible DNS Tunneling",
            description="Unusually high DNS query rate indicating possible tunneling",
            severity=Severity.HIGH,
            attack_tags=["TA0011:T1071.004"],
            condition=lambda e: (
                e.get('body', {}).get('dns_queries', 0) > 50 and
                e.get('body', {}).get('unique_domains', 0) > 20
            ),
            metadata={'category': 'network'}
        ))
        
        self.rules.append(Rule(
            id="NET-SUSP-TLD",
            title="Suspicious Top-Level Domain",
            description="Connection to domain with suspicious TLD",
            severity=Severity.MEDIUM,
            attack_tags=["TA0011:T1071"],
            condition=lambda e: any(
                e.get('body', {}).get('domain', '').endswith(tld)
                for tld in ['.zip', '.lol', '.xyz', '.tk', '.ml', '.ga']
            ),
            metadata={'category': 'network'}
        ))
        
        # Process-based rules
        self.rules.append(Rule(
            id="PROC-LOLBIN-EXEC",
            title="Living Off The Land Binary Execution",
            description="Suspicious use of legitimate Windows binary",
            severity=Severity.HIGH,
            attack_tags=["TA0002:T1218", "TA0005:T1218"],
            condition=lambda e: (
                e.get('body', {}).get('exe', '').lower() in [
                    'rundll32.exe', 'regsvr32.exe', 'mshta.exe',
                    'certutil.exe', 'bitsadmin.exe'
                ] and
                e.get('body', {}).get('parent', '').lower() in [
                    'cmd.exe', 'powershell.exe', 'wscript.exe'
                ]
            ),
            metadata={'category': 'process'}
        ))
        
        self.rules.append(Rule(
            id="PROC-UNSIGNED-SCRIPT",
            title="Unsigned Script Execution",
            description="Unsigned executable launched from script interpreter",
            severity=Severity.HIGH,
            attack_tags=["TA0002:T1059", "TA0005:T1059"],
            condition=lambda e: (
                e.get('body', {}).get('exe_unsigned') and
                e.get('body', {}).get('parent', '').lower() in [
                    'powershell.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe'
                ]
            ),
            metadata={'category': 'process'}
        ))
        
        self.rules.append(Rule(
            id="PROC-SHADOW-COPY-DEL",
            title="Shadow Copy Deletion",
            description="Attempt to delete volume shadow copies",
            severity=Severity.CRITICAL,
            attack_tags=["TA0040:T1490"],
            condition=lambda e: (
                'vssadmin' in e.get('body', {}).get('exe', '').lower() and
                any(x in e.get('body', {}).get('command_line', '').lower()
                    for x in ['delete', 'shadows', 'quiet'])
            ),
            metadata={'category': 'process', 'ransomware_indicator': True}
        ))
        
        # Persistence rules
        self.rules.append(Rule(
            id="PERSIST-REG-RUN",
            title="Registry Run Key Modification",
            description="Modification of registry run keys for persistence",
            severity=Severity.HIGH,
            attack_tags=["TA0003:T1547.001"],
            condition=lambda e: (
                e.get('body', {}).get('registry_modifications', 0) > 0 and
                any(key in e.get('body', {}).get('registry_path', '').lower()
                    for key in ['\\run\\', '\\runonce\\', '\\runonceex\\'])
            ),
            metadata={'category': 'registry'}
        ))
        
        # Lateral movement rules
        self.rules.append(Rule(
            id="LATMOV-RDP-BRUTE",
            title="RDP Brute Force Attempt",
            description="Multiple failed RDP authentication attempts",
            severity=Severity.HIGH,
            attack_tags=["TA0008:T1021.001", "TA0006:T1110"],
            condition=lambda e: (
                e.get('body', {}).get('dst_port') == 3389 and
                e.get('body', {}).get('failed_auth_attempts', 0) > 5
            ),
            metadata={'category': 'network'}
        ))
        
    def load_sigma_rules(self):
        """Load Sigma rules from YAML files"""
        # Example Sigma rules (in production, load from files)
        sigma_rules = [
            {
                'id': 'sigma-webshell-detect',
                'title': 'Webshell Detection',
                'description': 'Detects potential webshell activity',
                'level': 'high',
                'tags': ['attack.persistence', 'attack.t1505.003'],
                'detection': {
                    'selection': {
                        'parent': ['w3wp.exe', 'httpd.exe', 'nginx.exe'],
                        'exe': ['cmd.exe', 'powershell.exe', 'sh', 'bash']
                    },
                    'condition': 'selection'
                }
            },
            {
                'id': 'sigma-mimikatz-detect',
                'title': 'Mimikatz Detection',
                'description': 'Detects potential Mimikatz execution',
                'level': 'critical',
                'tags': ['attack.credential_access', 'attack.t1003'],
                'detection': {
                    'selection': {
                        'exe': ['mimikatz.exe', 'mimilib.dll'],
                        'command_line': '*sekurlsa*'
                    },
                    'condition': 'selection'
                }
            }
        ]
        
        for sigma_dict in sigma_rules:
            sigma = SigmaRule(sigma_dict)
            
            # Convert tags to ATT&CK format
            attack_tags = []
            for tag in sigma.tags:
                if tag.startswith('attack.t'):
                    # Convert attack.t1234 to TA####:T1234
                    technique = tag.replace('attack.t', 'T')
                    attack_tags.append(f"TA0000:{technique}")
                elif tag.startswith('attack.'):
                    # Map tactic names to IDs
                    tactic_map = {
                        'persistence': 'TA0003',
                        'credential_access': 'TA0006',
                        'lateral_movement': 'TA0008',
                        'collection': 'TA0009'
                    }
                    tactic = tag.replace('attack.', '')
                    if tactic in tactic_map:
                        attack_tags.append(tactic_map[tactic])
            
            self.rules.append(Rule(
                id=sigma.id,
                title=sigma.title,
                description=sigma.description,
                severity=Severity(sigma.level.lower()) if sigma.level.lower() in [s.value for s in Severity] else Severity.MEDIUM,
                attack_tags=attack_tags,
                condition=sigma.to_python_condition(),
                metadata={'source': 'sigma'}
            ))
    
    def evaluate(self, event: dict) -> List[Dict[str, Any]]:
        """Evaluate event against all rules"""
        matches = []
        self.stats['processed'] += 1
        
        for rule in self.rules:
            try:
                if rule.condition(event):
                    match = {
                        'rule_id': rule.id,
                        'title': rule.title,
                        'description': rule.description,
                        'severity': rule.severity.value,
                        'att&ck': rule.attack_tags,
                        'metadata': rule.metadata
                    }
                    matches.append(match)
                    self.stats['matched'] += 1
                    self.stats['by_severity'][rule.severity.value] += 1
                    
            except Exception as e:
                print(f"Error evaluating rule {rule.id}: {e}")
        
        return matches
    
    def get_stats(self) -> dict:
        """Get rule engine statistics"""
        return {
            **self.stats,
            'total_rules': len(self.rules),
            'rule_sources': {
                'builtin': len([r for r in self.rules if r.metadata.get('source') != 'sigma']),
                'sigma': len([r for r in self.rules if r.metadata.get('source') == 'sigma'])
            }
        }

def run():
    """Main processing loop"""
    consumer = make_consumer(KAFKA_BROKER, "rules_enhanced", [TOPIC_ENRICHED])
    producer = make_producer(KAFKA_BROKER)
    
    engine = RulesEngine()
    print(f"Rules engine started with {len(engine.rules)} rules")
    
    while True:
        msg = consumer.poll(0.5)
        if not msg:
            continue
        if msg.error():
            print("Rules engine error:", msg.error())
            continue
            
        try:
            event = json.loads(msg.value())
            matches = engine.evaluate(event)
            
            if matches:
                alert = {
                    "event_id": event["event_id"],
                    "host_id": event["host_id"],
                    "hits": matches,
                    "total_hits": len(matches),
                    "max_severity": max(m['severity'] for m in matches),
                    "attack_coverage": list(set(
                        tag for m in matches for tag in m.get('att&ck', [])
                    ))
                }
                producer.produce(TOPIC_RULES, json.dumps(alert).encode("utf-8"))
                
                # Log critical alerts
                if any(m['severity'] == 'critical' for m in matches):
                    print(f"CRITICAL ALERT: {event['event_id']} - {[m['title'] for m in matches if m['severity'] == 'critical']}")
            
            # Print stats periodically
            if engine.stats['processed'] % 100 == 0:
                print(f"Rules engine stats: {engine.get_stats()}")
                
        except Exception as e:
            print(f"Rules processing error: {e}")

if __name__ == "__main__":
    run()
