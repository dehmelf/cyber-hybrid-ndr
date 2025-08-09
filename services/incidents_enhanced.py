#!/usr/bin/env python3
"""
Enhanced incident builder with graph analysis, clustering, and metrics
"""
from __future__ import annotations
import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import json
import time
import uuid
from datetime import datetime, timedelta
from typing import Dict, List, Set, Tuple, Optional
from collections import defaultdict, deque
import networkx as nx
from prometheus_client import Counter, Histogram, Gauge, start_http_server
from common.config import KAFKA_BROKER, TOPIC_DECISIONS, TOPIC_INCIDENTS
from common.kafka import make_consumer, make_producer

# Prometheus metrics
incidents_created = Counter('incidents_created_total', 'Total incidents created')
incidents_by_severity = Counter('incidents_by_severity', 'Incidents by severity', ['severity'])
incident_size = Histogram('incident_size_events', 'Number of events per incident')
incident_hosts = Histogram('incident_hosts_count', 'Number of hosts per incident')
active_incidents = Gauge('active_incidents', 'Currently active incidents')
processing_time = Histogram('incident_processing_seconds', 'Time to process incident')

class IncidentGraph:
    """Graph-based incident representation"""
    def __init__(self, incident_id: str):
        self.id = incident_id
        self.graph = nx.DiGraph()
        self.created_at = datetime.now()
        self.updated_at = datetime.now()
        self.events: List[dict] = []
        self.severity = 'low'
        self.attack_chain: List[str] = []
        self.iocs: Dict[str, Set[str]] = defaultdict(set)
        
    def add_event(self, decision: dict):
        """Add event to incident graph"""
        self.events.append(decision)
        self.updated_at = datetime.now()
        
        event_id = decision['event_id']
        host_id = decision['host_id']
        
        # Add nodes
        self.graph.add_node(event_id, type='event', **decision)
        self.graph.add_node(host_id, type='host')
        
        # Add edge from host to event
        self.graph.add_edge(host_id, event_id, rel='generated')
        
        # Extract and link IOCs
        self._extract_iocs(decision)
        
        # Update severity
        if decision['decision'] == 'AUTO_CONTAIN':
            self.severity = 'critical'
        elif decision['decision'] == 'ALERT' and self.severity != 'critical':
            self.severity = 'high'
        elif decision['decision'] == 'REVIEW' and self.severity not in ['critical', 'high']:
            self.severity = 'medium'
    
    def _extract_iocs(self, decision: dict):
        """Extract IOCs from decision"""
        reasons = decision.get('reasons', [])
        
        for reason in reasons:
            if isinstance(reason, str):
                # Extract IPs (simplified regex)
                import re
                ips = re.findall(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b', reason)
                for ip in ips:
                    self.iocs['ip'].add(ip)
                    self.graph.add_node(ip, type='ioc', ioc_type='ip')
                    self.graph.add_edge(decision['event_id'], ip, rel='contains')
                
                # Extract domains
                domains = re.findall(r'\b[a-zA-Z0-9][-a-zA-Z0-9]*\.[-a-zA-Z0-9\.]+\b', reason)
                for domain in domains:
                    self.iocs['domain'].add(domain)
                    self.graph.add_node(domain, type='ioc', ioc_type='domain')
                    self.graph.add_edge(decision['event_id'], domain, rel='contains')
    
    def analyze_attack_chain(self) -> List[str]:
        """Analyze and return attack chain"""
        # Sort events by time
        sorted_events = sorted(self.events, key=lambda x: x.get('event_id'))
        
        attack_stages = []
        for event in sorted_events:
            # Map to MITRE ATT&CK kill chain
            if 'DNS' in str(event.get('reasons', [])):
                attack_stages.append('Command and Control')
            elif 'process' in str(event.get('reasons', [])):
                attack_stages.append('Execution')
            elif 'registry' in str(event.get('reasons', [])):
                attack_stages.append('Persistence')
            elif 'bytes_out' in str(event.get('reasons', [])):
                attack_stages.append('Exfiltration')
        
        self.attack_chain = list(dict.fromkeys(attack_stages))  # Remove duplicates, maintain order
        return self.attack_chain
    
    def get_summary(self) -> dict:
        """Generate incident summary"""
        hosts = [n for n, d in self.graph.nodes(data=True) if d.get('type') == 'host']
        ioc_count = len([n for n, d in self.graph.nodes(data=True) if d.get('type') == 'ioc'])
        
        # Calculate centrality for key entities
        if len(self.graph) > 0:
            centrality = nx.degree_centrality(self.graph)
            key_entities = sorted(centrality.items(), key=lambda x: x[1], reverse=True)[:5]
        else:
            key_entities = []
        
        return {
            'incident_id': self.id,
            'severity': self.severity,
            'created_at': self.created_at.isoformat(),
            'updated_at': self.updated_at.isoformat(),
            'event_count': len(self.events),
            'host_count': len(hosts),
            'affected_hosts': hosts,
            'ioc_count': ioc_count,
            'iocs': {k: list(v) for k, v in self.iocs.items()},
            'attack_chain': self.analyze_attack_chain(),
            'graph_stats': {
                'nodes': self.graph.number_of_nodes(),
                'edges': self.graph.number_of_edges(),
                'connected_components': nx.number_weakly_connected_components(self.graph)
            },
            'key_entities': [{'entity': e[0], 'centrality': round(e[1], 3)} for e in key_entities],
            'recommended_actions': self._get_recommendations()
        }
    
    def _get_recommendations(self) -> List[str]:
        """Generate recommended response actions"""
        recommendations = []
        
        if self.severity == 'critical':
            recommendations.append("Immediately isolate affected hosts")
            recommendations.append("Initiate incident response protocol")
            recommendations.append("Preserve forensic evidence")
        elif self.severity == 'high':
            recommendations.append("Block identified IOCs at perimeter")
            recommendations.append("Enhanced monitoring of affected hosts")
            recommendations.append("Review user activities on affected systems")
        else:
            recommendations.append("Continue monitoring")
            recommendations.append("Update detection rules if needed")
        
        if 'Command and Control' in self.attack_chain:
            recommendations.append("Review outbound connections")
            recommendations.append("Check for data staging")
        
        if 'Persistence' in self.attack_chain:
            recommendations.append("Check scheduled tasks and startup items")
            recommendations.append("Review registry modifications")
        
        return recommendations

class IncidentClusterer:
    """Cluster related events into incidents"""
    def __init__(self, time_window_minutes=5, similarity_threshold=0.7):
        self.time_window = timedelta(minutes=time_window_minutes)
        self.similarity_threshold = similarity_threshold
        self.active_incidents: Dict[str, IncidentGraph] = {}
        self.event_to_incident: Dict[str, str] = {}
        
    def should_merge(self, decision: dict, incident: IncidentGraph) -> bool:
        """Determine if decision should be added to existing incident"""
        # Time proximity
        if datetime.now() - incident.updated_at > self.time_window:
            return False
        
        # Host overlap
        if decision['host_id'] in [n for n, d in incident.graph.nodes(data=True) 
                                   if d.get('type') == 'host']:
            return True
        
        # IOC overlap
        decision_text = json.dumps(decision)
        for ioc_type, iocs in incident.iocs.items():
            for ioc in iocs:
                if ioc in decision_text:
                    return True
        
        # Similar risk scores
        if len(incident.events) > 0:
            avg_risk = sum(e.get('risk', 0) for e in incident.events) / len(incident.events)
            if abs(decision.get('risk', 0) - avg_risk) < 0.2:
                return True
        
        return False
    
    def process_decision(self, decision: dict) -> Optional[IncidentGraph]:
        """Process decision and return incident if one is created/updated"""
        # Only process significant decisions
        if decision['decision'] not in ['AUTO_CONTAIN', 'ALERT', 'REVIEW']:
            return None
        
        # Find matching incident
        matched_incident = None
        for incident_id, incident in self.active_incidents.items():
            if self.should_merge(decision, incident):
                matched_incident = incident
                break
        
        # Create new incident if no match
        if matched_incident is None:
            incident_id = f"INC-{uuid.uuid4().hex[:8].upper()}"
            matched_incident = IncidentGraph(incident_id)
            self.active_incidents[incident_id] = matched_incident
            incidents_created.inc()
            active_incidents.set(len(self.active_incidents))
        
        # Add event to incident
        matched_incident.add_event(decision)
        self.event_to_incident[decision['event_id']] = matched_incident.id
        
        # Update metrics
        incidents_by_severity.labels(severity=matched_incident.severity).inc()
        
        return matched_incident
    
    def cleanup_old_incidents(self) -> List[IncidentGraph]:
        """Remove and return old incidents"""
        now = datetime.now()
        old_incidents = []
        
        for incident_id in list(self.active_incidents.keys()):
            incident = self.active_incidents[incident_id]
            if now - incident.updated_at > timedelta(minutes=30):
                old_incidents.append(incident)
                del self.active_incidents[incident_id]
        
        active_incidents.set(len(self.active_incidents))
        return old_incidents

def generate_narrative(incident: IncidentGraph) -> str:
    """Generate human-readable incident narrative"""
    summary = incident.get_summary()
    
    narrative = f"""
INCIDENT REPORT: {summary['incident_id']}
=====================================
Severity: {summary['severity'].upper()}
Created: {summary['created_at']}
Last Updated: {summary['updated_at']}

SUMMARY:
- {summary['event_count']} suspicious events detected
- {summary['host_count']} hosts affected: {', '.join(summary['affected_hosts'][:5])}
- {summary['ioc_count']} indicators of compromise identified

ATTACK CHAIN:
{' -> '.join(summary['attack_chain']) if summary['attack_chain'] else 'Unknown'}

KEY ENTITIES:
"""
    
    for entity in summary['key_entities'][:3]:
        narrative += f"- {entity['entity']} (centrality: {entity['centrality']})\n"
    
    narrative += "\nRECOMMENDED ACTIONS:\n"
    for action in summary['recommended_actions']:
        narrative += f"- {action}\n"
    
    if summary['iocs']:
        narrative += "\nIOCs DETECTED:\n"
        for ioc_type, iocs in summary['iocs'].items():
            if iocs:
                narrative += f"- {ioc_type.upper()}: {', '.join(iocs[:5])}\n"
    
    return narrative

def run():
    """Main processing loop"""
    # Start Prometheus metrics server
    start_http_server(9090)
    print("Prometheus metrics available at http://localhost:9090")
    
    consumer = make_consumer(KAFKA_BROKER, "incidents_enhanced", [TOPIC_DECISIONS])
    producer = make_producer(KAFKA_BROKER)
    
    clusterer = IncidentClusterer()
    
    while True:
        msg = consumer.poll(0.5)
        
        if msg and not msg.error():
            try:
                start_time = time.time()
                decision = json.loads(msg.value())
                
                # Process decision
                incident = clusterer.process_decision(decision)
                
                if incident:
                    # Generate and send incident summary
                    summary = incident.get_summary()
                    narrative = generate_narrative(incident)
                    
                    output = {
                        **summary,
                        'narrative': narrative
                    }
                    
                    producer.produce(TOPIC_INCIDENTS, json.dumps(output).encode("utf-8"))
                    
                    # Update metrics
                    incident_size.observe(len(incident.events))
                    incident_hosts.observe(summary['host_count'])
                    processing_time.observe(time.time() - start_time)
                    
                    # Log critical incidents
                    if incident.severity == 'critical':
                        print(f"CRITICAL INCIDENT: {incident.id}")
                        print(narrative)
                
            except Exception as e:
                print(f"Incident processing error: {e}")
        
        # Periodic cleanup
        old_incidents = clusterer.cleanup_old_incidents()
        for incident in old_incidents:
            summary = incident.get_summary()
            print(f"Closing incident {incident.id}: {summary['event_count']} events, {summary['host_count']} hosts")

if __name__ == "__main__":
    run()
