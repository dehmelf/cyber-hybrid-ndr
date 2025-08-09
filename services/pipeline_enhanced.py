#!/usr/bin/env python3
"""
Enhanced Cyber Hybrid NDR Pipeline - Full Version
Orchestrates all enhanced detection and response components
"""
import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import uvicorn
import threading
import time
import json
from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse
from datetime import datetime
from typing import Dict, List, Any
from prometheus_client import generate_latest, CONTENT_TYPE_LATEST

# Import enhanced services
import services.enrich_service as enrich
import services.rules_engine_enhanced as rules_enhanced
import services.unsupervised_enhanced as unsup_enhanced
import services.supervised_enhanced as sup_enhanced
import services.policy_service as policy
import services.incidents_enhanced as incidents_enhanced

app = FastAPI(
    title="Cyber Hybrid NDR Pipeline - Enhanced",
    version="2.0",
    description="Advanced Network Detection and Response System with ML and AI"
)

# Global service status
SERVICE_STATUS = {
    "enrich": {"status": "stopped", "last_heartbeat": None},
    "rules": {"status": "stopped", "last_heartbeat": None},
    "unsupervised": {"status": "stopped", "last_heartbeat": None},
    "supervised": {"status": "stopped", "last_heartbeat": None},
    "policy": {"status": "stopped", "last_heartbeat": None},
    "incidents": {"status": "stopped", "last_heartbeat": None}
}

# Service threads
SERVICE_THREADS = {}

@app.get("/")
async def root():
    """System overview"""
    return {
        "system": "Cyber Hybrid NDR",
        "version": "2.0",
        "status": "operational",
        "components": [
            "Enrichment Service",
            "Enhanced Rules Engine (Sigma)",
            "Enhanced Unsupervised ML (Drain3 + Autoencoder)",
            "Enhanced Supervised ML (LightGBM + SHAP)",
            "Policy Blender",
            "Enhanced Incident Builder (Graph Analysis)"
        ],
        "endpoints": {
            "health": "/health",
            "metrics": "/metrics",
            "services": "/services",
            "model_info": "/model/info",
            "rules_stats": "/rules/stats"
        }
    }

@app.get("/health")
async def health():
    """Health check endpoint"""
    all_healthy = all(s["status"] == "running" for s in SERVICE_STATUS.values())
    
    return {
        "status": "healthy" if all_healthy else "degraded",
        "timestamp": datetime.now().isoformat(),
        "services": SERVICE_STATUS
    }

@app.get("/metrics")
async def metrics():
    """Prometheus metrics endpoint"""
    return JSONResponse(
        content=generate_latest().decode('utf-8'),
        media_type=CONTENT_TYPE_LATEST
    )

@app.get("/services")
async def get_services():
    """Get status of all services"""
    return {
        "services": SERVICE_STATUS,
        "running_count": sum(1 for s in SERVICE_STATUS.values() if s["status"] == "running"),
        "total_count": len(SERVICE_STATUS)
    }

@app.post("/services/{service_name}/restart")
async def restart_service(service_name: str):
    """Restart a specific service"""
    if service_name not in SERVICE_STATUS:
        raise HTTPException(status_code=404, detail=f"Service {service_name} not found")
    
    # Stop existing thread if running
    if service_name in SERVICE_THREADS and SERVICE_THREADS[service_name].is_alive():
        # In production, implement proper thread stopping mechanism
        pass
    
    # Start new thread
    service_module = get_service_module(service_name)
    if service_module:
        thread = start_service(service_module, service_name)
        SERVICE_THREADS[service_name] = thread
        return {"status": "restarted", "service": service_name}
    
    raise HTTPException(status_code=500, detail=f"Failed to restart {service_name}")

@app.get("/model/info")
async def model_info():
    """Get ML model information"""
    try:
        # Try to get model info from supervised service
        import pickle
        with open('models/cyber_model.pkl', 'rb') as f:
            artifacts = pickle.load(f)
            return {
                "model_type": "LightGBM",
                "accuracy": artifacts.get('accuracy'),
                "trained_at": artifacts.get('trained_at'),
                "features": artifacts.get('feature_names', []),
                "status": "active"
            }
    except:
        return {
            "status": "no_model",
            "message": "Model not trained yet. Run train_model.py to create model."
        }

@app.get("/rules/stats")
async def rules_stats():
    """Get rules engine statistics"""
    # This would ideally fetch from the rules engine
    return {
        "message": "Rules engine statistics",
        "total_rules": "10+ builtin, 2+ Sigma",
        "categories": ["network", "process", "registry", "persistence"],
        "severity_levels": ["critical", "high", "medium", "low", "info"]
    }

@app.get("/incidents/summary")
async def incidents_summary():
    """Get incident summary"""
    return {
        "message": "Incident summary endpoint",
        "info": "Connect to Prometheus metrics at :9090 for detailed metrics"
    }

def get_service_module(name: str):
    """Get service module by name"""
    mapping = {
        "enrich": enrich,
        "rules": rules_enhanced,
        "unsupervised": unsup_enhanced,
        "supervised": sup_enhanced,
        "policy": policy,
        "incidents": incidents_enhanced
    }
    return mapping.get(name)

def start_service(module, name: str):
    """Start a service in a separate thread"""
    def run_with_heartbeat():
        SERVICE_STATUS[name]["status"] = "running"
        SERVICE_STATUS[name]["last_heartbeat"] = datetime.now().isoformat()
        
        def heartbeat():
            while SERVICE_STATUS[name]["status"] == "running":
                SERVICE_STATUS[name]["last_heartbeat"] = datetime.now().isoformat()
                time.sleep(10)
        
        heartbeat_thread = threading.Thread(target=heartbeat, daemon=True)
        heartbeat_thread.start()
        
        try:
            module.run()
        except Exception as e:
            print(f"Service {name} crashed: {e}")
            SERVICE_STATUS[name]["status"] = "crashed"
    
    thread = threading.Thread(target=run_with_heartbeat, daemon=True, name=f"service-{name}")
    thread.start()
    return thread

def start_all_services():
    """Start all pipeline services"""
    print("Starting Cyber Hybrid NDR Pipeline Services...")
    
    services = [
        ("enrich", enrich),
        ("rules", rules_enhanced),
        ("unsupervised", unsup_enhanced),
        ("supervised", sup_enhanced),
        ("policy", policy),
        ("incidents", incidents_enhanced)
    ]
    
    for name, module in services:
        print(f"Starting {name} service...")
        thread = start_service(module, name)
        SERVICE_THREADS[name] = thread
        time.sleep(1)  # Stagger startup
    
    print("All services started!")

if __name__ == "__main__":
    # Start all background services
    start_all_services()
    
    # Print startup message
    print("\n" + "="*60)
    print("CYBER HYBRID NDR SYSTEM - ENHANCED VERSION")
    print("="*60)
    print("\nComponents Running:")
    print("- Enrichment with first-seen tracking")
    print("- Enhanced Rules Engine with Sigma integration")
    print("- Unsupervised ML: Drain3 logs + Autoencoder network")
    print("- Supervised ML: LightGBM with SHAP explanations")
    print("- Policy blender with guardrails")
    print("- Graph-based incident builder")
    print("\nEndpoints:")
    print("- API: http://localhost:8200")
    print("- Prometheus Metrics: http://localhost:9090")
    print("- Health Check: http://localhost:8200/health")
    print("\nTo test the system:")
    print("1. Run: python tools/replay.py")
    print("2. Watch decisions being processed")
    print("3. Check metrics at http://localhost:9090")
    print("="*60 + "\n")
    
    # Run FastAPI server
    uvicorn.run(app, host="0.0.0.0", port=8200, log_level="info")
