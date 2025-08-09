#!/usr/bin/env python3
"""
Enhanced supervised scoring service using trained LightGBM model with SHAP
"""
from __future__ import annotations
import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import json
import pickle
import numpy as np
from datetime import datetime
from typing import Dict, List, Tuple, Any
from common.config import KAFKA_BROKER, TOPIC_ENRICHED, TOPIC_SUP
from common.kafka import make_consumer, make_producer
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
import uvicorn
import threading

# Load model artifacts
try:
    with open('models/cyber_model.pkl', 'rb') as f:
        artifacts = pickle.load(f)
        MODEL = artifacts['model']
        SCALER = artifacts['scaler']
        EXPLAINER = artifacts['explainer']
        FEATURE_NAMES = artifacts['feature_names']
        print(f"Model loaded - Accuracy: {artifacts['accuracy']:.3f}")
except FileNotFoundError:
    print("WARNING: Model not found, using fallback scoring")
    MODEL = None
    SCALER = None
    EXPLAINER = None
    FEATURE_NAMES = []

app = FastAPI(title="Supervised Scoring Service")

class ScoringRequest(BaseModel):
    event: Dict[str, Any]

class ScoringResponse(BaseModel):
    score: float
    shap_values: List[Dict[str, float]]
    prediction: str
    confidence: float

def extract_features(event: dict) -> np.ndarray:
    """Extract features from event matching model training"""
    body = event.get("body", {})
    enrich = event.get("enrich", {})
    
    # Map event data to model features
    features = {
        'bytes_out': float(body.get('bytes_out', 0)),
        'dst_port': int(body.get('dst_port', 80)),
        'dns_queries': int(body.get('dns_queries', 0)),
        'unique_domains': int(body.get('unique_domains', 1)),
        'domain_rarity': float(enrich.get('domain_rare', 0)),
        'ja3_rarity': float(enrich.get('ja3_rarity', 0)),
        'exe_unsigned': int(body.get('exe_unsigned', 0)),
        'parent_suspicious': int(body.get('parent') in ['powershell.exe', 'wscript.exe', 'cmd.exe']) if body.get('parent') else 0,
        'connection_duration': float(body.get('connection_duration', 60)),
        'packet_variance': float(body.get('packet_variance', 1)),
        'hour_of_day': datetime.fromisoformat(event.get('ts', datetime.now().isoformat()).replace('Z', '+00:00')).hour,
        'is_weekend': int(datetime.fromisoformat(event.get('ts', datetime.now().isoformat()).replace('Z', '+00:00')).weekday() >= 5),
        'failed_auth_attempts': int(body.get('failed_auth_attempts', 0)),
        'new_process': int(enrich.get('hash_first_seen', False)),
        'registry_modifications': int(body.get('registry_modifications', 0)),
    }
    
    # Ensure features are in correct order
    return np.array([features[name] for name in FEATURE_NAMES]).reshape(1, -1)

def score_with_model(event: dict) -> Tuple[float, List[Dict[str, Any]]]:
    """Score event using trained model"""
    if MODEL is None:
        # Fallback to simple heuristic scoring
        return score_fallback(event)
    
    try:
        # Extract and scale features
        features = extract_features(event)
        features_scaled = SCALER.transform(features)
        
        # Get prediction
        score = float(MODEL.predict(features_scaled)[0])
        
        # Get SHAP values for explainability
        shap_values = EXPLAINER.shap_values(features_scaled)[0]
        
        # Create SHAP explanation
        shap_explanation = []
        for i, (feature_name, shap_val) in enumerate(zip(FEATURE_NAMES, shap_values)):
            if abs(shap_val) > 0.01:  # Only include significant contributions
                shap_explanation.append({
                    "feature": feature_name,
                    "value": float(features[0][i]),
                    "contribution": float(shap_val)
                })
        
        # Sort by absolute contribution
        shap_explanation.sort(key=lambda x: abs(x['contribution']), reverse=True)
        
        return score, shap_explanation[:5]  # Top 5 features
        
    except Exception as e:
        print(f"Model scoring error: {e}")
        return score_fallback(event)

def score_fallback(event: dict) -> Tuple[float, List[Dict[str, Any]]]:
    """Fallback heuristic scoring when model unavailable"""
    body = event.get("body", {})
    enrich = event.get("enrich", {})
    
    score = 0.0
    explanations = []
    
    # Simple heuristics
    if enrich.get("domain_rare"):
        score += 0.3
        explanations.append({"feature": "domain_rare", "contribution": 0.3})
    
    if body.get("dst_port") in (4444, 1337):
        score += 0.4
        explanations.append({"feature": "suspicious_port", "contribution": 0.4})
    
    if body.get("exe_unsigned"):
        score += 0.3
        explanations.append({"feature": "unsigned_exe", "contribution": 0.3})
    
    # Clamp to [0, 1]
    score = min(1.0, max(0.0, score))
    
    return score, explanations

@app.post("/score", response_model=ScoringResponse)
async def score_event(request: ScoringRequest):
    """Score a single event via API"""
    score, shap_values = score_with_model(request.event)
    
    prediction = "malicious" if score > 0.5 else "benign"
    confidence = score if score > 0.5 else (1 - score)
    
    return ScoringResponse(
        score=round(score, 3),
        shap_values=shap_values,
        prediction=prediction,
        confidence=round(confidence, 3)
    )

@app.get("/model/info")
async def model_info():
    """Get model information"""
    if MODEL is None:
        return {"status": "no_model", "mode": "fallback"}
    
    return {
        "status": "active",
        "accuracy": artifacts.get('accuracy'),
        "trained_at": artifacts.get('trained_at'),
        "features": FEATURE_NAMES,
        "num_trees": MODEL.num_trees()
    }

def run():
    """Main Kafka consumer loop"""
    consumer = make_consumer(KAFKA_BROKER, "sup_enhanced", [TOPIC_ENRICHED])
    producer = make_producer(KAFKA_BROKER)
    
    while True:
        msg = consumer.poll(0.5)
        if not msg:
            continue
        if msg.error():
            print("Supervised error:", msg.error())
            continue
            
        try:
            event = json.loads(msg.value())
            score, shap_explanation = score_with_model(event)
            
            output = {
                "event_id": event["event_id"],
                "host_id": event["host_id"],
                "s": round(score, 3),
                "shap_top": shap_explanation,
                "model_version": "enhanced_v1"
            }
            
            producer.produce(TOPIC_SUP, json.dumps(output).encode("utf-8"))
            
        except Exception as e:
            print(f"Supervised processing error: {e}")

def start_api():
    """Start FastAPI server in separate thread"""
    uvicorn.run(app, host="0.0.0.0", port=8101, log_level="error")

if __name__ == "__main__":
    # Start API server in background
    api_thread = threading.Thread(target=start_api, daemon=True)
    api_thread.start()
    
    # Run Kafka consumer
    run()
