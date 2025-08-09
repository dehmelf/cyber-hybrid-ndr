#!/usr/bin/env python3
"""
Train a LightGBM model for supervised scoring with SHAP explainability
"""
import json
import pickle
import numpy as np
import pandas as pd
import lightgbm as lgb
import shap
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from datetime import datetime
import os

def generate_training_data(n_samples=10000):
    """Generate synthetic training data for cyber events"""
    np.random.seed(42)
    
    data = {
        'bytes_out': np.random.lognormal(8, 2, n_samples),
        'dst_port': np.random.choice([80, 443, 22, 3389, 4444, 1337, 8080, 8443], n_samples),
        'dns_queries': np.random.poisson(5, n_samples),
        'unique_domains': np.random.poisson(3, n_samples),
        'domain_rarity': np.random.beta(2, 5, n_samples),
        'ja3_rarity': np.random.beta(2, 8, n_samples),
        'exe_unsigned': np.random.choice([0, 1], n_samples, p=[0.9, 0.1]),
        'parent_suspicious': np.random.choice([0, 1], n_samples, p=[0.95, 0.05]),
        'connection_duration': np.random.exponential(120, n_samples),
        'packet_variance': np.random.gamma(2, 2, n_samples),
        'hour_of_day': np.random.randint(0, 24, n_samples),
        'is_weekend': np.random.choice([0, 1], n_samples, p=[0.7, 0.3]),
        'failed_auth_attempts': np.random.poisson(0.5, n_samples),
        'new_process': np.random.choice([0, 1], n_samples, p=[0.8, 0.2]),
        'registry_modifications': np.random.poisson(0.2, n_samples),
    }
    
    df = pd.DataFrame(data)
    
    # Create labels based on rules (malicious patterns)
    df['label'] = 0
    
    # Suspicious ports
    df.loc[df['dst_port'].isin([4444, 1337]), 'label'] = 1
    
    # High bytes out with rare domains
    df.loc[(df['bytes_out'] > df['bytes_out'].quantile(0.9)) & 
           (df['domain_rarity'] > 0.7), 'label'] = 1
    
    # Unsigned executables from suspicious parents
    df.loc[(df['exe_unsigned'] == 1) & 
           (df['parent_suspicious'] == 1), 'label'] = 1
    
    # Unusual activity hours with high DNS queries
    df.loc[(df['hour_of_day'].isin([2, 3, 4])) & 
           (df['dns_queries'] > 10), 'label'] = 1
    
    # Many failed auth attempts
    df.loc[df['failed_auth_attempts'] > 3, 'label'] = 1
    
    # Add some noise
    noise_idx = np.random.choice(df.index, size=int(0.05 * len(df)), replace=False)
    df.loc[noise_idx, 'label'] = 1 - df.loc[noise_idx, 'label']
    
    return df

def train_model():
    """Train LightGBM model and save artifacts"""
    print("Generating training data...")
    df = generate_training_data(10000)
    
    # Prepare features and labels
    feature_cols = [col for col in df.columns if col != 'label']
    X = df[feature_cols]
    y = df['label']
    
    # Split data
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    
    # Scale features
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)
    
    # Train LightGBM
    print("Training LightGBM model...")
    lgb_train = lgb.Dataset(X_train_scaled, y_train)
    lgb_eval = lgb.Dataset(X_test_scaled, y_test, reference=lgb_train)
    
    params = {
        'objective': 'binary',
        'metric': 'binary_logloss',
        'boosting_type': 'gbdt',
        'num_leaves': 31,
        'learning_rate': 0.05,
        'feature_fraction': 0.9,
        'bagging_fraction': 0.8,
        'bagging_freq': 5,
        'verbose': -1,
        'random_state': 42
    }
    
    model = lgb.train(
        params,
        lgb_train,
        valid_sets=[lgb_eval],
        num_boost_round=100,
        callbacks=[lgb.early_stopping(10), lgb.log_evaluation(0)]
    )
    
    # Calculate accuracy
    y_pred = (model.predict(X_test_scaled) > 0.5).astype(int)
    accuracy = (y_pred == y_test).mean()
    print(f"Model accuracy: {accuracy:.3f}")
    
    # SHAP explainer
    print("Creating SHAP explainer...")
    explainer = shap.TreeExplainer(model)
    
    # Save model artifacts
    artifacts = {
        'model': model,
        'scaler': scaler,
        'explainer': explainer,
        'feature_names': feature_cols,
        'accuracy': accuracy,
        'trained_at': datetime.now().isoformat()
    }
    
    os.makedirs('models', exist_ok=True)
    with open('models/cyber_model.pkl', 'wb') as f:
        pickle.dump(artifacts, f)
    
    print("Model saved to models/cyber_model.pkl")
    
    # Save feature importance
    importance = pd.DataFrame({
        'feature': feature_cols,
        'importance': model.feature_importance(importance_type='gain')
    }).sort_values('importance', ascending=False)
    
    print("\nTop feature importance:")
    print(importance.head(10))
    
    return artifacts

if __name__ == "__main__":
    train_model()
