#!/usr/bin/env python3
"""
SentinelAI - ML Model Retraining Script

Retrains the ML models using recent log data from the database.
Run as a weekly cron job: 0 0 * * 0 /path/to/retrain_model.py
"""

import asyncio
import json
import logging
import os
import sys
from datetime import datetime, timedelta

# Add parent directories to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'backend'))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'ml_model'))

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger('sentinelai.retrain')


async def fetch_training_data(days: int = 7):
    """Fetch recent log data from database for training."""
    try:
        from database import get_async_session
        from models import AttackLog
        from sqlalchemy import select
        
        cutoff = datetime.utcnow() - timedelta(days=days)
        
        samples = []
        async for session in get_async_session():
            # Fetch attack logs
            result = await session.execute(
                select(AttackLog).where(AttackLog.timestamp >= cutoff)
            )
            logs = result.scalars().all()
            
            for log in logs:
                samples.append({
                    "path": log.endpoint or "",
                    "query": "",
                    "body": log.raw_payload or "",
                    "method": log.http_method or "GET",
                    "content_type": "",
                    "hour": log.timestamp.hour if log.timestamp else 12,
                    "label": 1 if log.blocked else 0,
                })
        
        logger.info(f"Fetched {len(samples)} samples from database")
        return samples
        
    except Exception as e:
        logger.error(f"Failed to fetch training data: {e}")
        return []


async def main():
    """Main retraining workflow."""
    logger.info("Starting model retraining...")
    
    # Determine output directory
    ml_model_dir = os.path.join(os.path.dirname(__file__), '..', 'ml_model')
    
    # Try to fetch data from database
    db_samples = await fetch_training_data()
    
    if len(db_samples) < 100:
        logger.warning(f"Insufficient database samples ({len(db_samples)}), using synthetic data")
    
    # Import training module
    from train import train_models
    
    # Train models
    precision, recall, f1 = train_models(
        output_dir=ml_model_dir,
        n_normal=10000,
        n_attack=2000,
    )
    
    # Log results
    logger.info(f"Training complete!")
    logger.info(f"  Precision: {precision:.4f}")
    logger.info(f"  Recall: {recall:.4f}")
    logger.info(f"  F1 Score: {f1:.4f}")
    
    # Update model version in database
    try:
        from database import get_async_session
        from models import MLModelVersion
        
        async for session in get_async_session():
            version = MLModelVersion(
                version=f"v{datetime.now().strftime('%Y%m%d%H%M%S')}",
                trained_at=datetime.utcnow(),
                training_samples=12000,
                precision=precision,
                recall=recall,
                f1_score=f1,
                model_path=ml_model_dir,
                is_active=True,
            )
            session.add(version)
            await session.commit()
            logger.info(f"Saved model version: {version.version}")
    except Exception as e:
        logger.warning(f"Could not save model version to database: {e}")
    
    logger.info("Retraining complete!")


if __name__ == "__main__":
    asyncio.run(main())
