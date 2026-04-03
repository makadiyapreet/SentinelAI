"""
SentinelAI ML Model Evaluation

Metrics and evaluation utilities for trained models.
"""

import json
import logging
from datetime import datetime
from typing import Optional

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("sentinelai.ml.evaluate")


def evaluate_model(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_prob: Optional[np.ndarray] = None,
    model_name: str = "Model",
) -> dict:
    """
    Evaluate model performance with comprehensive metrics.
    
    Args:
        y_true: True labels (0=normal, 1=attack)
        y_pred: Predicted labels
        y_prob: Predicted probabilities (optional, for AUC)
        model_name: Name for reporting
        
    Returns:
        Dictionary of metrics
    """
    metrics = {
        "model_name": model_name,
        "evaluated_at": datetime.now().isoformat(),
        "samples": len(y_true),
        "accuracy": accuracy_score(y_true, y_pred),
        "precision": precision_score(y_true, y_pred, zero_division=0),
        "recall": recall_score(y_true, y_pred, zero_division=0),
        "f1_score": f1_score(y_true, y_pred, zero_division=0),
    }
    
    # AUC if probabilities available
    if y_prob is not None and len(np.unique(y_true)) > 1:
        try:
            metrics["auc_roc"] = roc_auc_score(y_true, y_prob)
        except:
            metrics["auc_roc"] = None
    
    # Confusion matrix
    cm = confusion_matrix(y_true, y_pred)
    if cm.shape == (2, 2):
        tn, fp, fn, tp = cm.ravel()
        metrics["true_negatives"] = int(tn)
        metrics["false_positives"] = int(fp)
        metrics["false_negatives"] = int(fn)
        metrics["true_positives"] = int(tp)
        
        # False positive rate (important for WAF)
        metrics["false_positive_rate"] = fp / (fp + tn) if (fp + tn) > 0 else 0
        
        # False negative rate (missed attacks)
        metrics["false_negative_rate"] = fn / (fn + tp) if (fn + tp) > 0 else 0
    
    return metrics


def print_evaluation_report(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    model_name: str = "Model",
) -> None:
    """Print a formatted evaluation report."""
    print(f"\n{'='*60}")
    print(f"  {model_name} Evaluation Report")
    print(f"{'='*60}\n")
    
    metrics = evaluate_model(y_true, y_pred, model_name=model_name)
    
    print(f"Samples Evaluated: {metrics['samples']}")
    print(f"\nPerformance Metrics:")
    print(f"  Accuracy:  {metrics['accuracy']:.4f}")
    print(f"  Precision: {metrics['precision']:.4f}")
    print(f"  Recall:    {metrics['recall']:.4f}")
    print(f"  F1 Score:  {metrics['f1_score']:.4f}")
    
    if 'false_positive_rate' in metrics:
        print(f"\nError Rates:")
        print(f"  False Positive Rate: {metrics['false_positive_rate']:.4f}")
        print(f"  False Negative Rate: {metrics['false_negative_rate']:.4f}")
    
    print(f"\nConfusion Matrix:")
    print(confusion_matrix(y_true, y_pred))
    
    print(f"\nClassification Report:")
    print(classification_report(y_true, y_pred, target_names=["Normal", "Attack"]))


def save_evaluation_results(metrics: dict, filepath: str) -> None:
    """Save evaluation results to JSON file."""
    with open(filepath, 'w') as f:
        json.dump(metrics, f, indent=2)
    logger.info(f"Saved evaluation results to {filepath}")


def compare_models(model_metrics: list[dict]) -> None:
    """Compare multiple models side by side."""
    print(f"\n{'='*80}")
    print("  Model Comparison")
    print(f"{'='*80}\n")
    
    headers = ["Model", "Accuracy", "Precision", "Recall", "F1", "FP Rate"]
    row_format = "{:<20} {:<10} {:<10} {:<10} {:<10} {:<10}"
    
    print(row_format.format(*headers))
    print("-" * 80)
    
    for m in model_metrics:
        print(row_format.format(
            m.get("model_name", "Unknown")[:20],
            f"{m.get('accuracy', 0):.4f}",
            f"{m.get('precision', 0):.4f}",
            f"{m.get('recall', 0):.4f}",
            f"{m.get('f1_score', 0):.4f}",
            f"{m.get('false_positive_rate', 0):.4f}",
        ))


def calculate_waf_metrics(
    blocked_attacks: int,
    missed_attacks: int,
    false_blocks: int,
    allowed_normal: int,
) -> dict:
    """
    Calculate WAF-specific metrics.
    
    Args:
        blocked_attacks: True positives (attacks correctly blocked)
        missed_attacks: False negatives (attacks that got through)
        false_blocks: False positives (legitimate requests blocked)
        allowed_normal: True negatives (legitimate requests allowed)
        
    Returns:
        WAF performance metrics
    """
    total_attacks = blocked_attacks + missed_attacks
    total_normal = false_blocks + allowed_normal
    total = total_attacks + total_normal
    
    return {
        "detection_rate": blocked_attacks / total_attacks if total_attacks > 0 else 0,
        "miss_rate": missed_attacks / total_attacks if total_attacks > 0 else 0,
        "false_positive_rate": false_blocks / total_normal if total_normal > 0 else 0,
        "accuracy": (blocked_attacks + allowed_normal) / total if total > 0 else 0,
        "total_processed": total,
        "attacks_blocked": blocked_attacks,
        "attacks_missed": missed_attacks,
        "false_blocks": false_blocks,
    }
