'''Real-time inference: loads the Colab-trained XGBoost model and scores one flow at a time.
Needs only numpy and xgboost (the scaler is stored as plain JSON).'''
import json
import logging
import threading
import time
from pathlib import Path

import numpy as np
import xgboost as xgb

from . import config

log = logging.getLogger('ips.inference')
MAX_MISSING_FRACTION = 0.5     # reject a flow if more than half of its features are missing or invalid


class IPSEngine:
    REQUIRED = ('ips_model.json', 'scaler.json', 'metadata.json', 'feature_columns.json', 'feature_medians.json')

    def __init__(self, artifact_dir=None):
        self.dir = Path(artifact_dir) if artifact_dir else config.ARTIFACT_DIR
        missing = [n for n in self.REQUIRED if not (self.dir / n).exists()]
        if missing:
            raise FileNotFoundError(
                f'Missing model files in {self.dir}: {missing}. Unzip ips_artifacts.zip from Colab into that folder.')
        self.meta = json.loads((self.dir / 'metadata.json').read_text())
        self.features = json.loads((self.dir / 'feature_columns.json').read_text())
        medians = json.loads((self.dir / 'feature_medians.json').read_text())
        self.medians = np.array([medians[f] for f in self.features], dtype=np.float32)
        scaler = json.loads((self.dir / 'scaler.json').read_text())
        self.center = np.array(scaler['center'], dtype=np.float32)
        self.scale = np.array(scaler['scale'], dtype=np.float32)
        if not (len(self.features) == len(self.center) == len(self.scale)):
            raise ValueError('feature list and scaler do not match - export the files from Colab again')
        self.classes = list(self.meta['classes'])
        self.benign_id = int(self.meta['benign_id'])

        alert = config.ALERT_THRESHOLD_OVERRIDE
        block = config.BLOCK_THRESHOLD_OVERRIDE
        self.alert_threshold = float(alert if alert is not None else self.meta['alert_threshold'])
        block_value = float(block if block is not None else self.meta['block_threshold'])
        self.block_threshold = max(block_value, self.alert_threshold)

        self.booster = xgb.Booster()
        self.booster.load_model(str(self.dir / 'ips_model.json'))
        self.booster.set_param({'nthread': 2})          # be gentle on small machines
        self._lock = threading.Lock()                   # one prediction at a time keeps XGBoost thread-safe
        log.info('model loaded: %d features, classes=%s, alert>=%.4f, block>=%.4f',
                 len(self.features), self.classes, self.alert_threshold, self.block_threshold)

    def _vectorize(self, flow):
        # dict {feature name: value} -> ordered float32 vector; unusable values become the training median
        row = np.empty(len(self.features), dtype=np.float32)
        bad = 0
        for i, name in enumerate(self.features):
            try:
                value = float(flow.get(name))
            except (TypeError, ValueError):
                value = float('nan')
            if not np.isfinite(value):
                value = float(self.medians[i])
                bad += 1
            row[i] = value
        if bad > len(self.features) * MAX_MISSING_FRACTION:
            raise ValueError(f'{bad} of {len(self.features)} features are missing or invalid')
        return np.clip(row, -1e12, 1e12)

    def predict_one(self, flow):
        # score ONE flow. Returns threat (bool), confidence, attack_type, threat_score and more.
        start = time.perf_counter()
        scaled = (self._vectorize(flow) - self.center) / self.scale
        matrix = xgb.DMatrix(scaled.reshape(1, -1).astype(np.float32))
        with self._lock:
            output = self.booster.predict(matrix)
        probs = np.asarray(output, dtype=np.float64).reshape(len(self.classes))
        probs = probs / probs.sum()

        threat_score = float(1.0 - probs[self.benign_id])       # 0 = surely benign, 1 = surely an attack
        threat = threat_score >= self.alert_threshold
        attack_probs = probs.copy()
        attack_probs[self.benign_id] = -1.0                     # ignore BENIGN when naming the attack type
        attack_type = self.classes[int(np.argmax(attack_probs))] if threat else 'BENIGN'
        confidence = threat_score if threat else float(probs[self.benign_id])
        return {
            'threat': bool(threat),
            'confidence': round(confidence, 4),
            'attack_type': attack_type,
            'threat_score': round(threat_score, 4),
            'block_eligible': bool(threat_score >= self.block_threshold),
            'probabilities': {name: round(float(p), 4) for name, p in zip(self.classes, probs)},
            'latency_ms': round((time.perf_counter() - start) * 1000, 2),
        }

    def info(self):
        return {'classes': self.classes, 'n_features': len(self.features),
                'alert_threshold': self.alert_threshold, 'block_threshold': self.block_threshold,
                'trained_utc': self.meta.get('created_utc')}