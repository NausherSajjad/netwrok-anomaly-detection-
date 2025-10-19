import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.svm import OneClassSVM
from sklearn.datasets import make_blobs
from sklearn.metrics import accuracy_score

class EnsembleAnomalyDetector:
    """
    Ensemble anomaly detection using Isolation Forest, LOF, and One-Class SVM
    """
    def __init__(self, isolation_params=None, lof_params=None, ocsvm_params=None, weights=None):
        # Model parameters
        self.isolation_params = isolation_params or {'n_estimators': 200, 'contamination': 0.05, 'random_state': 42}
        self.lof_params = lof_params or {'n_neighbors': 20, 'contamination': 0.05}
        self.ocsvm_params = ocsvm_params or {'kernel':'rbf', 'gamma':'scale', 'nu':0.05}
        self.weights = weights or [0.4, 0.3, 0.3]  # [IsolationForest, LOF, OCSVM]

        # Initialize models
        self.isolation_forest = IsolationForest(**self.isolation_params)
        self.lof = LocalOutlierFactor(**self.lof_params, novelty=True)
        self.ocsvm = OneClassSVM(**self.ocsvm_params)

    def fit(self, X):
        #Fit all models on the data
        self.isolation_forest.fit(X)
        self.lof.fit(X)
        self.ocsvm.fit(X)

    def predict_scores(self, X):
        #Predict individual scores, weighted scores, combined score, and binary prediction
        # Raw anomaly scores (positive)
        iso_scores = np.abs(-self.isolation_forest.decision_function(X))
        lof_scores = np.abs(-self.lof.decision_function(X))
        ocsvm_scores = np.abs(-self.ocsvm.decision_function(X))

        # Weighted contributions
        iso_weighted = iso_scores * self.weights[0]
        lof_weighted = lof_scores * self.weights[1]
        ocsvm_weighted = ocsvm_scores * self.weights[2]

        # Combined weighted score
        combined_score = iso_weighted + lof_weighted + ocsvm_weighted

        # Binary prediction (threshold >=0.5)
        prediction = np.where(combined_score >= 0.5, 1, 0)

        return iso_scores, lof_scores, ocsvm_scores, iso_weighted, lof_weighted, ocsvm_weighted, combined_score, prediction

# Unit test with sample dataset
if __name__ == "__main__":
    # Generate normal data
    X_normal, _ = make_blobs(n_samples=200, n_features=5, centers=1, cluster_std=1.0, random_state=42)
    # Generate anomalies
    X_anomalies = np.random.uniform(low=-10, high=10, size=(10,5))
    # Combine datasets
    X = np.vstack([X_normal, X_anomalies])
    y_true = np.array([0]*200 + [1]*10)

    # Initialize and fit detector
    detector = EnsembleAnomalyDetector()
    detector.fit(X)

    # Predict scores
    iso_scores, lof_scores, ocsvm_scores, iso_weighted, lof_weighted, ocsvm_weighted, combined_score, prediction = detector.predict_scores(X)

    # Prepare DataFrame with detailed weighted contributions
    df = pd.DataFrame({
        'IsolationForest': iso_scores,
        'LOF': lof_scores,
        'OCSVM': ocsvm_scores,
        'IsolationForest_Weighted': iso_weighted,
        'LOF_Weighted': lof_weighted,
        'OCSVM_Weighted': ocsvm_weighted,
        'CombinedScore': combined_score,
        'Prediction': prediction
    })

    df.index.name = 'Index'
    df.to_excel("anomaly_detection_results.xlsx", engine='openpyxl')

    # Accuracy in terminal
    accuracy = accuracy_score(y_true, prediction)
    print(f"Detection Accuracy: {accuracy*100:.2f}%")
    print("Excel file 'anomaly_detection_results.xlsx' created with positive scores and weighted contributions!")
