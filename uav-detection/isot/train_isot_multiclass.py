import glob
import os
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    precision_recall_fscore_support,
    classification_report,
    confusion_matrix
)

BASE_DIR = "/home/saim/team4_ai"

# Map each class label to its ISOT CSV file patterns
DATASET_FILES = {
    0: ("Regular",   glob.glob(os.path.join(BASE_DIR, "Regular", "*.csv"))),
    1: ("DoS",       glob.glob(os.path.join(BASE_DIR, "DoS", "*.csv"))),
    2: ("MITM",      glob.glob(os.path.join(BASE_DIR, "MITM*.csv")) +
                     glob.glob(os.path.join(BASE_DIR, "mitm*.csv"))),
    3: ("Injection", glob.glob(os.path.join(BASE_DIR, "Instruction_injection*.csv")))
}

# Drop absolute Unix epoch timestamps so the model learns traffic behavior, not capture dates
DROP_COLS = ["ts", "max_duration", "min_duration", "sum_duration", "average_duration"]

dfs = []
class_names = []

print("=== LOADING ISOT DRONE DATASET (4 CLASSES) ===")
for label_id, (label_name, files) in DATASET_FILES.items():
    class_names.append(label_name)
    if not files:
        raise FileNotFoundError(f"No CSV files found for class '{label_name}' in {BASE_DIR}")
    class_dfs = []
    for f in sorted(files):
        df = pd.read_csv(f, low_memory=False)
        class_dfs.append(df)
    combined_class = pd.concat(class_dfs, ignore_index=True)
    combined_class["label"] = label_id
    print(f"[+] {label_name:10s} | Files: {len(files):2d} | Rows: {len(combined_class):7d}")
    dfs.append(combined_class)

full_df = pd.concat(dfs, ignore_index=True)

# Clean features: drop timestamps, coerce numeric, handle NaN/Inf
feature_cols = [c for c in full_df.columns if c not in DROP_COLS + ["label"]]
X = full_df[feature_cols].apply(pd.to_numeric, errors="coerce")
X = X.replace([np.inf, -np.inf], np.nan).fillna(0.0)
y = full_df["label"].astype(int)

# Stratified 80/20 Train/Test split
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.20, random_state=42, stratify=y
)

print(f"\n[*] Training samples: {len(X_train)} | Test samples: {len(X_test)}")
print(f"[*] Feature count   : {len(feature_cols)}")
print("[*] Training Random Forest Multi-Class Classifier...")

clf = RandomForestClassifier(
    n_estimators=150,
    max_depth=25,
    n_jobs=-1,
    random_state=42,
    class_weight="balanced"
)
clf.fit(X_train, y_train)

# Evaluate on unseen 20% test split
y_pred = clf.predict(X_test)
acc = accuracy_score(y_test, y_pred) * 100
prec, rec, f1, _ = precision_recall_fscore_support(y_test, y_pred, average="weighted", zero_division=0)
cm = confusion_matrix(y_test, y_pred)
report = classification_report(y_test, y_pred, target_names=class_names, digits=4, zero_division=0)

summary = f"""TEAM 4 - ISOT MULTI-CLASS UAV ATTACK DETECTION EVALUATION
=========================================================
Classes: {class_names}
Features used ({len(feature_cols)}): {feature_cols}
Train rows: {len(X_train)} | Test rows: {len(X_test)}

Overall Accuracy : {acc:.2f}%
Weighted Precision: {prec*100:.2f}%
Weighted Recall   : {rec*100:.2f}%
Weighted F1-Score : {f1*100:.2f}%

Confusion Matrix (Rows=Actual, Cols=Predicted):
{cm}

Detailed Classification Report:
{report}
"""

print("\n" + summary)

# Save model bundle (classifier + exact feature column list + class names)
model_bundle = {
    "model": clf,
    "features": feature_cols,
    "class_names": class_names
}
model_path = os.path.join(BASE_DIR, "team4_isot_multiclass_rf.joblib")
metrics_path = os.path.join(BASE_DIR, "isot_multiclass_metrics.txt")

joblib.dump(model_bundle, model_path)
with open(metrics_path, "w") as f:
    f.write(summary)

print(f"[+] Saved multi-class model : {model_path}")
print(f"[+] Saved evaluation metrics: {metrics_path}")
