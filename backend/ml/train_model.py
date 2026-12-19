from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

# File paths (this script lives in backend/ml)
ML_DIR = Path(__file__).resolve().parent
DATA_FILE = ML_DIR / "data" / "phishing_email.csv"
MODEL_FILE = ML_DIR / "model.pkl"


def main():
    # 1. Load data
    df = pd.read_csv(DATA_FILE)
    print("Rows loaded:", len(df))

    # 2. Clean: remove empty rows and duplicate emails
    df = df.dropna(subset=["text_combined", "label"])
    df = df.drop_duplicates(subset=["text_combined"])
    df["label"] = df["label"].astype(int)
    print("Rows after removing empty/duplicate:", len(df))
    print("Label counts (0 and 1):")
    print(df["label"].value_counts())

    X = df["text_combined"].astype(str)
    y = df["label"]

    # 3. Split: 80% train, 20% test
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    print("Train size:", len(X_train), "Test size:", len(X_test))

    # 4. Model: TF-IDF (text to numbers) + Logistic Regression
    model = Pipeline(
        [
            (
                "tfidf",
                TfidfVectorizer(
                    max_features=30000,
                    min_df=3,
                    stop_words="english",
                    sublinear_tf=True,
                ),
            ),
            ("clf", LogisticRegression(max_iter=1000, class_weight="balanced")),
        ]
    )

    print("Training started... (this can take a few minutes)")
    model.fit(X_train, y_train)
    print("Training finished.")

    # 5. Test on emails the model has never seen
    predictions = model.predict(X_test)
    print("\nAccuracy:", round(accuracy_score(y_test, predictions), 4))
    print("\nClassification report:")
    print(classification_report(y_test, predictions, digits=4))
    print("Confusion matrix (rows = real, columns = predicted):")
    print(confusion_matrix(y_test, predictions))

    # 6. Which words push the model towards label 1 and label 0?
    tfidf = model.named_steps["tfidf"]
    clf = model.named_steps["clf"]
    words = tfidf.get_feature_names_out()
    order = np.argsort(clf.coef_[0])
    print("\nTop 15 words for label 0:", [words[i] for i in order[:15]])
    print("Top 15 words for label 1:", [words[i] for i in order[-15:][::-1]])

    # 7. Quick sanity check on two made-up emails (not an accuracy test)
    samples = [
        "urgent your account is suspended verify your password now click the link",
        "hi team the meeting is tomorrow at 10 am please see the attached agenda",
    ]
    probabilities = model.predict_proba(samples)[:, 1]
    for text, p in zip(samples, probabilities):
        print(f"\nProbability of label 1 = {p:.3f} -> {text}")

    # 8. Save the model
    joblib.dump(model, MODEL_FILE)
    print("\nModel saved to:", MODEL_FILE)


if __name__ == "__main__":
    main()