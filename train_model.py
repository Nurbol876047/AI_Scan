#!/usr/bin/env python3
"""
Обучение логистической регрессии на синтетических URL.
Запуск: python train_model.py → models/url_phishing_lr.joblib
"""

from __future__ import annotations

import random
import string
from pathlib import Path
from urllib.parse import urlparse

import joblib
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from features import extract_feature_vector


def _rnd(n: int = 6) -> str:
    return "".join(random.choices(string.ascii_lowercase, k=n))


def gen_safe() -> str:
    patterns = [
        f"https://www.{_rnd()}.com/{_rnd()}/about",
        f"https://github.com/{_rnd()}/{_rnd()}",
        f"https://{_rnd()}.io/blog/{_rnd()}",
        f"http://{_rnd()}.org/wiki/{_rnd()}",
        f"https://shop.{_rnd()}.de/product/{random.randint(1, 9999)}",
        f"https://news.{_rnd()}.kz/article/{_rnd()}",
        f"https://api.{_rnd()}.net/v1/health",
        f"http://{_rnd()}.edu/research/{_rnd()}",
    ]
    return random.choice(patterns)


def gen_phish() -> str:
    brand = random.choice(["paypal", "microsoft", "apple", "amazon", "google", "netflix"])
    tld = random.choice(["xyz", "top", "tk", "ml", "gq", "click", "link"])
    tail = "x" * random.randint(30, 80)
    variants = [
        f"http://{brand}-secure-verify-{_rnd()}.{tld}/login?session={tail}",
        f"https://{_rnd()}.{tld}/signin/verify?u=1&ref={tail}",
        f"http://192.168.{random.randint(1, 220)}.{random.randint(1, 220)}/{brand}/account/update",
        f"http://user@{_rnd()}.{tld}/{brand}-login.html",
        f"https://{brand}-account-locked-{_rnd()}.com//oauth/confirm?{tail}",
        f"http://{_rnd()}-{brand}-secure.{tld}/password/reset?id={tail}",
    ]
    return random.choice(variants)


def main() -> None:
    random.seed(42)
    np.random.seed(42)

    X_list: list = []
    y_list: list = []

    n_each = 4000
    for _ in range(n_each):
        u = gen_safe()
        X_list.append(extract_feature_vector(urlparse(u), u))
        y_list.append(0)
    for _ in range(n_each):
        u = gen_phish()
        X_list.append(extract_feature_vector(urlparse(u), u))
        y_list.append(1)

    X = np.asarray(X_list, dtype=np.float64)
    y = np.asarray(y_list, dtype=np.int32)

    pipe = Pipeline(
        [
            ("scaler", StandardScaler()),
            (
                "lr",
                LogisticRegression(max_iter=1000, class_weight="balanced", random_state=42),
            ),
        ]
    )
    pipe.fit(X, y)

    out_dir = Path(__file__).resolve().parent / "models"
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "url_phishing_lr.joblib"
    joblib.dump(pipe, path)
    print(f"Сохранено: {path} (образцов: {len(y)})")


if __name__ == "__main__":
    main()
