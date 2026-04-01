# Scan

Веб-приложение для оценки риска фишинга по URL: эвристика, признаки ссылки, проверка страницы, SSL, WHOIS/RDAP, редиректы, геолокация, голосовой ввод (опционально).

## Запуск

```bash
python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env        # при необходимости задайте ключ в .env
python train_model.py       # при отсутствии models/url_phishing_lr.joblib
flask --app app run --debug
```

Откройте в браузере адрес, который покажет Flask (обычно `http://127.0.0.1:5000`).

## Переменные окружения

См. `.env.example`. Ключ в `.env` не коммитьте — файл в `.gitignore`.

## Лицензия

Проект в репозитории владельца.
