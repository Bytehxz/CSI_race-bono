FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .

# --threads is what makes the race possible: many requests must run at once.
# --workers 1 keeps a single process so the SQLite file is shared across threads.
CMD ["gunicorn", "--workers", "1", "--threads", "30", \
     "--bind", "0.0.0.0:8000", "app:app"]
