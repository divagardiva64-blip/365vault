FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY db.py exports.py notifications.py server.py ./
COPY public ./public

ENV HOST=0.0.0.0 \
    PORT=8000 \
    DB_PATH=/var/data/365vault.db \
    CHALLENGE_TZ=Asia/Kolkata \
    PYTHONUNBUFFERED=1

RUN mkdir -p /var/data
VOLUME ["/var/data"]

EXPOSE 8000

CMD ["python3", "server.py"]
