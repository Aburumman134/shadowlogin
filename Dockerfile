# Dockerfile
FROM python:3.11-slim
WORKDIR /app
COPY app/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app/ .
ENV FLAG=FLAG{volcano_advanced_blind_sql}
# Railway يمرر $PORT تلقائياً
CMD ["gunicorn", "-b", "0.0.0.0:${PORT}", "app:app", "--workers", "2", "--threads", "4", "--timeout", "60"]
