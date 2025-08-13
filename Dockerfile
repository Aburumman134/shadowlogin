FROM python:3.11-slim
WORKDIR /app
COPY app/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app/ .
ENV PYTHONUNBUFFERED=1
# استخدم صيغة Shell ليتوسّع $PORT من Railway (مع افتراضي 5000 محليًا)
CMD gunicorn -b 0.0.0.0:${PORT:-5000} app:app --workers 2 --threads 4 --timeout 60
