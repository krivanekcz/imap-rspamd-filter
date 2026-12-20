FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# IP -> country database, refreshed whenever the image is rebuilt.
COPY fetch_geoip.py .
RUN mkdir -p /app/geoip && python fetch_geoip.py /app/geoip/dbip-country-lite.mmdb

COPY app.py .

# Shown in the dashboard header and agent log; set by ./deploy.sh (GitVersion).
ARG APP_VERSION=dev
ENV APP_VERSION=$APP_VERSION

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000"]
