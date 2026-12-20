FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY main.py .

ENV PYTHONUNBUFFERED=1
# Shown in the dashboard header and agent log; set by ./deploy.sh (GitVersion).
ARG APP_VERSION=dev
ENV APP_VERSION=$APP_VERSION

CMD ["python", "main.py"]
