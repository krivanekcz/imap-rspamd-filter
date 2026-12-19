# Test runner: Python 3.12 like the agent and web images, with both apps' dependencies.
FROM python:3.12-slim
WORKDIR /src
COPY agent/requirements.txt agent/requirements.txt
COPY web/requirements.txt web/requirements.txt
COPY tests/requirements.txt tests/requirements.txt
RUN pip install --no-cache-dir -r tests/requirements.txt
ENV PYTHONDONTWRITEBYTECODE=1
