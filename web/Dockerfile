FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# IP -> country database, refreshed whenever the image is rebuilt.
COPY fetch_geoip.py .
RUN mkdir -p /app/geoip && python fetch_geoip.py /app/geoip/dbip-country-lite.mmdb

COPY app.py .

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000"]
