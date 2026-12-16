FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
COPY qcowrie ./qcowrie

RUN pip install --no-cache-dir -e ./qcowrie -r requirements.txt

COPY . .

RUN useradd -m -u 1000 honeypot && mkdir -p /app/adaptive && chown -R honeypot:honeypot /app
USER honeypot

EXPOSE 8501
