FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
COPY qcowrie ./qcowrie

RUN pip install --no-cache-dir -e ./qcowrie -r requirements.txt

COPY . .

RUN useradd -m -u 10001 honeypot && chown -R honeypot:honeypot /app
USER honeypot

EXPOSE 8501

CMD ["streamlit", "run", "dashboard/app.py", "--server.address", "0.0.0.0", "--server.port", "8501", "--server.headless", "true"]
