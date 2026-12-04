FROM aquasec/trivy:0.76.2 AS trivy

FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy

COPY backend ./backend
COPY scanner ./scanner
COPY data ./data

ENV PYTHONUNBUFFERED=1
ENV PORT=8000

CMD ["sh", "-c", "uvicorn backend.main:app --host 0.0.0.0 --port ${PORT}"]
