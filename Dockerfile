FROM python:3.12-slim

WORKDIR /app

RUN pip install --no-cache-dir cryptography

COPY src/ ./src/
COPY client/ ./client/

ENV PYTHONPATH=/app/src

EXPOSE 5001 5002 5003 5004 8000

CMD ["python", "-u", "src/node.py", "5001", ""]