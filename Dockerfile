FROM python:3.13-slim

ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY server.py .

RUN useradd --create-home app
USER app

# Cloud Run sets PORT; remote mode is enabled by OAUTH_CLIENT_ID/OAUTH_CLIENT_SECRET.
CMD ["python", "server.py"]
