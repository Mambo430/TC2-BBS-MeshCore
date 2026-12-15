FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY *.py ./
RUN useradd --create-home --uid 1000 bbs \
    && mkdir /data \
    && chown bbs:bbs /data
COPY --chown=bbs:bbs fortunes.txt /data/fortunes.txt

USER bbs
WORKDIR /data
ENTRYPOINT ["python", "/app/server.py"]
CMD ["--config", "/data/config.ini"]
