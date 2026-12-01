FROM mcr.microsoft.com/playwright/python:v1.49.0-noble

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp \
    METRICS_PORT=8090

RUN groupadd --gid 10001 pwuser \
    && useradd --uid 10001 --gid 10001 --create-home --home-dir /home/pwuser pwuser

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY sandbox_worker /app/sandbox_worker

USER 10001:10001

EXPOSE 8090

ENTRYPOINT ["python", "-m", "sandbox_worker.worker"]
