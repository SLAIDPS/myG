FROM python:3.10-slim

RUN addgroup --system slaid && adduser --system --ingroup slaid slaid
WORKDIR /app

COPY agent /app
RUN pip install --no-cache-dir pyyaml

RUN mkdir -p /state && chown -R slaid:slaid /app /state

USER slaid
ENTRYPOINT ["python", "/app/agent.py"]
