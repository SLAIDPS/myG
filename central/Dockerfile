FROM python:3.10-slim

WORKDIR /app
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt
COPY . /app/central
EXPOSE 8443
CMD ["python", "-m", "central.main"]
