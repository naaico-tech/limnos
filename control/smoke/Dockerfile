# Runs Phase 3's exit test against the control plane over HTTP, like a browser would, and Phase 4's
# through the gateway like any SQL client.
FROM python:3.12.16-slim
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir adbc-driver-flightsql==1.13.0 pyarrow==26.0.1 "psycopg[binary]==3.3.9" authlib==1.9.11
COPY smoke_test.py import_test.py oidc_mock.py /
CMD ["python", "/smoke_test.py"]
