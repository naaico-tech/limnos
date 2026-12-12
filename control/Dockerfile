# Control plane: admin panel, REST API, user and role store, and the dbt scheduler.
FROM python:3.12.16-slim

RUN pip install --no-cache-dir fastapi==0.165.2 uvicorn==0.55.0 jinja2==3.1.6 python-multipart==0.0.34 \
        argon2-cffi==25.1.0 "psycopg[binary]==3.3.9" adbc-driver-flightsql==1.13.0 pyarrow==26.0.1 \
        authlib==1.9.11 httpx==0.29.0 itsdangerous==2.2.0 \
 && useradd --create-home --uid 10001 control

USER control
WORKDIR /app
COPY --chown=control app.py auth.py cron.py db.py lake.py test_cron.py web.py ./
COPY --chown=control routes routes
COPY --chown=control templates templates
RUN python -m unittest test_cron
EXPOSE 8080
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8080"]
