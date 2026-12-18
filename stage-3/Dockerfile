FROM python:3.12-alpine
WORKDIR /app
COPY app.py ./
ENV PORT=8080 DB_PATH=/data/exposure.sqlite3
EXPOSE 8080
VOLUME ["/data"]
CMD ["python", "-u", "app.py"]
