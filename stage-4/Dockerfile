FROM python:3.12-slim
WORKDIR /app
COPY app.py versions.py dashboard.html ./
ENV DATA_DIR=/data PORT=8080 PYTHONUNBUFFERED=1
VOLUME /data
CMD ["python", "app.py"]
