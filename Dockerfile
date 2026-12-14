FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
ENV HOST=0.0.0.0
ENV DATA_DIR=/data
ENV RUN_SCHEDULER=1
EXPOSE 5057
CMD ["sh", "-c", "gunicorn --bind 0.0.0.0:${PORT:-5057} --workers 1 --threads 4 --timeout 180 app:app"]
