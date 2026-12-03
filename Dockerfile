FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
RUN useradd -m -u 10001 watcher && mkdir -p /app/data && chown -R watcher:watcher /app/data
USER watcher
ENV CVEWATCH_DB=/app/data/cvewatch.db
EXPOSE 8000
CMD ["python","-m","uvicorn","app.main:app","--host","0.0.0.0","--port","8000"]
