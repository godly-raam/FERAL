# Deliberately vulnerable lab target, built locally by the code-exec test.
FROM python:3.12-slim
WORKDIR /app
COPY server.py /app/server.py
EXPOSE 8080
CMD ["python3", "/app/server.py"]
