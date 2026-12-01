# Sanitizer-instrumented sample binaries, built locally by the crash test.
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev \
    && rm -rf /var/lib/apt/lists/*
COPY vuln.c safe.c /src/
RUN gcc -g -O0 -fsanitize=address -o /vuln /src/vuln.c \
 && gcc -g -O0 -fsanitize=address -o /safe /src/safe.c
