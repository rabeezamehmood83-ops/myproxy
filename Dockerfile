# myproxy — intercepting proxy + agent perimeter (authorized testing only)
FROM python:3.11-slim

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY backend ./backend
COPY checks ./checks
COPY frontend ./frontend
COPY wordlists ./wordlists

RUN pip install --no-cache-dir .

# 8080 = MITM proxy, 8000 = API/console (both loopback-bound by default;
# publish them explicitly if you know what you are doing: -p 8080:8080)
EXPOSE 8080 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3).status == 200 else 1)"

CMD ["python", "-m", "backend.main"]
