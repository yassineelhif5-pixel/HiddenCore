FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir . && mkdir -p /var/lib/hidden-core && chown -R 10001:10001 /var/lib/hidden-core
USER 10001:10001
EXPOSE 8000
CMD ["uvicorn", "hidden_core.main:app", "--host", "0.0.0.0", "--port", "8000"]
