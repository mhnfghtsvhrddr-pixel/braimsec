# VULN: container process runs as root (explicit USER root), so a
# container escape or app compromise starts with full privileges.
FROM python:3.12-slim
WORKDIR /app
COPY app.py .
USER root
CMD ["python", "app.py"]
