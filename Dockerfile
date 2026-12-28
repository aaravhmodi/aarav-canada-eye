FROM python:3.12-slim
WORKDIR /app
COPY brief.py template.html ./
ENV PYTHONUNBUFFERED=1
USER 1000:1000
CMD ["python", "brief.py"]
