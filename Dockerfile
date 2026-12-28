FROM python:3.12-slim
WORKDIR /app
RUN pip install --no-cache-dir dnstwist==20250130 dnspython==2.9.2
COPY brief.py newdomains.py scam.py template.html ./
ENV PYTHONUNBUFFERED=1
USER 1000:1000
CMD ["python", "brief.py"]
