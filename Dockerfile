# فينرير — صورة التشغيل على سيرفر لينكس
FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    HOST=0.0.0.0 \
    NUCLEI_TEMPLATES=/root/nuclei-templates

RUN apt-get update \
 && apt-get install -y --no-install-recommends nmap ca-certificates curl unzip \
 && rm -rf /var/lib/apt/lists/*

# sqlmap لفحص الحقن (اختياري: لو مش موجود الفحص بيتخطى نفسه)
RUN (apt-get update && apt-get install -y --no-install-recommends sqlmap \
     && rm -rf /var/lib/apt/lists/*) \
    || echo "sqlmap not installed - injection phase will skip itself"

# nuclei (ثنائي جاهز) + التمبليتس الرسمية
RUN set -eux; \
    url=$(curl -fsSL https://api.github.com/repos/projectdiscovery/nuclei/releases/latest \
          | grep -o 'https://[^"]*nuclei_[0-9][^"]*_linux_amd64\.zip' | head -n1); \
    test -n "$url"; \
    curl -fsSL -o /tmp/nuclei.zip "$url"; \
    unzip -o /tmp/nuclei.zip -d /usr/local/bin nuclei; \
    chmod +x /usr/local/bin/nuclei; \
    rm -f /tmp/nuclei.zip; \
    nuclei -update-templates -silent || true

WORKDIR /app
COPY fenrir.tar.gz /app/fenrir.tar.gz
RUN tar -xzf /app/fenrir.tar.gz --strip-components=1 -C /app && rm /app/fenrir.tar.gz

EXPOSE 8000
CMD ["python3", "server.py"]
