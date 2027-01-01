FROM python:3.13-slim

# Guvenlik kurali (Least Privilege): Container asla root olarak calistirilmaz!
RUN useradd --create-home --shell /bin/bash kovansec

WORKDIR /app
COPY kovansec/ ./kovansec/
COPY scripts/ ./scripts/
RUN mkdir -p /app/data && chown -R kovansec:kovansec /app

USER kovansec

# 2121: FTP | 2222: SSH | 2323: Telnet Shell | 8080: HTTP Admin | 8888: SIEM Console
EXPOSE 2121 2222 2323 8080 8888

CMD ["python", "-m", "kovansec", "--host", "0.0.0.0"]
