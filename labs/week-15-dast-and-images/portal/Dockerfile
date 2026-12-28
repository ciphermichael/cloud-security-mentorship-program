# This file has faults on purpose. Do not copy it.
FROM python:3.12
WORKDIR /app
COPY . .
ENV RECORDS_PASSWORD=invented-for-this-lab
ENV HOST=0.0.0.0
EXPOSE 8015
CMD ["python", "server.py"]
