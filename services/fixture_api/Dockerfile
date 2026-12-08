FROM python:3.10.16-alpine3.21
RUN apk add --no-cache iproute2
WORKDIR /opt/fixture
COPY services/fixture_api/server.py .
ENV PYTHONUNBUFFERED=1
CMD ["python", "server.py"]
