FROM python:3.12-alpine

COPY requirements.txt /tmp/requirements.txt
# apk upgrade: the base image lags behind Alpine package fixes
RUN apk upgrade --no-cache \
  && apk add --no-cache netcat-openbsd ca-certificates \
  && pip install --no-cache-dir -r /tmp/requirements.txt \
  && addgroup -g 1000 manager \
  && adduser  -u 1000 -G manager -s /sbin/nologin -D manager

WORKDIR /app
COPY manager.py .
COPY --from=common vpn_common.py .

USER 1000:1000
CMD ["python", "-u", "manager.py"]
