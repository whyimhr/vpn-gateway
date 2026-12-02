FROM python:3.12-alpine

COPY requirements.txt /tmp/requirements.txt
# apk upgrade: the base image lags behind Alpine package fixes
RUN apk upgrade --no-cache \
  && apk add --no-cache ca-certificates \
  && pip install --no-cache-dir -r /tmp/requirements.txt \
  && addgroup -g 1000 subman \
  && adduser  -u 1000 -G subman -s /sbin/nologin -D subman \
  && mkdir /slots_state && chown 1000:1000 /slots_state \
  && rm -rf /var/cache/apk/*
# /slots_state is owned by 1000 in the image: Docker copies the owner into a new
# empty named volume slots_state (otherwise the volume is root:root and writes fail)

WORKDIR /app
COPY subscription.py exclusions.py ./
COPY --from=common vpn_common.py .

USER 1000:1000
EXPOSE 9092

CMD ["python", "-u", "subscription.py"]
