FROM nginx:1.30-alpine

# apk upgrade: the base image lags behind Alpine package fixes
RUN apk upgrade --no-cache \
  && apk add --no-cache wget \
  && rm -rf /var/cache/apk/* \
  && rm -f /etc/nginx/conf.d/default.conf

COPY nginx.conf.template /etc/nginx/nginx.conf.template
COPY index.html          /usr/share/nginx/html/index.html
COPY entrypoint.sh       /entrypoint.sh

# A copy from an SMB share arrives with mode 660, but nginx reads the page as its own user
RUN chmod +x /entrypoint.sh \
  && chmod 644 /usr/share/nginx/html/index.html \
  && echo "ok" > /usr/share/nginx/html/health

EXPOSE 8080
USER nginx
ENTRYPOINT ["/entrypoint.sh"]
