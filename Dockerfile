FROM node:20-slim AS node-runtime

FROM python:3.12-slim

COPY --from=node-runtime /usr/local/bin/node /usr/local/bin/node
COPY --from=node-runtime /usr/local/lib/node_modules /usr/local/lib/node_modules

WORKDIR /app
COPY . /app
RUN pip install --no-cache-dir /app

ENTRYPOINT ["ampbomb"]
CMD ["--help"]
