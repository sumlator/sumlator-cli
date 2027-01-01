FROM node:20-alpine

LABEL org.opencontainers.image.source="https://github.com/sumlator/sumlator-cli"
LABEL org.opencontainers.image.url="https://sumlator.github.io/sumlator-cli/"
LABEL org.opencontainers.image.description="Zero-dependency Node.js CLI for Sumlator web stack search, domain rankings, backlinks, CVEs & CI/CD security audits"
LABEL org.opencontainers.image.licenses="MIT"

WORKDIR /app
COPY package.json ./
COPY bin ./bin

ENTRYPOINT ["node", "/app/bin/sumlator.mjs"]
