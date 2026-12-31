FROM node:20-alpine

LABEL org.opencontainers.image.source="https://github.com/sumlator/sumlator-cli"
LABEL org.opencontainers.image.url="https://sumlator.com/developers"
LABEL org.opencontainers.image.description="Zero-dependency CLI for Sumlator raw web stack search, reverse stack lookup, ZSTD evidence & CI/CD security audits"
LABEL org.opencontainers.image.licenses="MIT"

WORKDIR /app
COPY package.json ./
COPY bin ./bin

ENTRYPOINT ["node", "/app/bin/sumlator.mjs"]
