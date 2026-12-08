FROM ollama/ollama:latest

# The API and the local model runtime live in the same Render service.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl gnupg \
    && curl -fsSL https://deb.nodesource.com/setup_20.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev
COPY src ./src
COPY start.sh ./start.sh
RUN chmod +x ./start.sh

ENV NODE_ENV=production \
    OLLAMA_HOST=127.0.0.1:11434 \
    OLLAMA_MODEL=qwen3:0.6b \
    OLLAMA_BASE_URL=http://127.0.0.1:11434

EXPOSE 3000
ENTRYPOINT ["/bin/bash", "/app/start.sh"]
