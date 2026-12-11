FROM node:22-alpine

WORKDIR /opt/ssh-mcp-server-docker

COPY package.json ./
RUN npm install --omit=dev && npm cache clean --force

COPY scripts ./scripts

EXPOSE 18080

CMD ["node", "scripts/streamable-http-bridge.js"]
