FROM node:22-alpine
WORKDIR /app
COPY frontend/package.json frontend/server.js ./
COPY frontend/public ./public
USER node
EXPOSE 8480
CMD ["node", "server.js"]
