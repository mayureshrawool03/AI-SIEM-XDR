FROM node:22-alpine
WORKDIR /app
COPY backend/api/package.json ./
RUN npm install --omit=dev --no-audit --no-fund && npm cache clean --force
COPY backend/api/src ./src
COPY backend/schemas/ecs_mapping.json backend/schemas/ecs_subset.json ./schemas/
COPY backend/data/package_aliases.json ./data/package_aliases.json
# the audit write-ahead spool (src/audit.js): a directory owned by the unprivileged user, so a named volume mounted here inherits that ownership
RUN mkdir -p /var/lib/siem-audit && chown node:node /var/lib/siem-audit && chmod 700 /var/lib/siem-audit
USER node
EXPOSE 8481
CMD ["node", "src/server.js"]
