# Deliberately vulnerable: built only so the gate has something real to scan.
FROM node:22-alpine
WORKDIR /app
COPY package.json package-lock.json ./
# npm goes too, so the scan shows this app's packages and not npm's own.
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund \
 && rm -rf /usr/local/lib/node_modules /opt/yarn-*
COPY server.js ./
USER node
EXPOSE 3000
CMD ["node", "server.js"]
