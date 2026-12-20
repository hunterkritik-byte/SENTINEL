FROM node:22-alpine AS deps
WORKDIR /app
COPY package.json ./
RUN npm install --no-audit --no-fund

FROM node:22-alpine AS build
WORKDIR /app
ENV SENTINEL_API_INTERNAL_URL=http://sentinel-api:8080
COPY --from=deps /app/node_modules ./node_modules
COPY . .
RUN npm run check && npm run build

FROM node:22-alpine AS runtime
WORKDIR /app
ENV NODE_ENV=production
RUN addgroup -S sentinel && adduser -S sentinel -G sentinel
COPY --from=build --chown=sentinel:sentinel /app/.next/standalone ./
COPY --from=build --chown=sentinel:sentinel /app/.next/static ./.next/static
USER sentinel
HEALTHCHECK --interval=30s --timeout=3s --start-period=20s --retries=3 CMD ["node","-e","fetch(\u0027http://127.0.0.1:3000/\u0027).then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"]
EXPOSE 3000
CMD ["node","server.js"]
