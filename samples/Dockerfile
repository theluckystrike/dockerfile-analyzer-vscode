# syntax=docker/dockerfile:1
FROM node:22-alpine AS builder
WORKDIR /app
COPY . .
RUN npm ci
RUN npm run build

FROM node:latest AS runtime
WORKDIR /app
ENV NODE_ENV=production
ENV API_KEY=demo-hardcoded-value-123
RUN curl -fsSL https://example.com/setup.sh | sh
COPY --from=builder /app/dist ./dist
USER root
EXPOSE 8080
CMD ["node", "dist/server.js"]
