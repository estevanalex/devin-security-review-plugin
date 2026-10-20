FROM node:20-alpine AS builder
WORKDIR /app
COPY package*.json ./
RUN npm ci --workspace=@mono/worker
COPY . .
RUN npm run build --workspace=@mono/worker

FROM node:20-alpine
WORKDIR /app
COPY --from=builder /app/packages/worker/dist ./dist
COPY --from=builder /app/node_modules ./node_modules
CMD ["node", "dist/index.js"]
