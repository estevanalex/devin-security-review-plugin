FROM node:20-alpine AS builder
WORKDIR /app
COPY package*.json ./
RUN npm ci --workspace=@mono/api
COPY . .
RUN npm run build --workspace=@mono/api

FROM node:20-alpine
WORKDIR /app
COPY --from=builder /app/packages/api/dist ./dist
COPY --from=builder /app/node_modules ./node_modules
EXPOSE 3000
CMD ["node", "dist/server.js"]
