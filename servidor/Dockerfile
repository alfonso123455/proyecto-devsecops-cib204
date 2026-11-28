FROM node:22-alpine AS build
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev
COPY *.js ./

FROM node:22-alpine
WORKDIR /app
RUN apk update && apk upgrade --no-cache && \
    rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx && \
    addgroup -S appgroup && adduser -S appuser -G appgroup
COPY --from=build /app /app
RUN chown -R appuser:appgroup /app
USER appuser
EXPOSE 3000

CMD ["node", "servidor.js"]


