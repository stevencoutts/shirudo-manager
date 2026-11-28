FROM node:22-alpine
RUN apk add --no-cache openssh-client
WORKDIR /app
COPY package.json server.js lib.js ssh.js accounts.js LICENSE ./
COPY public ./public
EXPOSE 8080
CMD ["node", "server.js"]
