# The sphere-auth gateway for a server (several instances behind the tunnel, PostgreSQL and
# Redis next to it). On the PC it still runs from the scheduled task, not from this image.
#
#   docker build -t sphere-auth .
#
# Listens on 127.0.0.1 unless SPHERE_AUTH_BIND says otherwise (the compose file sets 0.0.0.0 on a
# network only the tunnel's balancer is on). Never publish the port: whoever reaches it is believed
# about the visitor's address.
#
# Needs at run time: the config (SPHERE_AUTH_CONFIG), a writable data folder (SPHERE_AUTH_DATA:
# signing.pub, request logs, github.json), and the three secrets as *_FILE variables. See the
# README ("What it keeps, and running more than one").
FROM node:22-alpine AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts && npm cache clean --force

FROM node:22-alpine
ENV NODE_ENV=production \
    SPHERE_AUTH_DATA=/data \
    SPHERE_AUTH_CONFIG=/config/sphere.config.json
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY package.json ./
COPY src ./src
COPY public ./public
COPY assets ./assets
COPY scripts/state.mjs scripts/enroll.mjs ./scripts/
RUN mkdir -p /data /config && chown node:node /data
USER node
EXPOSE 8700
# The portal answers /healthz only under its own host name.
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
  CMD node -e "const c=JSON.parse(require('fs').readFileSync(process.env.SPHERE_AUTH_CONFIG));require('http').get({host:'127.0.0.1',port:c.port,path:'/healthz',headers:{host:c.authHost},timeout:2500},r=>process.exit(r.statusCode===200?0:1)).on('error',()=>process.exit(1))"
# --experimental-sqlite is a no-op where node:sqlite needs no flag; it keeps one command for every Node 22.
CMD ["node", "--experimental-sqlite", "--disable-warning=ExperimentalWarning", "src/server.js"]
