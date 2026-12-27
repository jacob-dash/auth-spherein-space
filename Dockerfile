# The sphere-auth gateway for a server (several instances behind the tunnel, PostgreSQL and
# Redis next to it). On the PC it still runs from the scheduled task, not from this image.
#
#   docker build -t sphere-auth .
#
# Listens on 127.0.0.1 unless SPHERE_AUTH_BIND says otherwise (the compose file sets each instance's
# fixed address on a network only the balancer shares). Never publish the port: whoever reaches it is believed
# about the visitor's address.
#
# Needs at run time: the config (SPHERE_AUTH_CONFIG), a writable data folder (SPHERE_AUTH_DATA:
# signing.pub, request logs, github.json), and the three secrets as *_FILE variables. See the
# README ("What it keeps, and running more than one").
# Pinned by digest (the multi-arch index of node:26-alpine, 26.15.1, checked 2026-12-27; Node 26 is supported
# until 2029-04-30). To bump: docker buildx imagetools inspect node:26-alpine, and replace both digests.
FROM node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts && npm cache clean --force

FROM node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33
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
# The portal answers /healthz only under its own host name, on the address it listens on
# (SPHERE_AUTH_BIND: one fixed address in the compose file, 127.0.0.1 by default).
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
  CMD node -e "const c=JSON.parse(require('fs').readFileSync(process.env.SPHERE_AUTH_CONFIG));require('http').get({host:(process.env.SPHERE_AUTH_BIND||'0.0.0.0')==='0.0.0.0'?'127.0.0.1':process.env.SPHERE_AUTH_BIND,port:c.port,path:'/healthz',headers:{host:c.authHost},timeout:2500},r=>process.exit(r.statusCode===200?0:1)).on('error',()=>process.exit(1))"
CMD ["node", "src/server.js"]
# Build identity for /healthz (scripts/build.sh in sphere-server/k8s passes it). It changes with every build, so it
# comes last and busts no cached layer.
ARG SPHERE_BUILD
ENV SPHERE_BUILD=$SPHERE_BUILD
