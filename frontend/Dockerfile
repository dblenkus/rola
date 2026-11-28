FROM node:26.13.1-alpine3.24 AS dependencies
WORKDIR /app
RUN chown node:node /app
USER node
COPY --chown=node:node package.json package-lock.json .npmrc ./
RUN npm ci

FROM dependencies AS development
EXPOSE 5173
CMD ["npm", "run", "dev", "--", "--host", "0.0.0.0"]

FROM dependencies AS build
COPY --chown=node:node . .
ARG VITE_SENTRY_DSN
RUN test -n "$VITE_SENTRY_DSN" \
    || { echo "Set the VITE_SENTRY_DSN build argument." >&2; exit 1; }
RUN npm run build

FROM nginx/nginx-unprivileged:1.30.6-alpine3.24 AS production
# The image's entrypoint renders the templates into /etc/nginx/conf.d on
# every start, substituting only the ROLA_ variables, so nginx's own
# $variables stay. The build renders the default once and tests the result.
ENV NGINX_ENVSUBST_FILTER=^ROLA_ \
    ROLA_BACKEND_ADDRESS=backend:8000
COPY docker/default.conf /etc/nginx/templates/default.conf.template
COPY --chmod=755 docker/25-check-backend-address.sh /docker-entrypoint.d/
RUN /docker-entrypoint.d/20-envsubst-on-templates.sh \
    && /docker-entrypoint.d/25-check-backend-address.sh && nginx -t
COPY --from=build /app/dist /usr/share/nginx/html
