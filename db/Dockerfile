# Official Postgres image plus Alpine security fixes released after it was built
# (libxml2, musl, ...). Rebuild with `docker compose build --pull postgres` to refresh.
FROM postgres:17.12-alpine
RUN apk upgrade --no-cache
