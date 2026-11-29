# Inner sandbox image of the static analysis (static-analysis), started by analyze.
#
# Derived from ossf/package-analysis (Apache-2.0, LICENSE.package-analysis),
# commit 98cd1130815a3b5fb1cac44661ef93fa16da6962 (rel-38),
# sandboxes/staticanalysis/Dockerfile. Changed by agent-guard: Go 1.27 instead
# of 1.26.3, checked-in go.mod/go.sum from `imagefiles` built with -mod=readonly,
# Alpine 3.24 instead of 3.23.4 with `apk upgrade`, pinned npm (NPM_VERSION) instead of
# Alpine's npm (versions with known vulnerabilities raised, OSV and Grype,
# 2026-11-29), no python3 (staticanalyze runs only file, npm and node), npm
# without install scripts.
#
# Build context: the extracted rel-38 tree, plus the named context
# `imagefiles` = this directory. Every ARG comes from scripts/_pins.py
# (_dynamic.build_args).

ARG GOLANG_IMAGE
ARG ALPINE_IMAGE

FROM ${GOLANG_IMAGE} AS build

# Cache dependencies to avoid downloading again on code change
WORKDIR /src
COPY --from=imagefiles go.mod go.sum ./
RUN go mod download

COPY . ./
COPY --from=imagefiles go.mod go.sum ./

WORKDIR /src/sandboxes/staticanalysis
# If CGO is disabled then we don't need glibc
RUN CGO_ENABLED=0 go build -mod=readonly -o staticanalyze staticanalyze.go

FROM ${ALPINE_IMAGE}
ARG ALPINE_VERSION
ARG NPM_VERSION
# The pinned digest must be the Alpine release named in the pins.
RUN grep -Fqx "${ALPINE_VERSION}" /etc/alpine-release && \
	apk upgrade --no-cache && \
	apk add --no-cache file && \
	apk add --no-cache nodejs && \
	apk add --no-cache npm
# Alpine's npm bundles packages with known vulnerabilities (Grype, 2026-11-29).
# The new npm goes to the prefix /usr/local; the apk npm under /usr/lib would
# stay and keep running, so it is removed afterwards.
RUN npm install -g "npm@${NPM_VERSION}" --ignore-scripts && apk del --no-cache npm && hash -r && \
	test ! -e /usr/lib/node_modules/npm && npm --version | grep -Fqx "${NPM_VERSION}" && \
	npm cache clean --force

COPY --from=build /src/sandboxes/staticanalysis/staticanalyze /usr/local/bin/staticanalyze
RUN chmod 755 /usr/local/bin/staticanalyze

RUN mkdir /npm_deps
COPY --from=build /src/internal/staticanalysis/parsing/package.json /src/internal/staticanalysis/parsing/package-lock.json /npm_deps/

# cache NPM installs in /npm_cache so that static analysis binary can use them
RUN mkdir -m 755 /npm_cache && \
	npm ci --ignore-scripts --prefix /npm_deps --cache /npm_cache

WORKDIR /app

ENTRYPOINT [ "sleep" ]
CMD [ "30m" ]
