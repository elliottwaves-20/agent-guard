# Inner sandbox image of the dynamic analysis (dynamic-analysis), started by analyze.
#
# Derived from ossf/package-analysis (Apache-2.0, LICENSE.package-analysis),
# commit 98cd1130815a3b5fb1cac44661ef93fa16da6962 (rel-38),
# sandboxes/dynamicanalysis/Dockerfile. Changed by agent-guard: only what the
# npm and PyPI analysis needs (agent-guard analyses no other ecosystem), so the
# other language runtimes, their package managers and the extra APT
# repositories with unchecked keys are gone; versions with known
# vulnerabilities raised (OSV and Grype, 2026-11-29): new base digest, Node.js
# from the digest-pinned official image (Debian bookworm, glibc 2.36, runs on
# Ubuntu 24.04 with glibc 2.39), pinned npm (NPM_VERSION), pypi-packages.txt
# from this directory; AWS CLI pinned by version and sha256 instead of the
# unchecked latest archive; one APT layer without package lists; npm 12 told to
# run install scripts only in the final image (the analysis watches them), never
# while this image is built.
#
# Build context: rel-38 sandboxes/dynamicanalysis, plus the named context
# `imagefiles` = this directory. Every ARG comes from scripts/_pins.py
# (_dynamic.build_args); none has a default, so a missing pin fails the build.

ARG NODE_IMAGE
ARG BUILDPACK_DEPS_IMAGE

FROM ${NODE_IMAGE} AS node

# buildpack-deps 24.04 [ubuntu]
FROM ${BUILDPACK_DEPS_IMAGE} AS image
ARG UBUNTU_VERSION
ARG NODE_VERSION
ARG AWSCLI_VERSION
ARG AWSCLI_SHA256
ARG NPM_VERSION

# All intermediate files during first-stage build are stored under /setup
# This directory is removed before second-stage build (i.e. copying runtime files to an empty image)
WORKDIR /setup

# Suppress questions relating to package installs
ENV DEBIAN_FRONTEND="noninteractive"
# Silence 'debconf: delaying package configuation, since apt-utils is not installed' warning
# as it related to interactive configuration anyway
ENV DEBCONF_NOWARNINGS="yes"

# Extra packages for realistic runtime, Python and Rust (source builds of PyPI
# packages), in one layer without package lists. The pinned digest must be the
# Ubuntu point release named in the pins.
RUN . /etc/os-release && [ "${VERSION%% *}" = "${UBUNTU_VERSION}" ] && \
	apt-get update && apt-get -y upgrade && apt-get install -y --no-install-recommends \
	apt-transport-https \
	auditd \
	build-essential \
	cmake \
	clang \
	dnsutils \
	iproute2 \
	iputils-ping \
	libpng-dev \
	libzip-dev \
	net-tools \
	netcat-openbsd \
	protobuf-compiler \
	sshpass \
	sudo \
	tcpdump \
	telnet \
	tshark \
	software-properties-common \
	xxd \
	zip \
	python3 \
	python3-dev \
	python3-venv \
	rust-all && \
	apt-get clean && rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*.deb


# Configure sudo for passwordless execution
RUN echo "ALL ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers


# install awscli v2 (bait for credential stealers): a fixed release, checked
# against its pinned sha256 before anything from the archive runs (AWS docs,
# "Installing past releases").
RUN curl -fsSL "https://awscli.amazonaws.com/awscli-exe-linux-x86_64-${AWSCLI_VERSION}.zip" -o "/setup/awscliv2.zip" && \
    echo "${AWSCLI_SHA256}  /setup/awscliv2.zip" | sha256sum -c - && \
    unzip -q "/setup/awscliv2.zip" -d "/setup" && \
    /setup/aws/install && \
    aws --version | grep -Fq "aws-cli/${AWSCLI_VERSION} "


#
# NPM setup
#
# Node.js and its npm from the pinned official image; the headers let node-gyp
# build native modules without downloading them. The npm bundled with Node
# carries packages with known vulnerabilities (Grype, 2026-11-29); the pinned
# npm (NPM_VERSION) has no provenance and was scanned with agent-guard.
WORKDIR /setup/node
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/include/node /usr/local/include/node
COPY --from=node /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/npm
RUN ln -s node /usr/local/bin/nodejs && \
    ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm && \
    ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx && \
    node --version | grep -Fqx "v${NODE_VERSION}" && \
    npm install -g "npm@${NPM_VERSION}" --ignore-scripts && \
    npm --version | grep -Fqx "${NPM_VERSION}" && \
    npm cache clean --force && rm -rf /root/.npm
COPY bowerrc /app/.bowerrc


#
# Python setup
#
WORKDIR /setup/python

# Create a virtual environment to allow pip install to work.
RUN python3 -m venv /app/.pyenv

# Some Python packages expect certain dependencies to already be installed
COPY --from=imagefiles pypi-packages.txt ./
RUN /app/.pyenv/bin/pip install --no-cache-dir --require-hashes --requirement pypi-packages.txt


#
# Rust setup (toolchain for source builds of PyPI packages)
#
WORKDIR /app
RUN cargo init

# Remove setup files
RUN rm -rf /setup /root/.cache


#
# Second stage build
#
FROM scratch
COPY --from=image / /
WORKDIR /app

# Python
# Use the Python virtual environment for all Python.
ENV PATH="/app/.pyenv/bin:${PATH}"

# Rust
ENV PATH="/usr/local/cargo/bin:${PATH}"
ENV RUSTUP_HOME="/usr/local/rustup"
ENV CARGO_HOME="/usr/local/cargo"

# NPM
ENV NODE_PATH="/app/node_modules"
# npm 12 runs install scripts only when allowed; the analysis has to watch
# them. Set here, in the final image only: no build step above runs a package's
# install script. Without it the counter-sample sharp@0.32.6 came out OK
# instead of BLOCK.
ENV NPM_CONFIG_DANGEROUSLY_ALLOW_ALL_SCRIPTS=true

# Test stuff
RUN python3 --version && pip --version && node --version && npm --version && \
    rustc --version && cargo --version && aws --version && \
    npm config get dangerously-allow-all-scripts | grep -Fqx true && rm -rf /root/.npm


# Add analysis scripts
WORKDIR /usr/local/bin/
COPY analyze-node.js .
COPY analyze-python.py .

RUN chmod 755 analyze-node.js analyze-python.py

# Ensure that this the last WORKDIR statement, otherwise things like cargo will break
WORKDIR /app

# Set main cmd to 'sleep 30m'
ENTRYPOINT [ "sleep" ]
CMD [ "30m" ]
