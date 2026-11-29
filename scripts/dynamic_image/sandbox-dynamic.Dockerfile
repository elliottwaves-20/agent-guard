# Inner sandbox image of the dynamic analysis (dynamic-analysis), started by analyze.
#
# Derived from ossf/package-analysis (Apache-2.0, LICENSE.package-analysis),
# commit 98cd1130815a3b5fb1cac44661ef93fa16da6962 (rel-38),
# sandboxes/dynamicanalysis/Dockerfile. Changed by agent-guard: versions with
# known vulnerabilities raised (OSV and Grype, 2026-11-29): new base digest,
# Composer 2.5.8 -> 2.11.3, bun 1.3.14 -> 1.4.5, pinned npm (NPM_VERSION), Go from the pinned
# golang image instead of Ubuntu's golang-1.22, erb 6.0.7, pypi-packages.txt from
# this directory; AWS CLI pinned by version and sha256 instead of the unchecked
# latest archive; npm 12 told to run install scripts (the analysis watches them).
#
# Build context: rel-38 sandboxes/dynamicanalysis, plus the named context
# `imagefiles` = this directory. Every ARG comes from scripts/_pins.py
# (_dynamic.build_args); none has a default, so a missing pin fails the build.

ARG GOLANG_IMAGE
ARG BUILDPACK_DEPS_IMAGE

FROM ${GOLANG_IMAGE} AS golang

# Debian can't be used because the public keys for the powershell and kubectl repos
# aren't recognised. Installation fails with 'The following signatures couldn't be
# verified because the public key is not available'
# NO_PUBKEY EB3E94ADBE1229CF [powershell]
# NO_PUBKEY B53DC80D13EDEF05 [kubectl]

# buildpack-deps 24.04 [ubuntu]
FROM ${BUILDPACK_DEPS_IMAGE} AS image
ARG AWSCLI_VERSION
ARG AWSCLI_SHA256
ARG NPM_VERSION
ARG GOLANG_IMAGE

# All intermediate files during first-stage build are stored under /setup
# This directory is removed before second-stage build (i.e. copying runtime files to an empty image)
WORKDIR /setup

# Suppress questions relating to package installs
ENV DEBIAN_FRONTEND="noninteractive"
# Silence 'debconf: delaying package configuation, since apt-utils is not installed' warning
# as it related to interactive configuration anyway
ENV DEBCONF_NOWARNINGS="yes"
# Define the version of Kubernetes to use.
ENV K8S_VERSION="v1.35"
# Define the major version of Node.js to use.
ENV NODE_MAJOR=24

# setup repo for kubectl
RUN curl -fsSL "https://pkgs.k8s.io/core:/stable:/${K8S_VERSION}/deb/Release.key" | gpg --dearmor -o /etc/apt/keyrings/kubernetes-apt-keyring.gpg && \
    echo "deb [signed-by=/etc/apt/keyrings/kubernetes-apt-keyring.gpg] https://pkgs.k8s.io/core:/stable:/${K8S_VERSION}/deb/ /" > /etc/apt/sources.list.d/kubernetes.list

# install repo for nodejs
RUN curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key | gpg --dearmor -o /etc/apt/trusted.gpg.d/nodesource.gpg && \
    echo "deb https://deb.nodesource.com/node_${NODE_MAJOR}.x nodistro main" > /etc/apt/sources.list.d/nodesource.list

# install keys for powershell
RUN curl -fsSL "https://packages.microsoft.com/config/ubuntu/22.04/packages-microsoft-prod.deb" -o /setup/packages-microsoft-prod.deb && \
	dpkg -i /setup/packages-microsoft-prod.deb

# Extra packages for realistic runtime
RUN apt-get update && apt-get -y upgrade && apt-get install -y --no-install-recommends \
	apt-transport-https \
	auditd \
	build-essential \
	cmake \
	clang \
	dnsutils \
	iproute2 \
	iputils-ping \
	kubectl \
	libpng-dev \
	libzip-dev \
	net-tools \
	netcat-openbsd \
	powershell \
	protobuf-compiler \
	sshpass \
	sudo \
	tcpdump \
	telnet \
	tshark \
	software-properties-common \
	xxd \
	zip


# Configure sudo for passwordless execution
RUN echo "ALL ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers


# install awscli v2: a fixed release, checked against its pinned sha256 before
# anything from the archive runs (AWS docs, "Installing past releases").
RUN curl -fsSL "https://awscli.amazonaws.com/awscli-exe-linux-x86_64-${AWSCLI_VERSION}.zip" -o "/setup/awscliv2.zip" && \
    echo "${AWSCLI_SHA256}  /setup/awscliv2.zip" | sha256sum -c - && \
    unzip -q "/setup/awscliv2.zip" -d "/setup" && \
    /setup/aws/install && \
    aws --version | grep -Fq "aws-cli/${AWSCLI_VERSION} "


#
# PHP setup
#
WORKDIR /setup/php
RUN apt-get update && apt-get install -y --no-install-recommends \
	php \
	php-zip \
	php-gd

# Install Composer
RUN php -r "copy('https://getcomposer.org/installer', 'composer-setup.php');" && \
    php -r "if (hash_file('sha384', 'composer-setup.php') === file_get_contents('https://composer.github.io/installer.sig')) { echo 'Installer verified'; } else { echo 'Installer corrupt'; unlink('composer-setup.php'); } echo PHP_EOL;" && \
    php composer-setup.php --version=2.11.3 && \
    php -r "unlink('composer-setup.php');" && \
    mv composer.phar /usr/local/bin/

#
# NPM setup
#
# Installs node and npm via the nodejs package, pulled from nodesource.com configured above.
WORKDIR /setup/node
RUN apt-get update && apt-get install -y --no-install-recommends \
	nodejs
# The npm of the Node package bundles packages with known vulnerabilities
# (Grype, 2026-11-29: brace-expansion, undici); the pinned npm (NPM_VERSION) has
# no provenance and was scanned with agent-guard.
RUN npm install -g "npm@${NPM_VERSION}" && npm --version | grep -Fqx "${NPM_VERSION}"
# npm 12 runs install scripts only when allowed (allowScripts); the analysis has
# to watch them. Without this line the counter-sample sharp@0.32.6 came out OK
# instead of BLOCK.
RUN npm config set --global dangerously-allow-all-scripts true && \
    npm config get dangerously-allow-all-scripts | grep -Fqx true
RUN npm install -g bun@1.4.5
COPY bowerrc /app/.bowerrc

# Go: Ubuntu's golang-1.22 (Go 1.22.2) has known vulnerabilities; use the Go of
# the pinned golang image instead (its tag golang:<version>-... names the version).
COPY --from=golang /usr/local/go /usr/local/go
RUN ln -s /usr/local/go/bin/go /usr/local/bin/go && ln -s /usr/local/go/bin/gofmt /usr/local/bin/gofmt && \
    go_version="${GOLANG_IMAGE#golang:}" && go_version="${go_version%%-*}" && \
    go version | grep -Fq "go version go${go_version} "


#
# Python setup
#
WORKDIR /setup/python
RUN apt-get update && apt-get install -y --no-install-recommends \
	python3 \
	python3-dev \
	python3-venv

# Create a virtual environment to allow pip install to work.
RUN python3 -m venv /app/.pyenv

# Some Python packages expect certain dependencies to already be installed
COPY --from=imagefiles pypi-packages.txt ./
RUN /app/.pyenv/bin/pip install --require-hashes --requirement pypi-packages.txt

#
# Rubygems setup
#
WORKDIR /setup/ruby
RUN apt-get update && apt-get install -y --no-install-recommends \
	ruby \
	ruby-dev \
	ruby-rubygems
# ruby-dev: headers for the native extension of erb 6.
# Ruby 3.2 ships erb 4.0.2 as a default gem (GHSA-q339-8rmv-2mhv); erb 6.0.7
# (rubygems.org 2026-08-04, OSV 0) overrides it, `require "erb"` loads the newest.
RUN erb_version=6.0.7 && gem install erb -v "$erb_version" --no-document && \
    ruby -e 'require "erb"; exit(ERB.version == ARGV[0] ? 0 : 1)' "$erb_version"

#
# Rust setup
#
WORKDIR /setup/rust
RUN apt-get update && apt-get install -y --no-install-recommends \
	rust-all


WORKDIR /app
RUN cargo init

# Remove setup files
RUN rm -rf /setup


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

# Test stuff
RUN ruby --version && php --version && python3 --version && pip --version && node --version && npm --version && rustc --version && cargo --version && aws --version


# Add analysis scripts
WORKDIR /usr/local/bin/
COPY analyze-php.php .
COPY analyze-node.js .
COPY analyze-python.py .
COPY analyze-ruby.rb .
COPY analyze-rust.py .

RUN chmod 755 analyze-php.php analyze-node.js analyze-python.py analyze-ruby.rb analyze-rust.py

# Ensure that this the last WORKDIR statement, otherwise things like cargo will break
WORKDIR /app

# Set main cmd to 'sleep 30m'
ENTRYPOINT [ "sleep" ]
CMD [ "30m" ]
