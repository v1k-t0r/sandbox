FROM registry.fedoraproject.org/fedora:44

RUN dnf -y install --setopt=install_weak_deps=False \
        git ripgrep file less vim-minimal tree jq binutils strace \
        python3 python3-pip nodejs npm unzip xz \
        yara python3.12 \
    && dnf clean all

# GuardDog (Datadog) — malicious npm/PyPI package heuristics, in its own venv
RUN python3.12 -m venv /opt/guarddog \
 && /opt/guarddog/bin/pip install --no-cache-dir guarddog \
 && cp -r /opt/guarddog/lib/python3.12/site-packages/guarddog/analyzer/metadata/resources /opt/guarddog-cache \
 && (GUARDDOG_TOP_PACKAGES_CACHE_LOCATION=/opt/guarddog-cache /opt/guarddog/bin/guarddog --version || true) \
 && chmod -R a+rX /opt/guarddog-cache

# Global git config: never run hooks / fsmonitor / external helpers from a repo
RUN git config --system core.hooksPath /dev/null \
 && git config --system core.fsmonitor false \
 && git config --system protocol.file.allow never \
 && git config --system protocol.ext.allow never \
 && git config --system submodule.recurse false \
 && git config --system safe.directory '*'

RUN useradd -m -u 1000 analyst && mkdir /work && chown analyst:analyst /work
USER analyst
WORKDIR /work
ENV HOME=/home/analyst PS1='[suspect \W]\$ '
CMD ["bash"]
