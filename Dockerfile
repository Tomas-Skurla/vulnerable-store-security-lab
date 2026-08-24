# syntax=docker/dockerfile:1
#
# ICT1 vulnerability showcase — containerised lab.
#
# WHY DOCKER HERE: store_v2 is *deliberately* vulnerable (RCE, reverse shell,
# path traversal that reads /etc/passwd, arbitrary writes, ...). Running it and
# its exploits inside a disposable container keeps all of that off your real
# machine — the container boundary IS the sandbox. Throw the container away when
# you're done; nothing touched the host.
#
# WHY UBUNTU 24.04 (pinned): the memory-corruption exploits depend on an exact
# build. The format-string offsets (%23$s read / %22$n write) and the stack
# overflow's byte count were calibrated against a specific gcc + glibc. Pinning
# the base image gives every student the *same* layout, so the offsets land
# where the scripts expect — far more reproducible than "whatever is installed."
FROM ubuntu:24.04

# Non-interactive apt, no doc cruft.
ENV DEBIAN_FRONTEND=noninteractive \
    PIP_BREAK_SYSTEM_PACKAGES=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONUNBUFFERED=1

# ---- system packages ------------------------------------------------------
#   build-essential   : gcc + binutils (binutils gives `strings`, used by
#                       finding_hardcoded_creds.sh)
#   libsqlite3-dev    : sqlite3.h + libsqlite3.so to compile & link store_v2
#   python3 / pip / dev: to run the pwntools exploit scripts
#   netcat-openbsd    : the `nc -lvnp 4444` listener for the reverse-shell demo
#   ca-certificates   : so pip can reach PyPI over TLS
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        libsqlite3-dev \
        python3 \
        python3-pip \
        python3-dev \
        netcat-openbsd \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# ---- python exploit tooling ----------------------------------------------
# pwntools drives every exploit script. Installed system-wide (this is a
# throwaway container, so --break-system-packages via the env var above is fine).
RUN pip3 install pwntools

# ---- the lab -------------------------------------------------------------
WORKDIR /opt/lab
COPY . /opt/lab

# Compile the vulnerable binary at build time with the exact required flags:
#   -O0                  no optimisation (predictable layout)
#   -fno-stack-protector no stack canary (so the overflow reaches `authed`)
#   -no-pie              fixed load address (offsets stay put)
#   -w                   silence the intentional-bug warnings
# build.sh does exactly this and checks for the sqlite header first.
RUN bash build.sh

# Drop the student into a shell in the lab directory by default.
CMD ["/bin/bash"]
