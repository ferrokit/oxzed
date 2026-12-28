# The two images published on ghcr.io. Nothing is compiled here: the release
# workflow builds the static binaries once, and the same files go into the
# release archives and into these images.
#
#   dist/amd64/oxzed    x86_64-unknown-linux-musl
#   dist/arm64/oxzed    aarch64-unknown-linux-musl
#
# Neither image sets a user: oxzed reads and writes the files of whoever
# calls it, so run it with `--user "$(id -u):$(id -g)"`.

# The tool and nothing else: no shell, no libc, no package manager.
FROM scratch AS scratch
ARG TARGETARCH
COPY --chmod=0755 dist/${TARGETARCH}/oxzed /oxzed
WORKDIR /work
ENTRYPOINT ["/oxzed"]

# The tool on a shell, for runners that start a shell in the image and send
# it the job's script, GitLab CI among them. No entrypoint, for that reason.
FROM alpine:3 AS alpine
ARG TARGETARCH
COPY --chmod=0755 dist/${TARGETARCH}/oxzed /usr/local/bin/oxzed
WORKDIR /work
CMD ["/bin/sh"]
