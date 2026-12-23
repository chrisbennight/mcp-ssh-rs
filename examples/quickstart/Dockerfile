FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
RUN apt-get update && apt-get install --no-install-recommends -y openssh-server \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 20000 --create-home --shell /bin/sh demo \
    && passwd -d demo \
    && mkdir -p /run/sshd
COPY sshd_config /etc/ssh/sshd_config
COPY --chmod=755 entrypoint.sh /usr/local/bin/start-demo-sshd
EXPOSE 22
ENTRYPOINT ["/usr/local/bin/start-demo-sshd"]
CMD ["/usr/sbin/sshd", "-D", "-e"]
