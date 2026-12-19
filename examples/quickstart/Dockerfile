FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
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
