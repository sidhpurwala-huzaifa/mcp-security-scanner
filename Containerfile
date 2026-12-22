FROM registry.access.redhat.com/ubi9/python-312@sha256:63356f923e2cc8c94a7d45d8738b6be06e2756cdfaed6de54fd69ffda82796c6
LABEL org.opencontainers.image.title="mcp-security-scanner" \
      org.opencontainers.image.source="https://github.com/sidhpurwala-huzaifa/mcp-security-scanner" \
      org.opencontainers.image.description="Security scanner for Model Context Protocol servers"
USER 0
WORKDIR /opt/app
COPY . .
RUN pip install --no-cache-dir ".[server]" && \
    /usr/bin/fix-permissions /opt/app

USER 1001
ENTRYPOINT ["mcp-scan"]
CMD ["scan", "--help"]
