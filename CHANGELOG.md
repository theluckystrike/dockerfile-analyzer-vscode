# Changelog

## 0.1.0

- First release: `Dockerfile`, `*.Dockerfile`, `Dockerfile.*` and `Containerfile` in a read-only offline analyzer, parsed locally with plain JavaScript and no Docker daemon.
- Multi-stage `FROM ... AS ...` build graph, `COPY --from` dependency edges, layer and cache-invalidation analyzer (`COPY .` before dependency installs, consecutive `RUN` layers, cache cleanup) and security findings (`USER root`, `:latest`, `curl | sh`, remote `ADD`, plaintext secrets, missing `HEALTHCHECK`).
- Zovo Pro tools with 1 free try each: Markdown security and layer-cache audit, two-Dockerfile Markdown diff, and Markdown build report plus CSV stage and instruction inventory export. Get Zovo Pro first shows what Pro includes and the tries left, in an editor tab.
