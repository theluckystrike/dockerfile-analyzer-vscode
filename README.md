# Dockerfile Security & Layers for VS Code

Inspect `Dockerfile` and `Containerfile` builds right in VS Code without a running Docker daemon. Multi-stage builds mix base images, `COPY --from` edges, package installs and runtime settings where a `:latest` tag, a `USER root` final stage, a plaintext `ENV` secret or a `COPY .` before `npm ci` is easy to overlook. This extension parses Dockerfiles locally in plain JavaScript with no cloud calls and no external CLI.

![Dockerfile Security & Layers showing multi-stage build graph, layer cache checks and security findings](images/screenshot.png)

## What it opens

- `Dockerfile`, `*.Dockerfile`, `Dockerfile.*`, `Containerfile` and `*.Containerfile` files.
- Any open Dockerfile via the Command Palette or Explorer context menu (Open in Dockerfile Security & Layers).
- Nothing to install, no Docker daemon required, nothing uploaded.

## The free part

- Multi-stage build graph: maps every `FROM ... AS ...` stage, base image tag, `COPY --from` cross-stage link and unused builder stage.
- Layer and cache-invalidation analyzer: counts layer-creating instructions (`RUN`, `COPY`, `ADD`), flags `COPY .` or `ADD .` before dependency installs (`npm ci`, `pip install`, `go mod download`, `bundle install`), flags consecutive `RUN` layers and checks package-manager cache cleanup.
- Security findings: flags `USER root` or missing non-root `USER` in the final stage, `:latest` or untagged base images, `curl | sh` pipes, `ADD` with remote URLs, plaintext `ENV` or `ARG` secrets and missing `HEALTHCHECK`.
- Instruction explorer: search and filter instructions by stage, keyword, layer status or finding severity, with full line-level details.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown security and layer-optimization audit for one Dockerfile or a folder, compare two Dockerfiles in Markdown to spot base-image or security regressions, or export a Markdown build report and CSV stage and instruction inventory locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Reading a 150-line multi-stage `Dockerfile` as raw text makes it easy to miss that `COPY . .` busts the `npm ci` layer cache or that the final runtime stage still runs as `root`. A local analyzer puts the stage graph, layer checks and security findings on one screen.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-dockerfile-analyzer/](https://vscode.zovo.one/extensions/zovo-dockerfile-analyzer/), browse all Zovo VS Code extensions at [vscode.zovo.one](https://vscode.zovo.one/), or explore [Zovo Pro](https://vscode.zovo.one/pro/).
