# Docker Build Optimization

## Available Dockerfiles

| Dockerfile | Strategy | Build time | Use case |
|---|---|---|---|
| `Dockerfile.prebuilt` | Downloads release binaries from GitHub | ~30 s | Production releases |
| `Dockerfile.local` | Uses locally compiled binaries | ~5 min | Dev / custom builds |
| `Dockerfile` | Compiles from source inside Docker | ~1 hour | Fallback |

## Dockerfile.prebuilt (recommended for CI/CD)

Downloads the pre-built release binary at image-build time. Requires a tagged release.

```bash
# Build for both platforms
./build-docker.sh -t prebuilt -v v1.0.0

# Build, tag, and push
./build-docker.sh -t prebuilt -v v1.0.0 --push --tag myregistry/mediaflow-proxy-light
```

Manual:

```bash
docker buildx build \
  -f Dockerfile.prebuilt \
  --platform linux/amd64,linux/arm64 \
  --build-arg RELEASE_VERSION=v1.0.0 \
  -t mediaflow-proxy-light:v1.0.0 \
  .
```

## Dockerfile.local (dev workflow)

Packages a locally compiled Linux binary. It must match the image's CPU and need glibc 2.36 or older (build on Debian 12 or an older distribution). BuildKit is required: `Dockerfile.local.dockerignore` limits the build context to the binary and the example config.

Set `APP__AUTH__API_PASSWORD` when you run the image. The bundled config has a placeholder, so without it the server uses a random password printed in the log.

```bash
# 1. Compile for both targets
cargo build --release --target x86_64-unknown-linux-gnu
cargo build --release --target aarch64-unknown-linux-gnu

# 2. Build Docker images
./build-docker.sh -t local
```

Manual:

```bash
docker buildx build \
  -f Dockerfile.local \
  --platform linux/amd64 \
  --build-arg BINARY_PATH=target/x86_64-unknown-linux-gnu/release/mediaflow-proxy-light \
  -t mediaflow-proxy-light:dev \
  .
```

## GitHub Actions

The release workflow uses `Dockerfile.prebuilt`:

```yaml
- name: Build and push
  uses: docker/build-push-action@v5
  with:
    context: .
    file: ./Dockerfile.prebuilt
    platforms: linux/amd64,linux/arm64
    build-args: |
      RELEASE_VERSION=${{ steps.version.outputs.RELEASE_VERSION }}
```

## Runtime image

`Dockerfile`, `Dockerfile.local` and `Dockerfile.prebuilt` run on `gcr.io/distroless/cc-debian12`, which has no shell or package manager. `Dockerfile.heroku` runs on `debian:bookworm-slim`.

## Docker Compose with Cloudflare WARP

`docker-compose.yml` in the repository root builds the proxy and the WARP client
from source and keeps the WARP identity in a volume:

```bash
echo 'API_PASSWORD=choose-a-long-secret' > .env
docker compose up -d --build
curl "http://localhost:8888/warp/status?api_password=choose-a-long-secret"
```

It works on amd64 and arm64. See [Cloudflare WARP](warp.md).
