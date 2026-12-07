FROM rust:1.83-slim AS rust-builder
WORKDIR /build
COPY rust/ ./rust/
RUN cargo build --release --manifest-path rust/Cargo.toml

FROM python:3.11-slim
WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PCI_643_WORKER_BIN=/usr/local/bin/pci-643-worker

COPY --from=rust-builder /build/rust/target/release/pci-643-worker /usr/local/bin/pci-643-worker
COPY pyproject.toml README.md LICENSE LICENSE-COMMERCIAL.md NOTICE CHANGELOG.md ./
COPY src/ ./src/

RUN pip install --no-cache-dir . && \
    useradd --create-home --shell /usr/sbin/nologin sentinel

USER sentinel

ENTRYPOINT ["pci-643-script-sentinel"]
CMD ["--version"]
