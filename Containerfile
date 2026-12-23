FROM python:3.12-slim-bookworm

# 可选：仅当需要在容器内直接运行基于 npx/Node.js 的 stdio MCP 服务时构建传入 --build-arg INSTALL_NODE=1
ARG INSTALL_NODE=0

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONUTF8=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
    && if [ "${INSTALL_NODE}" = "1" ]; then \
        apt-get install -y --no-install-recommends nodejs npm; \
    fi \
    && rm -rf /var/lib/apt/lists/*

# 创建非特权运行账户与持久化目录
RUN groupadd --gid 1000 qqbot \
    && useradd --uid 1000 --gid 1000 --create-home --home-dir /home/qqbot --shell /usr/sbin/nologin qqbot \
    && mkdir -p /opt/app /opt/data \
    && chown -R qqbot:qqbot /opt/app /opt/data

WORKDIR /opt/app

# 显式复制运行所需文件（替代盲目 COPY . .）
COPY --chown=qqbot:qqbot pyproject.toml requirements.txt README.md run.py config.example.yaml /opt/app/
COPY --chown=qqbot:qqbot src/ /opt/app/src/
COPY --chown=qqbot:qqbot skills/ /opt/app/skills/

RUN pip install --no-cache-dir -r /opt/app/requirements.txt \
    && pip install --no-cache-dir --no-deps /opt/app

VOLUME ["/opt/data"]

USER qqbot

ENTRYPOINT ["qq-agent-runtime"]
CMD ["run", "--config", "/opt/data/config.yaml"]
