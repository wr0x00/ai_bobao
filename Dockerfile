# syntax=docker/dockerfile:1

# ── 第一阶段：构建前端 ─────────────────────────────────────────
# 只用来跑 vite build，产物是纯静态文件，不进最终镜像。
FROM node:20-alpine AS web

WORKDIR /web

# 先只拷依赖清单：依赖没变时这一层直接复用缓存，改代码不用重装 npm 包
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY frontend/ ./
# vite.config.js 里 outDir 写的是 ../backend/static，所以产物落在 /backend/static
RUN npm run build


# ── 第二阶段：运行后端 ─────────────────────────────────────────
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# 同样先装依赖：代码改动不会让这层重跑
COPY backend/requirements.txt ./backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt

COPY backend/ ./backend/
# 用第一阶段的构建产物覆盖仓库里带的那份，保证镜像里的前端和这份源码一致
COPY --from=web /backend/static ./backend/static

# 用非 root 用户跑。data 目录提前建好并授权，
# 命名卷第一次创建时会继承这个属主，后面写配置和漏洞库才不会被拒。
RUN useradd --create-home --uid 10001 app \
 && mkdir -p /app/backend/data \
 && chown -R app:app /app/backend
USER app

WORKDIR /app/backend

# 容器内必须绑 0.0.0.0，否则从宿主机访问不到（只绑回环 = 只有容器自己能看到）。
# 配置也放进 data 目录，这样一个持久卷就把「配置 + 漏洞库 + 复现环境 + 模板缓存」全兜住。
ENV AI_BAOBAO_HOST=0.0.0.0 \
    AI_BAOBAO_CONFIG_FILE=/app/backend/data/config.yaml

EXPOSE 8100

# 带同源标记头请求 /api/session：既证明进程活着，也证明中间件链路没断。
# 用 localhost 当 Host，避开 Host 白名单（默认放行 localhost）。
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import http.client,sys; c=http.client.HTTPConnection('127.0.0.1',8100,timeout=3); c.request('GET','/api/session',headers={'Host':'localhost','X-AI-BaoBao':'1'}); sys.exit(0 if c.getresponse().status==200 else 1)"

# 不用 uvicorn 命令行，直接跑 main.py：它自己从配置读监听地址/端口，
# 并且会打印「已对局域网开放」的告警。
CMD ["python", "main.py"]
