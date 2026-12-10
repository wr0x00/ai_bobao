"""config.py —— 全局配置。优先读 config.yaml（前端可改），环境变量可覆盖单条。

新增配置项只改 DEFAULTS + config.yaml，不用改这里。

配置里有两个值会直接进入网络请求（llm.base）和 git 命令（nuclei.repo / ref），
所以在 _validate 里就卡死形状：地址只允许 http/https，仓库名必须是 owner/repo，
分支名不能以 "-" 开头（会被 git 当成命令行选项）。
"""
import os
import re
import threading
from pathlib import Path

import yaml

import security

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
VULN_DIR = DATA_DIR / "vulns"                  # 文件库：每个漏洞一个目录
# 前端设置页写这个文件。容器部署时用 AI_BAOBAO_CONFIG_FILE 指到持久卷里，
# 让配置和数据一起落盘；不设就是仓库里的 backend/config.yaml，和以前一样。
CONFIG_FILE = Path(os.environ.get("AI_BAOBAO_CONFIG_FILE") or (BASE_DIR / "config.yaml"))
STATIC_DIR = BASE_DIR / "static"              # 前端构建产物：vite build 落到这里，后端自己发

DEFAULTS: dict = {
    "llm": {
        "base": "https://api.openai.com",       # OpenAI 兼容端点，不带 /v1
        "key": "",
        "model": "gpt-4o-mini",
        "timeout": 60,
    },
    "collect": {
        "interval_minutes": 10,                # 定时抓取间隔
        "fetch_limit": 10,                     # 单个文章源最多取多少条
        "keep_days": 60,                       # 漏洞保留天数，超期的自动舍弃，0 = 不按日期筛
        "auto_translate": True,                # 入库时顺带把英文情报译成中文
        "workers": 4,                          # 抓取流水线并发度（LLM/网络并行度）
    },
    "nuclei": {
        "repo": "projectdiscovery/nuclei-templates",
        "ref": "main",
        "remote_limit": 20,                    # 每轮从远程拉几个模板
        "fetch_remote": False,                 # 是否走 GitHub API 抽样（增量同步才是主路径）
        "gen_templates": True,                 # 是否为收录漏洞生成模板
        "sync_enabled": True,                  # 定时任务是否自动同步模板库增量
        "sync_limit": 0,                       # 单次同步最多入库几条，0 = 不限
    },
    # 用户在设置页接入的漏洞社区。与 crawler.FEEDS（内置源）叠加，两者都抓。
    # 列表而非标量，所以 update() 的标量校验路径不适用，单独在下面处理。
    "sources": {
        "custom": [],                         # [{name, url, enabled}]
    },
    # 本地复现环境：LLM 依据漏洞播报里的"影响设备与型号"去拉程序/源码/镜像，
    # 资产全部落在这个目录下。root 留空 = 用默认的 data/lab_envs。
    "lab": {
        "root": "",                           # 环境资产根目录，空 = 后端 data/lab_envs
        "docker_enabled": True,               # 允许用 docker 镜像作为复现环境
        "timeout": 600,                       # 单次拉取/启动超时（秒）
    },
    # 服务监听与出站网关开关。以前这些只能靠环境变量，改一次要动命令行，
    # 现在全搬到设置页。host/port 改了要重启进程才生效（见 _HEADER）。
    "server": {
        "host": "127.0.0.1",                  # 监听地址；0.0.0.0 = 对局域网开放
        "port": 8100,                         # 监听端口
        "public_host": "",                    # 对外访问地址，留空 = 自动探测局域网 IP
        "allow_private": False,               # 允许出站访问内网地址（本机 Ollama、私有源）
        "tls_verify": True,                   # 出站请求是否校验服务器证书
        "docs": False,                        # 是否开放 /docs、/redoc、/openapi.json
        "cors_origins": "",                   # 额外放行的跨域来源，逗号分隔，留空 = 只放本机
        "allowed_hosts": "",                  # 额外放行的 Host 头，逗号分隔，留空 = 自动
    },
}

# 环境变量 → 配置路径。部署环境临时覆盖用，日常在设置页改就行。
_ENV = {
    "AI_BAOBAO_LLM_BASE": ("llm", "base"),
    "AI_BAOBAO_LLM_KEY": ("llm", "key"),
    "AI_BAOBAO_LLM_MODEL": ("llm", "model"),
    "AI_BAOBAO_INTERVAL_MINUTES": ("collect", "interval_minutes"),
    "AI_BAOBAO_KEEP_DAYS": ("collect", "keep_days"),
    "AI_BAOBAO_AUTO_TRANSLATE": ("collect", "auto_translate"),
    "AI_BAOBAO_NUCLEI_FETCH_REMOTE": ("nuclei", "fetch_remote"),
    "AI_BAOBAO_NUCLEI_GEN": ("nuclei", "gen_templates"),
    "AI_BAOBAO_NUCLEI_SYNC": ("nuclei", "sync_enabled"),
    "AI_BAOBAO_NUCLEI_SYNC_LIMIT": ("nuclei", "sync_limit"),
    "AI_BAOBAO_NUCLEI_REPO": ("nuclei", "repo"),
    "AI_BAOBAO_NUCLEI_REF": ("nuclei", "ref"),
    "AI_BAOBAO_NUCLEI_REMOTE_LIMIT": ("nuclei", "remote_limit"),
    "AI_BAOBAO_LAB_ROOT": ("lab", "root"),
    "AI_BAOBAO_LAB_DOCKER": ("lab", "docker_enabled"),
    "AI_BAOBAO_LAB_TIMEOUT": ("lab", "timeout"),
    # 服务监听与网关开关同样能用环境变量临时覆盖（容器/CI 场景）。
    "AI_BAOBAO_HOST": ("server", "host"),
    "AI_BAOBAO_PORT": ("server", "port"),
    "AI_BAOBAO_PUBLIC_HOST": ("server", "public_host"),
    "AI_BAOBAO_ALLOW_PRIVATE": ("server", "allow_private"),
    "AI_BAOBAO_TLS_VERIFY": ("server", "tls_verify"),
    "AI_BAOBAO_DOCS": ("server", "docs"),
    "AI_BAOBAO_CORS_ORIGINS": ("server", "cors_origins"),
    "AI_BAOBAO_ALLOWED_HOSTS": ("server", "allowed_hosts"),
}

_INT_KEYS = {("llm", "timeout"), ("collect", "interval_minutes"),
             ("collect", "fetch_limit"), ("collect", "keep_days"),
             ("collect", "workers"),
             ("nuclei", "remote_limit"), ("nuclei", "sync_limit"),
             ("lab", "timeout"), ("server", "port")}
_BOOL_KEYS = {("nuclei", "fetch_remote"), ("nuclei", "gen_templates"),
              ("nuclei", "sync_enabled"), ("collect", "auto_translate"),
              ("lab", "docker_enabled"),
              ("server", "allow_private"), ("server", "tls_verify"),
              ("server", "docs")}

# 写盘时固定补在文件头的说明（safe_dump 不会输出注释）
_HEADER = (
    "# ai_bobao 运行配置 —— 前端「设置」页保存到这个文件，不需要手动改。\n"
    "# 优先级：默认值 < 本文件 < 环境变量（环境变量只在容器/CI 临时覆盖时用）。\n"
    "# 注意：llm.key 是明文密钥，别提交到公开仓库。\n"
    "# server.host / server.port 改完要重启服务才生效，其余项保存即生效。\n\n"
)

_lock = threading.RLock()   # 可重入：update() 持锁期间还要调 load()
_cache: dict | None = None


def _coerce(path: tuple, value):
    """环境变量都是字符串，按配置项类型转回来。"""
    if path in _BOOL_KEYS:
        return str(value).strip().lower() in ("1", "true", "yes", "on")
    if path in _INT_KEYS:
        try:
            return int(value)
        except (TypeError, ValueError):
            # 环境变量写错了（比如 AI_BAOBAO_PORT=abc）不能把整个服务拖挂，
            # 退回默认值继续跑。
            sec, key = path
            return DEFAULTS.get(sec, {}).get(key)
    return str(value)


def _deep_merge(base: dict, over: dict) -> dict:
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _deep_merge(base[k], v)
        elif v is not None:
            base[k] = v
    return base


def load(force: bool = False) -> dict:
    """读配置。进程内缓存，保存后调 force=True 或走 save() 自动失效。"""
    global _cache
    with _lock:
        if _cache is not None and not force:
            return _cache
        cfg = _load_file()
        for env, path in _ENV.items():
            if env not in os.environ:
                continue
            raw = os.environ[env]
            # 空环境变量按"没设"处理：AI_BAOBAO_LLM_KEY= 不该把文件里的密钥抹掉，
            # AI_BAOBAO_TLS_VERIFY= 也不该被当成"显式关掉"。
            if not str(raw).strip():
                continue
            sec, key = path
            cfg.setdefault(sec, {})[key] = _coerce(path, raw)
        _cache = cfg
        return cfg


def _load_file() -> dict:
    """只读 config.yaml（不含环境变量覆盖）。

    写盘时用它当底子：环境变量是临时的，不该被固化进文件。
    否则 AI_BAOBAO_HOST=0.0.0.0 起一次服务，用户在设置页点保存，
    0.0.0.0 就被写进 config.yaml 变成永久值了。
    """
    cfg = {s: dict(v) for s, v in DEFAULTS.items()}   # 深拷贝两层足够，全是标量
    # sources.custom 是列表，浅拷贝会和 DEFAULTS 里的同一个列表对象共享，
    # 后面 source_manager 原地改元素就等于改了 DEFAULTS。单独拷一份。
    cfg["sources"]["custom"] = list(DEFAULTS["sources"]["custom"])
    if CONFIG_FILE.exists():
        raw = yaml.safe_load(CONFIG_FILE.read_text(encoding="utf-8")) or {}
        if isinstance(raw, dict):
            _deep_merge(cfg, raw)
    return cfg


def get(section: str, key: str):
    return load().get(section, {}).get(key)


def env_overrides() -> list[str]:
    """哪些配置项正被环境变量盖着。返回 "节.键" 列表。

    设置页拿它提示用户「这一项改文件没用，环境变量说了算」。
    """
    out = []
    for env, path in _ENV.items():
        if env not in os.environ:
            continue
        if not str(os.environ[env]).strip():
            continue
        sec, key = path
        out.append(f"{sec}.{key}")
    return out


def _validate(section: str, key: str, value):
    """校验并规范一个配置项的值。返回规范化后的值，不合格就抛 ValueError。"""
    path = (section, key)
    if path in _INT_KEYS:
        value = int(value)
        # sync_limit（0=不限）和 keep_days（0=不按日期筛）拿 0 当关闭开关，
        # 其余项 0 没意义。其余项收正整数，这两个只要 nonnegative。
        zero_ok = path in (("nuclei", "sync_limit"), ("collect", "keep_days"))
        if value < 0 or (value == 0 and not zero_ok):
            raise ValueError(f"{key} 不能为负数" if zero_ok else f"{key} 必须是正整数")
    elif path in _BOOL_KEYS:
        # 前端发的是真布尔，但环境变量/手改文件可能是 "false"、"0"、"off" 这类字符串，
        # 直接 bool("false") 会变成 True —— 反而把开关打开了。这里按字符串真值表转。
        if isinstance(value, str):
            value = value.strip().lower() in ("1", "true", "yes", "on")
        else:
            value = bool(value)
    elif key in ("base", "key", "model", "repo", "ref"):
        value = str(value).strip()
    if path == ("llm", "base"):
        # 这里只做形状检查，不做 DNS 解析 —— 保存设置不该要求联网。
        # 真正拦内网地址的是 llm.chat 里的 security.check_url，发请求前才查。
        if value and not security.is_http_url(value):
            raise ValueError("接口地址必须是 http:// 或 https:// 开头的完整网址")
    if path == ("llm", "model") and not value:
        raise ValueError("模型名不能为空")
    if path == ("nuclei", "repo") and not security.valid_repo(value):
        raise ValueError("模板库仓库名要写成 owner/repo 的形式")
    if path == ("nuclei", "ref") and not security.valid_ref(value):
        raise ValueError("模板库分支名不合法")
    if path == ("lab", "timeout") and value > 3600:
        raise ValueError("环境拉取超时不能超过 3600 秒")
    if path == ("collect", "workers") and value > 16:
        # 并发度开到很大容易被 LLM 端点限流，反而更慢。16 是上限，
        # 和 main.py 的 MAX_COLLECT_WORKERS、agent 的工具白名单一致。
        raise ValueError("抓取并发度不能超过 16")
    if path == ("lab", "root"):
        # 空串 = 用默认目录（data/lab_envs）。这里只做形状检查，不碰磁盘，
        # 目录能不能建由真正落盘的时候再说。
        value = str(value or "").strip()
        if len(value) > 500:
            raise ValueError("环境目录路径过长")
        if "\x00" in value:
            raise ValueError("环境目录路径含非法字符")
    if path == ("server", "host"):
        # 只做形状检查，不判断地址能不能用。绑 0.0.0.0 = 对局域网开放，
        # 这是用户自己在设置页里的明确选择。
        value = str(value or "").strip()
        if not value:
            raise ValueError("监听地址不能为空")
        if len(value) > 64 or not re.fullmatch(r"[A-Za-z0-9._:\-\[\]]+", value):
            raise ValueError("监听地址不合法（只能是 IP 或主机名）")
    if path == ("server", "port") and not (1 <= value <= 65535):
        raise ValueError("端口必须在 1-65535 之间")
    if path == ("server", "public_host"):
        # 留空 = 自动探测局域网 IP；填了就用填的。
        value = str(value or "").strip()
        if len(value) > 64 or (value and not re.fullmatch(r"[A-Za-z0-9._:\-\[\]]+", value)):
            raise ValueError("对外地址不合法（只能是 IP 或主机名）")
    if path == ("server", "cors_origins"):
        # 逗号分隔的来源列表。每一项要么是 "*"，要么是 http(s)://开头的完整来源。
        value = str(value or "").strip()
        parts = [p.strip() for p in value.split(",") if p.strip()]
        for p in parts:
            if p != "*" and not p.startswith(("http://", "https://")):
                raise ValueError(f"跨域来源必须以 http:// 或 https:// 开头：{p}")
        if len(parts) > 50:
            raise ValueError("跨域来源太多，最多 50 条")
        value = ",".join(parts)
    if path == ("server", "allowed_hosts"):
        # Host 头白名单。留空 = 自动（回环 + 局域网 IP）。
        value = str(value or "").strip()
        parts = [p.strip() for p in value.split(",") if p.strip()]
        for p in parts:
            if p != "*" and not re.fullmatch(r"[A-Za-z0-9._:\-\[\]]+", p):
                raise ValueError(f"Host 白名单项不合法：{p}")
        if len(parts) > 50:
            raise ValueError("Host 白名单项太多，最多 50 条")
        value = ",".join(parts)
    return value


def _norm_sources(items) -> list[dict]:
    """校验用户接入的源列表。名字重复会让两条记录在库里撞同一个 source 字段。"""
    if not isinstance(items, list):
        raise ValueError("sources.custom 必须是列表")
    out, seen = [], set()
    for it in items:
        if not isinstance(it, dict):
            raise ValueError("每个源必须是 {name, url} 对象")
        url = str(it.get("url", "")).strip()
        if not url.startswith(("http://", "https://")):
            raise ValueError(f"源地址必须以 http:// 或 https:// 开头：{url or '(空)'}")
        name = str(it.get("name", "")).strip() or url
        if name in seen:
            raise ValueError(f"源名重复：{name}")
        seen.add(name)
        out.append({"name": name, "url": url,
                    "enabled": bool(it.get("enabled", True))})
    return out


def update(patch: dict) -> dict:
    """设置页提交：校验后落 config.yaml。空字符串表示"不改"，避免密钥被前端空传清掉。"""
    with _lock:
        # 底子用「只读文件」的那份，不带环境变量覆盖：环境变量是临时的，
        # 存一次设置不该把它固化成永久值写进 config.yaml。
        cfg = {s: dict(v) for s, v in _load_file().items()}
        for section, values in (patch or {}).items():
            if section not in DEFAULTS:
                raise ValueError(f"未知配置节：{section}")
            for key, value in values.items():
                if key not in DEFAULTS[section]:
                    raise ValueError(f"未知配置项：{section}.{key}")
                if section == "sources":
                    cfg[section][key] = _norm_sources(value)
                    continue
                if value is None or (isinstance(value, str) and not value.strip()
                                     and key in ("key", "base")):
                    continue                      # 密钥/地址留空 = 保持原值
                cfg[section][key] = _validate(section, key, value)
        # safe_dump 不带注释，每次保存都补回文件头，免得越改越没人看得懂
        text = _HEADER + yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False)
        tmp = CONFIG_FILE.with_suffix(".yaml.tmp")
        tmp.write_text(text, encoding="utf-8")
        tmp.replace(CONFIG_FILE)                # 原子替换，避免半截文件
        return load(force=True)


# ── 固定路径（不随设置页变）────────────────────────────
NUCLEI_TPL_DIR = DATA_DIR / "nuclei_tpl"       # 模板汇总目录（可整体 nuclei -l 跑）
NUCLEI_CACHE_DIR = DATA_DIR / "nuclei_cache"   # 远程模板/索引的磁盘缓存
NUCLEI_REPO_DIR = DATA_DIR / "nuclei_templates"  # 模板仓库 git clone 落点
NUCLEI_SYNC_STATE = DATA_DIR / "nuclei_sync.json"  # 上次同步到的 commit
TPL_REPO_URL = "https://github.com/projectdiscovery/nuclei-templates.git"
