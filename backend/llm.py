"""llm.py —— OpenAI 兼容 LLM 客户端（stdlib 实现）

配置每次调用现读 config.yaml，所以设置页改完立即生效，不用重启。

出站安全：base 地址是用户在设置页填的，而请求头里带着 API Key。
一旦这个地址能随便填，密钥就会被送到对方手里，服务器还能被当跳板。
所以发请求前先过 security.check_url（只允许 http/https，域名不能解析到内网），
请求本身再走 security.open_url。

本机 Ollama 这类内网服务确实要用，把 AI_BAOBAO_ALLOW_PRIVATE=1 打开即可。
"""
import json
import logging
import time
import urllib.error
from collections.abc import Iterator
from http.client import HTTPException

import config
import security

logger = logging.getLogger("ai_bobao.llm")

# 有些中转站前面挂了 Cloudflare，按 UA 拦非浏览器客户端（Python-urllib 直接 403
# "error code: 1010"）。带上一个常规 UA 就通了，跟 openai 官方 SDK 的做法一样。
_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " \
      "(KHTML, like Gecko) Chrome/122.0 Safari/537.36"

MAX_REPLY = 4 * 1024 * 1024      # 模型回复上限 4MB

# 瞬时错误：服务商限流/过载/网关抖动，等一两秒重试通常就过了。
# 401/404 这类确定性错误不在列，第一次就抛，别白等。
_RETRY_CODES = frozenset({429, 500, 502, 503, 504})

# 最多试几次（含首次）。抖动重试用这个数，流式和非流式保持一致。
_RETRIES = 3

# 思考增量最多往外发多少字。推理模型的思考可能又臭又长，全量推给前端
# 会把界面刷爆、也会拖慢渲染；超了就只发前面的部分，后面的不再发。
#
# 这个数得够大：实测 cyber-model-1 单次方案规划，思考能写 7000 字还在继续，
# 卡在 8000 上限会把后面整整两分钟的推理悄悄丢掉，前端看着就像死了。
# 现在给到 60000，同时截断时发一条提示，让前端知道"还在想，只是太长了"。
MAX_THINK = 60000


def _delta_parts(obj: dict) -> tuple[str, str]:
    """从一帧 SSE 里拆出（思考增量, 正文增量）。

    推理模型（DeepSeek-R1 / MiniMax-M3.1-Flash / Qwen3 这类）把思考过程
    单独放在 delta.reasoning_content（部分网关叫 delta.reasoning），
    正文才在 delta.content。两路都得取：只取 content 的话，模型思考的
    那几十秒里后端一个字节都吐不出来，前端只能干等着，看着就像卡死。
    """
    think = ""
    content = ""
    for ch in obj.get("choices") or []:
        delta = ch.get("delta") or {}
        piece = delta.get("reasoning_content") or delta.get("reasoning")
        if piece:
            think += str(piece)
        piece = delta.get("content")
        if piece:
            content += str(piece)
    return think, content


class LLM:
    available = True

    def __init__(self, base: str = "", key: str = "", model: str = ""):
        self.base = (base or config.get("llm", "base")).rstrip("/")
        # 有些服务商的页面直接给的是带 /v1 的完整地址（如
        # https://api-inference.modelscope.cn/v1），而本类统一在末尾拼
        # /v1/chat/completions。不归一化的话会拼出 /v1/v1/... 直接 404，
        # 用户看起来就是"模型连接不上"。
        if self.base.endswith("/v1"):
            self.base = self.base[:-3]
        self.key = key or config.get("llm", "key")
        self.model = model or config.get("llm", "model")

    def _post_chat(self, endpoint: str, body: bytes, timeout: int | None = None) -> bytes:
        """发对话请求，瞬时错误（限流/5xx/网络抖动）自动重试两次。

        服务商偶发 500/429 是家常便饭（本家刚见过：ModelScope 限流 429、
        nccsec 网关 500），直接把异常甩给上层，用户看到的就是「LLM 不可用」。
        这种抖动值得在底层消掉：2s、4s 退避重试，确定性错误照样立刻抛。

        timeout 为空时用配置里的全局超时；交互式的小请求可以传更小的值，
        免得网关挂住时让人在界面上干等十分钟。
        """
        err: Exception | None = None
        for attempt in range(_RETRIES):
            if attempt:
                time.sleep(2 * attempt)
            try:
                return security.open_url(
                    endpoint,
                    timeout=timeout or config.get("llm", "timeout"),
                    max_bytes=MAX_REPLY,
                    method="POST",
                    data=body,
                    headers={"Content-Type": "application/json",
                             "User-Agent": _UA,
                             "Authorization": f"Bearer {self.key}"},
                )
            except urllib.error.HTTPError as e:
                if e.code not in _RETRY_CODES:
                    raise
                err = e
                logger.warning("LLM 瞬时错误 HTTP %s（第 %s 次重试）", e.code, attempt + 1)
            except (ConnectionError, TimeoutError) as e:
                err = e
                logger.warning("LLM 网络抖动（%s），第 %s 次重试", e, attempt + 1)
        raise err  # type: ignore[misc]

    def chat(self, system: str, user: str, timeout: int | None = None) -> dict:
        """问模型一句话，期望回一段 JSON。

        地址先校验后发送，校验不过就直接拒绝，绝不带着密钥往外跑。
        """
        endpoint = f"{self.base}/v1/chat/completions"
        security.check_url(endpoint)

        body = json.dumps({
            "model": self.model,
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": user}],
            "response_format": {"type": "json_object"},
        }).encode()
        raw = self._post_chat(endpoint, body, timeout)
        content = json.loads(raw)["choices"][0]["message"]["content"]
        return json.loads(content)

    def chat_messages(self, messages: list[dict]) -> str:
        """多轮对话版：agent 用。整份 messages 原样发出，回原文不解析——
        agent 里的回复要么是协议 JSON、要么要当裸文本兜底，解析交给调用方。"""
        text, _ = self.chat_messages_full(messages)
        return text

    def chat_messages_full(self, messages: list[dict],
                           temperature: float | None = None,
                           max_tokens: int | None = None,
                           json_mode: bool = True) -> tuple[str, dict]:
        """多轮对话版，同时回传「实际发出去的请求体」，方便前端展示。

        temperature 为 None 就不带这个字段，max_tokens 不是正整数也不带，
        跟不传时用的是模型端的同一套默认值。

        json_mode=False 时不带 response_format，用于纯文本对话。
        """
        endpoint = f"{self.base}/v1/chat/completions"
        security.check_url(endpoint)

        payload = {
            "model": self.model,
            # 复制一份列表：调用方后面还会往原 messages 里追加内容，
            # 这里要留住"发出那一刻"的原样
            "messages": list(messages),
        }
        if json_mode:
            payload["response_format"] = {"type": "json_object"}
        if temperature is not None:
            payload["temperature"] = temperature
        if isinstance(max_tokens, int) and max_tokens > 0:
            payload["max_tokens"] = max_tokens

        body = json.dumps(payload).encode()
        raw = self._post_chat(endpoint, body)
        return str(json.loads(raw)["choices"][0]["message"]["content"] or ""), payload

    def chat_stream(self, messages: list[dict],
                    temperature: float | None = None,
                    max_tokens: int | None = None,
                    json_mode: bool = True,
                    timeout: float | None = None,
                    payload_out: dict | None = None) -> Iterator[str]:
        """流式对话：模型吐一段就 yield 一段，不用等它把整段写完。

        只取正文（delta.content）。要看思考过程用 chat_stream_parts。
        """
        for kind, text in self.chat_stream_parts(messages, temperature, max_tokens,
                                                  json_mode, timeout, payload_out):
            if kind == "text":
                yield text

    def chat_stream_parts(self, messages: list[dict],
                          temperature: float | None = None,
                          max_tokens: int | None = None,
                          json_mode: bool = True,
                          timeout: float | None = None,
                          payload_out: dict | None = None) -> Iterator[tuple[str, str]]:
        """流式对话，双通道：思考增量与正文增量分开下发。

        yield 的元组 (kind, text)：
          ("think", "…")  推理模型的思考增量（delta.reasoning_content）
          ("text",  "…")  正文增量（delta.content）
          ("reset", "")   上一轮失败要重试，此前发出去的思考文本作废

        为什么分两路：上游 cyber-model-1 实际路由到 MiniMax-M3.1-Flash 这类
        推理模型，思考过程走 reasoning_content，正文才走 content。以前只取
        content，模型思考的那几十秒里后端一个字节都不吐，前端只能显示
        「AI 正在处理…」，看着就是卡死。现在思考实时下发。

        payload_out 传个 dict 进来，请求发完后会填上「实际发出去的请求体」，
        用法跟 chat_messages_full 的返回值一样，前端照着展示。

        服务端不支持 stream 参数时会回 4xx，这种情况退回非流式一次拿整段，
        再当成"一口气吐完的流"yield 出去——上层代码不用关心走的哪条路。

        出错处理跟非流式不一样：已经吐过正文的流不重试（重试会把内容重复一遍），
        只吐过思考的流可以重试，但要先发 reset 让调用方丢掉上一轮的思考文本。
        """
        endpoint = f"{self.base}/v1/chat/completions"
        security.check_url(endpoint)

        payload: dict = {
            "model": self.model,
            "messages": list(messages),
            "stream": True,
        }
        if json_mode:
            payload["response_format"] = {"type": "json_object"}
        if temperature is not None:
            payload["temperature"] = temperature
        if isinstance(max_tokens, int) and max_tokens > 0:
            payload["max_tokens"] = max_tokens

        if payload_out is not None:
            payload_out.clear()
            payload_out.update({k: v for k, v in payload.items() if k != "stream"})

        body = json.dumps(payload).encode()

        wait = timeout or config.get("llm", "timeout")
        headers = {"Content-Type": "application/json",
                   "User-Agent": _UA,
                   "Authorization": f"Bearer {self.key}",
                   "Accept": "text/event-stream"}

        last_err: Exception | None = None
        for attempt in range(_RETRIES):
            if attempt:
                time.sleep(2 * attempt)
            got_text = False          # 正文吐过没有（吐过就不能重试，会重复）
            got_think = False         # 思考吐过没有（只吐过思考还能重试）
            think_sent = 0            # 已外发的思考字数，用来截断超长思考
            think_cut = False         # 截断提示发过没有
            try:
                with security.open_stream(endpoint, timeout=wait, method="POST",
                                          data=body, headers=headers) as r:
                    ctype = (r.headers.get("Content-Type") or "").lower()
                    if "text/event-stream" in ctype:
                        # 正经 SSE：逐行拆 data: 帧，delta 里思考与正文分两路
                        for raw_line in r:
                            line = raw_line.decode("utf-8", "replace").strip()
                            if not line or not line.startswith("data:"):
                                continue
                            chunk = line[5:].strip()
                            if chunk == "[DONE]":
                                return
                            try:
                                obj = json.loads(chunk)
                            except ValueError:
                                continue
                            err = obj.get("error")
                            if isinstance(err, dict):
                                # 有的网关把业务错误（如积分不足）包成 SSE 帧下发，
                                # HTTP 状态还是 200——不识别的话就是"静默吐空"
                                raise RuntimeError(
                                    f"模型返回错误：{err.get('message') or err}")
                            think, piece = _delta_parts(obj)
                            if think:
                                got_think = True
                                room = MAX_THINK - think_sent
                                if room > 0:
                                    send = think[:room]
                                    think_sent += len(send)
                                    yield ("think", send)
                                elif not think_cut:
                                    # 截断只发一次提示。静默丢掉后续思考的话，
                                    # 前端会长时间看不到新内容，看着像卡死。
                                    think_cut = True
                                    yield ("think", "\n…（思考内容过长，后续已省略，"
                                                   "模型仍在推理）…\n")
                            if piece:
                                got_text = True
                                yield ("text", piece)
                    else:
                        # 有的中转对 stream:true 不做处理，直接回一份完整 JSON。
                        # 内容在 choices[0].message.content，当"一口气吐完的流"下发。
                        raw_body = r.read(MAX_REPLY)
                        try:
                            obj = json.loads(raw_body)
                        except ValueError:
                            obj = {}
                        err = obj.get("error")
                        if isinstance(err, dict):
                            raise RuntimeError(
                                f"模型返回错误：{err.get('message') or err}")
                        text = str(obj.get("choices", [{}])[0]
                                   .get("message", {}).get("content") or "")
                        if text:
                            got_text = True
                            yield ("text", text)
                return
            except security.SecurityError as e:
                msg = str(e)
                if "HTTP 4" in msg:
                    # 服务端多半不支持 stream 参数（有的中转会 400/404）。
                    # 退回非流式把整段拿回来，效果上等于"一口气吐完的流"。
                    logger.warning("LLM 流式被拒（%s），退回非流式", msg)
                    text, _ = self.chat_messages_full(messages, temperature,
                                                      max_tokens, json_mode)
                    if text:
                        yield ("text", text)
                    return
                last_err = e
            except (OSError, urllib.error.URLError, HTTPException) as e:
                # HTTPException 覆盖 IncompleteRead：流传到一半对方断连，
                # http.client 抛的是这个，不归 OSError 管，漏了它就没法重试。
                last_err = e
            if got_text:
                # 正文已经吐过一半了，再重试会把同一段话发两遍
                raise RuntimeError(f"流式输出中断：{last_err}")
            if got_think:
                # 只吐过思考：重试前先让调用方丢掉上一轮的思考文本
                yield ("reset", "")
            logger.warning("LLM 流式第 %s 次失败：%s", attempt + 1, last_err)
        raise RuntimeError(f"LLM 流式请求失败：{last_err}")

    def ping(self) -> str:
        """连通性自检：让模型回一个 JSON 探针，验证地址/密钥/模型三项都对。"""
        r = self.chat("只返回 JSON，不要任何解释。",
                      '{"task": "connectivity check", "reply": "pong"}')
        return str(r.get("reply", "")) or "ok"


def field_so_far(raw: str, field: str) -> str:
    """半截 JSON 里把 field 字段的字符串值「到目前为止」的部分抠出来。

    流式时模型一个字一个字往外吐，整段 JSON 还没闭合，json.loads 解不了。
    这里不做完整解析，只做状态机扫描：找到 "field" 这个键，越过冒号，
    从值的开头引号一路读到当前文本末尾（或值结束的引号），把已经吐出来的
    部分还原出来。转义序列按 JSON 规则解开，没写完的尾部转义先不吐。
    解析不动就返回空串，调用方只是少显示几个字，不影响最终结果。

    agent（thought/final）和环境方案（component/reason 等）的实时展示都靠它。
    """
    i = raw.find(f'"{field}"')
    if i < 0:
        return ""
    i += len(field) + 2
    while i < len(raw) and (raw[i].isspace() or raw[i] == ":"):
        i += 1
    if i >= len(raw) or raw[i] != '"':
        return ""
    i += 1
    out: list[str] = []
    mapping = {'"': '"', "\\": "\\", "/": "/", "n": "\n", "t": "\t",
               "r": "\r", "b": "\b", "f": "\f"}
    while i < len(raw):
        ch = raw[i]
        if ch == "\\":
            if i + 1 >= len(raw):       # 尾部转义没写完，等下一片
                break
            nxt = raw[i + 1]
            if nxt in mapping:
                out.append(mapping[nxt])
                i += 2
                continue
            if nxt == "u":
                if i + 6 > len(raw):    # \uXXXX 不完整，等下一片
                    break
                try:
                    out.append(chr(int(raw[i + 2:i + 6], 16)))
                except ValueError:
                    pass
                i += 6
                continue
            break                       # 不认识的转义，到此为止
        if ch == '"':
            break                       # 值结束
        out.append(ch)
        i += 1
    return "".join(out)


class FieldScanner:
    """增量抠 JSON 字段值：新到的片段只扫一次，整体 O(n)。

    field_so_far 每次调用都要从字符串开头重扫一遍。流式下一段一段喂进来，
    就是 O(n²)——agent 一次几千字的答复，光重扫就能白烧掉一秒多 CPU。
    这里每个字段记一个游标，只处理新长出来的那部分。

    每个字段独立走三个阶段：
      0 找键    —— 键名可能跨片边界，用 carry 窗口把上一片尾巴接住
      1 找值起点 —— 跳过空白和冒号，认出值的引号
      2 读值    —— 逐字符解转义，只解新到的部分；尾部转义没写完就留着等下一片

    用法：feed(chunk) 灌新片段 → delta(field) 取自上次以来新长出来的部分
    （调用方按增量拼接即可，不用每次重取全量）→ value(field) 取全量。
    """

    _MAP = {'"': '"', "\\": "\\", "/": "/", "n": "\n", "t": "\t",
            "r": "\r", "b": "\b", "f": "\f"}

    def __init__(self, fields):
        self._fields = list(fields)
        self._phase = {f: 0 for f in fields}   # 0 找键 1 找值起点 2 读值 3 结束 4 无效
        self._carry = {f: "" for f in fields}   # 找键阶段的跨片窗口
        self._pend = {f: "" for f in fields}    # 阶段 1/2 还没消化的文本
        self._out = {f: [] for f in fields}     # 已解出的字符
        self._cut = {f: 0 for f in fields}      # 已交付的字符数（delta 游标）

    def feed(self, piece: str) -> None:
        if not piece:
            return
        for f in self._fields:
            self._advance(f, piece)

    def reset(self) -> None:
        """清空全部状态（上游重试、字段重新开始时用）。"""
        for f in self._fields:
            self._phase[f] = 0
            self._carry[f] = ""
            self._pend[f] = ""
            self._out[f] = []
            self._cut[f] = 0

    def value(self, field: str) -> str:
        """该字段目前已解出的完整值。"""
        return "".join(self._out.get(field, ()))

    def delta(self, field: str) -> str:
        """该字段自上次调用以来新长出来的部分，并推进交付游标。"""
        out = self._out.get(field)
        if not out:
            return ""
        cut = self._cut[field]
        if len(out) <= cut:
            return ""
        d = "".join(out[cut:])
        self._cut[field] = len(out)
        return d

    def _advance(self, f: str, piece: str) -> None:
        ph = self._phase[f]
        if ph >= 3:
            return
        if ph == 0:
            needle = '"%s"' % f
            carry = self._carry[f]
            probe = carry + piece
            i = probe.find(needle)
            if i < 0:
                # 没找到：留 len(needle)-1 个尾巴，下一片来接住跨界的键名
                keep = len(needle) - 1
                self._carry[f] = probe[-keep:] if keep > 0 else ""
                return
            self._pend[f] = probe[i + len(needle):]
            self._carry[f] = ""
            self._phase[f] = 1
            self._consume(f)
            return
        self._pend[f] += piece
        self._consume(f)

    def _consume(self, f: str) -> None:
        if self._phase[f] == 1:
            s = self._pend[f]
            j = 0
            while j < len(s) and (s[j].isspace() or s[j] == ":"):
                j += 1
            if j >= len(s):
                return                       # 冒号还没来，等下一片
            if s[j] != '"':
                self._phase[f] = 4           # 值不是字符串，这条字段没戏
                self._pend[f] = ""
                return
            self._pend[f] = s[j + 1:]
            self._phase[f] = 2
        if self._phase[f] != 2:
            return
        out = self._out[f]
        s = self._pend[f]
        n = len(s)
        i = 0
        while i < n:
            ch = s[i]
            if ch == "\\":
                if i + 1 >= n:
                    break                    # 尾部转义没写完，等下一片
                nxt = s[i + 1]
                if nxt in self._MAP:
                    out.append(self._MAP[nxt])
                    i += 2
                    continue
                if nxt == "u":
                    if i + 6 > n:
                        break                # \\uXXXX 不完整，等下一片
                    try:
                        out.append(chr(int(s[i + 2:i + 6], 16)))
                    except ValueError:
                        pass
                    i += 6
                    continue
                self._phase[f] = 3           # 不认识的转义，到此为止
                break
            if ch == '"':
                self._phase[f] = 3           # 值结束
                break
            out.append(ch)
            i += 1
        self._pend[f] = s[i:]


def get_llm() -> LLM:
    return LLM()
