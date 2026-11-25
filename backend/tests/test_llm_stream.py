"""test_llm_stream.py —— LLM 流式层的回归测试

field_so_far 是 agent 思考/答复与环境方案实时播报的核心：从半截 JSON 里
增量抠字符串字段值。它一旦解析错，前端要么看不到字、要么看到乱码；
钉住转义、截断、非单调增长这些边界。

_delta_parts 是思考/正文双通道的入口：推理模型把思考放在
delta.reasoning_content，正文放在 delta.content。两路拆错了，
要么思考期前端零输出（看着像卡死），要么思考混进正文里污染 JSON。
"""
import json
from http.client import IncompleteRead

import llm
from llm import field_so_far


def test_complete_json_both_fields():
    raw = '{"thought": "先查环境", "final": "共 2 个环境"}'
    assert field_so_far(raw, "thought") == "先查环境"
    assert field_so_far(raw, "final") == "共 2 个环境"


def test_partial_json_grows():
    """流式的本质：JSON 没闭合也能读到已生成的部分。"""
    assert field_so_far('{"thought": "先查', "thought") == "先查"
    assert field_so_far('{"thought": "', "thought") == ""


def test_escapes_decoded():
    raw = '{"thought": "带\\n换行和\\"引号\\""}'
    assert field_so_far(raw, "thought") == '带\n换行和"引号"'


def test_unicode_escape():
    assert field_so_far('{"thought": "\\u4f60\\u597d"}', "thought") == "你好"


def test_truncated_escape_holds_tail():
    """尾部转义没写完：已生成的部分照常返回，残缺的转义等下一片。"""
    assert field_so_far('{"thought": "unfinished\\', "thought") == "unfinished"
    assert field_so_far('{"thought": "unfinished\\u2', "thought") == "unfinished"


def test_missing_or_malformed_returns_empty():
    assert field_so_far('{"other": 1}', "thought") == ""
    assert field_so_far('{"thought":}', "thought") == ""
    assert field_so_far("", "thought") == ""
    assert field_so_far("not json at all", "thought") == ""


def test_value_not_string():
    """值还没开始（冒号后是别的）或干脆是数字，不硬抠。"""
    assert field_so_far('{"thought": 123}', "thought") == ""
    assert field_so_far('{"thought":', "thought") == ""


def test_monotonic_growth_over_stream():
    """逐字流式喂入时，值只增不减且最终等于完整解析值。"""
    want = "思考内容abc"
    full = json.dumps({"thought": want, "final": "答复xyz"}, ensure_ascii=False)
    prev = ""
    for i in range(1, len(full) + 1):
        got = field_so_far(full[:i], "thought")
        if got:
            assert got.startswith(prev)
            prev = got
    assert prev == want


# ── 思考/正文双通道 ──────────────────────────────────────
def test_delta_parts_splits_think_and_text():
    """一帧里同时带思考和正文时，两路要分开，不能混成一路。"""
    obj = {"choices": [{"delta": {"reasoning_content": "先想想", "content": "答案"}}]}
    think, text = llm._delta_parts(obj)
    assert think == "先想想"
    assert text == "答案"


def test_delta_parts_accepts_reasoning_alias():
    """有的网关叫 delta.reasoning，认也得认。"""
    obj = {"choices": [{"delta": {"reasoning": "思考"}}]}
    think, text = llm._delta_parts(obj)
    assert think == "思考"
    assert text == ""


def test_delta_parts_empty_frame():
    """空帧、缺 choices、缺 delta 都不能炸。"""
    for obj in ({}, {"choices": []}, {"choices": [{"delta": {}}]}):
        think, text = llm._delta_parts(obj)
        assert think == ""
        assert text == ""


def test_delta_parts_concatenates_multiple_choices():
    obj = {"choices": [
        {"delta": {"reasoning_content": "a"}},
        {"delta": {"content": "b"}},
    ]}
    think, text = llm._delta_parts(obj)
    assert think == "a"
    assert text == "b"


def test_max_think_big_enough_for_real_reasoning():
    """思考上限得够大。

    实测上游单次方案规划会写 7000 字思考还在继续，早先按 8000 封顶，
    后面整整两分钟的推理被静默丢掉，前端看着就像死机了。
    """
    assert llm.MAX_THINK >= 20000


# ── chat_stream_parts 端到端（假 SSE 响应，不碰网络）─────
class _FakeResp:
    """够用的假 SSE 响应：能迭代行、有 headers、能 read。"""

    def __init__(self, lines, ctype="text/event-stream"):
        self._lines = lines
        self.headers = {"Content-Type": ctype}

    def __iter__(self):
        return iter(self._lines)

    def read(self, _n=None):
        return b""

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _sse(*frames):
    """把 (思考, 正文) 帧列表拼成 SSE 行。"""
    out = []
    for think, text in frames:
        delta = {}
        if think:
            delta["reasoning_content"] = think
        if text:
            delta["content"] = text
        out.append(("data: " + json.dumps(
            {"choices": [{"delta": delta}]}, ensure_ascii=False) + "\n").encode())
    out.append(b"data: [DONE]\n")
    return out


def _patch_stream(monkeypatch, resp, calls=None):
    def fake_open(url, timeout=None, method=None, data=None, headers=None):
        if calls is not None:
            calls.append(url)
        return resp
    monkeypatch.setattr(llm.security, "open_stream", fake_open)
    monkeypatch.setattr(llm.security, "check_url", lambda url: None)


def test_stream_parts_emits_think_then_text(monkeypatch):
    """思考先到、正文后到，两路分开下发，顺序不能乱。"""
    _patch_stream(monkeypatch, _FakeResp(_sse(("想想", ""), ("再想", ""), ("", "答案"))))
    llm_obj = llm.LLM(base="https://x.test", key="k", model="m")
    out = list(llm_obj.chat_stream_parts([{"role": "user", "content": "hi"}]))
    assert out == [("think", "想想"), ("think", "再想"), ("text", "答案")]


def test_chat_stream_wrapper_only_yields_text(monkeypatch):
    """旧接口 chat_stream 只该给正文，思考不能混进来。"""
    _patch_stream(monkeypatch, _FakeResp(_sse(("思考", ""), ("", "正文"))))
    llm_obj = llm.LLM(base="https://x.test", key="k", model="m")
    assert list(llm_obj.chat_stream([{"role": "user", "content": "hi"}])) == ["正文"]


def test_stream_parts_resets_before_retry(monkeypatch):
    """只吐过思考就断了：要能重试，且先发 reset 让调用方清掉上一轮思考。"""
    calls = []

    class _Broken(_FakeResp):
        """第一次只给半截思考就断连（IncompleteRead），第二次正常给正文。"""

        def __iter__(self):
            yield b"data: " + json.dumps(
                {"choices": [{"delta": {"reasoning_content": "半截思考"}}]}
            ).encode() + b"\n"
            raise IncompleteRead(b"partial")

    def fake_open(url, timeout=None, method=None, data=None, headers=None):
        calls.append(url)
        if len(calls) == 1:
            return _Broken([])
        return _FakeResp(_sse(("", "正文")))

    monkeypatch.setattr(llm.security, "open_stream", fake_open)
    monkeypatch.setattr(llm.security, "check_url", lambda url: None)
    monkeypatch.setattr(llm.time, "sleep", lambda s: None)

    llm_obj = llm.LLM(base="https://x.test", key="k", model="m")
    out = list(llm_obj.chat_stream_parts([{"role": "user", "content": "hi"}]))
    kinds = [k for k, _ in out]
    assert "reset" in kinds
    # reset 必须排在第二次尝试的正文之前
    assert kinds.index("reset") < len(kinds) - 1
    assert out[-1] == ("text", "正文")


def test_stream_parts_truncates_long_think_with_notice(monkeypatch):
    """思考超长要截断，但得发一条提示，不能静默丢——静默丢前端就像死机。"""
    monkeypatch.setattr(llm, "MAX_THINK", 10)
    _patch_stream(monkeypatch, _FakeResp(_sse(("0123456789ABCDEF", ""), ("X", ""))))
    llm_obj = llm.LLM(base="https://x.test", key="k", model="m")
    out = list(llm_obj.chat_stream_parts([{"role": "user", "content": "hi"}]))
    thinks = [t for k, t in out if k == "think"]
    assert thinks[0] == "0123456789"          # 只发到上限
    assert any("过长" in t for t in thinks)   # 有一条提示
    assert sum(len(t) for t in thinks) < 40   # 后续思考没被继续外发
