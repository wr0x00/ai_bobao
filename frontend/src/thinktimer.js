// thinktimer.js —— 流式渲染辅助
//
// 三件事：
//
// 1) "模型思考中"活动指示器。推理模型思考时上游可能连着几十秒都不发一帧
//    （网关缓冲、模型内部长推理、限速都可能）。这时候界面上什么都不动，
//    用户只会觉得"卡了"。这里做一个每秒跳一格的计时器，配上模板里的脉冲
//    动画，明确告诉用户"它还在干"，而不是对着一个不动的界面干等。
//
// 2) 思考文本的节流渲染。上游推理模型一次能吐几千帧增量（实测单次方案
//    规划 3712 帧），每帧都直接赋值的话，Vue 每帧都要重渲染整段文本，
//    浏览器自己就卡住了。这里用 requestAnimationFrame 把连续增量合并，
//    一帧最多重渲染一次——文字照样实时往上冒，但不会把界面拖垮。

/**
 * 启动活动计时器：live.thinking 置真，live.thinkSec 每秒加一。
 * @param {object} live 正在流式更新的那条消息对象（需为响应式对象）
 * @returns {{stop: function}} 控制器
 */
export function startThinkTimer(live) {
  live.thinking = true
  live.thinkSec = 0
  const t = setInterval(() => {
    live.thinkSec = (live.thinkSec || 0) + 1
  }, 1000)
  return {
    stop() {
      clearInterval(t)
      live.thinking = false
    },
  }
}

// 3) 答复正文的节流渲染。正文帧数通常比思考还多（一次方案规划能到几千帧），
//    每帧都直接赋值同样会把浏览器拖垮，所以正文也走同样的 rAF 合并。

/**
 * 建一个答复正文的追加器：把增量攒在缓冲区里，用 rAF 合并写入 live.content。
 *
 * 正文比思考多两层需求：
 *   - 一轮里可能先给「思考」再给「答复」，两段之间要插标记；
 *   - 上游偶尔重发同一段（reset），重发时要把旧的那一段截掉。
 *
 * 追加器自己持有完整正文（full），只在 rAF 回调里整体写进 live.content：
 * 写入次数从「每帧一次」降到「每帧最多一次」，而且重发时的截断可以在
 * 完整文本上做，不会因为还有半截没落地而截错位置。
 *
 * @param {object} live 正在流式更新的那条消息对象（需为响应式对象）
 * @param {function} [onFlush] 每次真正写完 DOM 后回调（用来滚到底部）
 */
export function makeContentAppender(live, onFlush) {
  const MARKER = { thought: '〔思考〕', final: '〔答复〕' }
  let full = ''      // 本轮答复的完整正文
  let lastField = ''
  let scheduled = false
  function flush() {
    scheduled = false
    if (live.content !== full) live.content = full
    if (onFlush) onFlush()
  }
  function schedule() {
    if (!scheduled) {
      scheduled = true
      requestAnimationFrame(flush)
    }
  }
  return {
    /**
     * 追加一段正文。
     * @param {string} text 正文增量
     * @param {string} [field] 'thought' 或 'final'，切换时自动插分段标记
     * @param {boolean} [reset] 上游重发同一段，丢掉旧内容
     */
    append(text, field, reset) {
      if (reset && field) {
        const marker = MARKER[field] || ''
        const idx = full.lastIndexOf(marker)
        if (idx >= 0) {
          full = full.slice(0, idx + marker.length)
          // 截断后末尾就是该字段的标记，后面别再插一遍
          if (full.endsWith(marker)) lastField = field
        }
      }
      if (field && field !== lastField) {
        const marker = MARKER[field] || ''
        full += (full ? '\n' : '') + marker
        lastField = field
      }
      full += text
      schedule()
    },
    /**
     * 标记一段结束（工具调用会让段落重新开始）。
     */
    breakField() {
      lastField = ''
    },
    /**
     * 整段替换：上游给出了最终答复，直接覆盖掉流式过程里攒的正文。
     * @param {string} text 最终正文
     */
    setText(text) {
      full = text || ''
      lastField = ''
      live.content = full
      if (onFlush) onFlush()
    },
    flush,
  }
}

/**
 * 建一个思考文本的追加器：把增量攒在缓冲区里，用 rAF 合并写入。
 *
 * 返回的 append(text) 是同步的，调用方不用等；真正落到 DOM 的时机由浏览器
 * 决定（下一帧）。这样上游连着来几百帧，浏览器也只重渲染一次。
 *
 * @param {object} live 正在流式更新的那条消息对象（需为响应式对象）
 * @param {function} [onFlush] 每次真正写完 DOM 后回调（用来滚到底部）
 */
export function makeThinkAppender(live, onFlush) {
  let buf = ''
  let pending = false
  function flush() {
    pending = false
    if (buf) {
      live.think = (live.think || '') + buf
      buf = ''
    }
    if (onFlush) onFlush()
  }
  return {
    append(text) {
      buf += text
      if (!pending) {
        pending = true
        requestAnimationFrame(flush)
      }
    },
    reset() {
      buf = ''
      live.think = ''
    },
    flush,
  }
}
