// thinktimer.js —— 思考过程的展示辅助
//
// 两件事：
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
