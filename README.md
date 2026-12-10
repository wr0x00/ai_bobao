# ai\_bobao

**AI-Powered Vulnerability Intelligence Feed**
简体中文 · [English](README.en.md)
![AI 漏洞播报](preview.png)

<div align="center">
<a href="https://www.yuque.com/yuqueyonghu-xqxlnv/mrs9ay/xt959v1m34bg33tl?singleDoc">项目文档|开发指南</a>
</div>

#
AI 赋能的漏洞播报系统，AI 根据公开的漏洞思路自动生成 PoC、漏洞简介、漏洞原理、攻击范围，自动落库存储，24 小时监控全网漏洞播报，可设置间隔时间自动抓取，默认每隔10分钟全网抓取一次。

一切漏洞数据均源自公开渠道(论坛，社区等)，不涉及法律风险。

***
## 快速开始
```bash
git clone https://github.com/wr0x00/ai_bobao.git
cd ai_bobao
docker compose up -d --build
```
或从源码部署
```bash
# 1. 配置 + 装依赖
cd backend
cp config.example.yaml config.yaml
# 编辑 config.yaml 填入 LLM 端点与 API Key（不填则 AI 相关功能不可用）
pip install -r requirements.txt

# 2. 启动（页面 + 接口同一个进程、同一个端口）
python main.py
```

打开 http://127.0.0.1:8100， 进「设置 → AI 接口」填 LLM 端点与 API Key。


#### 预览图
![界面预览](image1.png)

## 主要功能

- **多源聚合抓取漏洞资讯** — 并发抓取 Seebug、先知、Exploit-DB 的 RSS 与正文，单源失败不影响整体，每个请求有硬性超时。抓到的每一篇都先交给 LLM 判断性质：漏洞情报才收，赛事 WriteUp、工具教程、行业新闻一律不收。 
- **AI 自动生成poc** — LLM 将文章转为结构化情报：名称、简介、原理、攻击范围；文章已含 PoC 则原样收录，缺失则按公开思路补写 Python PoC。
- **双向 nuclei 通道** — 收录的漏洞可导出为 nuclei v3 模板；上游模板库的新增模板也可增量同步入库。
- **AI 助手** — 页面右侧的对话面板直接指挥系统干活：查库问数、接入/移除播报源、改采集设置、触发抓取、导出条目下载、**搭复现环境 / 打 PoC / 修环境**。工具就地执行，过程轨迹可见（见[内嵌 AI 助手](#内嵌-ai-助手)）。
- **自动搭建复现环境** — 漏洞详情页点「搭复现环境」，AI 规划出要复现的组件与版本、从哪拿程序本体（Docker Hub / GitHub / 官方发布包），**方案先给用户过目**：点「按此方案搭建」才开拉，「拒绝」即暂停；起真实容器、自动健康检查、给出可直接打开的靶站地址；库里的 PoC 真打靶机给出复现结论，没复现就点「更新 PoC」让 AI 读着失败输出重写，循环到复现为止（见[本地复现环境](#本地复现环境)）。

