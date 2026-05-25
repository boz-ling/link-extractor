# 🌐 link-extractor

> 网页链接提取 & 敏感信息扫描工具 — 渗透测试侦察（Recon）阶段利器

[![Python Version](https://img.shields.io/badge/python-3.8+-blue)]()
[![License](https://img.shields.io/badge/license-MIT-green)]()

---

## 它能做什么

```
┌─ 信息收集（Recon）─────────────┐
│  1. 提取网页所有链接（内/外）      │
│  2. 扫描敏感信息泄露              │
│     - 邮箱地址 / 手机号          │
│     - AWS Key / GitHub Token    │
│     - JWT / 私钥 / 内网 IP      │
│  3. 批量扫描上百个目标           │
│  4. 并发加速（比逐个快 5~10 倍）  │
│  5. 自动重试 + 进度条            │
└────────────────────────────────┘
```

---

## 快速安装

```bash
# 方式一：pip 安装（推荐）
pip install -e .
# 之后就能直接用 link-extractor 命令

# 方式二：直接运行
python link_extractor.py -u https://example.com
```

---

## 使用示例

### 🎯 单个目标侦察

```bash
# 提取所有链接
link-extractor -u https://example.com -o links.txt

# 扫描敏感信息
link-extractor -u https://example.com --find all

# 只扫邮箱和 API 密钥
link-extractor -u https://github.com --find email,aws_key,github_token
```

### 📋 批量扫描（核心功能）

```bash
# 准备 URL 列表（urls.txt）
# 一行一个 URL，# 开头的是注释
echo "https://example.com" >> targets.txt
echo "https://httpbin.org" >> targets.txt

# 批量扫描 + 敏感信息检查
link-extractor -f targets.txt -o result.csv --find all

# 加快速度（并发 10 个）
link-extractor -f targets.txt --max-workers 10
```

### 🤫 安静模式（用于脚本）

```bash
link-extractor -u https://example.com -q -o report.txt
# 输出只有：✅ 结果已保存到: report.txt
```

---

## 输出说明

```
扫描结果/
├── summary.csv          ← 批量扫描汇总（Excel 可直接打开）
├── reports/
│   ├── example.com.txt  ← 每个 URL 的详细链接报告
│   ├── httpbin.org.txt  ← 包含发现的敏感信息
│   └── ...
```

### CSV 汇总格式

| url | status | status_code | total_links | internal_links | external_links |
|-----|--------|-------------|-------------|----------------|----------------|
| https://example.com | 成功 | 200 | 1 | 0 | 1 |
| https://httpbin.org | 成功 | 200 | 7 | 3 | 4 |

---

## 命令行参考

```
link-extractor [参数]

必选（二选一）:
  -u, --url URL        单个目标 URL
  -f, --file FILE      URL 列表文件

可选:
  -o, --output FILE    输出文件（单 URL 存文本，批量存 CSV）
  --outdir DIR         详细报告目录（默认 ./reports）
  --timeout SEC        超时秒数（默认 10）
  --max-workers N      并发数（默认 5）
  --find TYPE          敏感信息扫描类型
                       email,phone,ip,internal_ip,aws_key,github_token,
                       jwt,private_key,cloud_internal 或 all
  -q, --quiet          安静模式
  -v, --verbose        详细模式
  --version            显示版本
  -h, --help           显示帮助
```

---

## 适用场景

| 场景 | 说明 |
|------|------|
| 🔍 **渗透测试侦察** | 收集目标网站的链接结构、子域名、暴露的敏感信息 |
| 🐛 **Bug Bounty** | 快速发现 API 密钥、内网地址、邮箱等低 hanging fruit |
| 📋 **安全审计** | 批量检测多个站点是否存在信息泄露 |
| 🧪 **CTF 解题** | 比赛中快速分析目标网页 |
| 📚 **学习 Python** | 完整的 Python 安全工具项目，适合写进简历 |

---

## 在简历上的写法建议

```
link-extractor - 网页侦察与敏感信息扫描工具
├── 使用 Python 开发，支持递归链接提取与正则敏感信息检测
├── 集成 10 种敏感信息正则模式（邮箱/密钥/JWT/云服务等）
├── 支持多线程并发批量扫描（5~10 倍加速）
├── 自动重试 + 指数退避 + 进度条
└── 输出 CSV 汇总 + 详细报告，可直接用于渗透测试报告
```

---

## 依赖

- Python 3.8+
- `requests`（必需）
- `tqdm`（可选，推荐安装：`pip install tqdm`）

---

## License

MIT
