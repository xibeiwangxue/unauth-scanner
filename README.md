# Unauth-Scan 🔍

未授权访问扫描器 — 输入域名 + 路径列表，自动检测可未授权访问的 API 接口。

## 功能

- 支持 GET/POST/PUT/DELETE 多种请求方法
- 多线程并发扫描（默认 20 线程）
- 自动风险评级（HIGH / MEDIUM / LOW / NONE）
- 支持自定义 Header、Cookie
- 支持从文件或 stdin 读取路径
- 基线检测：自动识别目标默认 404 行为
- 输出 JSON 报告

## 快速开始

```bash
# 安装依赖
pip install -r requirements.txt

# 基本用法
python unauth_scan.py -u https://example.com -f paths/common_api_paths.txt

# 从 stdin 读取路径（配合 JS 提取工具）
cat js_paths.txt | python unauth_scan.py -u https://example.com

# 带自定义 Header
python unauth_scan.py -u https://example.com -f paths.txt -H "Authorization: Bearer xxx"

# 输出 JSON 报告
python unauth_scan.py -u https://example.com -f paths.txt -o result.json
```

## 使用方法

```
用法: unauth_scan.py -u URL [-f FILE] [-p PATHS] [-m METHODS] [-t THREADS]

参数:
  -u, --url         目标 URL（必填）
  -f, --file        路径列表文件
  -p, --paths       直接指定路径（可多个）
  -m, --methods     请求方法（默认 GET POST）
  -t, --threads     并发线程数（默认 20）
  --timeout         请求超时秒数（默认 10）
  -H, --header      自定义 Header（可多次指定）
  -C, --cookie      Cookie 字符串
  -o, --output      输出 JSON 文件
  --no-color        关闭彩色输出
  --show-all        显示所有结果（包括 NONE）
  -q, --quiet       安静模式，只输出结果
```

## 风险等级

| 等级 | 含义 | 判断依据 |
|------|------|----------|
| 🔴 HIGH | 高风险 | 200 响应 + 包含敏感关键词（密码、token、手机号等） |
| 🟡 MEDIUM | 中风险 | 200 响应 + 包含单个敏感关键词 |
| 🔵 LOW | 低风险 | 200 响应但无明显敏感信息 |
| ⚪ NONE | 无风险 | 401/403/302 或命中认证关键词 |
| ❌ ERROR | 请求失败 | 连接超时、拒绝连接等 |

## 典型工作流

```
1. JS 信息收集 → 提取 API 路径
2. 收集路径保存到文件
3. 用 unauth_scan 批量测试未授权访问
```

### 示例：配合 JS 提取

```bash
# 1. 从 JS 提取路径
grep -oE '/api/[a-zA-Z0-9/_-]+' app.js | sort -u > js_paths.txt

# 2. 扫描未授权
python unauth_scan.py -u https://target.com -f js_paths.txt -o result.json

# 3. 只看高风险
cat result.json | jq '.results[] | select(.risk == "HIGH")'
```

## 输出示例

```
  _   _                      ____
 | | | |_ __  ___  ___  _ __/ ___|  ___ __ _ _ __
 | | | | '_ \/ __|/ _ \| '__\___ \ / __/ _` | '_ \
 | |_| | | | \__ \ (_) | |   ___) | (_| (_| | | | |
  \___/|_| |_|___/\___/|_|  |____/ \___\__,_|_| |_|

  未授权访问扫描器 | Unauth Access Scanner

  目标: https://example.com
  路径: 50 条
  方法: GET, POST
  线程: 20

  [HIGH]    200     1234B  GET    https://example.com/api/user/list
           Title: User List - Admin Panel
  [MEDIUM]  200      567B  GET    https://example.com/api/config
  [LOW]     200       12B  GET    https://example.com/api/health

============================================================
  扫描完成 | 共 100 个任务
  🔴 HIGH: 1  🟡 MEDIUM: 1  🔵 LOW: 1  ⚪ NONE: 95  ❌ ERROR: 2
============================================================
```

## 内置路径字典

- `paths/common_api_paths.txt` — 常见 API 路径（用户、配置、管理后台、Spring Actuator、Druid、Swagger 等）

## License

MIT
