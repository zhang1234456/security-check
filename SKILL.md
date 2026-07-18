---
name: security-check
description: 全面的项目安全隐患检查 - 扫描敏感信息泄露、注入漏洞、认证授权缺陷、加密问题、依赖漏洞等。适用于所有类型项目(Node.js/Python/Java/Go/PHP等)，无论是否为 git 仓库。
---

# Security Check - 项目安全隐患全面检查

全面扫描项目中的安全隐患，确保密钥等敏感信息在后端，防护常见 Web 攻击，保护爬虫和 API 不被滥用。

**适用范围**: 
- ✅ 所有编程语言 (Node.js/Python/Java/Go/PHP/Ruby/.NET等)
- ✅ 所有项目类型 (Web应用/API/爬虫/CLI工具/移动后端等)
- ✅ Git 和非 Git 项目均可使用
- ✅ 前端/后端/全栈项目

## 使用方法

用户可以通过以下方式触发:
- `/security-check` - 完整安全扫描
- `/security-check --quick` - 快速扫描(仅 Critical + High)
- `/security-check --deep` - 深度扫描(包含代码逻辑分析)
- 或直接说 "安全检查"、"扫描安全漏洞" 等

## 检查范围

### 1. 敏感信息泄露 (Critical)
### 2. 前后端分离安全 (Critical)
### 3. 注入攻击防护 (High)
### 4. 跨站脚本 XSS (High)
### 5. 身份认证与授权 (High)
### 6. API 安全 (High)
### 7. 爬虫防护 (High)
### 8. 依赖项漏洞 (High)
### 9. 加密与密码学 (Medium)
### 10. 会话管理 (Medium)
### 11. 文件操作安全 (Medium)
### 12. CSRF 防护 (Medium)
### 13. 安全配置 (Medium)
### 14. 日志与监控 (Low)
### 15. DoS 防护 (Low)

---

# 执行指令

当用户调用此 skill 时，按以下顺序执行安全检查。

**重要**: 此 skill 适用于所有项目，无论是否为 git 仓库。涉及 git 的检查会自动跳过非 git 项目。

## 阶段 0: 项目环境识别

首先识别项目类型和技术栈:

### 0.1 检测项目类型

使用 Glob 查找特征文件:

```bash
# Node.js/JavaScript
**/{package.json,package-lock.json,yarn.lock,pnpm-lock.yaml}

# Python
**/{requirements.txt,setup.py,pyproject.toml,Pipfile}

# Java
**/{pom.xml,build.gradle,build.gradle.kts}

# Go
**/{go.mod,go.sum}

# PHP
**/{composer.json,composer.lock}

# Ruby
**/{Gemfile,Gemfile.lock}

# .NET
**/{*.csproj,*.sln,packages.config}

# Rust
**/{Cargo.toml,Cargo.lock}
```

### 0.2 识别框架

通过特征文件和依赖识别:
- **前端**: React (package.json 含 react), Vue (vue.config.js), Angular (angular.json), Next.js (.next/)
- **后端**: Express (app.js/server.js), Django (settings.py), Spring (application.properties), FastAPI (main.py)
- **全栈**: Next.js, Nuxt, Django+DRF

### 0.3 确定目录结构

使用 Glob 识别:
- 前端目录: `src/`, `public/`, `static/`, `assets/`, `dist/`, `build/`
- 后端目录: `server/`, `api/`, `backend/`, `app/`
- 配置目录: `config/`, `settings/`, `.env*`

### 0.4 检查是否为 git 仓库

```bash
git status 2>&1 || echo "NOT_GIT_REPO"
```

如果不是 git 仓库，跳过所有 git 相关检查（如 git ls-files, git history 检查）。

---

## 阶段 1: 环境与配置检查 (Critical)

### 1.1 敏感信息硬编码检查

使用 Grep 搜索以下模式:

**API Keys 和 Token:**
```regex
(api[_-]?key|apikey|access[_-]?token|auth[_-]?token|bearer[_-]?token)\s*[:=]\s*['\"]?[a-zA-Z0-9_\-]{20,}
```

**密码硬编码:**
```regex
(password|passwd|pwd)\s*[:=]\s*['\"][^'\"]{3,}['\"]
(DB_PASSWORD|DATABASE_PASSWORD|MYSQL_PASSWORD|POSTGRES_PASSWORD)\s*=\s*['\"]?.+['\"]?
```

**AWS 凭证:**
```regex
AKIA[0-9A-Z]{16}
aws[_-]?secret[_-]?access[_-]?key
```

**数据库连接串:**
```regex
(mysql|postgresql|mongodb|redis):\/\/[^:]+:[^@]+@
jdbc:[^:]+:\/\/[^:]+:[^@]+@
```

**私钥特征:**
```regex
BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY
```

**JWT Secret:**
```regex
(jwt[_-]?secret|token[_-]?secret)\s*[:=]\s*['\"].+['\"]
```

**第三方服务 Keys:**
```regex
(stripe|paypal|twilio|sendgrid|mailgun|github|gitlab)[_-]?(api[_-]?)?key
```

检查文件:
- 所有 `.js`, `.ts`, `.jsx`, `.tsx`, `.py`, `.java`, `.go`, `.php` 文件
- 配置文件: `config.js`, `settings.py`, `application.properties`
- Docker 文件: `Dockerfile`, `docker-compose.yml`
- CI/CD: `.gitlab-ci.yml`, `.github/workflows/*`

### 1.2 敏感文件存在性检查

使用 Glob 查找不应存在或不应提交的敏感文件:

```
**/.env
**/.env.*
**/*.key
**/*.pem
**/*.pfx
**/*.p12
**/secrets/**
**/credentials/**
**/*secret*.json
**/*credential*.json
**/id_rsa
**/id_dsa
**/.ssh/*
**/aws-credentials
**/.aws/credentials
```

**对于 Git 项目** - 检查这些文件是否被 git 跟踪:
```bash
if git rev-parse --git-dir > /dev/null 2>&1; then
  git ls-files | grep -E '\.(env|key|pem|pfx|p12)$'
else
  echo "非 git 项目，跳过 git 历史检查"
fi
```

**对于非 Git 项目** - 检查这些文件是否存在:
- 如果在开发环境，这些文件可能是正常的
- 重点检查是否在 `.gitignore` 中（如果项目有的话）
- 提醒用户部署时不要包含这些文件

### 1.3 前端代码敏感信息检查

**前端不应包含的内容:**

使用 Grep 在前端目录搜索:
- `public/`, `static/`, `assets/`, `dist/`, `build/` 目录
- `*.html`, `*.js` (打包后的文件)

检查模式:
```regex
(api[_-]?key|secret|password|private[_-]?key|token)\s*[:=]
process\.env\.[A-Z_]+(KEY|SECRET|PASSWORD|TOKEN)
```

**前端应该的做法:**
- 所有敏感配置通过后端 API 获取
- 环境变量仅用于公开配置(如 API URL)
- 使用代理转发敏感请求

### 1.4 环境变量配置检查

读取 `.env.example` 或 `.env.template`:
- 检查是否有默认密码/密钥
- 验证敏感字段是否有占位符说明
- 确认 `.env` 在 `.gitignore` 中

## 阶段 2: 后端安全检查 (Critical/High)

### 2.1 SQL 注入检查

使用 Grep 搜索危险模式:

**字符串拼接查询 (最危险):**
```regex
(execute|query|exec|raw)\s*\(\s*[`'"]?\s*SELECT.*\+
(execute|query|exec|raw)\s*\(\s*[`'"]?\s*INSERT.*\+
(execute|query|exec|raw)\s*\(\s*[`'"]?\s*UPDATE.*\+
(execute|query|exec|raw)\s*\(\s*[`'"]?\s*DELETE.*\+
(execute|query|exec|raw)\s*\(\s*f[`'"]SELECT.*\{
```

**模板字符串未参数化:**
```javascript
// JavaScript
`SELECT * FROM users WHERE id = ${userId}`
db.query(`INSERT INTO ... VALUES (${value})`)

// Python
f"SELECT * FROM users WHERE id = {user_id}"
"SELECT * FROM users WHERE name = '%s'" % username

// Java
"SELECT * FROM users WHERE id = " + userId
```

**ORM 的原始查询:**
```regex
\.raw\(
\.execute\(
\.query\(.*WHERE.*\+
sequelize\.query\(
Model\.objects\.raw\(
```

### 2.2 命令注入检查

搜索危险的系统命令执行:

```regex
(exec|eval|system|shell_exec|passthru|popen|proc_open)\s*\(
child_process\.(exec|spawn|execFile)
os\.system\(
subprocess\.(call|run|Popen).*shell\s*=\s*True
Runtime\.getRuntime\(\)\.exec
```

特别关注用户输入直接传入命令:
```javascript
exec(`ping ${userInput}`)
eval(userCode)
```

### 2.3 路径遍历检查

```regex
(readFile|writeFile|createReadStream|unlink|rmdir)\(.*\.\.\/"
fs\.(readFile|writeFile).*req\.(query|params|body)
open\(.*\+.*\)
path\.join\(.*req\.
```

检查是否有路径验证:
- 缺少 `path.normalize()`
- 缺少 `path.resolve()` 后的边界检查
- 直接使用用户输入构造文件路径

### 2.4 不安全的反序列化

```regex
pickle\.loads?\(
unserialize\(
yaml\.load\((?!.*Loader)
JSON\.parse\(.*req\.
ObjectInputStream\.readObject
```

### 2.5 服务端请求伪造 (SSRF)

```regex
(fetch|axios|request|http\.get|urllib)\(.*req\.(query|body|params)
(fetch|axios|request)\(\s*[`'"]?\s*https?:\/\/.*\$\{
```

检查是否有 URL 白名单验证。

## 阶段 3: 前端安全检查 (High)

### 3.1 XSS 跨站脚本检查

**DOM XSS:**
```regex
\.innerHTML\s*=\s*(?!['"`])
\.outerHTML\s*=
document\.write\(
\.insertAdjacentHTML\(
dangerouslySetInnerHTML\s*=\s*\{\{
v-html\s*=\s*[^"']
\[innerHTML\]\s*=\s*[^"']
```

**React 特定:**
```javascript
dangerouslySetInnerHTML={{__html: userInput}}
<div dangerouslySetInnerHTML={{__html: props.content}} />
```

**Vue 特定:**
```html
<div v-html="userInput"></div>
```

**未转义的用户输入:**
```regex
\$\{req\.(query|body|params)\.[a-zA-Z]+\}(?!.*escape|sanitize|DOMPurify)
\{\{.*req\.(query|params)
```

### 3.2 客户端存储安全

```regex
localStorage\.setItem\([^,]+,\s*(password|token|secret|key)
sessionStorage\.setItem\([^,]+,\s*(password|token|secret)
document\.cookie\s*=\s*[^;]*\s*(token|session)(?!.*secure|httponly)
```

检查敏感数据是否存储在:
- `localStorage` (永久,不安全)
- `sessionStorage` (会话级,相对安全)
- Cookie 但缺少 `Secure`, `HttpOnly`, `SameSite` 标志

## 阶段 4: API 安全检查 (High)

### 4.1 认证与授权检查

**缺少认证中间件:**
使用 Grep 搜索路由定义,检查是否所有敏感端点都有认证:

```javascript
// Express
app.get('/api/admin', (req, res) => {  // 缺少认证中间件
app.post('/api/users/:id/delete', async (req, res) => {  // 危险操作无认证

// 正确做法
app.get('/api/admin', authMiddleware, (req, res) => {
```

**JWT 配置错误:**
```regex
jwt\.sign\([^,]+,\s*['\"][^'\"]{1,10}['\"]  // 弱密钥
jwt\.verify\([^,]+,\s*null  // 无验证
algorithm:\s*['"]none['"]  // 危险算法
expiresIn:\s*['"]?\d{4,}[yY]  // 过长有效期
```

**权限提升漏洞:**
检查是否直接使用用户输入的 ID 而不验证权限:
```javascript
// 危险
const userId = req.params.id;
const user = await User.findById(userId);
user.delete();  // 任何人都能删除任意用户

// 应该
if (req.user.id !== userId && !req.user.isAdmin) {
  return res.status(403).json({error: 'Forbidden'});
}
```

### 4.2 Rate Limiting 检查

搜索关键端点是否有速率限制:
- 登录端点 `/login`, `/auth`
- 注册端点 `/register`, `/signup`
- 密码重置 `/reset-password`
- API 端点 `/api/*`

```regex
(express-rate-limit|rate-limiter-flexible|bottleneck)
@RateLimit
@Throttle
```

如果没有找到,报告缺少速率限制。

### 4.3 CORS 配置检查

```regex
Access-Control-Allow-Origin:\s*\*
cors\(\s*\)  // 无配置的 CORS
app\.use\(cors\(\)\)
res\.header\(['"]Access-Control-Allow-Origin['"],\s*['\"]\*['"]
```

检查是否:
- 允许所有源 (`*`)
- 缺少凭证检查
- 生产环境未限制域名

### 4.4 输入验证检查

搜索是否使用验证库:
```regex
(express-validator|joi|yup|zod|class-validator|pydantic|javax\.validation)
```

检查关键端点是否有输入验证:
- 文件上传端点
- 用户输入端点
- 搜索功能

## 阶段 5: 爬虫与 API 防护检查 (High)

### 5.1 爬虫反爬检查

**User-Agent 检查:**
```regex
req\.(headers|header)\[?['"]user-agent['"]
req\.get\(['"]User-Agent['"]
```

验证是否有防爬机制:
- User-Agent 黑名单
- 请求频率限制
- IP 限流
- Captcha 验证

### 5.2 API Key 泄露防护

检查 API 调用是否暴露密钥:

**前端直接调用第三方 API (危险):**
```javascript
// 前端代码中不应该有
fetch('https://api.example.com/data', {
  headers: {
    'X-API-Key': 'sk-xxx'  // 密钥暴露
  }
})
```

**正确做法 - 后端代理:**
```javascript
// 前端只调用自己的后端
fetch('/api/proxy/data')

// 后端代理请求
app.get('/api/proxy/data', async (req, res) => {
  const response = await fetch('https://api.example.com/data', {
    headers: {'X-API-Key': process.env.API_KEY}
  });
})
```

### 5.3 爬虫日志脱敏

检查爬虫代码中的日志记录:
```regex
(console\.log|logger\.(info|debug|warn))\(.*response.*\)
print\(.*json\)
log\.Info\(.*body
```

验证是否脱敏:
- 不记录完整响应体
- 密钥/token 被遮蔽
- 敏感字段被过滤

### 5.4 请求签名验证

检查是否有请求签名机制:
```regex
(hmac|signature|sign|crypto\.createHmac)
req\.(headers|header)\[?['"]x-signature['"]
```

## 阶段 6: 依赖项漏洞扫描 (High)

### 6.1 运行依赖扫描工具

根据项目类型运行:

**Node.js:**
```bash
npm audit --json
pnpm audit --json
yarn audit --json
```

**Python:**
```bash
pip-audit --format json
safety check --json
```

**Java:**
```bash
mvn dependency-check:check
./gradlew dependencyCheckAnalyze
```

**Go:**
```bash
go list -json -m all | nancy sleuth
```

### 6.2 检查过期依赖

```bash
npm outdated
pip list --outdated
```

### 6.3 检查可疑依赖

搜索 package.json / requirements.txt:
- 拼写相似的包名 (typosquatting)
- 下载量异常低的包
- 最近更新时间过久 (>3年)

## 阶段 7: 加密与密码学检查 (Medium)

### 7.1 弱加密算法

```regex
(crypto|hashlib|MessageDigest)\.(MD5|SHA1|DES|RC4)
md5\(
new MD5\(
hash\(['"]md5['"]
algorithm:\s*['"]md5['"]
```

### 7.2 不安全的随机数

```regex
Math\.random\(\).*(?:token|key|secret|password|nonce|salt)
random\.randint\(.*(?:token|key|password)
new Random\(\).*(?:token|key|password)
```

应该使用:
- `crypto.randomBytes()` (Node.js)
- `secrets` module (Python)
- `SecureRandom` (Java)

### 7.3 密码存储检查

```regex
(password|passwd)\s*[:=]\s*hash\(['"]md5['"]
password.*=.*hashlib\.md5
bcrypt\.hash\([^,]+,\s*[1-9]\)  // bcrypt rounds < 10
```

验证密码是否使用强哈希:
- bcrypt (rounds >= 10)
- scrypt
- argon2
- PBKDF2 (iterations >= 100000)

## 阶段 8: 会话管理检查 (Medium)

### 8.1 Session 配置

```regex
session\(\{[^}]*secret:\s*['"][^'"]{1,10}['"]  // 弱 secret
cookie:\s*\{[^}]*secure:\s*false  // 非 HTTPS
cookie:\s*\{[^}]*httpOnly:\s*false  // 可被 JS 访问
cookie:\s*\{[^}]*sameSite:\s*['"]?none['"]?  // CSRF 风险
```

### 8.2 Token 过期检查

```regex
expiresIn:\s*['"]?\d+(y|year)  // token 过期时间过长
maxAge:\s*\d{10,}  // session 过期时间过长
```

## 阶段 9: CSRF 防护检查 (Medium)

### 9.1 状态改变接口检查

搜索 POST/PUT/DELETE 接口:
```regex
app\.(post|put|delete|patch)\(
@(Post|Put|Delete|Patch)Mapping
router\.(post|put|delete)
```

检查是否有 CSRF 保护:
```regex
csrf\(
csurf\(
@CsrfToken
_csrf
```

### 9.2 SameSite Cookie

验证 Cookie 配置:
```javascript
sameSite: 'strict'  // 最安全
sameSite: 'lax'     // 兼容性好
sameSite: 'none'    // 需要配合 secure 使用
```

## 阶段 10: 安全响应头检查 (Medium)

### 10.1 搜索响应头配置

```regex
helmet\(
Content-Security-Policy
X-Frame-Options
X-Content-Type-Options
Strict-Transport-Security
X-XSS-Protection
Referrer-Policy
```

### 10.2 检查缺失的安全头

验证是否配置:
- `Content-Security-Policy` - XSS 防护
- `X-Frame-Options: DENY` - 点击劫持防护
- `X-Content-Type-Options: nosniff` - MIME 类型嗅探防护
- `Strict-Transport-Security` - 强制 HTTPS
- `Referrer-Policy: no-referrer` - 隐私保护

## 阶段 11: 配置与环境检查 (Medium)

### 11.1 Debug 模式检查

```regex
DEBUG\s*=\s*(true|1|yes|on)
ENV\s*=\s*['"]development['"]
app\.debug\s*=\s*True
spring\.devtools\.enabled\s*=\s*true
```

### 11.2 错误信息泄露

```regex
(error|err|exception)\.(stack|message|trace)
console\.error\(.*error\.
res\.json\(.*error\.stack
```

生产环境不应暴露:
- 堆栈跟踪
- 内部路径
- 数据库错误详情

### 11.3 不安全的默认配置

检查数据库配置:
```regex
host:\s*['"]localhost['"].*user:\s*['"]root['"].*password:\s*['"]['"]
user:\s*['"]admin['"].*password:\s*['"]admin['"]
```

## 阶段 12: 文件上传安全检查 (Medium)

### 12.1 文件类型验证

搜索文件上传代码:
```regex
multer\(
upload\.single
req\.files?
@MultipartFile
```

检查是否有:
- MIME 类型验证
- 文件扩展名白名单
- 文件内容验证 (magic number)
- 文件大小限制

### 12.2 文件存储位置

```regex
(uploads|public|static)\/.*\.(php|jsp|asp|exe|sh)
```

验证上传文件不在:
- Web 根目录
- 可执行目录

## 阶段 13: 日志安全检查 (Low)

### 13.1 敏感信息记录

```regex
log\.(info|debug|warn|error)\(.*(password|token|secret|key)
console\.log\(.*(password|token|credit_card)
logger\.(info|debug)\(.*req\.body
```

### 13.2 日志注入

检查是否直接记录用户输入:
```javascript
logger.info(`User ${username} logged in`);  // 如果 username 包含换行符
```

## 阶段 14: DoS 防护检查 (Low)

### 14.1 正则表达式 DoS (ReDoS)

搜索复杂正则:
```regex
\/\(.+\)\+\+
\/\(.+\)\*\+
\/\(.+\)\{.*,.*\}\+
```

### 14.2 资源限制

检查是否有:
- 请求体大小限制
- 文件上传大小限制
- 连接超时设置
- 内存限制

```regex
bodyParser\.\w+\(\{.*limit
express\.json\(\{.*limit
request_body_size
max_file_size
```

---

## 报告生成

将所有发现的问题按以下格式输出:

### 报告结构:

```markdown
# 安全检查报告

生成时间: [时间戳]
扫描模式: [完整/快速/深度]

## 执行摘要
- 总问题数: X
- Critical: X
- High: X
- Medium: X
- Low: X

## Critical 级别问题

### [问题类型]
- **文件**: [文件路径:行号]
- **描述**: [问题详情]
- **风险**: [安全风险说明]
- **修复建议**: [具体修复步骤]

## High 级别问题
...

## Medium 级别问题
...

## Low 级别问题
...

## 安全最佳实践建议
1. ...
2. ...

## 下一步行动
- [ ] 优先修复 Critical 问题
- [ ] 审查 High 级别问题
- [ ] 评估 Medium/Low 问题
```

### 输出文件

将报告写入:
```
./security-report-[时间戳].md
```

同时在控制台输出摘要和 Critical 问题。

---

## 特殊检查规则

### 针对特定框架:

**Express.js:**
- 检查 `helmet()` 中间件
- 验证 `express.json()` 有 limit
- 确认 `cookieParser` 有 secret

**Django:**
- 检查 `ALLOWED_HOSTS`
- 验证 `SECRET_KEY` 强度
- 确认 `DEBUG = False` (生产)
- 检查 `CSRF_COOKIE_SECURE`

**Spring Boot:**
- 检查 `@PreAuthorize` 注解
- 验证 `security.ignored` 配置
- 确认 `server.error.include-stacktrace=never`

**React:**
- 检查 `dangerouslySetInnerHTML` 使用
- 验证环境变量使用 `REACT_APP_` 前缀
- 确认敏感操作不在前端

### 针对特定场景:

**爬虫项目:**
- API keys 必须在服务端
- 代理配置不包含凭证
- 爬取数据存储加密
- 日志脱敏处理

**金融/支付:**
- PCI DSS 合规检查
- 交易日志审计
- 敏感数据加密传输
- 双因素认证

**医疗/健康:**
- HIPAA 合规检查
- 患者数据加密
- 访问审计日志
- 数据保留策略

---

## 工具调用总结

执行此 skill 需要调用:

1. **Glob** - 查找特定文件类型和敏感文件
2. **Grep** - 搜索代码中的安全漏洞模式
3. **Read** - 读取配置文件和依赖清单
4. **Bash** - 运行依赖扫描工具 (npm audit, pip-audit 等)
5. **Write** - 生成安全报告

执行流程:
1. 收集项目信息(语言、框架、目录结构)
2. 按优先级执行各阶段检查
3. 汇总所有发现的问题
4. 生成详细报告
5. 输出修复建议和优先级
