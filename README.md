# Codex Findings Notion Importer

把 Codex Security 网页里的 findings 导出为 JSON/CSV，并写入 Notion 数据库。当前方案刻意避开自动登录 ChatGPT/Codex：网页内容由你在已登录的 Chrome DevTools Console 里导出，Notion 写入由本地 Python 脚本完成。

## 项目结构

```text
scripts/
  extract_all_codex_issues_in_browser.js       # 从左侧 issue 列表批量导出详情 JSON
  extract_current_codex_issue_in_browser.js    # 只导出当前打开的单条 issue 详情 JSON
  import_csv_to_notion.py                      # 用 Codex CSV 初始化/更新 Notion 表格属性
  import_current_issue_json_to_notion.py       # 把详情 JSON 渲染进 Notion 页面正文
```

## 1. 准备环境

```bash
cd /Users/sunchengzhu/learn/codex-findings-notion-importer
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

`requirements.txt` 目前没有第三方依赖，保留它只是为了让初始化命令稳定。

## 2. 配置 Notion

复制示例配置：

```bash
cp .env.example .env
```

编辑 `.env`，至少填：

```bash
NOTION_TOKEN=secret_xxx
NOTION_DATABASE_ID=你的 Notion 数据库 ID
NOTION_PROJECT=Pocket Node
```

Notion integration 需要：

- `读取内容`
- `插入内容`
- `更新内容`
- 把目标 Notion 数据库页面添加到 integration 的内容访问权限里

## 3. 首次导入：先用 CSV 建列表

Codex 网页自带 CSV 导出，CSV 信息不够完整，但适合先创建 Notion 表格行、属性和 `Order` 顺序。

1. 用你平时的 Chrome 打开 Codex Security findings 页面。
2. 点击网页里的导出/下载按钮，下载 CSV。
3. 先 dry-run：

```bash
source .venv/bin/activate
python scripts/import_csv_to_notion.py \
  --csv /Users/sunchengzhu/Downloads/codex-security-findings-xxxx.csv \
  --dry-run
```

4. 确认标题和顺序正确后正式导入：

```bash
python scripts/import_csv_to_notion.py \
  --csv /Users/sunchengzhu/Downloads/codex-security-findings-xxxx.csv
```

## 4. 批量补全详情正文

CSV 缺少完整 issue 详情，所以正文要用浏览器 Console 导出。

1. 用普通 Chrome 打开 Codex Security findings 页面。
2. 确认左侧 issue 列表和右侧详情区域都可见。
3. 打开 Chrome DevTools Console。
4. 如果 Console 禁止粘贴，先输入：

```text
allow pasting
```

5. 把批量脚本复制到剪贴板：

```bash
pbcopy < scripts/extract_all_codex_issues_in_browser.js
```

6. 粘贴到 Console，回车运行。
7. 浏览器会下载 `codex-all-issues-*.json`，同时尝试复制 JSON 到剪贴板。
8. 先 dry-run：

```bash
python scripts/import_current_issue_json_to_notion.py \
  --json /Users/sunchengzhu/Downloads/codex-all-issues-xxxx.json \
  --dry-run
```

检查每条输出里至少有：

- `Summary`
- `Validation`
- `Evidence`
- `Attack Path Analysis`
- `Attack Path`

9. 正式写入 Notion：

```bash
python scripts/import_current_issue_json_to_notion.py \
  --json /Users/sunchengzhu/Downloads/codex-all-issues-xxxx.json
```

## 5. 追加或修复单条 issue

当只新增一条 issue，或者某条详情抓取不完整时，用单条脚本。

1. 在 Chrome 里打开那一条 Codex Security finding 详情页。
2. 打开 DevTools Console。
3. 复制脚本：

```bash
pbcopy < scripts/extract_current_codex_issue_in_browser.js
```

4. 粘贴到 Console，回车运行。
5. 浏览器会下载 `codex-current-issue-*.json`。
6. dry-run：

```bash
python scripts/import_current_issue_json_to_notion.py \
  --json /Users/sunchengzhu/Downloads/codex-current-issue-xxxx.json \
  --dry-run
```

7. 正式写入：

```bash
python scripts/import_current_issue_json_to_notion.py \
  --json /Users/sunchengzhu/Downloads/codex-current-issue-xxxx.json \
  --create-missing
```

`--create-missing` 用于新增页面。已有同名页面会更新正文，不会重建新页面。

## 6. Notion 页面格式

详情导入会把正文渲染为高可读性 Notion blocks：

- `Summary`、`Validation`、`Evidence`、`Attack Path Analysis`、`Attack Path`
- `Evidence` 按文件分组，review comment 用 quote 展示
- 代码块按文件后缀设置语言，例如 Kotlin、Rust、YAML、TypeScript
- 中文分析小标题会翻译成英文三级标题：
  - `发生可能性` -> `Likelihood`
  - `影响程度` -> `Impact`
  - `假设条件` -> `Assumptions`
  - `控制措施` -> `Controls`
  - `盲点` -> `Blind Spots`
- 普通正文、列表、引用不自动标记 inline code；只有 Evidence 里的真实代码使用 code block
- 默认不写 `Codex Metadata` 到正文；来源链接保存在 Notion 属性里

## 7. 顺序规则

脚本维护 Notion 数据库里的 `Order` 数字字段：

- CSV 导入会按 CSV 行顺序给没有序号的页面写入 `Order`
- 批量网页详情 JSON 会保存左侧列表顺序
- 已有页面如果已经有 `Order`，默认保留原序号
- 追加新 issue 时，新页面自动使用当前最大 `Order + 1`
- 如果要按某个完整导出文件强制重排所有页面，导入时加：

```bash
--rewrite-order
```

Notion 表格视图里按 `Order` 升序排序，就会和 Codex 网页左侧顺序一致。

## 8. 常用命令

复制批量导出脚本：

```bash
pbcopy < scripts/extract_all_codex_issues_in_browser.js
```

复制单条导出脚本：

```bash
pbcopy < scripts/extract_current_codex_issue_in_browser.js
```

CSV 初始化：

```bash
python scripts/import_csv_to_notion.py --csv /path/to/codex-security-findings.csv
```

详情导入：

```bash
python scripts/import_current_issue_json_to_notion.py --json /path/to/codex-all-issues.json
```

强制按输入文件重排：

```bash
python scripts/import_current_issue_json_to_notion.py \
  --json /path/to/codex-all-issues.json \
  --rewrite-order
```

## 9. 故障处理

- **Cloudflare 真人验证过不了**：不要用自动浏览器。用普通 Chrome 登录后，在 DevTools Console 里跑导出脚本。
- **Console 不能粘贴**：输入 `allow pasting` 后回车。
- **批量 JSON 少了 issue**：通常是页面切换太快或左侧列表不可见。放大窗口、把 DevTools dock 到底部后重跑。
- **Notion 写入慢**：正常。脚本需要归档旧 blocks，再分批写新 blocks；Notion API 还可能临时 SSL/EOF 重试。
- **某页正文半截**：重新导出单条 `codex-current-issue-*.json`，再用单条导入命令更新该页。
- **表格顺序不对**：确认 `Order` 列存在，并在 Notion 表格视图按 `Order` 升序排序。

## 10. Notion 字段

默认字段名：

- `名称` 或 `Title`
- `Security Level`
- `Assigner`
- `Description Attachment`
- `PR link`
- `Project`
- `Status`
- `Order`

如果数据库字段不同，在 `.env` 里用对应 `NOTION_*_PROPERTY` 覆盖。
