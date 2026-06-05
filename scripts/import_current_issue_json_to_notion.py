#!/usr/bin/env python3
"""Update Notion pages from current Codex issue JSON extracted in Chrome."""

import argparse
import json
import os
import re
import sys
import time
import urllib.parse
from pathlib import Path

from import_csv_to_notion import (
    DEFAULT_STATUS_NAME,
    MAX_RICH_TEXT_CHARS,
    ensure_number_property,
    fetch_database_schema,
    load_dotenv,
    load_existing_pages,
    load_existing_page_state,
    notion_request as base_notion_request,
    property_value,
    resolve_title_property,
)


SECTION_ORDER = {
    "Summary": 10,
    "Validation": 20,
    "Validation Output": 21,
    "Evidence": 30,
    "Attack Path Analysis": 40,
    "Attack Path": 41,
    "Impact": 50,
    "Recommendation": 60,
    "Remediation": 61,
    "Severity Analysis": 70,
}

SUBSECTION_HEADING_ALIASES = {
    "发生可能性": "Likelihood",
    "可能性": "Likelihood",
    "影响程度": "Impact",
    "影响范围": "Impact Scope",
    "假设条件": "Assumptions",
    "前置条件": "Preconditions",
    "控制措施": "Controls",
    "缓解措施": "Controls",
    "现有控制": "Existing Controls",
    "缺失控制": "Missing Controls",
    "盲点": "Blind Spots",
    "限制": "Limitations",
    "修复建议": "Recommendation",
    "建议": "Recommendation",
}

LISTLIKE_SUBSECTIONS = {
    "Assumptions",
    "Preconditions",
    "Controls",
    "Existing Controls",
    "Missing Controls",
    "Blind Spots",
    "Limitations",
}

LANGUAGE_BY_EXTENSION = {
    ".c": "c",
    ".cc": "c++",
    ".cpp": "c++",
    ".h": "c",
    ".hpp": "c++",
    ".go": "go",
    ".java": "java",
    ".js": "javascript",
    ".jsx": "javascript",
    ".json": "json",
    ".kt": "kotlin",
    ".py": "python",
    ".rs": "rust",
    ".sol": "solidity",
    ".toml": "toml",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".yaml": "yaml",
    ".yml": "yaml",
}


def notion_request(method, path, token, payload=None, retries=10):
    delay = 0.75
    last_error = None

    for attempt in range(1, retries + 1):
        try:
            return base_notion_request(method, path, token, payload=payload, retries=3)
        except Exception as error:
            last_error = error
            message = str(error)
            retryable = (
                "EOF" in message or
                "SSL" in message or
                "timed out" in message.lower() or
                "urlopen error" in message or
                "rate_limited" in message or
                "500" in message or
                "502" in message or
                "503" in message or
                "504" in message
            )
            if not retryable or attempt == retries:
                raise
            print(f"Retrying Notion {method} {path} after transient error ({attempt}/{retries})...", flush=True)
            time.sleep(delay)
            delay = min(delay * 1.7, 8)

    raise last_error


def split_text(text):
    text = "" if text is None else str(text)
    if len(text) <= MAX_RICH_TEXT_CHARS:
        return [text]

    chunks = []
    current = []
    current_len = 0

    for line in text.splitlines(keepends=True):
        if current_len + len(line) > MAX_RICH_TEXT_CHARS and current:
            chunks.append("".join(current).rstrip())
            current = []
            current_len = 0

        while len(line) > MAX_RICH_TEXT_CHARS:
            chunks.append(line[:MAX_RICH_TEXT_CHARS])
            line = line[MAX_RICH_TEXT_CHARS:]

        current.append(line)
        current_len += len(line)

    if current:
        chunks.append("".join(current).rstrip())

    return chunks or [""]


def rich_text(text, auto_code=False):
    del auto_code
    return [
        {"type": "text", "text": {"content": chunk}}
        for chunk in split_text("" if text is None else str(text))
    ]


def block(block_type, rich_text_value):
    return {
        "object": "block",
        "type": block_type,
        block_type: {"rich_text": rich_text_value},
    }


def paragraph_blocks(text):
    return [block("paragraph", rich_text(chunk, auto_code=False)) for chunk in split_text(text)]


def heading_block(text, level=2):
    block_type = "heading_3" if level >= 3 else "heading_2"
    return block(block_type, rich_text(text, auto_code=False))


def bulleted_item(text):
    return block("bulleted_list_item", rich_text(text, auto_code=False))


def numbered_item(text):
    return block("numbered_list_item", rich_text(text, auto_code=False))


def numbered_transition(source, label, target):
    item = numbered_item(f"{source} -> {target}")
    if label:
        item["numbered_list_item"]["children"] = [
            block("paragraph", rich_text(f"via: {label}", auto_code=False))
        ]
    return item


def code_language_for_path(path):
    path = str(path or "").replace("…", "")
    match = re.search(r"(\.[A-Za-z0-9+]+)$", path)
    if not match:
        return "plain text"
    return LANGUAGE_BY_EXTENSION.get(match.group(1).lower(), "plain text")


def code_blocks(text, language="plain text"):
    return [
        {
            "object": "block",
            "type": "code",
            "code": {
                "rich_text": rich_text(chunk, auto_code=False),
                "language": language,
            },
        }
        for chunk in split_text(text)
    ]


def quote_block(text):
    return block("quote", rich_text(text, auto_code=False))


def clean_text(text):
    return re.sub(r"\n{3,}", "\n\n", str(text or "").replace("\u00a0", " ")).strip()


def is_codeish_line(line):
    stripped = line.strip()
    if not stripped:
        return False
    if stripped.startswith(("->", "=>", "-->", "{", "}", "[", "]", "|")):
        return True
    if re.match(r"^\d+\s+", stripped):
        return True
    return bool(re.search(r"::|->|=>|\b(val|fun|def|class|const|let|var|import|package)\b|[{}()[\];]|src/|app/|lib/|\.(rs|kt|py|ts|tsx|js|go)\b", stripped))


def looks_like_code_block(text):
    lines = [line for line in str(text or "").splitlines() if line.strip()]
    if len(lines) < 2:
        return False
    codeish = sum(1 for line in lines if is_codeish_line(line))
    return codeish >= max(2, len(lines) // 2)


def normalize_subsection_heading(line):
    line = clean_text(line)
    return SUBSECTION_HEADING_ALIASES.get(line) or SUBSECTION_HEADING_ALIASES.get(line.lower())


def has_subsection_headings(text):
    return any(normalize_subsection_heading(line.strip()) for line in str(text or "").splitlines())


def blocks_from_text(text, prefer_list=False):
    text = clean_text(text)
    if not text:
        return []
    if has_subsection_headings(text):
        return blocks_from_structured_text(text, prefer_list=prefer_list)
    return blocks_from_plain_text(text, prefer_list=prefer_list)


def blocks_from_structured_text(text, prefer_list=False):
    children = []
    buffer = []
    current_heading = None

    def flush_buffer():
        nonlocal buffer
        body = clean_text("\n".join(buffer))
        if body:
            children.extend(blocks_from_plain_text(
                body,
                prefer_list=prefer_list or current_heading in LISTLIKE_SUBSECTIONS,
            ))
        buffer = []

    for raw_line in str(text or "").splitlines():
        line = raw_line.strip()
        heading = normalize_subsection_heading(line)
        if heading:
            flush_buffer()
            current_heading = heading
            children.append(heading_block(heading, level=3))
            continue
        buffer.append(raw_line)

    flush_buffer()
    return children


def blocks_from_plain_text(text, prefer_list=False):
    text = clean_text(text)
    if not text:
        return []

    children = []
    for part in re.split(r"\n\s*\n", text):
        part = clean_text(part)
        if not part:
            continue

        lines = [line.strip() for line in part.splitlines() if line.strip()]
        bullet_lines = [re.sub(r"^[-*•□☑☐✅✓]\s*", "", line).strip() for line in lines]
        numbered_lines = [re.sub(r"^\d+[.)]\s*", "", line).strip() for line in lines]

        if prefer_list:
            children.extend(bulleted_item(line) for line in bullet_lines if line)
        elif looks_like_code_block(part):
            children.extend(code_blocks(part))
        elif len(lines) > 1 and all(re.match(r"^[-*•□☑☐✅✓]\s+", line) for line in lines):
            children.extend(bulleted_item(line) for line in bullet_lines)
        elif len(lines) > 1 and all(re.match(r"^\d+[.)]\s+", line) for line in lines):
            children.extend(numbered_item(line) for line in numbered_lines)
        else:
            children.extend(paragraph_blocks(part))

    return children


def is_evidence_path(line):
    return bool(re.search(
        r"(^|[.…])[\w./-]+\.(rs|kt|java|py|go|ts|tsx|js|jsx|sol|c|cc|cpp|h|hpp|toml|ya?ml|json)$",
        line.strip(),
        re.IGNORECASE,
    ))


def render_evidence_section(text):
    text = clean_text(text)
    if not text:
        return []

    groups = []
    current_path = ""
    current_lines = []
    pending_number = None

    def flush_pending_number():
        nonlocal pending_number
        if pending_number is not None:
            current_lines.append(f"{int(pending_number):>4}")
            pending_number = None

    def flush_group():
        flush_pending_number()
        if current_path or current_lines:
            groups.append((current_path, current_lines.copy()))
        current_lines.clear()

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        if is_evidence_path(line):
            flush_group()
            current_path = line
            pending_number = None
            continue

        if re.fullmatch(r"\d{1,6}", line):
            if pending_number is not None:
                current_lines.append(f"{int(pending_number):>4}")
            pending_number = line
            continue

        if pending_number is not None:
            current_lines.append(f"{int(pending_number):>4}  {line}")
            pending_number = None
        else:
            current_lines.append(line)

    flush_group()

    if not groups:
        return blocks_from_text(text)

    children = []
    for path, lines in groups:
        if path:
            children.append(heading_block(path, level=3))
        if lines:
            children.extend(render_evidence_code_chunks(path, lines))

    return children


def parse_evidence_code_records(lines):
    records = []
    for raw_line in lines:
        line = str(raw_line or "").rstrip()
        blank_line_match = re.fullmatch(r"\s*(\d{1,6})\s*", line)
        if blank_line_match:
            records.append({"line": int(blank_line_match.group(1)), "code": ""})
            continue
        match = re.match(r"\s*(\d{1,6})(?:\s{2,}|\s+)(.*)$", line)
        if match:
            records.append({"line": int(match.group(1)), "code": match.group(2)})
        else:
            records.append({"line": None, "code": line})
    return records


def split_evidence_code_records(records):
    chunks = []
    current = []
    previous_number = None

    for record in records:
        line_number = record.get("line")
        starts_new_chunk = (
            current and
            line_number is not None and
            previous_number is not None and
            line_number > previous_number + 1
        )
        if starts_new_chunk:
            chunks.append(current)
            current = []
        current.append(record)
        if line_number is not None:
            previous_number = line_number

    if current:
        chunks.append(current)
    return chunks


def line_range_label(records):
    numbers = [record["line"] for record in records if record.get("line") is not None]
    if not numbers:
        return ""
    if min(numbers) == max(numbers):
        return f"Line {min(numbers)}"
    return f"Lines {min(numbers)}-{max(numbers)}"


def reindent_brace_code(codes):
    output = []
    indent = 0

    for code in codes:
        stripped = code.strip()
        if not stripped:
            output.append("")
            continue

        leading_closes = re.match(r"^[})\]]+", stripped)
        close_count = len(leading_closes.group(0)) if leading_closes else 0
        indent = max(indent - close_count, 0)
        output.append("  " * indent + stripped)

        remainder = stripped[close_count:]
        delta = (
            remainder.count("{") + remainder.count("(") + remainder.count("[") -
            remainder.count("}") - remainder.count(")") - remainder.count("]")
        )
        indent = max(indent + delta, 0)

    return output


def format_evidence_code(records, language):
    codes = [record.get("code", "") for record in records]
    if language not in {"plain text", "python"} and not any(code.startswith((" ", "\t")) for code in codes):
        codes = reindent_brace_code(codes)
    return "\n".join(codes).rstrip()


def render_evidence_code_chunks(path, lines):
    language = code_language_for_path(path)
    records = parse_evidence_code_records(lines)
    children = []
    for chunk in split_evidence_code_records(records):
        label = line_range_label(chunk)
        if label:
            children.append(block("paragraph", rich_text(label, auto_code=False)))
        code = format_evidence_code(chunk, language)
        if code:
            children.extend(code_blocks(code, language=language))
    return children


def comments_for_path(comments, path, code_lines=None):
    if not comments:
        return []

    normalized_path = path.replace("…", "").lstrip("./")
    available_lines = line_numbers_from_code_lines(code_lines or [])
    matched = []
    for comment in comments:
        comment_path = str(comment.get("file") or "").replace("…", "").lstrip("./")
        comment_line = clean_text(comment.get("line"))
        if (
            comment_path and
            (normalized_path.endswith(comment_path) or comment_path.endswith(normalized_path) or comment_path == normalized_path)
        ):
            matched.append(comment)
        elif not comment_path and comment_line and comment_line in available_lines:
            matched.append(comment)
    return matched


def line_numbers_from_code_lines(lines):
    numbers = set()
    for line in lines:
        match = re.match(r"\s*(\d{1,6})(?:\s|$)", line)
        if match:
            numbers.add(match.group(1))
    return numbers


def render_review_comment(comment):
    line = clean_text(comment.get("line"))
    text = clean_text(comment.get("text"))
    if line:
        return quote_block(f"Line {line}: {text}")
    return quote_block(text)


def render_evidence_section_with_comments(text, comments):
    text = clean_text(text)
    comments = dedupe_comments(comments or [])
    if not comments:
        return render_evidence_section(text)

    groups = []
    current_path = ""
    current_lines = []
    pending_number = None

    def flush_pending_number():
        nonlocal pending_number
        if pending_number is not None:
            current_lines.append(f"{int(pending_number):>4}")
            pending_number = None

    def flush_group():
        flush_pending_number()
        if current_path or current_lines:
            groups.append((current_path, current_lines.copy()))
        current_lines.clear()

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        if is_evidence_path(line):
            flush_group()
            current_path = line
            pending_number = None
            continue

        if re.fullmatch(r"\d{1,6}", line):
            if pending_number is not None:
                current_lines.append(f"{int(pending_number):>4}")
            pending_number = line
            continue

        if pending_number is not None:
            current_lines.append(f"{int(pending_number):>4}  {line}")
            pending_number = None
        else:
            current_lines.append(line)

    flush_group()

    if not groups:
        children = []
        children.extend(render_review_comment(comment) for comment in comments)
        children.extend(blocks_from_text(text))
        return children

    children = []
    rendered_comment_ids = set()
    for path, lines in groups:
        if path:
            children.append(heading_block(path, level=3))

        path_comments = comments_for_path(comments, path, lines)
        for comment in path_comments:
            rendered_comment_ids.add(id(comment))
            children.append(render_review_comment(comment))

        if lines:
            children.extend(render_evidence_code_chunks(path, lines))

    for comment in comments:
        if id(comment) not in rendered_comment_ids:
            children.append(render_review_comment(comment))

    return children


def dedupe_comments(comments):
    seen = set()
    deduped = []
    for comment in comments:
        key = (clean_text(comment.get("line")), clean_text(comment.get("text")).lower())
        if key in seen:
            continue
        seen.add(key)
        deduped.append(comment)
    return deduped


def split_attack_path_flow(line):
    if "-->" not in line:
        return []

    parts = re.split(r"\s*--(.*?)-->\s*", line.strip())
    if len(parts) < 3:
        return []

    nodes = [clean_text(part) for part in parts[0::2]]
    labels = [clean_text(part) for part in parts[1::2]]
    transitions = []
    for index, label in enumerate(labels):
        source = nodes[index] if index < len(nodes) else ""
        target = nodes[index + 1] if index + 1 < len(nodes) else ""
        if source and target:
            transitions.append((source, label, target))

    return transitions


def render_attack_path_section(text):
    text = clean_text(text)
    if not text:
        return []

    parts = [clean_text(part) for part in re.split(r"\n\s*\n", text) if clean_text(part)]
    if not parts:
        return []

    children = []
    transitions = split_attack_path_flow(parts[0])
    if transitions:
        children.append(heading_block("Flow", level=3))
        for source, label, target in transitions:
            children.append(numbered_transition(source, label, target))
        parts = parts[1:]

    for part in parts:
        children.extend(blocks_from_text(part))

    return children


def normalize_section_heading(heading):
    heading = clean_text(heading)
    aliases = {
        "概要": "Summary",
        "summary": "Summary",
        "验证": "Validation",
        "validation": "Validation",
        "验证输出结果": "Validation Output",
        "validation output": "Validation Output",
        "证据": "Evidence",
        "evidence": "Evidence",
        "路径": "Attack Path",
        "攻击路径分析": "Attack Path Analysis",
        "attack path": "Attack Path",
        "attack path analysis": "Attack Path Analysis",
        "严重程度": "Severity Analysis",
        "severity": "Severity Analysis",
        "impact": "Impact",
        "影响": "Impact",
        "recommendation": "Recommendation",
        "remediation": "Remediation",
        "修复建议": "Recommendation",
    }
    return aliases.get(heading.lower(), aliases.get(heading, heading))


def section_sort_key(section):
    heading = normalize_section_heading(section.get("heading") or section.get("source_heading") or "")
    return SECTION_ORDER.get(heading, 100)


def render_sections(finding):
    sections = finding.get("sections") or []
    if not sections:
        return []

    children = []
    seen = set()
    for section in sorted(sections, key=section_sort_key):
        heading = normalize_section_heading(section.get("heading") or section.get("source_heading") or "Details")
        text = clean_text(section.get("text"))
        if not text:
            continue
        dedupe_key = (heading, text)
        if dedupe_key in seen:
            continue
        seen.add(dedupe_key)

        children.append(heading_block(heading, level=2))
        if heading == "Evidence":
            children.extend(render_evidence_section_with_comments(text, finding.get("evidence_comments") or []))
        elif heading == "Attack Path":
            children.extend(render_attack_path_section(text))
        elif heading in {"Validation", "Validation Output"}:
            children.extend(blocks_from_text(text, prefer_list=True))
        else:
            children.extend(blocks_from_text(text))

    return children


def render_segments(finding):
    segments = finding.get("segments") or []
    if not segments:
        return []

    children = []
    seen = set()
    for segment in segments:
        text = clean_text(segment.get("text"))
        if not text:
            continue
        key = (segment.get("type"), text)
        if key in seen:
            continue
        seen.add(key)

        segment_type = segment.get("type")
        if segment_type == "heading":
            children.append(heading_block(normalize_section_heading(text), level=segment.get("level", 2)))
        elif segment_type == "code":
            children.extend(code_blocks(text))
        elif segment_type == "list_item":
            children.append(bulleted_item(text))
        elif segment_type == "quote":
            children.append(quote_block(text))
        else:
            children.extend(blocks_from_text(text))

    return children


def render_code_blocks(finding):
    blocks = []
    seen = set()
    for item in finding.get("code_blocks") or []:
        text = clean_text(item.get("text") if isinstance(item, dict) else item)
        if not text or text in seen:
            continue
        seen.add(text)
        blocks.extend(code_blocks(text))
    return blocks


def metadata_items(finding):
    pairs = [
        ("Severity", finding.get("security_level")),
        ("Repository", finding.get("repository")),
        ("Commit", finding.get("commit_text") or finding.get("commit_hash")),
        ("Operator", finding.get("operator")),
        ("Finding URL", finding.get("finding_url")),
        ("PR Link", finding.get("pr_link")),
        ("Extracted At", finding.get("extracted_at")),
    ]
    return [f"{label}: {value}" for label, value in pairs if value]


def list_child_block_ids(token, page_id):
    block_ids = []
    cursor = None

    while True:
        path = f"blocks/{page_id}/children?page_size=100"
        if cursor:
            path += f"&start_cursor={urllib.parse.quote(cursor)}"

        result = notion_request("GET", path, token)
        for block_item in result.get("results", []):
            if not block_item.get("archived"):
                block_ids.append(block_item["id"])

        if not result.get("has_more"):
            return block_ids

        cursor = result.get("next_cursor")


def append_children(token, page_id, children):
    total_batches = max(1, (len(children) + 99) // 100)
    for batch_index, start in enumerate(range(0, len(children), 100), start=1):
        print(f"Appending Notion block batch {batch_index}/{total_batches}...", flush=True)
        notion_request(
            "PATCH",
            f"blocks/{page_id}/children",
            token,
            {"children": children[start : start + 100]},
        )
        time.sleep(0.2)


def replace_children(token, page_id, children):
    block_ids = list_child_block_ids(token, page_id)
    if block_ids:
        print(f"Archiving {len(block_ids)} existing Notion blocks...", flush=True)

    for index, block_id in enumerate(block_ids, start=1):
        notion_request("PATCH", f"blocks/{block_id}", token, {"archived": True})
        if index % 20 == 0:
            print(f"Archived {index}/{len(block_ids)} blocks...", flush=True)
        time.sleep(0.08)

    append_children(token, page_id, children)


def build_children(finding):
    children = render_sections(finding)

    if not children:
        children = render_segments(finding)

    if not children and finding.get("raw_text"):
        children = blocks_from_text(finding.get("raw_text"))

    has_evidence = any(
        normalize_section_heading(section.get("heading")) == "Evidence"
        for section in finding.get("sections") or []
    )
    code = [] if has_evidence else render_code_blocks(finding)
    if code:
        if not has_evidence:
            children.append(heading_block("Evidence", level=2))
        children.extend(code)

    meta = metadata_items(finding) if args_include_metadata() else []
    if meta:
        children.append(heading_block("Codex Metadata", level=2))
        children.extend(bulleted_item(item) for item in meta)

    return children or paragraph_blocks("No issue detail text was extracted.")


def args_include_metadata():
    return os.environ.get("NOTION_INCLUDE_CODEX_METADATA", "").strip().lower() in {"1", "true", "yes"}


def order_number(finding, index, args):
    if args.no_order_property:
        return None

    for key in ("order", "list_order", "list_index"):
        value = finding.get(key)
        if value in (None, ""):
            continue
        try:
            return int(value)
        except (TypeError, ValueError):
            continue

    return index if args.write_order else None


def display_severity(finding, default_level):
    level = clean_text(finding.get("security_level") or finding.get("severity") or default_level)
    if not level:
        return default_level
    return level[:1].upper() + level[1:].lower()


def page_title(finding, args):
    title = clean_text(finding.get("title") or finding.get("detail_title") or "Untitled Finding")
    if title.startswith("["):
        return title[:200]
    prefix = args.project or clean_text(finding.get("project")) or "Finding"
    return f"[{prefix}] {title}"[:200]


def candidate_titles(finding, args):
    title = clean_text(finding.get("title") or finding.get("detail_title") or "")
    candidates = [page_title(finding, args)]
    if title:
        candidates.append(title)
    for level in ("Critical", "High", "Medium", "Low"):
        candidates.append(f"[{level}] {title}")
    return [candidate for candidate in candidates if candidate]


def build_properties(finding, schema, args, order_number=None):
    title_property = resolve_title_property(schema)
    properties = {
        title_property: {
            "title": [
                {
                    "type": "text",
                    "text": {"content": page_title(finding, args)},
                }
            ]
        }
    }

    desired = {
        args.security_property: display_severity(finding, args.default_security_level),
        args.status_property: args.status,
        args.project_property: args.project or finding.get("project"),
        args.attachment_property: finding.get("finding_url"),
        args.pr_property: finding.get("pr_link"),
    }
    if order_number is not None and not args.no_order_property:
        desired[args.order_property] = order_number

    if args.assigner_id:
        desired[args.assigner_property] = args.assigner_id

    for name, value in desired.items():
        prop = schema.get(name)
        if not prop:
            continue
        converted = property_value(prop.get("type"), value)
        if converted is not None:
            properties[name] = converted

    return properties


def create_page(token, database_id, finding, schema, args, order_number=None):
    children = build_children(finding)
    payload = {
        "parent": {"database_id": database_id},
        "properties": build_properties(finding, schema, args, order_number),
        "children": children[:100],
    }
    result = notion_request("POST", "pages", token, payload)
    if len(children) > 100:
        append_children(token, result["id"], children[100:])
    return result


def update_page(token, page_id, finding, schema, args, order_number=None):
    notion_request(
        "PATCH",
        f"pages/{page_id}",
        token,
        {"properties": build_properties(finding, schema, args, order_number)},
    )
    replace_children(token, page_id, build_children(finding))


def latest_json_candidate():
    candidates = []
    for directory in [Path.cwd(), Path.home() / "Downloads"]:
        candidates.extend(directory.glob("codex-current-issue*.json"))
    return max(candidates, key=lambda path: path.stat().st_mtime) if candidates else None


def load_findings(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, list):
        return data
    if isinstance(data, dict) and isinstance(data.get("findings"), list):
        return data["findings"]
    if isinstance(data, dict):
        return [data]
    raise RuntimeError("JSON must be one issue object, a list of issue objects, or an object with a findings list.")


def parse_args():
    parser = argparse.ArgumentParser(description="Import current Codex issue detail JSON into Notion.")
    parser.add_argument("--json", default=os.environ.get("CURRENT_ISSUE_JSON"), help="JSON file path. Defaults to latest codex-current-issue*.json.")
    parser.add_argument("--database-id", default=os.environ.get("NOTION_DATABASE_ID") or os.environ.get("DATABASE_ID"))
    parser.add_argument("--project", default=os.environ.get("NOTION_PROJECT", "Pocket Node"))
    parser.add_argument("--status", default=os.environ.get("NOTION_STATUS", DEFAULT_STATUS_NAME))
    parser.add_argument("--default-security-level", default=os.environ.get("DEFAULT_SECURITY_LEVEL", "High"))
    parser.add_argument("--assigner-id", default=os.environ.get("NOTION_ASSIGNER_ID"))
    parser.add_argument("--security-property", default=os.environ.get("NOTION_SECURITY_PROPERTY", "Security Level"))
    parser.add_argument("--assigner-property", default=os.environ.get("NOTION_ASSIGNER_PROPERTY", "Assigner"))
    parser.add_argument("--attachment-property", default=os.environ.get("NOTION_ATTACHMENT_PROPERTY", "Description Attachment"))
    parser.add_argument("--pr-property", default=os.environ.get("NOTION_PR_PROPERTY", "PR link"))
    parser.add_argument("--project-property", default=os.environ.get("NOTION_PROJECT_PROPERTY", "Project"))
    parser.add_argument("--status-property", default=os.environ.get("NOTION_STATUS_PROPERTY", "Status"))
    parser.add_argument("--order-property", default=os.environ.get("NOTION_ORDER_PROPERTY", "Order"))
    parser.add_argument("--no-order-property", action="store_true", help="Do not create/update the Notion order number property.")
    parser.add_argument("--write-order", action="store_true", help="Write Order from this JSON file's sequence when findings do not include an explicit order.")
    parser.add_argument("--rewrite-order", action="store_true", help="Rewrite Order from explicit JSON order or JSON sequence instead of preserving existing Order values.")
    parser.add_argument("--create-missing", action="store_true", help="Create a Notion page if no existing title matches.")
    parser.add_argument("--dry-run", action="store_true")
    return parser.parse_args()


def main():
    load_dotenv()
    args = parse_args()
    token = os.environ.get("NOTION_TOKEN")
    json_path = Path(args.json) if args.json else latest_json_candidate()

    if not token:
        raise RuntimeError("Missing NOTION_TOKEN in .env.")
    if not args.database_id:
        raise RuntimeError("Missing NOTION_DATABASE_ID in .env.")
    if not json_path:
        raise RuntimeError("Missing --json/CURRENT_ISSUE_JSON and no codex-current-issue*.json found.")

    findings = load_findings(json_path)
    print(f"Loaded {len(findings)} issue(s) from {json_path}", flush=True)

    if args.dry_run:
        for index, finding in enumerate(findings, start=1):
            sections = [normalize_section_heading(section.get("heading")) for section in finding.get("sections") or []]
            order = order_number(finding, index, args)
            print(json.dumps({
                "notion_title": page_title(finding, args),
                "security_level": display_severity(finding, args.default_security_level),
                "sections": sections,
                "code_blocks": len(finding.get("code_blocks") or []),
                "raw_text_chars": len(finding.get("raw_text") or ""),
                "order": order,
            }, ensure_ascii=False), flush=True)
        return

    schema = fetch_database_schema(token, args.database_id)
    input_order_numbers = [order_number(finding, index, args) for index, finding in enumerate(findings, start=1)]
    if (
        not args.no_order_property and
        (args.create_missing or args.rewrite_order or any(value is not None for value in input_order_numbers))
    ):
        schema = ensure_number_property(token, args.database_id, schema, args.order_property)
    title_property = resolve_title_property(schema)
    existing_pages, existing_orders, max_order = load_existing_page_state(
        token,
        args.database_id,
        title_property,
        None if args.no_order_property else args.order_property,
    )
    print(f"Found {len(existing_pages)} existing Notion pages", flush=True)

    created = 0
    updated = 0
    skipped = 0

    for index, finding in enumerate(findings, start=1):
        page_id = None
        for title in candidate_titles(finding, args):
            page_id = existing_pages.get(title)
            if page_id:
                break

        title = page_title(finding, args)
        order = None
        if not args.no_order_property:
            existing_order = existing_orders.get(title)
            input_order = input_order_numbers[index - 1]
            if args.rewrite_order:
                order = input_order if input_order is not None else index
            elif page_id is None and args.create_missing:
                max_order += 1
                order = max_order
            elif existing_order is None and input_order is not None:
                order = input_order
        try:
            if page_id:
                update_page(token, page_id, finding, schema, args, order)
                print(f"UPDATED: {title}", flush=True)
                updated += 1
            elif args.create_missing:
                result = create_page(token, args.database_id, finding, schema, args, order)
                existing_pages[title] = result["id"]
                if order is not None:
                    existing_orders[title] = order
                print(f"CREATED: {result.get('url')}", flush=True)
                created += 1
            else:
                print(f"SKIPPED MISSING: {title} (use --create-missing to create it)", flush=True)
                skipped += 1
            time.sleep(0.35)
        except Exception as error:
            print(f"ERROR: {title}", flush=True)
            print(error, flush=True)

    print(f"Done. Created {created}, updated {updated}, skipped {skipped}.", flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"ERROR: {error}", file=sys.stderr)
        raise SystemExit(1)
