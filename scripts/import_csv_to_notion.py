#!/usr/bin/env python3
"""
Import an exported Codex Security findings CSV into the configured Notion
database. This avoids automating the ChatGPT/Codex web UI, which can trigger
Cloudflare human verification loops.
"""

import argparse
import csv
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path


NOTION_VERSION = "2022-06-28"
MAX_RICH_TEXT_CHARS = 1900
DEFAULT_STATUS_NAME = "Pending"


def load_dotenv(path=".env"):
    env_path = Path(path)
    if not env_path.exists():
        return

    with env_path.open(encoding="utf-8") as env_file:
        for line in env_file:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def notion_request(method, path, token, payload=None, retries=3):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Notion-Version": NOTION_VERSION,
    }

    for attempt in range(retries):
        request = urllib.request.Request(
            f"https://api.notion.com/v1/{path}",
            data=data,
            headers=headers,
            method=method,
        )

        try:
            with urllib.request.urlopen(request, timeout=18) as response:
                body = response.read().decode("utf-8")
                return json.loads(body) if body else {}
        except urllib.error.HTTPError as error:
            message = error.read().decode("utf-8")
            if error.code == 429 and attempt + 1 < retries:
                time.sleep(2 ** attempt)
                continue
            raise RuntimeError(f"Notion API {method} {path} failed: {message}") from error
        except (TimeoutError, urllib.error.URLError):
            if attempt + 1 == retries:
                raise
            time.sleep(2 ** attempt)

    raise RuntimeError(f"Notion API {method} {path} failed after retries")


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


def rich_text(text):
    chunks = split_text("" if text is None else str(text))
    return [{"type": "text", "text": {"content": chunk}} for chunk in chunks]


def paragraph_blocks(text):
    return [
        {
            "object": "block",
            "type": "paragraph",
            "paragraph": {"rich_text": rich_text(chunk)},
        }
        for chunk in split_text(text)
    ]


def heading_block(text):
    return {
        "object": "block",
        "type": "heading_2",
        "heading_2": {"rich_text": rich_text(text[:MAX_RICH_TEXT_CHARS])},
    }


def field_blocks(label, value):
    if value in (None, ""):
        return []
    return [heading_block(label), *paragraph_blocks(value)]


def normalized_key(name):
    return re.sub(r"[^a-z0-9]+", "_", (name or "").strip().lower()).strip("_")


def normalize_row(row):
    return {normalized_key(key): value for key, value in row.items()}


def row_value(row, *names, default=""):
    normalized = normalize_row(row)
    for name in names:
        value = normalized.get(normalized_key(name))
        if value not in (None, ""):
            return str(value).strip()
    return default


def display_severity(row, default_level):
    severity = row_value(row, "severity", "security", "security_level", default=default_level)
    severity = severity.strip()
    if not severity:
        return default_level
    return severity[:1].upper() + severity[1:].lower()


def row_title(row):
    return row_value(row, "title", "finding", "name", "issue", default="Untitled Finding")


def page_title(row, args):
    prefix = args.project or row_value(row, "project", default="Finding")
    return f"[{prefix}] {row_title(row)}"[:200]


def infer_pr_link(row):
    explicit = row_value(row, "pr_link", "pull_request", "pull_request_url", "github_pr")
    if explicit:
        return explicit

    haystack = "\n".join(str(value or "") for value in row.values())
    match = re.search(r"https://github\.com/[^\s)]+/[^\s)]+/pull/\d+", haystack)
    return match.group(0) if match else ""


def finding_url(row):
    return row_value(row, "finding_url", "url", "codex_url", "link")


def repository(row):
    return row_value(row, "repository", "repo")


def repository_url(row):
    return row_value(row, "repository_url", "repo_url")


def children_from_row(row, args):
    fields = [
        ("Summary", row_value(row, "description", "summary", "details")),
        ("Severity", display_severity(row, args.default_security_level)),
        ("Codex Status", row_value(row, "status", "codex_status")),
        ("Repository", repository(row)),
        ("Repository URL", repository_url(row)),
        ("Title", row_title(row)),
        ("Finding URL", finding_url(row)),
        ("Relevant Paths", row_value(row, "relevant_paths", "paths", "path")),
        ("Commit Hash", row_value(row, "commit_hash", "commit", "sha")),
        ("Committed At", row_value(row, "committed_at", "commit_date")),
        ("Detected At", row_value(row, "detected_at", "created_at")),
        ("Author Email", row_value(row, "author_email")),
        ("Assignee Name", row_value(row, "assignee_name", "assignee")),
        ("Assignee Email", row_value(row, "assignee_email")),
        ("Has Patch", row_value(row, "has_patch")),
        ("Configured Scan ID", row_value(row, "configured_scan_id", "scan_id")),
        ("Resolution Reason", row_value(row, "resolution_reason")),
    ]

    children = [heading_block(f"PoC: {row_title(row)}")]
    for label, value in fields:
        children.extend(field_blocks(label, value))

    used = {normalized_key(label) for _, label in [
        ("", "description"), ("", "summary"), ("", "details"), ("", "severity"),
        ("", "security"), ("", "security_level"), ("", "status"), ("", "codex_status"),
        ("", "repository"), ("", "repo"), ("", "repository_url"), ("", "repo_url"),
        ("", "title"), ("", "finding"), ("", "name"), ("", "issue"), ("", "finding_url"),
        ("", "url"), ("", "codex_url"), ("", "link"), ("", "relevant_paths"),
        ("", "paths"), ("", "path"), ("", "commit_hash"), ("", "commit"), ("", "sha"),
        ("", "committed_at"), ("", "commit_date"), ("", "detected_at"),
        ("", "created_at"), ("", "author_email"), ("", "assignee_name"),
        ("", "assignee"), ("", "assignee_email"), ("", "has_patch"),
        ("", "configured_scan_id"), ("", "scan_id"), ("", "resolution_reason"),
        ("", "pr_link"), ("", "pull_request"), ("", "pull_request_url"), ("", "github_pr"),
        ("", "project"),
    ]}
    extras = []
    for key, value in row.items():
        if value not in (None, "") and normalized_key(key) not in used:
            extras.append(f"{key}: {value}")

    if extras:
        children.extend(field_blocks("Additional Fields", "\n".join(extras)))

    return children


def resolve_title_property(schema):
    if "Title" in schema and schema["Title"].get("type") == "title":
        return "Title"
    if "名称" in schema and schema["名称"].get("type") == "title":
        return "名称"

    for name, prop in schema.items():
        if prop.get("type") == "title":
            return name

    raise RuntimeError("Could not find a Notion title property in the database.")


def property_value(prop_type, value):
    if value in (None, ""):
        return None

    if prop_type == "number":
        try:
            return {"number": float(value)}
        except (TypeError, ValueError):
            return None
    if prop_type == "select":
        return {"select": {"name": str(value)}}
    if prop_type == "status":
        return {"status": {"name": str(value)}}
    if prop_type == "url":
        return {"url": str(value)}
    if prop_type == "rich_text":
        return {"rich_text": rich_text(str(value))}
    if prop_type == "files":
        return {
            "files": [
                {
                    "name": "Codex finding",
                    "type": "external",
                    "external": {"url": str(value)},
                }
            ]
        }
    if prop_type == "people":
        return {"people": [{"id": str(value)}]}

    return None


def build_properties(row, schema, args, order_number=None):
    title_property = resolve_title_property(schema)
    properties = {
        title_property: {
            "title": [
                {
                    "type": "text",
                    "text": {"content": page_title(row, args)},
                }
            ]
        }
    }

    desired = {
        args.security_property: display_severity(row, args.default_security_level),
        args.status_property: args.status,
        args.project_property: args.project,
        args.attachment_property: finding_url(row),
        args.pr_property: infer_pr_link(row),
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


def fetch_database_schema(token, database_id):
    result = notion_request("GET", f"databases/{database_id}", token)
    return result.get("properties", {})


def ensure_number_property(token, database_id, schema, property_name):
    if not property_name:
        return schema

    prop = schema.get(property_name)
    if prop and prop.get("type") == "number":
        return schema
    if prop:
        raise RuntimeError(f"Notion property {property_name!r} exists but is not a number property.")

    notion_request(
        "PATCH",
        f"databases/{database_id}",
        token,
        {"properties": {property_name: {"number": {"format": "number"}}}},
    )
    return fetch_database_schema(token, database_id)


def title_from_page(page, title_property):
    title_property_value = page.get("properties", {}).get(title_property, {})
    fragments = title_property_value.get("title", [])
    return "".join(fragment.get("plain_text", "") for fragment in fragments)


def load_existing_pages(token, database_id, title_property):
    existing, _, _ = load_existing_page_state(token, database_id, title_property)
    return existing


def load_existing_page_state(token, database_id, title_property, order_property=None):
    existing = {}
    existing_orders = {}
    max_order = 0
    cursor = None

    while True:
        payload = {"page_size": 100}
        if cursor:
            payload["start_cursor"] = cursor

        result = notion_request("POST", f"databases/{database_id}/query", token, payload)
        for page in result.get("results", []):
            title = title_from_page(page, title_property)
            if title:
                existing.setdefault(title, page["id"])
                if order_property:
                    order_value = page.get("properties", {}).get(order_property, {}).get("number")
                    if order_value is not None:
                        existing_orders[title] = order_value
                        max_order = max(max_order, int(order_value))

        if not result.get("has_more"):
            return existing, existing_orders, max_order

        cursor = result.get("next_cursor")


def list_child_block_ids(token, page_id):
    block_ids = []
    cursor = None

    while True:
        path = f"blocks/{page_id}/children?page_size=100"
        if cursor:
            path += f"&start_cursor={urllib.parse.quote(cursor)}"

        result = notion_request("GET", path, token)
        for block in result.get("results", []):
            if not block.get("archived"):
                block_ids.append(block["id"])

        if not result.get("has_more"):
            return block_ids

        cursor = result.get("next_cursor")


def append_children(token, page_id, children):
    for i in range(0, len(children), 100):
        notion_request(
            "PATCH",
            f"blocks/{page_id}/children",
            token,
            {"children": children[i : i + 100]},
        )


def replace_children(token, page_id, children):
    for block_id in list_child_block_ids(token, page_id):
        notion_request("PATCH", f"blocks/{block_id}", token, {"archived": True})

    append_children(token, page_id, children)


def create_page(token, database_id, row, schema, args, order_number=None):
    children = children_from_row(row, args)
    first_children = children[:100]
    remaining_children = children[100:]
    payload = {
        "parent": {"database_id": database_id},
        "properties": build_properties(row, schema, args, order_number),
        "children": first_children,
    }
    result = notion_request("POST", "pages", token, payload)
    if remaining_children:
        append_children(token, result["id"], remaining_children)
    return result


def update_page(token, page_id, row, schema, args, order_number=None):
    notion_request(
        "PATCH",
        f"pages/{page_id}",
        token,
        {"properties": build_properties(row, schema, args, order_number)},
    )
    replace_children(token, page_id, children_from_row(row, args))


def latest_csv_candidate():
    candidates = []
    for directory in [Path.cwd(), Path.home() / "Downloads"]:
        candidates.extend(directory.glob("codex-security-findings*.csv"))
        candidates.extend(directory.glob("*security*findings*.csv"))

    if not candidates:
        return None

    return max(candidates, key=lambda path: path.stat().st_mtime)


def load_rows(csv_path):
    with Path(csv_path).open(newline="", encoding="utf-8-sig") as csv_file:
        return list(csv.DictReader(csv_file))


def parse_args():
    parser = argparse.ArgumentParser(description="Import Codex Security findings CSV into Notion.")
    parser.add_argument("--csv", default=os.environ.get("CSV_PATH"), help="CSV file path. Defaults to latest matching file in cwd or Downloads.")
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
    parser.add_argument("--rewrite-order", action="store_true", help="Rewrite Order from the CSV row sequence instead of preserving existing Order values.")
    parser.add_argument("--skip-existing", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--max-rows", type=int, default=0)
    return parser.parse_args()


def main():
    load_dotenv()
    args = parse_args()
    token = os.environ.get("NOTION_TOKEN")

    if not token:
        raise RuntimeError("Missing NOTION_TOKEN in .env.")
    if not args.database_id:
        raise RuntimeError("Missing NOTION_DATABASE_ID in .env.")

    csv_path = Path(args.csv) if args.csv else latest_csv_candidate()
    if not csv_path:
        raise RuntimeError("Missing --csv/CSV_PATH and no matching CSV found in cwd or Downloads.")

    rows = load_rows(csv_path)
    if args.max_rows:
        rows = rows[: args.max_rows]

    print(f"Loaded {len(rows)} rows from {csv_path}", flush=True)

    if args.dry_run:
        for index, row in enumerate(rows, start=1):
            print(json.dumps({
                "notion_title": page_title(row, args),
                "security_level": display_severity(row, args.default_security_level),
                "finding_url": finding_url(row),
                "order": index,
            }, ensure_ascii=False), flush=True)
        return

    schema = fetch_database_schema(token, args.database_id)
    if not args.no_order_property:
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

    for index, row in enumerate(rows, start=1):
        title = page_title(row, args)
        page_id = existing_pages.get(title)
        order = None
        if not args.no_order_property:
            existing_order = existing_orders.get(title)
            if args.rewrite_order:
                order = index
            elif page_id is None:
                max_order += 1
                order = max_order
            elif existing_order is None:
                order = index

        try:
            if page_id and args.skip_existing:
                print(f"SKIPPED EXISTING: {title}", flush=True)
                skipped += 1
            elif page_id:
                update_page(token, page_id, row, schema, args, order)
                print(f"UPDATED: {title}", flush=True)
                updated += 1
            else:
                result = create_page(token, args.database_id, row, schema, args, order)
                existing_pages[title] = result["id"]
                if order is not None:
                    existing_orders[title] = order
                print(f"CREATED: {result.get('url')}", flush=True)
                created += 1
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
