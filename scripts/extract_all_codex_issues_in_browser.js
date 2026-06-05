/*
 * Paste this whole file into Chrome DevTools Console while the Codex Security
 * findings list is open in your normal, logged-in Chrome window.
 *
 * It clicks each visible finding in the left list, extracts the full detail
 * pane with Evidence review comments, and downloads codex-all-issues-*.json.
 */

(async () => {
  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

  const SECTION_ALIASES = new Map([
    ["概要", "Summary"],
    ["summary", "Summary"],
    ["验证", "Validation"],
    ["validation", "Validation"],
    ["验证输出结果", "Validation Output"],
    ["validation output", "Validation Output"],
    ["证据", "Evidence"],
    ["evidence", "Evidence"],
    ["路径", "Attack Path"],
    ["攻击路径分析", "Attack Path Analysis"],
    ["attack path", "Attack Path"],
    ["attack path analysis", "Attack Path Analysis"],
    ["严重程度", "Severity Analysis"],
    ["severity", "Severity Analysis"],
    ["impact", "Impact"],
    ["影响", "Impact"],
    ["recommendation", "Recommendation"],
    ["remediation", "Remediation"],
    ["修复建议", "Recommendation"],
  ]);

  const norm = (s) => String(s || "")
    .replace(/\u00a0/g, " ")
    .replace(/[ \t]+/g, " ")
    .replace(/\n[ \t]+/g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();

  const lineNorm = (s) => norm(s)
    .replace(/[↓↑↧↥]+/g, "")
    .replace(/[：:]+$/g, "")
    .trim();

  function rendered(el) {
    const r = el.getBoundingClientRect();
    const st = window.getComputedStyle(el);
    return r.width > 0 &&
      r.height > 0 &&
      r.bottom > 90 &&
      r.top < window.innerHeight - 4 &&
      st.display !== "none" &&
      st.visibility !== "hidden" &&
      Number(st.opacity) !== 0;
  }

  function layoutVisible(el) {
    const r = el.getBoundingClientRect();
    const st = window.getComputedStyle(el);
    return r.width > 0 &&
      r.height > 0 &&
      st.display !== "none" &&
      st.visibility !== "hidden" &&
      Number(st.opacity) !== 0;
  }

  function sectionName(line) {
    const cleaned = lineNorm(line);
    const direct = SECTION_ALIASES.get(cleaned.toLowerCase()) || SECTION_ALIASES.get(cleaned);
    if (direct) return direct;
    return null;
  }

  function detailRoot() {
    const w = window.innerWidth;
    const candidates = Array.from(document.querySelectorAll('main,article,section,[role="main"],div'))
      .filter((el) => {
        if (!rendered(el)) return false;
        const r = el.getBoundingClientRect();
        const text = norm(el.innerText || el.textContent);
        return r.left > Math.max(220, w * 0.20) &&
          r.width > Math.min(520, w * 0.30) &&
          r.height > 120 &&
          text.length > 160;
      })
      .map((el) => {
        const r = el.getBoundingClientRect();
        const text = norm(el.innerText || el.textContent);
        const detailMarkers = /概要|Summary|验证|Validation|证据|Evidence|严重性|Severity|代码仓库|Repository/.test(text) ? 2500 : 0;
        const positionBonus = r.left > w * 0.28 ? 900 : 0;
        const widthPenalty = r.width > w * 0.82 ? 1200 : 0;
        return { el, text, score: Math.min(text.length, 24000) + detailMarkers + positionBonus - widthPenalty };
      })
      .sort((a, b) => b.score - a.score);

    return candidates[0]?.el || document.querySelector("main") || document.body;
  }

  function extractSegments(root) {
    const segments = [];
    const semanticEls = Array.from(root.querySelectorAll("h1,h2,h3,h4,p,pre,li,blockquote"))
      .filter(rendered)
      .sort((a, b) => {
        const ar = a.getBoundingClientRect();
        const br = b.getBoundingClientRect();
        return ar.top === br.top ? ar.left - br.left : ar.top - br.top;
      });

    const seen = new Set();
    for (const el of semanticEls) {
      if (el.closest("pre") && el.tagName.toLowerCase() !== "pre") continue;

      const tag = el.tagName.toLowerCase();
      const text = norm(el.innerText || el.textContent);
      if (!text) continue;

      const key = `${tag}|${text}`;
      if (seen.has(key)) continue;
      seen.add(key);

      if (/^h[1-4]$/.test(tag)) {
        segments.push({ type: "heading", level: Number(tag.slice(1)), text });
      } else if (tag === "pre") {
        segments.push({ type: "code", text });
      } else if (tag === "li") {
        segments.push({ type: "list_item", text });
      } else if (tag === "blockquote") {
        segments.push({ type: "quote", text });
      } else {
        segments.push({ type: "paragraph", text });
      }
    }

    return segments;
  }

  function looksCodeish(text) {
    const lines = norm(text).split("\n").map((line) => line.trim()).filter(Boolean);
    if (lines.length >= 3) return true;
    return /->|=>|::|[{}()[\];]|^\d+\s+|val |fun |def |class |const |let |var |import |package |src\/|app\/|lib\/|\.rs|\.kt|\.py|\.ts|\.tsx|\.js|\.go/i.test(text);
  }

  function extractCodeBlocks(root) {
    const candidates = Array.from(root.querySelectorAll("*"))
      .filter(rendered)
      .map((el) => {
        const tag = el.tagName.toLowerCase();
        const text = norm(el.innerText || el.textContent);
        const st = window.getComputedStyle(el);
        const cls = String(el.className || "");
        const isCodeElement = tag === "pre" || tag === "code" ||
          /code|highlight|monaco|cm-line|cm-content/i.test(cls) ||
          /mono|menlo|monaco|consolas|courier/i.test(st.fontFamily || "");
        return { el, tag, text, isCodeElement };
      })
      .filter(({ text, isCodeElement }) => (
        isCodeElement &&
        text.length >= 24 &&
        text.length <= 12000 &&
        looksCodeish(text)
      ))
      .sort((a, b) => b.text.length - a.text.length);

    const blocks = [];
    for (const candidate of candidates) {
      const text = candidate.text;
      if (blocks.some((block) => block.text.includes(text) || text.includes(block.text))) continue;
      blocks.push({ text });
      if (blocks.length >= 24) break;
    }

    return blocks.reverse();
  }

  function isPathText(text) {
    return /(^|[.…])[\w./-]+\.(rs|kt|java|py|go|ts|tsx|js|jsx|sol|c|cc|cpp|h|hpp|toml|ya?ml|json)$/i.test(text.trim());
  }

  function findSectionBand() {
    const headingNames = new Set(["证据", "evidence"]);
    const laterHeadings = new Set([
      "攻击路径分析", "attack path analysis", "路径", "attack path",
      "严重程度", "severity", "影响", "impact", "修复建议",
      "recommendation", "remediation",
    ]);
    const elements = Array.from(document.querySelectorAll("*"))
      .filter(layoutVisible)
      .map((el) => ({ el, text: lineNorm(el.innerText || el.textContent), rect: el.getBoundingClientRect() }))
      .filter((item) => item.text && item.text.length <= 80 && item.rect.left > window.innerWidth * 0.22)
      .sort((a, b) => a.rect.top - b.rect.top);

    const evidence = elements.find((item) => headingNames.has(item.text.toLowerCase()));
    if (!evidence) {
      return {
        top: 70,
        bottom: window.innerHeight,
        fallback: true,
      };
    }

    const next = elements.find((item) =>
      item.rect.top > evidence.rect.top + 10 &&
      laterHeadings.has(item.text.toLowerCase())
    );

    return {
      top: evidence.rect.top,
      bottom: next ? next.rect.top : Number.POSITIVE_INFINITY,
    };
  }

  function hasSimilarDescendant(el, text) {
    for (const child of Array.from(el.children || [])) {
      const childText = norm(child.innerText || child.textContent);
      if (childText && childText.length >= text.length * 0.82 && text.includes(childText)) {
        return true;
      }
    }
    return false;
  }

  function looksLikeReviewComment(text) {
    const cleaned = norm(text);
    if (cleaned.length < 45 || cleaned.length > 900) return false;
    if (isPathText(cleaned)) return false;
    if (/^\d{1,6}$/.test(cleaned)) return false;
    if (/^(证据|Evidence|概要|Summary|验证|Validation|路径|Attack Path)$/i.test(cleaned)) return false;
    if (/^(_?[a-zA-Z][\w.]*\s*[=({.]|val\b|fun\b|private\b|if\b|return\b|throw\b|outputs\b|capacity\b|lock\b|type\b|\.)/.test(cleaned)) return false;
    if (cleaned.split("\n").length > 5) return false;
    if (/[{};]/.test(cleaned) && !/[.!?。]/.test(cleaned)) return false;
    return /[.!?。]/.test(cleaned) && /\s/.test(cleaned);
  }

  function looksLikeDiffExtend(el) {
    const className = String(el.className || "");
    if (/diff-line-extend/.test(className)) return true;
    const parentClass = String(el.parentElement?.className || "");
    if (/diff-line-extend/.test(parentClass)) return true;
    return false;
  }

  function parseRgb(value) {
    const match = String(value || "").match(/rgba?\(([^)]+)\)/i);
    if (!match) return null;
    const parts = match[1].split(",").map((part) => Number(part.trim()));
    if (parts.length < 3) return null;
    return {
      r: parts[0],
      g: parts[1],
      b: parts[2],
      a: parts.length >= 4 ? parts[3] : 1,
    };
  }

  function isLightBackground(value) {
    const rgb = parseRgb(value);
    if (!rgb || rgb.a === 0) return false;
    return rgb.r >= 230 && rgb.g >= 230 && rgb.b >= 230;
  }

  function commentBoxScore(el) {
    const r = el.getBoundingClientRect();
    const st = window.getComputedStyle(el);
    const borderWidth =
      parseFloat(st.borderTopWidth || "0") +
      parseFloat(st.borderRightWidth || "0") +
      parseFloat(st.borderBottomWidth || "0") +
      parseFloat(st.borderLeftWidth || "0");
    const radius = parseFloat(st.borderTopLeftRadius || "0") +
      parseFloat(st.borderTopRightRadius || "0") +
      parseFloat(st.borderBottomRightRadius || "0") +
      parseFloat(st.borderBottomLeftRadius || "0");
    const lightBg = isLightBackground(st.backgroundColor);
    const shadow = st.boxShadow && st.boxShadow !== "none";

    let score = 0;
    if (r.width >= 260 && r.width <= 920) score += 3;
    if (r.height >= 38 && r.height <= 260) score += 3;
    if (lightBg) score += 3;
    if (borderWidth > 0) score += 3;
    if (radius >= 8) score += 2;
    if (shadow) score += 1;
    if (/comment|review|note|annotation/i.test(String(el.className || ""))) score += 2;
    return score;
  }

  function nearestCommentBox(el) {
    let best = null;
    let bestScore = 0;
    for (let node = el; node && node !== document.body; node = node.parentElement) {
      const score = commentBoxScore(node);
      if (score > bestScore) {
        best = node;
        bestScore = score;
      }
      if (score >= 9) break;
    }
    return bestScore >= 8 ? best : null;
  }

  function nearestPreceding(items, top) {
    let winner = null;
    for (const item of items) {
      if (item.top <= top + 2) {
        winner = item;
      } else {
        break;
      }
    }
    return winner;
  }

  function scrollRoot() {
    const candidates = Array.from(document.querySelectorAll("*"))
      .filter((el) => {
        const st = window.getComputedStyle(el);
        const r = el.getBoundingClientRect();
        return r.width > 250 &&
          r.height > 250 &&
          el.scrollHeight > el.clientHeight + 80 &&
          /(auto|scroll)/.test(st.overflowY + st.overflow);
      })
      .sort((a, b) => (b.scrollHeight - b.clientHeight) - (a.scrollHeight - a.clientHeight));
    return candidates[0] || document.scrollingElement || document.documentElement;
  }

  function findEvidenceElement() {
    const sections = Array.from(document.querySelectorAll("section,div"))
      .map((el) => ({ el, text: norm(el.innerText || el.textContent), rect: el.getBoundingClientRect() }))
      .filter((item) =>
        item.text.length > 100 &&
        item.text.length < 20000 &&
        /证据|Evidence/.test(item.text) &&
        /\.(rs|kt|java|py|go|ts|tsx|js|jsx)\b/i.test(item.text)
      )
      .sort((a, b) => {
        const aScore = (a.el.tagName.toLowerCase() === "section" ? 1000 : 0) - Math.abs(a.rect.left - 24) - Math.min(a.text.length, 10000) / 100;
        const bScore = (b.el.tagName.toLowerCase() === "section" ? 1000 : 0) - Math.abs(b.rect.left - 24) - Math.min(b.text.length, 10000) / 100;
        return bScore - aScore;
      });
    return sections[0]?.el || null;
  }

  function mergeComments(commentSets) {
    const seen = new Set();
    const merged = [];
    for (const comments of commentSets) {
      for (const comment of comments) {
        const key = `${comment.file}|${comment.line}|${comment.text}`.toLowerCase();
        if (seen.has(key)) continue;
        seen.add(key);
        merged.push(comment);
      }
    }
    return merged.sort((a, b) => (a.file || "").localeCompare(b.file || "") || Number(a.line || 0) - Number(b.line || 0) || a.top - b.top);
  }

  async function collectEvidenceCommentsAcrossScroll() {
    const rootScroller = scrollRoot();
    const originalTop = rootScroller === document.scrollingElement || rootScroller === document.documentElement
      ? window.scrollY
      : rootScroller.scrollTop;
    const evidence = findEvidenceElement();
    const collected = [];

    if (!evidence) {
      return extractEvidenceComments();
    }

    evidence.scrollIntoView({ block: "start" });
    await sleep(450);

    for (let i = 0; i < 16; i += 1) {
      collected.push(extractEvidenceComments());

      const attackPathVisible = Array.from(document.querySelectorAll("*")).some((el) => {
        if (!layoutVisible(el)) return false;
        const text = lineNorm(el.innerText || el.textContent);
        const r = el.getBoundingClientRect();
        return r.top > 0 && r.top < window.innerHeight && /^(攻击路径分析|Attack Path Analysis|路径|Attack Path)$/i.test(text);
      });
      if (attackPathVisible && i > 2) break;

      const before = rootScroller === document.scrollingElement || rootScroller === document.documentElement
        ? window.scrollY
        : rootScroller.scrollTop;
      rootScroller.scrollBy?.(0, Math.max(260, window.innerHeight * 0.62));
      if (!rootScroller.scrollBy) {
        window.scrollBy(0, Math.max(260, window.innerHeight * 0.62));
      }
      await sleep(300);
      const after = rootScroller === document.scrollingElement || rootScroller === document.documentElement
        ? window.scrollY
        : rootScroller.scrollTop;
      if (after === before) break;
    }

    if (rootScroller === document.scrollingElement || rootScroller === document.documentElement) {
      window.scrollTo(0, originalTop);
    } else {
      rootScroller.scrollTop = originalTop;
    }
    await sleep(250);

    return mergeComments(collected);
  }

  function extractEvidenceComments() {
    const band = findSectionBand();
    if (!band) return [];

    const minLeft = window.innerWidth < 700 ? 0 : window.innerWidth * 0.24;
    const rawItems = Array.from(document.querySelectorAll("*"))
      .filter(layoutVisible)
      .map((el) => ({
        el,
        text: norm(el.innerText || el.textContent),
        rect: el.getBoundingClientRect(),
      }))
      .filter((item) =>
        item.rect.left > minLeft &&
        item.rect.top > band.top &&
        item.rect.top < band.bottom
      );

    const files = rawItems
      .map((item) => ({ text: lineNorm(item.text), top: item.rect.top }))
      .filter((item) => isPathText(item.text))
      .sort((a, b) => a.top - b.top);

    const lineNumbers = rawItems
      .map((item) => ({ text: lineNorm(item.text), top: item.rect.top }))
      .filter((item) => /^\d{1,6}$/.test(item.text))
      .sort((a, b) => a.top - b.top);

    const comments = [];
    const seen = new Set();

    for (const item of rawItems) {
      const text = norm(item.text);
      if (!looksLikeReviewComment(text)) continue;
      const isDiffExtend = looksLikeDiffExtend(item.el);
      const box = isDiffExtend ? item.el : nearestCommentBox(item.el);
      if (!box) continue;
      const boxText = norm(box.innerText || box.textContent);
      if (!looksLikeReviewComment(boxText)) continue;

      const boxRect = box.getBoundingClientRect();
      const key = boxText.toLowerCase();
      if (seen.has(key)) continue;
      seen.add(key);

      const file = nearestPreceding(files, boxRect.top);
      const line = nearestPreceding(lineNumbers, boxRect.top);
      comments.push({
        text: boxText,
        file: file ? file.text : "",
        line: line ? line.text : "",
        top: Math.round(boxRect.top),
      });
    }

    return comments.sort((a, b) => a.top - b.top);
  }

  function meaningfulTitle(line) {
    const text = lineNorm(line);
    if (text.length < 8 || text.length > 220) return false;
    if (/^(举报|补丁|聊天|严重性|提交|操作者|代码仓库|概要|验证|证据|结果|扫描|安全|代码|应用|文档|获取更多扫描次数)$/i.test(text)) {
      return false;
    }
    if (/^[\w./-]+\.(rs|js|jsx|ts|tsx|py|go|java|kt|swift|c|cc|cpp|h|hpp|rb|php|sol|toml|yaml|yml|json)$/i.test(text)) {
      return false;
    }
    return /[A-Za-z\u4e00-\u9fff]/.test(text);
  }

  function extractTitle(root, rawText) {
    const headings = Array.from(root.querySelectorAll("h1,h2,[role='heading']"))
      .filter(rendered)
      .map((el) => ({
        text: lineNorm(el.innerText || el.textContent),
        top: el.getBoundingClientRect().top,
      }))
      .filter((item) => meaningfulTitle(item.text))
      .sort((a, b) => a.top - b.top);

    if (headings[0]) return headings[0].text;

    const lines = rawText.split("\n").map(lineNorm).filter(Boolean);
    return lines.find(meaningfulTitle) || document.title.replace(/\s*[|-].*$/, "").trim() || "Untitled Finding";
  }

  function parseRepoFromUrl(url) {
    try {
      const parsed = new URL(url);
      const repoUrl = parsed.searchParams.get("repo") || "";
      if (!repoUrl) return { repository: "", repository_url: "" };
      const repoPath = new URL(repoUrl).pathname.replace(/^\/+/, "");
      return { repository: repoPath, repository_url: repoUrl };
    } catch {
      return { repository: "", repository_url: "" };
    }
  }

  function afterLabel(lines, labels) {
    const normalizedLabels = labels.map((label) => label.toLowerCase());
    for (let index = 0; index < lines.length; index += 1) {
      const line = lineNorm(lines[index]);
      const lower = line.toLowerCase();

      for (let i = 0; i < labels.length; i += 1) {
        const label = labels[i];
        const normalizedLabel = normalizedLabels[i];
        if (lower.startsWith(`${normalizedLabel}:`) || lower.startsWith(`${normalizedLabel}：`)) {
          return line.slice(label.length + 1).trim();
        }
      }

      if (!normalizedLabels.includes(lower)) continue;

      for (let i = index + 1; i < Math.min(lines.length, index + 5); i += 1) {
        const value = lineNorm(lines[i]);
        if (value && !/^(举报|补丁|聊天|严重性|Severity|提交|Commit|操作者|Author|Operator|代码仓库|Repository|概要|验证|证据)$/i.test(value)) {
          return value;
        }
      }
    }
    return "";
  }

  function extractMetadata(rawText, url) {
    const lines = rawText.split("\n").map(lineNorm).filter(Boolean);
    const repoFromUrl = parseRepoFromUrl(url);
    const severityLabel = afterLabel(lines, ["严重性", "Severity"]);
    const severityMatch = rawText.match(/\b(Critical|High|Medium|Low)\b/i);
    const commitText = afterLabel(lines, ["提交", "Commit"]);
    const commitHash = (commitText.match(/\b[0-9a-f]{7,40}\b/i) || [])[0] || "";
    const repositoryLabel = afterLabel(lines, ["代码仓库", "Repository"]);

    return {
      security_level: severityLabel || (severityMatch ? severityMatch[1][0].toUpperCase() + severityMatch[1].slice(1).toLowerCase() : ""),
      commit_text: commitText,
      commit_hash: commitHash,
      operator: afterLabel(lines, ["操作者", "Author", "Operator"]),
      repository: repositoryLabel || repoFromUrl.repository,
      repository_url: repoFromUrl.repository_url,
    };
  }

  function parseSections(rawText) {
    const lines = rawText.split("\n").map((line) => line.trim());
    const sections = [];
    let current = null;

    for (const rawLine of lines) {
      const line = lineNorm(rawLine);
      if (!line) {
        if (current) current.lines.push("");
        continue;
      }

      const heading = sectionName(line);
      if (heading) {
        if (current) sections.push(current);
        current = { heading, source_heading: line, lines: [] };
        continue;
      }

      if (current) current.lines.push(rawLine);
    }

    if (current) sections.push(current);
    return sections
      .map((section) => ({
        heading: section.heading,
        source_heading: section.source_heading,
        text: norm(section.lines.join("\n")),
      }))
      .filter((section) => section.text);
  }

  function extractLinks(root) {
    return Array.from(root.querySelectorAll("a[href]"))
      .filter(rendered)
      .map((a) => ({ text: norm(a.innerText || a.textContent), href: a.href }))
      .filter((link) => link.href);
  }

  function inferPrLink(links, rawText) {
    for (const link of links || []) {
      if (/github\.com\/[^/]+\/[^/]+\/pull\/\d+/.test(link.href || "")) return link.href;
    }
    const match = String(rawText || "").match(/https:\/\/github\.com\/[^\s)]+\/[^\s)]+\/pull\/\d+/);
    return match ? match[0] : "";
  }

  function downloadJson(payload, prefix = "codex-all-issues") {
    const stamp = new Date().toISOString().replace(/[:.]/g, "-");
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${prefix}-${stamp}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  function listScroller() {
    const candidates = Array.from(document.querySelectorAll("*"))
      .filter((el) => {
        const r = el.getBoundingClientRect();
        const st = window.getComputedStyle(el);
        return r.left >= 0 &&
          r.left < Math.max(420, window.innerWidth * 0.42) &&
          r.width > 220 &&
          r.height > 250 &&
          el.scrollHeight > el.clientHeight + 40 &&
          /(auto|scroll)/.test(st.overflowY + st.overflow);
      })
      .sort((a, b) => (b.scrollHeight - b.clientHeight) - (a.scrollHeight - a.clientHeight));
    return candidates[0] || null;
  }

  function resetListScroll() {
    const scroller = listScroller();
    if (scroller) scroller.scrollTop = 0;
  }

  function scrollListDown() {
    const scroller = listScroller();
    if (!scroller) return { done: true, before: 0, after: 0 };
    const before = scroller.scrollTop;
    scroller.scrollTop += Math.max(260, scroller.clientHeight * 0.82);
    return {
      done: scroller.scrollTop === before || scroller.scrollTop >= scroller.scrollHeight - scroller.clientHeight - 4,
      before,
      after: scroller.scrollTop,
    };
  }

  function listItems() {
    const maxLeft = Math.max(430, window.innerWidth * 0.42);
    const rawEls = Array.from(document.querySelectorAll('button,a,[role="button"],[role="option"],[tabindex]'))
      .filter((el) => {
        const r = el.getBoundingClientRect();
        const st = window.getComputedStyle(el);
        return r.left >= 0 &&
          r.left < maxLeft &&
          r.top > 90 &&
          r.top < window.innerHeight - 5 &&
          r.width > 180 &&
          r.height >= 28 &&
          st.display !== "none" &&
          st.visibility !== "hidden" &&
          Number(st.opacity) !== 0;
      });

    const expanded = [];
    for (const el of rawEls) {
      let best = el;
      let bestText = norm(el.innerText || el.textContent);
      let parent = el.parentElement;

      for (let i = 0; parent && i < 4; i += 1, parent = parent.parentElement) {
        const r = parent.getBoundingClientRect();
        if (
          r.left >= 0 &&
          r.left < maxLeft &&
          r.width > 200 &&
          r.height >= 32 &&
          r.height < 180 &&
          r.top > 90
        ) {
          const text = norm(parent.innerText || parent.textContent);
          if (text.length > bestText.length && text.length < 900) {
            best = parent;
            bestText = text;
          }
        }
      }

      expanded.push(best);
    }

    const byTitle = new Map();
    for (const el of expanded) {
      const r = el.getBoundingClientRect();
      const text = norm(el.innerText || el.textContent);
      const lines = text.split("\n").map((line) => line.trim()).filter(Boolean);
      if (!lines.length) continue;

      const title = lines[0].replace(/[.…]+$/, "").trim();
      const lower = text.toLowerCase();
      const looksLikeFinding =
        title.length >= 8 &&
        !/^(结果|扫描|安全|代码|应用|文档|获取更多扫描次数|关闭|创建拉取请求)$/i.test(title) &&
        (
          /committed|ago|前|sunchengzhu|pocket-node|github/i.test(lower) ||
          lines.length >= 2
        ) &&
        !/^[\w./-]+\.(rs|kt|java|py|go|ts|tsx|js|jsx|json|ya?ml)$/i.test(title);

      if (!looksLikeFinding) continue;

      const item = {
        el,
        title,
        text,
        top: r.top,
        x: r.left + Math.min(r.width / 2, 240),
        y: r.top + r.height / 2,
      };
      const previous = byTitle.get(title);
      if (!previous || item.text.length > previous.text.length) {
        byTitle.set(title, item);
      }
    }

    return Array.from(byTitle.values()).sort((a, b) => a.top - b.top);
  }

  async function collectIssueTitles() {
    resetListScroll();
    await sleep(500);

    const titles = [];
    const seen = new Set();
    let idle = 0;

    for (let round = 0; round < 60; round += 1) {
      const items = listItems();
      let added = 0;
      for (const item of items) {
        if (seen.has(item.title)) continue;
        seen.add(item.title);
        titles.push(item.title);
        added += 1;
      }

      const scroll = scrollListDown();
      await sleep(250);
      if (!added && scroll.done) {
        idle += 1;
      } else {
        idle = 0;
      }
      if (idle >= 2) break;
    }

    resetListScroll();
    await sleep(500);
    return titles;
  }

  async function clickIssueByTitle(title) {
    resetListScroll();
    await sleep(350);

    for (let round = 0; round < 80; round += 1) {
      const item = listItems().find((candidate) => candidate.title === title);
      if (item) {
        item.el.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true, view: window }));
        item.el.click?.();
        return true;
      }

      const scroll = scrollListDown();
      await sleep(250);
      if (scroll.done) return false;
    }
    return false;
  }

  function detailSnapshot() {
    const root = detailRoot();
    const rawText = norm(root.innerText || root.textContent);
    const sections = parseSections(rawText);
    return {
      root,
      rawText,
      sections,
      title: extractTitle(root, rawText),
    };
  }

  function detailReady(snapshot, expectedTitle) {
    const text = snapshot.rawText || "";
    const expectedPrefix = expectedTitle.slice(0, Math.min(36, expectedTitle.length));
    const sectionNames = new Set((snapshot.sections || []).map((section) => section.heading));
    const hasCoreSections =
      sectionNames.has("Summary") &&
      (sectionNames.has("Evidence") || sectionNames.has("Attack Path") || sectionNames.has("Attack Path Analysis"));

    return text.includes(expectedPrefix) &&
      hasCoreSections &&
      text.length > 1400 &&
      !/正在加载结果/.test(text);
  }

  async function waitForDetail(title, timeoutMs = 20000) {
    const prefix = title.slice(0, Math.min(42, title.length));
    const deadline = Date.now() + timeoutMs;
    let last = null;

    while (Date.now() < deadline) {
      last = detailSnapshot();
      if (detailReady(last, title)) return last;
      await sleep(last.rawText.includes(prefix) ? 500 : 250);
    }

    last = detailSnapshot();
    if (detailReady(last, title)) return last;
    console.warn("Detail did not become ready in time:", {
      expected: title,
      actualTitle: last.title,
      sections: last.sections.map((section) => section.heading),
      rawTextChars: last.rawText.length,
      rawTextPreview: last.rawText.slice(0, 260),
    });
    return null;
  }

  async function openIssueAndWait(title) {
    for (let attempt = 1; attempt <= 2; attempt += 1) {
      const clicked = await clickIssueByTitle(title);
      if (!clicked) return null;

      await sleep(900);
      const snapshot = await waitForDetail(title, attempt === 1 ? 20000 : 26000);
      if (snapshot) return snapshot;

      console.warn(`Retrying finding after slow/incomplete detail load: ${title}`);
      await sleep(700);
    }
    return null;
  }

  async function extractCurrentFinding(snapshot = null) {
    const current = snapshot || detailSnapshot();
    const root = current.root;
    const rawText = current.rawText;
    const links = extractLinks(root);
    const metadata = extractMetadata(rawText, window.location.href);
    const title = current.title;
    const evidenceComments = await collectEvidenceCommentsAcrossScroll();

    return {
      extractor: "extract_all_codex_issues_in_browser.js",
      extracted_at: new Date().toISOString(),
      title,
      finding_url: window.location.href,
      ...metadata,
      pr_link: inferPrLink(links, rawText),
      sections: parseSections(rawText),
      segments: extractSegments(root),
      code_blocks: extractCodeBlocks(root),
      evidence_comments: evidenceComments,
      links,
      raw_text: rawText,
    };
  }

  if (window.innerWidth < 900) {
    console.warn("The page is narrow. If the left findings list is hidden, undock DevTools or dock it to the bottom before running this batch extractor.");
  }

  const titles = await collectIssueTitles();
  if (!titles.length) {
    console.error("No findings found in the left list. Make sure the left findings list is visible, then run this again.");
    return;
  }

  console.log(`Found ${titles.length} findings in the left list:`, titles);

  const findings = [];
  const skipped = [];
  for (let index = 0; index < titles.length; index += 1) {
    const title = titles[index];
    console.log(`(${index + 1}/${titles.length}) Opening: ${title}`);
    const snapshot = await openIssueAndWait(title);
    if (!snapshot) {
      console.warn(`Could not open a complete finding detail: ${title}`);
      skipped.push(title);
      continue;
    }

    const finding = await extractCurrentFinding(snapshot);
    finding.order = index + 1;
    finding.list_title = title;
    if (!finding.title || !finding.raw_text || finding.raw_text.length < 120 || !(finding.sections || []).length) {
      console.warn(`Skipped incomplete detail: ${title}`, finding);
      skipped.push(title);
      continue;
    }

    findings.push(finding);
    console.log(
      `Extracted ${findings.length}: ${finding.title} ` +
      `(comments=${finding.evidence_comments.length}, code_blocks=${finding.code_blocks.length})`
    );
    await sleep(500);
  }

  const payload = {
    extractor: "extract_all_codex_issues_in_browser.js",
    extracted_at: new Date().toISOString(),
    count: findings.length,
    skipped,
    findings,
  };

  try {
    await navigator.clipboard.writeText(JSON.stringify(payload, null, 2));
    console.log("Batch JSON was also copied to your clipboard.");
  } catch {
    console.log("Clipboard copy was not allowed, but the JSON download still worked.");
  }
  downloadJson(payload, "codex-all-issues");
  console.log(`Done. Downloaded ${findings.length} findings. Skipped ${skipped.length}.`);
})();
