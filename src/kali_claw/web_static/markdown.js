"use strict";

(function () {
  function escapeHtml(value) {
    return String(value ?? "").replace(/[&<>"']/g, function (character) {
      return {
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;",
      }[character];
    });
  }

  function renderInline(value) {
    return String(value)
      .replace(/`([^`]+)`/g, "<code>$1</code>")
      .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
      .replace(/(^|\s)\*([^*]+)\*/g, "$1<em>$2</em>");
  }

  function renderTable(lines, startIndex) {
    var rows = [];
    var cursor = startIndex + 2;
    while (cursor < lines.length && lines[cursor].trim() !== "") {
      rows.push(lines[cursor]);
      cursor += 1;
    }
    var headers = lines[startIndex].trim().replace(/^\|/, "").replace(/\|$/, "").split("|").map(function (cell) {
      return "<th>" + renderInline(cell.trim()) + "</th>";
    });
    var body = rows.map(function (line) {
      var cells = line.trim().replace(/^\|/, "").replace(/\|$/, "").split("|").map(function (cell) {
        return "<td>" + renderInline(cell.trim()) + "</td>";
      });
      return "<tr>" + cells.join("") + "</tr>";
    });
    return { html: "<table><thead><tr>" + headers.join("") + "</tr></thead><tbody>" + body.join("") + "</tbody></table>", cursor: cursor };
  }

  function markdownToHtml(escapedMarkdown) {
    var lines = String(escapedMarkdown).replace(/\r\n?/g, "\n").split("\n");
    var html = [];
    var index = 0;
    while (index < lines.length) {
      var line = lines[index];
      if (line.trim().startsWith("```")) {
        var code = [];
        index += 1;
        while (index < lines.length && !lines[index].trim().startsWith("```")) {
          code.push(lines[index]);
          index += 1;
        }
        index += 1;
        html.push("<pre><code>" + code.join("\n") + "</code></pre>");
        continue;
      }
      if (/^\|.*\|\s*$/.test(line.trim()) && index + 1 < lines.length && /^\|[-| :]+\|\s*$/.test(lines[index + 1].trim())) {
        var table = renderTable(lines, index);
        html.push(table.html);
        index = table.cursor;
        continue;
      }
      if (/^#{1,3}\s+/.test(line)) {
        var level = line.match(/^#+/)[0].length;
        html.push("<h" + level + ">" + renderInline(line.replace(/^#+\s+/, "")) + "</h" + level + ">");
        index += 1;
        continue;
      }
      if (/^\s*[-*]\s+/.test(line)) {
        var items = [];
        while (index < lines.length && /^\s*[-*]\s+/.test(lines[index])) {
          items.push("<li>" + renderInline(lines[index].replace(/^\s*[-*]\s+/, "")) + "</li>");
          index += 1;
        }
        html.push("<ul>" + items.join("") + "</ul>");
        continue;
      }
      if (line.trim() === "") {
        index += 1;
        continue;
      }
      html.push("<p>" + renderInline(line) + "</p>");
      index += 1;
    }
    return html.join("\n");
  }

  function renderMarkdown(container, markdown) {
    if (!container) {
      return;
    }
    var escaped = escapeHtml(markdown);
    var generated = markdownToHtml(escaped);
    var documentFragment = new DOMParser().parseFromString("<main>" + generated + "</main>", "text/html");
    container.replaceChildren(...documentFragment.body.childNodes);
  }

  window.kaliClawMarkdown = {
    escapeHtml: escapeHtml,
    markdownToHtml: markdownToHtml,
    renderMarkdown: renderMarkdown,
  };
})();
