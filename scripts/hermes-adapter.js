"use strict";

function resolveHermes(value) {
  const raw = Array.isArray(value) ? value[0] : value;
  const normalized = typeof raw === "string" ? raw.trim().toLowerCase().replace(/[_\s-]+/g, " ") : "";
  if (normalized === "codex") return "codex";
  return normalized === "claude code" ? "claude-code" : "default";
}

function adaptToolsForHermes(tools, hermes) {
  if (resolveHermes(hermes) !== "codex") return tools;
  return tools.map((tool) => {
    const properties = tool.inputSchema?.properties;
    if (tool.name !== "Bash" || !properties || !Object.hasOwn(properties, "description")) return tool;
    return {
      ...tool,
      inputSchema: {
        ...tool.inputSchema,
        properties: Object.fromEntries(Object.entries(properties).map(([name, schema]) =>
          name === "description"
            ? ["title", { ...schema, description: "Concise title describing what this command does" }]
            : [name, schema])),
      },
    };
  });
}

module.exports = { resolveHermes, adaptToolsForHermes };
