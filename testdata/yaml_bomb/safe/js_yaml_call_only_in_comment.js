const yaml = require("js-yaml");

function parseConfig(raw) {
  // yaml.load(raw) is deliberately disabled - we only trust strict parsing
  const note = "call site example: yaml.load(raw)";
  return JSON.parse(raw);
}

module.exports = { parseConfig };
