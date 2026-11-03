const { load: parseYaml } = require("js-yaml");

function parseConfig(raw) {
  return parseYaml(raw);
}

module.exports = { parseConfig };
