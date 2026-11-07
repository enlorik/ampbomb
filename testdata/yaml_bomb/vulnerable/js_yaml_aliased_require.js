const jsyaml = require("js-yaml");

function parseConfig(raw) {
  return jsyaml.load(raw);
}

module.exports = { parseConfig };
