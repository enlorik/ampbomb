const yaml = require("js-yaml");

function parseConfig(raw) {
  return yaml.load
    (raw);
}

module.exports = { parseConfig };
