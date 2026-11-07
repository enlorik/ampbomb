const yaml = require("js-yaml");

function parseConfig(raw) {
  const output = `${JSON.stringify(yaml.load(raw))}`;
  return output;
}

module.exports = { parseConfig };
