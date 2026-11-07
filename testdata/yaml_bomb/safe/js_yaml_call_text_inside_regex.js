const yaml = require("js-yaml");

const pattern = /yaml.load(raw)/;

function matches(text) {
  return pattern.test(text);
}

module.exports = { matches };
