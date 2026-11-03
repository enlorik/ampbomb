const yaml = require("js-yaml");

function parse(yaml, raw) {
  // This "yaml" is just this function's own parameter - unrelated to the
  // js-yaml import above.
  return yaml.load(raw);
}

parse({ load: JSON.parse }, "{}");

module.exports = { parse };
