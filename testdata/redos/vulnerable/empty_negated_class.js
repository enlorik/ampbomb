function endsWithB(value) {
  const pattern = /^([^]+)+b$/;
  return pattern.test(value);
}

module.exports = { endsWithB };
