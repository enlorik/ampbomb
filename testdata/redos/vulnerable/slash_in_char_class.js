function isValidPath(value) {
  const pattern = /^(a+)+[/]$/;
  return pattern.test(value);
}

module.exports = { isValidPath };
