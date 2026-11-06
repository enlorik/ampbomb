function isValidCode(value) {
  const pattern = /^a{1,50}$/;
  return pattern.test(value);
}

module.exports = { isValidCode };
