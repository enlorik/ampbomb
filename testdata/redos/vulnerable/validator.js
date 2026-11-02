function isValidWord(value) {
  const pattern = /^(\w+)+$/;
  return pattern.test(value);
}

module.exports = { isValidWord };
