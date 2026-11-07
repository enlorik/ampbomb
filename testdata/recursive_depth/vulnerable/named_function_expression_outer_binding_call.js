const outer = function inner() {
  return outer();
};

module.exports = { outer };
