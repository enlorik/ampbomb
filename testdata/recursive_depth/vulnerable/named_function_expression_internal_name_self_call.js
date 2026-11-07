function inner() {
  return 0;
}

const outer = function inner() {
  return inner();
};

module.exports = { outer, inner };
